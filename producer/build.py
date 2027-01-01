#!/usr/bin/env python3
"""Build a flat directory of unsigned NetCat Geo release assets.

Upstream sources are fetched with bounded retries and explicit error
classification. When GITHUB_TOKEN (or GH_TOKEN) is set, api.github.com
requests are authenticated (5000 req/h) which avoids the unauthenticated
60 req/h per-IP rate limit that broke scheduled runs. The token is only
ever sent to api.github.com, is passed to curl through a stdin config (so
it never appears in the process argv) and is never logged. Without a token
the build still works: GitHub API failures fall back to the official
releases/latest/download redirect path, which needs no REST API call.
"""

import argparse
import collections
import concurrent.futures as cf
import email.utils
import hashlib
import ipaddress as ip
import json
import os
import random
import re
import subprocess as sp
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path as P
from urllib.parse import urlsplit

etc = P(__file__).resolve().parent
extra = etc / "domains.txt"

GITHUB_API_HOST = "api.github.com"
# Only GitHub's own asset hosts may serve release downloads we accept.
GITHUB_ASSET_HOSTS = frozenset(
    ["github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"]
)
MAX_ATTEMPTS = 5  # bounded; retry loops never run forever
RETRY_BACKOFF_BASE = 2.0  # seconds; wait = base * 2**(attempt-1), capped
RETRY_BACKOFF_CAP = 30.0
RETRY_JITTER = 1.5  # seconds of uniform jitter added to every wait
RATE_LIMIT_RESET_MAX_WAIT = 90.0  # cap for waiting on X-RateLimit-Reset
RETRY_AFTER_MAX_WAIT = 120.0  # cap for honouring Retry-After
BASELINE_MAX_AGE_DAYS = 7.0  # anomaly baseline older than this is ignored
ANOMALY_MIN_RATIO = 0.65  # mirrors the VPS-side anomaly policy
ANOMALY_MAX_RATIO = 1.5


def _log(message):
    print(message, flush=True)


class FetchError(RuntimeError):
    """A source could not be fetched. Never carries credentials."""

    def __init__(self, url, why):
        super().__init__(f"{url}: {why}")
        self.url = url
        self.why = why


class RateLimitError(FetchError):
    def __init__(self, url, why, reset_epoch=None):
        super().__init__(url, why)
        self.reset_epoch = reset_epoch


class NotFoundError(FetchError):
    pass


Response = collections.namedtuple("Response", "exit_code code headers locations body stderr")


def run(*a, **kw):
    return sp.run(a, check=True, **kw)


def _curl_config(token):
    escaped = token.replace("\\", "\\\\").replace('"', '\\"')
    return f'header = "Authorization: Bearer {escaped}"\n'


def _parse_headers(path):
    """Return (headers, locations) from a curl -D dump (all redirect hops)."""
    headers, locations = {}, []
    if not path.exists():
        return headers, locations
    for line in path.read_text(errors="replace").splitlines():
        if not line or line.startswith("HTTP/") or ":" not in line:
            continue
        name, _, value = line.partition(":")
        name = name.strip().lower()
        value = value.strip()
        headers[name] = value
        if name == "location":
            locations.append(value)
    return headers, locations


def curl_attempt(url, *, limit, max_time, token):
    """One curl attempt. Returns a Response; the token goes via stdin config."""
    with tempfile.TemporaryDirectory() as td:
        body_path = P(td) / "body"
        hdr_path = P(td) / "headers"
        argv = [
            "curl", "-q", "-sSL",
            "--proto", "=https", "--proto-redir", "=https",
            "--max-redirs", "10",
            "--connect-timeout", "7",
            "--max-time", str(max_time),
            "--max-filesize", str(limit),
            "-o", str(body_path), "-D", str(hdr_path), "-w", "%{http_code}",
        ]
        config = None
        if token:
            argv += ["-K", "-"]
            config = _curl_config(token)
        try:
            proc = sp.run(
                argv + [url],
                input=config.encode() if config else None,
                capture_output=True,
                timeout=max_time + 30,
            )
        except sp.TimeoutExpired:
            return Response(28, None, {}, [], b"", "python-level timeout")
        code = None
        out = proc.stdout.decode(errors="replace").strip()
        if out.isdigit() and int(out) > 0:
            code = int(out)
        headers, locations = _parse_headers(hdr_path)
        body = body_path.read_bytes() if body_path.exists() else b""
        stderr = proc.stderr.decode(errors="replace")[:500]
        return Response(proc.returncode, code, headers, locations, body, stderr)


def _default_max_time(url):
    return 45 if "stat.ripe.net" in url else 120


def _backoff(attempt):
    return min(RETRY_BACKOFF_BASE * 2 ** (attempt - 1), RETRY_BACKOFF_CAP)


def _rate_limit_wait(reset_epoch):
    if not reset_epoch:
        return RETRY_BACKOFF_BASE
    return min(max(reset_epoch - time.time(), 0) + 1, RATE_LIMIT_RESET_MAX_WAIT)


def _retry_after_seconds(value):
    if not value:
        return None
    try:
        return max(int(value), 0)
    except ValueError:
        pass
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max((when - datetime.now(timezone.utc)).total_seconds(), 0)


def _int_or(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _snippet(body):
    text = body.decode("utf-8", errors="replace").strip()
    return text[:200] if text else ""


def _validate_redirect_hosts(url, locations):
    """GitHub URLs may only redirect inside GitHub's own asset hosts."""
    if urlsplit(url).hostname != "github.com":
        return
    for loc in locations:
        parts = urlsplit(loc)
        if parts.scheme != "https" or parts.hostname not in GITHUB_ASSET_HOSTS:
            raise FetchError(url, f"redirect outside GitHub hosts: {loc[:120]}")


def fetch_tracked(url, limit, *, token=None, max_time=None, attempts=MAX_ATTEMPTS,
                  transport=None, sleep=None, log=None):
    """Fetch url with bounded retries; returns (body, redirect_locations).

    Retryable: network errors, 403 (rate limit or other), 429 (Retry-After),
    5xx and a first 404. Deterministic failures (bad URL, oversize, JSON body
    handled by callers) fail fast. The token is attached only for
    api.github.com URLs and passed to curl via a stdin config, never argv.
    """
    transport = transport or curl_attempt
    sleep = sleep or time.sleep
    log = log or _log
    auth = token if token and urlsplit(url).hostname == GITHUB_API_HOST else None
    last_err = None
    for attempt in range(1, attempts + 1):
        resp = transport(url, limit=limit, max_time=max_time or _default_max_time(url), token=auth)
        if resp.exit_code == 0 and resp.code is not None and 200 <= resp.code < 300:
            if not resp.body:
                raise FetchError(url, "empty body")
            if len(resp.body) > limit:
                raise FetchError(url, f"oversize: {len(resp.body)} > {limit}")
            _validate_redirect_hosts(url, resp.locations)
            note = ""
            if auth and resp.headers.get("x-ratelimit-remaining"):
                note = f" (api remaining: {resp.headers['x-ratelimit-remaining']})"
            log(f"[fetch] {url}: {len(resp.body)} bytes{note}")
            return resp.body, resp.locations
        wait = _backoff(attempt)
        code = resp.code
        if code is not None and code >= 300:
            if code == 403 and resp.headers.get("x-ratelimit-remaining") == "0":
                reset = _int_or(resp.headers.get("x-ratelimit-reset"), 0)
                wait = _rate_limit_wait(reset)
                last_err = RateLimitError(
                    url,
                    f"HTTP 403 rate limit exceeded, window resets in "
                    f"~{max(int(reset - time.time()), 0)}s"
                    + (f"; body: {_snippet(resp.body)}" if resp.body else ""),
                    reset_epoch=reset or None,
                )
            elif code == 429:
                retry_after = _retry_after_seconds(resp.headers.get("retry-after"))
                if retry_after is not None:
                    wait = min(retry_after, RETRY_AFTER_MAX_WAIT)
                    last_err = FetchError(url, f"HTTP 429, Retry-After {retry_after:.0f}s")
                else:
                    last_err = FetchError(url, "HTTP 429 without Retry-After")
            elif code == 401 and auth:
                auth = None
                last_err = FetchError(url, "HTTP 401 token rejected; retrying unauthenticated")
            elif code == 403:
                last_err = FetchError(
                    url, "HTTP 403 (not a rate limit)"
                    + (f"; body: {_snippet(resp.body)}" if resp.body else "")
                )
            elif code == 404:
                last_err = NotFoundError(url, "HTTP 404")
                if attempt == 1:
                    wait = 1.0
                else:
                    break
            elif 500 <= code < 600:
                last_err = FetchError(url, f"HTTP {code}")
            else:
                last_err = FetchError(
                    url, f"HTTP {code} not followed (curl exit {resp.exit_code})"
                )
        elif resp.exit_code == 63:
            raise FetchError(url, "max filesize exceeded")
        elif resp.exit_code in (2, 3):
            raise FetchError(url, f"curl exit {resp.exit_code}: {resp.stderr}")
        else:
            last_err = FetchError(
                url,
                f"no HTTP response (curl exit {resp.exit_code}): {resp.stderr}",
            )
        if attempt < attempts:
            delay = wait + random.uniform(0, RETRY_JITTER)
            log(f"[fetch] {url}: attempt {attempt}/{attempts}: {last_err}; retrying in {delay:.1f}s")
            sleep(delay)
    raise last_err


def fetch(url, limit, **kw):
    return fetch_tracked(url, limit, **kw)[0]


def fetch_json(url, limit, **kw):
    raw = fetch(url, limit, **kw)
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise FetchError(url, f"invalid JSON: {exc}") from exc


def fetch_record(meta, url, name, lim, license, *, token=None, log=None):
    """Fetch a source and record its provenance in meta["source"][name]."""
    log = log or _log
    raw = fetch(url, lim, token=token, log=log)
    meta["source"][name] = dict(
        url=url,
        sha256=hashlib.sha256(raw).hexdigest(),
        license=license,
        fetched_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    log(f"[source] {name}: sha256 {meta['source'][name]['sha256'][:16]}")
    return raw.decode("utf-8-sig")


def write_rules(d, name, rules, sb):
    src = d / (name + ".json")
    src.write_text(json.dumps({"version": 3, "rules": rules}))
    run(sb, "rule-set", "compile", "--output", d / (name + ".srs"), src)


def var(b, i):
    n = 0
    for k in range(10):
        x = b[i]
        i += 1
        n |= (x & 127) << (k * 7)
        if x < 128:
            return n, i
    raise ValueError("bad varint")


def fields(b):
    i = 0
    while i < len(b):
        tag, i = var(b, i)
        val, i = var(b, i)
        if tag & 7 == 2:
            if i + val > len(b):
                raise ValueError("truncated")
            val = b[i : i + val]
            i += len(val)
        elif tag & 7:
            raise ValueError("bad wire type")
        yield tag >> 3, val


def records(file, tags):
    for f, b in fields(file.read_bytes()):
        if f != 1:
            continue
        t = next(fields(b))[1].decode().upper()
        if t in tags:
            values = [(dict(fields(v)), v) for n, v in fields(b) if n == 2]
            print(t, len(values), flush=True)
            yield t, values


def uint(n):
    return bytes([(n & 127) | 128]) + uint(n >> 7) if n >= 128 else bytes([n])


def msg(f, b):
    return uint(f * 8 + 2) + uint(len(b)) + b


groups = ["vk-max-extended", "ru-government-extended", "ru-banks-extended"]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def norm(s):
    s = s.strip().lower().rstrip(".").encode("idna").decode()
    check(
        0 < len(s) <= 253 and re.fullmatch("[a-z0-9._-]+", s) and ".." not in s,
        "bad domain",
    )
    return s


def covered(s, ds):
    x = s.split(".")
    return any(".".join(x[i:]) in ds for i in range(len(x)))


def _tag_from_locations(locations, owner, repo, asset):
    """Extract an immutable release tag from redirect Location headers."""
    pattern = re.compile(
        r"^https://github\.com/" + re.escape(owner) + "/" + re.escape(repo)
        + r"/releases/download/([^/?#]+)/" + re.escape(asset) + r"($|\?)"
    )
    for loc in locations:
        match = pattern.match(loc)
        if match:
            return match.group(1)
    return None


def extdata(d, policy, *, token=None, log=None):
    log = log or _log
    meta = {
        "schema": 2,
        "built_utc": datetime.now(timezone.utc).isoformat(),
        "source": {},
        "asn": {},
        "groups": {},
        "format": "domain: suffix inclusive, full: exact, CIDR per line. DIRECT client / BLOCK server.",
    }

    def fetch_source(url, name, lim, license):
        return fetch_record(meta, url, name, lim, license, token=token, log=log)

    grab = fetch_source  # internal name kept for the untouched call sites below

    def bgp(a):
        def data(t):
            result = json.loads(
                grab(
                    "https://stat.ripe.net/data/"
                    + t
                    + "/data.json?resource=AS"
                    + str(a),
                    t + str(a),
                    2500000,
                    "RIPEstat terms",
                )
            )
            check(result["status"] == "ok", "RIPEstat")
            return result["data"]

        owner = data("as-overview")["holder"]
        check(owner.upper().endswith(" LLC VK"), "holder changed AS" + str(a))
        r = data("announced-prefixes")
        end = r["query_endtime"]
        check(
            str(r["resource"]).removeprefix("AS") == str(a)
            and abs(
                time.time()
                - datetime.fromisoformat(end).replace(tzinfo=timezone.utc).timestamp()
            )
            < 172800,
            "stale RIPE data",
        )
        ns = []
        for x in r["prefixes"]:
            if not any(t["endtime"] == end for t in x["timelines"]):
                continue
            n = ip.ip_network(x["prefix"])
            check(
                n.is_global and n.prefixlen >= (16 if n.version == 4 else 26),
                "bad VK prefix",
            )
            ns.append(n)
        meta["asn"][a] = dict(holder=owner, at=end, prefixes=sorted(map(str, ns)))
        return ns

    with cf.ThreadPoolExecutor(3) as pool:
        allvk = sum(pool.map(bgp, policy["asn"]), [])
    vk = {
        v: list(ip.collapse_addresses([n for n in allvk if n.version == v]))
        for v in [4, 6]
    }
    check(15 <= len(vk[4]) <= 500 and 2 <= len(vk[6]) <= 150, "VK size")
    for s in ["87.240.132.67", "155.212.204.5", "217.20.157.145"]:
        check(any(ip.ip_address(s) in n for n in vk[4]), "VK canary " + s)
    cats = {k: set(map(norm, v.split())) for k, v in policy.items() if k != "asn"}
    cats["ru-extra"].update(
        norm(x)
        for x in extra.read_text().splitlines()
        if x.strip() and not x.startswith("#")
    )
    w = "https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/master/"
    for k, g in zip(["00-vk", "20-gov", "30-banks"], groups):
        r = json.loads(grab(w + "data/services/" + k + ".json", k, 400000, "MIT"))
        check(r["category"] == k[3:] and len(r["services"]) >= 2, "w1zardz schema")
        names = {norm(x) for i in r["services"] for x in i["domains"]}
        check(len(names) > 20, "w1zardz missing")
        cats[g].update(
            x
            for x in names
            if covered(x, cats[g]) or (g != groups[0] and x.endswith(".ru"))
        )
    ky, ky_version = kyoresuas(meta, token, log)
    meta["source"]["kyoresuas"]["version"] = ky_version
    extra_names = set()
    reviewed = set.union(*cats.values())
    for k, txt in [
        ("kyoresuas", ky),
        ("w1zardz", grab(w + "dist/ru-direct-domains.txt", "w1zardz", 1000000, "MIT")),
    ]:
        names = {norm(x) for x in txt.splitlines() if x and not x.startswith("#")}
        check(1000 < len(names) < 20000, "suspect domain list")
        meta["groups"][k] = len(names)
        extra_names.update(x for x in names if covered(x, reviewed))
    cats["ru-extra"].update(extra_names)
    try:
        tif = grab(
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
            "HaGeZi",
            7500000,
            "GPL-3.0",
        )
    except FetchError:
        tif = grab(
            "https://hagezi-mirror.dnsbunker.org/wildcard/tif.mini-onlydomains.txt",
            "HaGeZi",
            7500000,
            "GPL-3.0",
        )
    meta["source"]["HaGeZi"]["version"] = re.search(r"^# Version: (\S+)", tif, re.M)[1]
    malware = set(x for x in tif.splitlines() if x and not x.startswith("#"))
    check(
        len(malware) == int(re.search(r"^# Number of entries: (\d+)", tif, re.M)[1])
        and 30000 < len(malware) < 240000
        and all(
            re.fullmatch(r"[a-z0-9.-]+\.[a-z0-9-]+", x) and len(x) <= 253
            for x in malware
        ),
        "TIF schema",
    )
    return meta, cats, vk, malware


def kyoresuas(meta, token, log):
    """ru-standard.domains.txt via the GitHub API when possible; otherwise via
    the official releases/latest/download redirect verified against the
    release's own SHA256SUMS asset. Returns (text, version)."""
    api = "https://api.github.com/repos/kyoresuas/ru-direct/releases/latest"
    try:
        raw = fetch(api, 2000000, token=token, max_time=30, log=log)
        r = json.loads(raw)
        meta["source"]["kyoresuas-release"] = dict(
            url=api,
            sha256=hashlib.sha256(raw).hexdigest(),
            license="MIT",
            fetched_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
        a = next(x for x in r["assets"] if x["name"] == "ru-standard.domains.txt")
        check(
            a["browser_download_url"].startswith(
                "https://github.com/kyoresuas/ru-direct/releases/download/"
            ),
            "release URL",
        )
        ky = fetch_record(
            meta, a["browser_download_url"], "kyoresuas", 1500000, "MIT",
            token=token, log=log,
        )
        check(
            "sha256:" + meta["source"]["kyoresuas"]["sha256"] == a["digest"],
            "kyoresuas mismatch",
        )
        return ky, r["tag_name"]
    except (FetchError, ValueError, KeyError, StopIteration) as exc:
        log(f"[kyoresuas] API path failed ({exc!r}); using releases/latest/download")
    url = "https://github.com/kyoresuas/ru-direct/releases/latest/download/ru-standard.domains.txt"
    raw, locations = fetch_tracked(url, 1500000, max_time=120, log=log)
    meta["source"]["kyoresuas"] = dict(
        url=url,
        sha256=hashlib.sha256(raw).hexdigest(),
        license="MIT",
        fetched_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        via="release-latest-redirect",
    )
    sums = fetch(
        "https://github.com/kyoresuas/ru-direct/releases/latest/download/SHA256SUMS",
        200000,
        max_time=60,
        log=log,
    ).decode("utf-8-sig")
    expected = None
    for line in sums.splitlines():
        parts = line.split()
        if (
            len(parts) == 2
            and parts[1] == "ru-standard.domains.txt"
            and re.fullmatch("[0-9a-f]{64}", parts[0])
        ):
            expected = parts[0]
            break
    check(expected is not None, "SHA256SUMS entry missing")
    check(
        hashlib.sha256(raw).hexdigest() == expected,
        "kyoresuas SHA256SUMS mismatch",
    )
    tag = _tag_from_locations(locations, "kyoresuas", "ru-direct", "ru-standard.domains.txt")
    return raw.decode("utf-8-sig"), tag or "latest"


def previous_groups(log=None):
    """Last Known Good reference: the previously published release metadata.

    Soft dependency: returns None (skip the relative anomaly check) when the
    baseline is unavailable, malformed or older than BASELINE_MAX_AGE_DAYS.
    """
    log = log or _log
    repo = os.environ.get("GITHUB_REPOSITORY") or "akapustyanik/NetCat-Geo"
    url = f"https://github.com/{repo}/releases/latest/download/metadata.json"
    try:
        meta = json.loads(fetch(url, 4000000, max_time=60, log=log))
        built = datetime.fromisoformat(meta["built_utc"])
        if built.tzinfo is None:
            built = built.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - built).total_seconds() / 86400
        if age_days > BASELINE_MAX_AGE_DAYS:
            log(f"[anomaly] baseline release {meta.get('release')} is {age_days:.1f}d old; skip")
            return None
        baseline_groups = {
            k: v for k, v in meta.get("groups", {}).items() if isinstance(v, int)
        }
        if not baseline_groups:
            return None
        return {"release": meta.get("release"), "age_days": age_days, "groups": baseline_groups}
    except Exception as exc:  # advisory baseline must never break the build
        log(f"[anomaly] baseline unavailable ({exc!r}); skip relative check")
        return None


def check_anomaly(new_groups, baseline, log=None):
    """Fail on anomalous group-count changes versus the previous release.

    Bounds mirror the VPS-side policy (0.65x..1.5x per group) so a release
    the VPS would reject is never published. Raises ValueError on anomaly.
    """
    if not baseline:
        return
    log = log or _log
    problems = []
    for name, old in baseline["groups"].items():
        new = new_groups.get(name)
        if not isinstance(new, int) or not old * ANOMALY_MIN_RATIO <= new <= old * ANOMALY_MAX_RATIO:
            problems.append(f"{name}: {old} -> {new}")
    if problems:
        raise ValueError(
            "anomalous group counts versus previous release "
            f"{baseline['release']}: " + "; ".join(problems)
        )
    log(f"[anomaly] counts within bounds versus {baseline['release']}")


def build(d, sb, dl):
    meta, cats, vk, malware = extdata(d, json.loads((etc / "policy.json").read_text()))
    nets = {4: [], 6: []}
    for k, vals in records(d / "geoip.dat", {"RU"}):
        for r, b in vals:
            n = ip.ip_network((ip.ip_address(r[1]), r.get(2, 0)))
            if n.prefixlen < (8 if n.version == 4 else 16):
                raise ValueError(n)
            nets[n.version].append(n)
    if not (4000 < len(nets[4]) < 40000 and 100 < len(nets[6]) < 30000):
        raise ValueError("unexpected geoip")
    print({v: len(n) for v, n in nets.items()})

    def contains(a):
        return any(ip.ip_address(a) in n for n in nets[4])

    if not contains("77.88.55.55") or any(map(contains, ["1.1.1.1", "8.8.8.8"])):
        raise ValueError("incorrect IP data")
    print("Pally IP", contains("87.251.65.42"))

    def lines(name, rows):
        (d / name).write_text("\n".join(map(str, rows)) + "\n")

    for name, dct in [("vk", vk), ("ru", nets)]:
        for v, n in dct.items():
            n = dct[v] = list(ip.collapse_addresses(n))
            meta["groups"][name + str(v)] = len(n)
            lines(name + "-ipv" + str(v) + ".txt", n)
    ds = collections.defaultdict(set)
    raw = set()
    tags = {"CATEGORY-RU", "CATEGORY-BANK-RU", "CATEGORY-GOV-RU", "CATEGORY-ADS-ALL"}
    exact = {g: set() for g in cats}
    for k, vals in records(d / "geosite.dat", tags.copy()):
        tags.discard(k)
        check(len(vals) > 150, k)
        meta["groups"][k] = len(vals)
        for r, b in vals:
            kind = r.get(1, 0)
            domain = r[2].decode()
            if k == "CATEGORY-ADS-ALL":
                check(
                    kind in [0, 2, 3] and "." in domain and len(domain) > 3, "ad rule"
                )
                ds[
                    ["domain_keyword", "domain_regex", "domain_suffix", "domain"][kind]
                ].add(domain)
            else:
                g = {
                    "CATEGORY-BANK-RU": groups[2],
                    "CATEGORY-GOV-RU": groups[1],
                    "CATEGORY-RU": "ru-extra",
                }[k]
                check(kind in [2, 3], "unsupported RU rule")
                (cats if kind == 2 else exact)[g].add(norm(domain))
    check(not tags, "missing category")

    def export(name, s, f):
        meta["groups"][name] = len(s) + len(f)
        lines(
            name + ".txt",
            ["domain:" + x for x in sorted(s)] + ["full:" + x for x in sorted(f)],
        )

    for g in groups:
        export(g, cats[g], exact[g])
    write_rules(d, "ads", [{k: sorted(v)} for k, v in sorted(ds.items()) if v], sb)
    write_rules(d, "malware", [{"domain": sorted(malware)}], sb)
    suffix = set.union(*cats.values())
    full = set.union(*exact.values())
    export("ru-domains", suffix, full)
    ds["domain_suffix"].update(suffix)
    ds["domain"].update(full | malware)
    meta["groups"]["tif"] = len(malware)
    check(
        {
            "pally.info",
            "sberbank.ru",
            "robokassa.com",
            "ru",
            "xn--p1ai",
            "vk.com",
            "max.ru",
            "gosuslugi.ru",
            "doubleclick.net",
        }
        <= ds["domain_suffix"],
        "canary domain missing",
    )
    for x in "github.com raw.githubusercontent.com api.github.com google.com www.google.com accounts.google.com login.microsoftonline.com apple.com paypal.com steamcommunity.com store.steampowered.com youtube.com cloudflare.com example.com stat.ripe.net".split():
        check(
            not covered(x, ds["domain_suffix"])
            and x not in ds["domain"]
            and not any(k in x for k in ds["domain_keyword"]),
            "overblocking " + x,
        )

    check(
        {"vk.video", "mobile-vk.com", "ok.games", "vkplay.com", "pally.info",
         "xn--d1aqf.xn--p1ai"} <= suffix,
        "missing reviewed domain",
    )
    merged = [n for v in (4, 6) for n in ip.collapse_addresses(nets[v] + vk[v])]
    check(
        4500 < len(suffix) + len(full) < 9400 and 15000 < len(merged) < 39000, "RU size"
    )
    write_rules(
        d,
        "ru",
        [
            {"domain_suffix": sorted(suffix)},
            {"domain": sorted(full)},
            {"ip_cidr": list(map(str, merged))},
        ],
        sb,
    )
    label = msg(1, b"NETCAT-RU")
    ru_entries = [
        msg(2, bytes([8, t]) + msg(2, x.encode()))
        for t, values in [(2, suffix), (3, full)]
        for x in sorted(values)
    ]
    (d / "netcat-ru.dat").write_bytes(msg(1, label + b"".join(ru_entries)))
    cidrs = [
        msg(2, msg(1, n.network_address.packed) + bytes([16]) + uint(n.prefixlen))
        for n in merged
    ]
    (d / "netcat-ip.dat").write_bytes(msg(1, label + b"".join(cidrs)))
    for kind, key in enumerate(
        ["domain_keyword", "domain_regex", "domain_suffix", "domain"]
    ):
        for dom in ds[key]:
            raw.add(bytes([8, kind]) + msg(2, dom.encode()))
    (d / "netcat.dat").write_bytes(
        msg(1, msg(1, b"NETCAT") + b"".join(msg(2, x) for x in sorted(raw)))
    )
    del raw
    rules = [{k: sorted(v)} for k, v in sorted(ds.items()) if v]
    rules.append(
        {"ip_cidr": [str(a) for src in [nets, vk] for n in src.values() for a in n]}
    )
    write_rules(d, "block", rules, sb)
    for n in ["geoip.dat", "geosite.dat"]:
        meta["source"][n] = dict(
            sha256=digest(d / n),
            url=(
                "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/"
                + dl["tag"]
                + "/"
                + n
            ),
            license="GPL-3.0 repository, upstream licenses apply",
            via=dl["via"],
            fetched_utc=dl["fetched_utc"],
        )

        (d / n).unlink()
    baseline = previous_groups()
    check_anomaly(meta["groups"], baseline)
    meta["anomaly_baseline"] = (
        {
            "release": baseline["release"],
            "age_days": round(baseline["age_days"], 2),
            "checked": True,
        }
        if baseline
        else {"checked": False}
    )
    meta["release"] = dl["tag"]
    meta["sha256"] = {x.name: digest(x) for x in d.glob("*") if x.is_file()}
    meta["policy_sha256"] = digest(etc / "policy.json")
    meta["extra_sha256"] = digest(extra)
    print(meta["groups"], flush=True)
    (d / "metadata.json").write_text(json.dumps(meta, indent=2, sort_keys=True))


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else ""


def _loyalsoldier_asset(tag, name):
    return (
        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/"
        + tag
        + "/"
        + name
    )


def _download_via_redirect(d, log):
    """Fallback without the REST API: official releases/latest/download.

    The redirect chain reveals the immutable tag; the second file is then
    fetched through the pinned tag URL so GeoIP and GeoSite versions always
    match. Both files are verified against the release's own .sha256sum
    assets. Returns the tag.
    """
    base = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/"
    geoip_body, locations = fetch_tracked(base + "geoip.dat", 64000000, max_time=300, log=log)
    tag = _tag_from_locations(locations, "Loyalsoldier", "v2ray-rules-dat", "geoip.dat")
    check(tag is not None and re.fullmatch("[0-9]{12,14}", tag or ""), "release tag from redirect")
    (d / "geoip.dat").write_bytes(geoip_body)
    for name in ["geoip.dat", "geosite.dat"]:
        if name == "geosite.dat":
            (d / name).write_bytes(
                fetch(_loyalsoldier_asset(tag, name), 64000000, max_time=300, log=log)
            )
        sums = fetch(
            _loyalsoldier_asset(tag, name + ".sha256sum"), 4096, max_time=60, log=log
        ).decode("utf-8", errors="replace").split()
        check(sums and re.fullmatch("[0-9a-f]{64}", sums[0]), f"{name}.sha256sum format")
        check(
            digest(d / name) == sums[0],
            f"{name} SHA256 mismatch (release checksum asset)",
        )
    return tag


def download(d, token=None, log=None):
    """Fetch geoip.dat/geosite.dat. Returns provenance dict with tag and via."""
    log = log or _log
    api = "https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest"
    try:
        rel = fetch_json(api, 4000000, token=token, max_time=30, log=log)
        tag = rel["tag_name"]
        if not re.fullmatch("[0-9]{12,14}", tag):
            raise ValueError("release")
        log(f"[download] API release tag {tag}")
        for name in ["geoip.dat", "geosite.dat"]:
            a = next(x for x in rel["assets"] if x["name"] == name)
            checksum = a["digest"]
            if not re.fullmatch("sha256:[0-9a-f]{64}", checksum):
                raise ValueError("missing SHA256")
            (d / name).write_bytes(
                fetch(_loyalsoldier_asset(tag, name), 64000000, max_time=300, log=log)
            )
            if "sha256:" + digest(d / name) != checksum:
                raise ValueError("SHA256 mismatch")
        return {
            "tag": tag,
            "via": "github-api",
            "fetched_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
    except (FetchError, ValueError, KeyError, StopIteration) as exc:
        log(f"[download] API path failed ({exc!r}); falling back to releases/latest/download")
    last = None
    for attempt in (1, 2):
        try:
            tag = _download_via_redirect(d, log)
            log(f"[download] redirect fallback release tag {tag}")
            return {
                "tag": tag,
                "via": "release-latest-redirect",
                "fetched_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
        except (FetchError, ValueError) as exc:
            last = exc
            log(f"[download] redirect attempt {attempt} failed: {exc!r}")
    raise FetchError(
        "https://github.com/Loyalsoldier/v2ray-rules-dat",
        f"API and redirect paths both failed; last error: {last}",
    )


def compiler(tmp):
    name = "sing-box-1.14.4-linux-amd64"
    archive = tmp / "sing-box.tar.gz"
    archive.write_bytes(
        fetch(
            "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/"
            + name
            + ".tar.gz",
            90000000,
            max_time=300,
        )
    )
    check(
        digest(archive)
        == "699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968",
        "sing-box checksum",
    )
    target = tmp / "sing-box"
    with tarfile.open(archive) as tar:
        m = tar.getmember(name + "/sing-box")
        check(m.isfile() and m.size < 180000000, "compiler")
        target.write_bytes(tar.extractfile(m).read())
    target.chmod(0o700)
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=P, required=True)
    dest = parser.parse_args().out.resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    check(
        not dest.exists() or not any(dest.iterdir()), "output directory must be empty"
    )
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None
    print(
        "[auth] GITHUB_TOKEN present; api.github.com requests authenticated"
        if token
        else "[auth] no GITHUB_TOKEN; unauthenticated API with redirect fallback",
        flush=True,
    )
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        staging = P(tmp) / "out"
        staging.mkdir()
        build(staging, compiler(P(tmp)), download(staging, token))
        staging.replace(dest)
    print("OK", len(list(dest.iterdir())), "files")