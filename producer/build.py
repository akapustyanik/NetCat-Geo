#!/usr/bin/env python3
"""Build a flat directory of unsigned NetCat Geo release assets. No credentials required."""

import argparse
import collections
import concurrent.futures as cf
import hashlib
import ipaddress as ip
import json
import re
import subprocess as sp
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path as P

etc = P(__file__).resolve().parent
extra = etc / "domains.txt"


def run(*a, **kw):
    return sp.run(a, check=True, **kw)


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


def extdata(d, policy):
    meta = {
        "schema": 2,
        "built_utc": datetime.now(timezone.utc).isoformat(),
        "source": {},
        "asn": {},
        "groups": {},
        "format": "domain: suffix inclusive, full: exact, CIDR per line. DIRECT client / BLOCK server.",
    }

    def grab(url, name, lim, license):
        b = fetch(url, lim)
        meta["source"][name] = dict(
            url=url, sha256=hashlib.sha256(b).hexdigest(), license=license
        )
        return b.decode("utf-8-sig")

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
    r = json.loads(
        grab(
            "https://api.github.com/repos/kyoresuas/ru-direct/releases/latest",
            "kyoresuas-release",
            2000000,
            "MIT",
        )
    )
    a = next(x for x in r["assets"] if x["name"] == "ru-standard.domains.txt")
    check(
        a["browser_download_url"].startswith(
            "https://github.com/kyoresuas/ru-direct/releases/download/"
        ),
        "release URL",
    )
    ky = grab(a["browser_download_url"], "kyoresuas", 1500000, "MIT")
    check(
        "sha256:" + meta["source"]["kyoresuas"]["sha256"] == a["digest"],
        "kyoresuas mismatch",
    )
    meta["source"]["kyoresuas"]["version"] = r["tag_name"]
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
    except sp.CalledProcessError:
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


def build(d, sb, tag):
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
            url="https://github.com/Loyalsoldier/v2ray-rules-dat",
            license="GPL-3.0 repository, upstream licenses apply",
        )

        (d / n).unlink()
    meta["release"] = tag
    meta["sha256"] = {x.name: digest(x) for x in d.glob("*") if x.is_file()}
    meta["policy_sha256"] = digest(etc / "policy.json")
    meta["extra_sha256"] = digest(extra)
    print(meta["groups"], flush=True)
    (d / "metadata.json").write_text(json.dumps(meta, indent=2, sort_keys=True))


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else ""


def fetch(url, limit):
    out = sp.check_output(
        [
            "curl",
            "-fsSL",
            "--proto",
            "=https",
            "--retry",
            "3",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "7",
            "--max-time",
            "45" if "stat.ripe.net" in url else "120",
            "--max-filesize",
            str(limit),
            url,
        ]
    )
    if len(out) > limit:
        raise ValueError("oversize")
    return out


def write_rules(d, name, rules, sb):
    src = d / (name + ".json")
    src.write_text(json.dumps({"version": 3, "rules": rules}))
    run(sb, "rule-set", "compile", "--output", d / (name + ".srs"), src)


def download(d):
    rel = json.loads(
        fetch(
            "https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest",
            4000000,
        )
    )
    tag = rel["tag_name"]
    if not re.fullmatch("[0-9]{12,14}", tag):
        raise ValueError("release")
    print("release", tag, flush=True)
    for name in ["geoip.dat", "geosite.dat"]:
        a = next(x for x in rel["assets"] if x["name"] == name)
        checksum = a["digest"]
        if not re.fullmatch("sha256:[0-9a-f]{64}", checksum):
            raise ValueError("missing SHA256")
        (d / name).write_bytes(
            fetch(
                "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/"
                + tag
                + "/"
                + name,
                64000000,
            )
        )
        if "sha256:" + digest(d / name) != checksum:
            raise ValueError("SHA256 mismatch")

    return tag


def compiler(tmp):
    name = "sing-box-1.14.4-linux-amd64"
    archive = tmp / "sing-box.tar.gz"
    archive.write_bytes(
        fetch(
            "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/"
            + name
            + ".tar.gz",
            90000000,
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
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        staging = P(tmp) / "out"
        staging.mkdir()
        build(staging, compiler(P(tmp)), download(staging))
        staging.replace(dest)
    print("OK", len(list(dest.iterdir())), "files")
