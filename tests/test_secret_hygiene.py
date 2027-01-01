"""Scenario 22: credentials must never leak — into logs, error messages,
process argv, or non-API hosts (including redirects)."""

import pytest

from conftest import TEST_TOKEN, ScriptedTransport, make_response


def test_token_absent_from_error_messages_and_logs():
    import build

    limited = make_response(
        code=403,
        headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "9999999999"},
        body=b'{"message":"API rate limit exceeded"}',
    )
    transport = ScriptedTransport({"https://api.github.com/x": limited})
    logs = []
    with pytest.raises(build.FetchError) as excinfo:
        build.fetch("https://api.github.com/x", 1000, token=TEST_TOKEN,
                    transport=transport, sleep=lambda s: None, log=logs.append)
    haystack = "\n".join(logs) + "\n" + str(excinfo.value)
    assert TEST_TOKEN not in haystack
    assert "rate limit" in haystack


def test_token_absent_from_curl_argv():
    # The token travels via curl's stdin config (-K -), never in argv, so it
    # cannot be seen via `ps` or shell tracing.
    import subprocess

    import build

    captured = {}

    def fake_run(argv, **kw):
        captured["argv"] = argv
        captured["input"] = kw.get("input")
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout=b"200", stderr=b"")

    original = build.sp.run
    build.sp.run = fake_run
    try:
        build.curl_attempt("https://api.github.com/x", limit=1000, max_time=30, token=TEST_TOKEN)
    finally:
        build.sp.run = original
    argv_text = " ".join(captured["argv"])
    assert TEST_TOKEN not in argv_text
    assert "-K" in captured["argv"]
    assert captured["input"] is not None
    assert TEST_TOKEN.encode() in captured["input"]
    # And the header line is well-formed for curl's config parser.
    assert b'header = "Authorization: Bearer ' in captured["input"]


def test_token_absent_without_token():
    import subprocess

    import build

    captured = {}

    def fake_run(argv, **kw):
        captured["argv"] = argv
        captured["input"] = kw.get("input")
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout=b"200", stderr=b"")

    original = build.sp.run
    build.sp.run = fake_run
    try:
        build.curl_attempt("https://api.github.com/x", limit=1000, max_time=30, token=None)
    finally:
        build.sp.run = original
    assert "-K" not in captured["argv"]
    assert captured["input"] is None


def test_redirect_response_does_not_carry_token_to_asset_host():
    # curl drops the Authorization header on cross-host redirects; our policy
    # additionally restricts it to api.github.com at the call layer.
    import build

    transport = ScriptedTransport({
        "https://api.github.com/x": make_response(body=b"1"),
        "https://github.com/y": make_response(body=b"2"),
    })
    build.fetch("https://api.github.com/x", 100, token=TEST_TOKEN, transport=transport,
                log=lambda m: None)
    build.fetch("https://github.com/y", 100, token=TEST_TOKEN, transport=transport,
                log=lambda m: None)
    api_token = [c[1] for c in transport.calls if "api.github.com" in c[0]][0]
    web_token = [c[1] for c in transport.calls if "api.github.com" not in c[0]][0]
    assert api_token == TEST_TOKEN
    assert web_token is None


def test_workflow_does_not_inline_secrets():
    # No literal secret values in the workflow definitions; only expressions.
    import yaml
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    for name in ("release.yml", "ci.yml", "source-check.yml"):
        text = (root / ".github" / "workflows" / name).read_text()
        assert "ghp_" not in text and "github_pat_" not in text
        wf = yaml.safe_load(text)
        # Any secret reference must go through secrets.* or github.token.
        for job_name, job in wf["jobs"].items():
            for step in job["steps"]:
                for key, value in (step.get("env") or {}).items():
                    if isinstance(value, str) and "${{" in value:
                        assert ("secrets." in value or "github.token" in value or
                                "github." in value), f"{name}/{job_name}: {key}={value}"


def test_curl_config_escapes_quotes():
    import build

    cfg = build._curl_config('abc"def\\ghi')
    # Both the double quote and the backslash must be escaped for curl -K.
    assert cfg == 'header = "Authorization: Bearer abc\\"def\\\\ghi"\n'