"""Scenarios 2-6, 9, 12, 13: HTTP error classification and bounded retries.

All tests are hermetic: the curl layer is replaced by a scripted fake.
"""

import time

import pytest

from conftest import TEST_TOKEN, ScriptedTransport, make_response


def test_success_returns_body_and_logs():
    import build

    transport = ScriptedTransport({"https://example/x": make_response(body=b"payload")})
    logs = []
    out = build.fetch("https://example/x", 1000, transport=transport, log=logs.append)
    assert out == b"payload"
    assert any("7 bytes" in line for line in logs)


def test_token_sent_only_to_api_github_com():
    # Scenario 22 (partial): token hygiene at the policy layer.
    import build

    transport = ScriptedTransport({
        "https://api.github.com/a": make_response(body=b"1"),
        "https://raw.githubusercontent.com/b": make_response(body=b"2"),
        "https://github.com/c": make_response(body=b"3"),
    })
    for url in ("https://api.github.com/a", "https://raw.githubusercontent.com/b", "https://github.com/c"):
        build.fetch(url, 100, token=TEST_TOKEN, transport=transport, log=lambda m: None)
    api_calls = [c for c in transport.calls if c[0].startswith("https://api.github.com")]
    other_calls = [c for c in transport.calls if not c[0].startswith("https://api.github.com")]
    assert all(c[1] == TEST_TOKEN for c in api_calls)
    assert all(c[1] is None for c in other_calls)


def test_403_rate_limit_then_success():
    # Scenario 2: 403 caused by rate limit, transient, recovers on retry.
    import build

    reset = str(int(time.time()) + 3600)
    limited = make_response(code=403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": reset},
                            body=b'{"message":"API rate limit exceeded"}')
    transport = ScriptedTransport({
        "https://api.github.com/x": [limited, limited, make_response(body=b"ok")],
    })
    waits = []
    out = build.fetch("https://api.github.com/x", 1000, transport=transport,
                      sleep=waits.append, log=lambda m: None)
    assert out == b"ok"
    assert len(transport.calls) == 3
    assert all(w >= 1 for w in waits)  # waited for the rate-limit window


def test_403_rate_limit_exhausted_raises():
    # Scenario 2: persistent rate limit => RateLimitError, bounded attempts.
    import build

    limited = make_response(
        code=403,
        headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(time.time()) + 3600)},
        body=b'{"message":"API rate limit exceeded"}',
    )
    transport = ScriptedTransport({"https://api.github.com/x": limited})
    with pytest.raises(build.RateLimitError) as excinfo:
        build.fetch("https://api.github.com/x", 1000, transport=transport,
                    sleep=lambda s: None, log=lambda m: None)
    assert len(transport.calls) == build.MAX_ATTEMPTS  # bounded, never infinite
    assert "rate limit" in str(excinfo.value)
    assert excinfo.value.reset_epoch is not None


def test_403_other_reason_retries_then_fails():
    # Scenario 3: 403 without rate-limit headers => different classification.
    import build

    forbidden = make_response(code=403, body=b'{"message":"Some other 403"}')
    transport = ScriptedTransport({"https://api.github.com/x": forbidden})
    with pytest.raises(build.FetchError) as excinfo:
        build.fetch("https://api.github.com/x", 1000, transport=transport,
                    sleep=lambda s: None, log=lambda m: None)
    assert "not a rate limit" in str(excinfo.value)
    assert "Some other 403" in str(excinfo.value)
    assert not isinstance(excinfo.value, build.RateLimitError)


def test_429_retry_after_honored():
    # Scenario 4: 429 with Retry-After waits at least the advertised time.
    import build

    too_many = make_response(code=429, headers={"retry-after": "42"}, body=b"slow down")
    transport = ScriptedTransport({
        "https://example/x": [too_many, make_response(body=b"ok")],
    })
    waits = []
    out = build.fetch("https://example/x", 1000, transport=transport,
                      sleep=waits.append, log=lambda m: None)
    assert out == b"ok"
    assert waits[0] >= 42


def test_429_retry_after_capped():
    # Retry-After beyond the cap must not sleep forever.
    import build

    too_many = make_response(code=429, headers={"retry-after": "9999"})
    transport = ScriptedTransport({"https://example/x": [too_many, make_response(body=b"ok")]})
    waits = []
    build.fetch("https://example/x", 1000, transport=transport,
                sleep=waits.append, log=lambda m: None)
    assert waits[0] <= build.RETRY_AFTER_MAX_WAIT + build.RETRY_JITTER


def test_429_without_retry_after_retries():
    import build

    too_many = make_response(code=429, body=b"")
    transport = ScriptedTransport({
        "https://example/x": [too_many, make_response(body=b"ok")],
    })
    out = build.fetch("https://example/x", 1000, transport=transport,
                      sleep=lambda s: None, log=lambda m: None)
    assert out == b"ok"


@pytest.mark.parametrize("code", [500, 502, 503])
def test_5xx_retries_then_succeeds(code):
    # Scenario 5: 500/502/503 are transient.
    import build

    server_error = make_response(code=code, body=b"oops")
    transport = ScriptedTransport({
        "https://example/x": [server_error, server_error, make_response(body=b"ok")],
    })
    out = build.fetch("https://example/x", 1000, transport=transport,
                      sleep=lambda s: None, log=lambda m: None)
    assert out == b"ok"
    assert len(transport.calls) == 3


def test_5xx_persistent_fails():
    import build

    server_error = make_response(code=503, body=b"down")
    transport = ScriptedTransport({"https://example/x": server_error})
    with pytest.raises(build.FetchError):
        build.fetch("https://example/x", 1000, transport=transport,
                    sleep=lambda s: None, log=lambda m: None)
    assert len(transport.calls) == build.MAX_ATTEMPTS


@pytest.mark.parametrize("exit_code", [6, 7, 28, 35, 56])
def test_network_errors_retry(exit_code):
    # Scenario 6: DNS/connect/timeout/TLS failures are retryable.
    import build

    net_fail = make_response(code=None, exit_code=exit_code, stderr="curl: (...)")
    transport = ScriptedTransport({
        "https://example/x": [net_fail, make_response(body=b"ok")],
    })
    out = build.fetch("https://example/x", 1000, transport=transport,
                      sleep=lambda s: None, log=lambda m: None)
    assert out == b"ok"


def test_timeout_exit_28_persistent_fails():
    import build

    net_fail = make_response(code=None, exit_code=28, stderr="timed out")
    transport = ScriptedTransport({"https://example/x": net_fail})
    with pytest.raises(build.FetchError) as excinfo:
        build.fetch("https://example/x", 1000, transport=transport,
                    sleep=lambda s: None, log=lambda m: None)
    assert "no HTTP response" in str(excinfo.value)


def test_404_raises_notfound_after_two_attempts():
    import build

    missing = make_response(code=404, body=b"not found")
    transport = ScriptedTransport({"https://example/x": missing})
    with pytest.raises(build.NotFoundError):
        build.fetch("https://example/x", 1000, transport=transport,
                    sleep=lambda s: None, log=lambda m: None)
    assert len(transport.calls) == 2  # one retry, then clear failure


def test_401_drops_token_and_retries_unauthenticated():
    import build

    denied = make_response(code=401, body=b"bad credentials")
    transport = ScriptedTransport({
        "https://api.github.com/x": [denied, make_response(body=b"ok")],
    })
    out = build.fetch("https://api.github.com/x", 1000, token=TEST_TOKEN,
                      transport=transport, sleep=lambda s: None, log=lambda m: None)
    assert out == b"ok"
    assert transport.calls[0][1] == TEST_TOKEN
    assert transport.calls[1][1] is None  # token dropped after rejection


def test_empty_body_fails():
    # Scenario 9: empty file must never pass.
    import build

    transport = ScriptedTransport({"https://example/x": make_response(body=b"")})
    with pytest.raises(build.FetchError) as excinfo:
        build.fetch("https://example/x", 1000, transport=transport, log=lambda m: None)
    assert "empty body" in str(excinfo.value)


def test_oversize_body_fails():
    import build

    transport = ScriptedTransport({"https://example/x": make_response(body=b"x" * 2000)})
    with pytest.raises(build.FetchError) as excinfo:
        build.fetch("https://example/x", 1000, transport=transport, log=lambda m: None)
    assert "oversize" in str(excinfo.value)


def test_max_filesize_exit_fails_fast():
    import build

    transport = ScriptedTransport({"https://example/x": make_response(code=None, exit_code=63, stderr="max")})
    with pytest.raises(build.FetchError):
        build.fetch("https://example/x", 1000, transport=transport, log=lambda m: None)
    assert len(transport.calls) == 1  # deterministic failure, no retries


def test_backoff_grows_and_is_jittered():
    # Bounded exponential backoff with jitter; waits stay inside their caps.
    import build

    fails = make_response(code=500, body=b"")
    transport = ScriptedTransport({"https://example/x": fails})
    waits = []
    with pytest.raises(build.FetchError):
        build.fetch("https://example/x", 1000, transport=transport,
                    sleep=waits.append, log=lambda m: None)
    assert len(waits) == build.MAX_ATTEMPTS - 1
    assert waits == sorted(waits)  # non-decreasing
    assert max(waits) <= build.RETRY_BACKOFF_CAP + build.RETRY_JITTER


def test_one_source_down_another_succeeds():
    # Scenario 12: a single broken source fails loudly; others unaffected.
    import build

    def script(url):
        if "broken" in url:
            return make_response(code=503, body=b"down")
        return make_response(body=b"ok")

    transport = ScriptedTransport({"https://example/broken": script, "https://example/ok": script})
    with pytest.raises(build.FetchError):
        build.fetch("https://example/broken", 1000, transport=transport,
                    sleep=lambda s: None, log=lambda m: None)
    assert build.fetch("https://example/ok", 1000, transport=transport,
                       sleep=lambda s: None, log=lambda m: None) == b"ok"


def test_all_sources_down_raises_clear_error():
    # Scenario 13: every source failing produces a clear terminal error.
    import build

    def script(url):
        return make_response(code=None, exit_code=7, stderr="connect failed")

    transport = ScriptedTransport({"https://a/x": script, "https://b/y": script, "https://c/z": script})
    for url in ("https://a/x", "https://b/y", "https://c/z"):
        with pytest.raises(build.FetchError) as excinfo:
            build.fetch(url, 1000, transport=transport, sleep=lambda s: None, log=lambda m: None)
        assert url in str(excinfo.value)
        attempts = [c for c in transport.calls if c[0] == url]
        assert len(attempts) == build.MAX_ATTEMPTS


def test_rate_limit_wait_uses_reset_header():
    # X-RateLimit-Reset analysis: wait targets the window reset, capped.
    import build

    far_reset = make_response(
        code=403,
        headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(time.time()) + 7200)},
        body=b"",
    )
    transport = ScriptedTransport({"https://api.github.com/x": far_reset})
    waits = []
    with pytest.raises(build.RateLimitError):
        build.fetch("https://api.github.com/x", 1000, transport=transport,
                    sleep=waits.append, log=lambda m: None)
    assert all(w <= build.RATE_LIMIT_RESET_MAX_WAIT + build.RETRY_JITTER for w in waits)