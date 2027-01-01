"""Scenarios 11 and 14: anomalous group counts vs the previous release,
plus the Last Known Good baseline policy (age cap, soft failure)."""

import json
from datetime import datetime, timedelta, timezone

import pytest

BASELINE = {
    "release": "ru-20261230000000",
    "age_days": 1.0,
    "groups": {"ru-domains": 10000, "ru4": 13000, "tif": 130000},
}


def test_anomaly_within_bounds_passes():
    import build

    new = {"ru-domains": 10000, "ru4": 13000, "tif": 130000}
    build.check_anomaly(new, BASELINE)  # must not raise


def test_anomaly_bounds_mirror_vps_policy():
    import build

    assert build.ANOMALY_MIN_RATIO == 0.65
    assert build.ANOMALY_MAX_RATIO == 1.5


def test_anomaly_sudden_drop_fails():
    # Scenario 11: a large unexplained decrease must not be published.
    import build

    new = {"ru-domains": 5000, "ru4": 13000, "tif": 130000}  # 0.5x < 0.65x
    with pytest.raises(ValueError) as excinfo:
        build.check_anomaly(new, BASELINE)
    message = str(excinfo.value)
    assert "ru-domains" in message
    assert "5000 -> 5000" in message or "10000 -> 5000" in message
    assert BASELINE["release"] in message


def test_anomaly_sudden_surge_fails():
    import build

    new = {"ru-domains": 10000, "ru4": 13000, "tif": 200000}  # >1.5x
    with pytest.raises(ValueError) as excinfo:
        build.check_anomaly(new, BASELINE)
    assert "tif" in str(excinfo.value)


def test_anomaly_missing_group_fails():
    import build

    new = {"ru-domains": 10000, "tif": 130000}  # ru4 vanished
    with pytest.raises(ValueError) as excinfo:
        build.check_anomaly(new, BASELINE)
    assert "ru4" in str(excinfo.value)


def test_anomaly_boundaries_are_inclusive():
    import build

    build.check_anomaly({"ru-domains": 6500, "ru4": 13000, "tif": 130000}, BASELINE)  # exactly 0.65x
    build.check_anomaly({"ru-domains": 15000, "ru4": 13000, "tif": 130000}, BASELINE)  # exactly 1.5x


def test_anomaly_skipped_without_baseline():
    # Scenario 14 (partial): baseline unavailable => build proceeds.
    import build

    build.check_anomaly({"anything": 1}, None)


def test_previous_groups_fresh_baseline(monkeypatch):
    import build

    meta = {
        "release": "ru-20261230000000",
        "built_utc": (datetime.now(timezone.utc) - timedelta(hours=12)).isoformat(),
        "groups": {"ru-domains": 10000},
    }
    monkeypatch.setattr("build.fetch", lambda *a, **kw: json.dumps(meta).encode())
    baseline = build.previous_groups()
    assert baseline is not None
    assert baseline["groups"]["ru-domains"] == 10000


def test_previous_groups_too_old_is_ignored(monkeypatch):
    import build

    meta = {
        "release": "ru-20261201000000",
        "built_utc": (datetime.now(timezone.utc) - timedelta(days=8)).isoformat(),
        "groups": {"ru-domains": 10000},
    }
    monkeypatch.setattr("build.fetch", lambda *a, **kw: json.dumps(meta).encode())
    assert build.previous_groups() is None


def test_previous_groups_unavailable_is_soft(monkeypatch):
    # Scenario 14: baseline endpoint down => skip, do not fail the build.
    import build

    def boom(*a, **kw):
        raise build.FetchError("https://example/x", "down")

    monkeypatch.setattr("build.fetch", boom)
    assert build.previous_groups() is None


def test_previous_groups_malformed_is_soft(monkeypatch):
    import build

    monkeypatch.setattr("build.fetch", lambda *a, **kw: b"not json at all")
    assert build.previous_groups() is None

    monkeypatch.setattr("build.fetch", lambda *a, **kw: json.dumps({"groups": {}}).encode())
    assert build.previous_groups() is None

    monkeypatch.setattr("build.fetch", lambda *a, **kw: json.dumps({"built_utc": "nonsense"}).encode())
    assert build.previous_groups() is None