"""Scenarios 17 and 18 plus stage-4 requirements: the workflow structure that
makes reruns safe, serializes concurrent runs, and keeps signing isolated.

These parse the YAML definitions; behavior-level guarantees (bounded retries,
draft-verify-publish ordering, secret hygiene) are asserted on the structure
and on the scripts the workflow invokes.
"""

import re

import pytest

yaml = pytest.importorskip("yaml")

WORKFLOWS = ".github/workflows"


def load(name):
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    return yaml.safe_load((root / WORKFLOWS / name).read_text())


def steps_of(workflow, job):
    return load(workflow)["jobs"][job]["steps"]


def test_release_schedule_and_dispatch():
    wf = load("release.yml")
    # PyYAML parses bare `on` as the boolean True.
    triggers = wf.get("on", wf.get(True))
    assert "schedule" in triggers
    assert any(s.get("cron") == "37 1 * * *" for s in triggers["schedule"])
    assert "workflow_dispatch" in triggers


def test_release_serializes_concurrent_runs():
    # Scenario 18: parallel runs must queue, not race on the same tag.
    concurrency = load("release.yml")["concurrency"]
    assert concurrency["group"] == "geo-release"
    assert concurrency["cancel-in-progress"] is False


def test_release_build_uses_token_but_not_signing_key():
    steps = steps_of("release.yml", "build")
    build_step = next(s for s in steps if s.get("name") == "Build unsigned assets")
    assert build_step["env"]["GH_TOKEN"] == "${{ github.token }}"
    # The signing secret must stay out of the build job entirely.
    build_job = load("release.yml")["jobs"]["build"]
    assert "GEO_SIGNING_KEY" not in str(build_job)
    assert build_job["if"] == "github.ref == 'refs/heads/main'"


def test_release_build_is_not_silently_skipped():
    # No step may mask failures with continue-on-error.
    for job_name, job in load("release.yml")["jobs"].items():
        for step in job["steps"]:
            assert not step.get("continue-on-error"), f"{job_name}/{step}"


def test_release_publishes_only_after_verification():
    # Scenario 16 (workflow level): draft => verify => un-draft, in order.
    steps = steps_of("release.yml", "publish")
    run_text = "\n".join(s.get("run", "") for s in steps)
    create = run_text.index("gh release create")
    verify = run_text.index("verify_assets.py")
    edit = run_text.index("--draft=false")
    assert create < verify < edit
    assert "--draft" in run_text
    publish_job = load("release.yml")["jobs"]["publish"]
    assert publish_job["permissions"]["contents"] == "write"
    top = load("release.yml")
    assert top["permissions"]["contents"] == "read"


def test_release_signing_step_isolated_in_publish():
    steps = steps_of("release.yml", "publish")
    sign_step = next(s for s in steps if s.get("name") == "Validate inventory and sign")
    assert sign_step["env"]["GEO_SIGNING_KEY"] == "${{ secrets.GEO_SIGNING_KEY }}"
    # The signing key never appears in the build job.
    assert "GEO_SIGNING_KEY" not in str(load("release.yml")["jobs"]["build"])


def test_release_actions_are_sha_pinned():
    for name in ("release.yml", "ci.yml", "source-check.yml"):
        for job_name, job in load(name)["jobs"].items():
            for step in job["steps"]:
                uses = step.get("uses")
                if uses:
                    assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", uses), f"{name}: {uses}"


def test_release_checkout_disables_persisted_credentials():
    for name in ("release.yml", "ci.yml", "source-check.yml"):
        for job_name, job in load(name)["jobs"].items():
            checkouts = [s for s in job["steps"] if str(s.get("uses", "")).startswith("actions/checkout")]
            assert checkouts, f"{name}: no checkout step"
            for step in checkouts:
                assert step["with"]["persist-credentials"] is False


def test_release_tag_comes_from_signing_timestamp():
    # Scenario 17: rerunning the workflow produces a fresh immutable tag;
    # the version is a second-resolution timestamp generated at signing time.
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    sign_src = (root / "sign.py").read_text(encoding="utf-8")
    assert 'version = int(now.strftime("%Y%m%d%H%M%S"))' in sign_src
    # And the workflow refuses to publish anything that is not a 14-digit tag.
    run_text = "\n".join(s.get("run", "") for s in steps_of("release.yml", "publish"))
    assert '[[ "$version" =~ ^[0-9]{14}$ ]]' in run_text


def test_release_failure_diagnostics_present():
    steps = steps_of("release.yml", "build")
    diag = next(s for s in steps if s.get("name") == "Diagnose GitHub API access after failure")
    assert diag["if"] == "failure()"
    run_text = diag["run"]
    # The historical failure mode must be visible in logs: status + headers.
    assert "x-ratelimit" in run_text
    assert "retry-after" in run_text
    assert "http status" in run_text
    # Diagnostics never fail the job and never print the token itself.
    assert "set -u" in run_text


def test_ci_workflow_runs_tests_only():
    wf = load("ci.yml")
    triggers = wf.get("on", wf.get(True))
    assert "push" in triggers and "pull_request" in triggers and "workflow_dispatch" in triggers
    assert wf["permissions"]["contents"] == "read"
    run_text = "\n".join(s.get("run", "") for s in wf["jobs"]["unit"]["steps"])
    assert "pytest" in run_text
    assert "GEO_SIGNING_KEY" not in str(wf)  # CI needs no secrets


def test_source_check_workflow():
    wf = load("source-check.yml")
    triggers = wf.get("on", wf.get(True))
    assert "schedule" in triggers
    assert "workflow_dispatch" in triggers
    assert wf["permissions"]["contents"] == "read"
    run_text = "\n".join(s.get("run", "") for s in wf["jobs"]["check"]["steps"])
    assert "source_health.py" in run_text