"""Scenario 16: partial/failed generation must never be published.

verify_assets.py compares the draft release inventory with the local dist
directories, so any missing or altered asset blocks un-drafting.
"""

import hashlib
import json

import pytest

import verify_assets


def write_dist(tmp_path, names):
    root = tmp_path / "dist"
    root.mkdir()
    for name in names:
        (root / name).write_bytes(b"content of " + name.encode())
    return root


def assets_tsv(tmp_path, root, skip=(), tamper=(), state="uploaded"):
    path = tmp_path / "assets.tsv"
    lines = []
    for p in sorted(root.iterdir()):
        if p.name in skip:
            continue
        digest = "sha256:" + ("0" * 64 if p.name in tamper else hashlib.sha256(p.read_bytes()).hexdigest())
        lines.append(f"{p.name}\t{digest}\t{state}")
    path.write_text("\n".join(lines) + "\n")
    return path


def test_matching_inventory_passes(tmp_path):
    root = write_dist(tmp_path, ["a.dat", "b.json"])
    assert verify_assets.verify(assets_tsv(tmp_path, root), [root]) == 0


def test_missing_asset_blocks_publish(tmp_path):
    # Scenario 16: one file failed to upload => draft must stay draft.
    root = write_dist(tmp_path, ["a.dat", "b.json"])
    with pytest.raises(SystemExit) as excinfo:
        verify_assets.verify(assets_tsv(tmp_path, root, skip=["b.json"]), [root])
    assert "missing" in str(excinfo.value)
    assert "b.json" in str(excinfo.value)


def test_extra_asset_blocks_publish(tmp_path):
    root = write_dist(tmp_path, ["a.dat"])
    path = tmp_path / "assets.tsv"
    lines = [
        "a.dat\tsha256:" + hashlib.sha256(b"content of a.dat").hexdigest() + "\tuploaded",
        "stray\tsha256:" + hashlib.sha256(b"stray").hexdigest() + "\tuploaded",
    ]
    path.write_text("\n".join(lines) + "\n")
    with pytest.raises(SystemExit) as excinfo:
        verify_assets.verify(path, [root])
    assert "unexpected" in str(excinfo.value)


def test_wrong_digest_blocks_publish(tmp_path):
    root = write_dist(tmp_path, ["a.dat"])
    with pytest.raises(SystemExit) as excinfo:
        verify_assets.verify(assets_tsv(tmp_path, root, tamper=["a.dat"]), [root])
    assert "wrong digest/state" in str(excinfo.value)


def test_wrong_state_blocks_publish(tmp_path):
    root = write_dist(tmp_path, ["a.dat"])
    with pytest.raises(SystemExit):
        verify_assets.verify(assets_tsv(tmp_path, root, state="uploading"), [root])


def test_duplicate_asset_blocks_publish(tmp_path):
    root = write_dist(tmp_path, ["a.dat"])
    path = tmp_path / "assets.tsv"
    line = "a.dat\tsha256:" + hashlib.sha256(b"content of a.dat").hexdigest() + "\tuploaded"
    path.write_text(line + "\n" + line + "\n")
    with pytest.raises(SystemExit) as excinfo:
        verify_assets.verify(path, [root])
    assert "Duplicate" in str(excinfo.value)


def test_malformed_line_blocks_publish(tmp_path):
    root = write_dist(tmp_path, ["a.dat"])
    path = tmp_path / "assets.tsv"
    path.write_text("a.dat\tsha256:abc\n")  # missing state column
    with pytest.raises(SystemExit) as excinfo:
        verify_assets.verify(path, [root])
    assert "Malformed" in str(excinfo.value)


def test_multi_dist_directories(tmp_path):
    # The workflow passes both dist and dist-android.
    dist = write_dist(tmp_path, ["a.dat"])
    android = tmp_path / "dist-android"
    android.mkdir()
    (android / "incy-autorouting.json").write_bytes(b"{}")
    root = tmp_path / "all.tsv"
    lines = []
    for r in (dist, android):
        for p in sorted(r.iterdir()):
            lines.append(f"{p.name}\tsha256:{hashlib.sha256(p.read_bytes()).hexdigest()}\tuploaded")
    root.write_text("\n".join(lines) + "\n")
    assert verify_assets.verify(root, [dist, android]) == 0


def test_usage_error(tmp_path):
    with pytest.raises(SystemExit):
        verify_assets.main(["verify_assets.py"])