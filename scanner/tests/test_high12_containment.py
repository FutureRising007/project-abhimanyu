"""HIGH-12: walker symlink containment, missing-root failure, and scan_target input guards."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from src.scan_target import run
from src.secrets.scanner import scan_tree
from src.whitebox.extract import extract_tree


def _can_symlink(tmp_path: Path) -> bool:
    try:
        t = tmp_path / "_lnk_probe"
        t.symlink_to(tmp_path / "nope")
        t.unlink()
        return True
    except (OSError, NotImplementedError):
        return False


def test_extract_tree_missing_root_raises():
    with pytest.raises(ValueError):
        extract_tree("does/not/exist/anywhere")


def test_scan_tree_missing_root_raises():
    with pytest.raises(ValueError):
        scan_tree("does/not/exist/anywhere")


def test_walkers_skip_symlink_escaping_root(tmp_path):
    if not _can_symlink(tmp_path):
        pytest.skip("symlinks not permitted in this environment")
    # A secret file OUTSIDE the repo root; a symlink inside the repo points at it.
    outside = tmp_path / "outside.js"
    outside.write_text('const AWS_SECRET = "AKIAIOSFODNN7EXAMPLE1234";\n')
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "real.js").write_text("const x = 1;\n")
    (repo / "leak.js").symlink_to(outside)  # symlinked source file -> host file

    code = extract_tree(repo)
    secrets = scan_tree(repo)
    files = {Path(c.file).name for c in code}
    assert "real.js" in files
    assert "leak.js" not in files, "symlinked file escaping the repo must be skipped"
    assert all("outside" not in (h.file or "") for h in secrets)


def test_scan_target_rejects_repo_url():
    rc = asyncio.run(run(target="http://localhost:3000", repo="https://github.com/x/y",
                         scan_id=None, pg_url=None, proxy=None))
    assert rc == 2


def test_scan_target_rejects_non_http_target():
    rc = asyncio.run(run(target="ftp://localhost/x", repo=None,
                         scan_id=None, pg_url=None, proxy=None))
    assert rc == 2
