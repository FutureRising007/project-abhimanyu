"""HIGH-11: external recon CLIs run off-loop, THROUGH the scope proxy, fail-closed.

Scanner tests wrap coroutines with asyncio.run (no pytest-asyncio plugin here)."""
from __future__ import annotations

import asyncio

import pytest

from src.recon import tools


class _FakeProc:
    def __init__(self, *, rc=0, stdout=b"", stderr=b"", hang=False):
        self.returncode = rc
        self._stdout, self._stderr, self._hang = stdout, stderr, hang
        self.killed = False

    async def communicate(self, input=None):  # noqa: A002 — matches asyncio API
        if self._hang:
            await asyncio.sleep(10)
        return self._stdout, self._stderr

    def kill(self):
        self.killed = True
        self._hang = False  # the reaping communicate() returns at once


def _patch_exec(monkeypatch, proc, captured):
    async def fake_exec(*argv, stdin=None, stdout=None, stderr=None, env=None):
        captured["argv"] = list(argv)
        captured["env"] = env
        return proc
    monkeypatch.setattr(tools.asyncio, "create_subprocess_exec", fake_exec)


def test_katana_crawl_runs_through_proxy(monkeypatch):
    monkeypatch.setattr(tools.shutil, "which", lambda n: "/usr/bin/" + n)
    cap: dict = {}
    # katana -jsonl: one JSON object per fetched endpoint, carrying method + response status,
    # body and headers so the pipeline can build nodes without a second probe.
    jsonl = (
        b'{"request":{"method":"GET","endpoint":"http://t/a"},'
        b'"response":{"status_code":200,"body":"hi","headers":{"content_type":"text/html"}}}\n'
        b'not-json-noise-line\n'
        b'{"request":{"method":"POST","endpoint":"http://t/b"},'
        b'"response":{"status_code":401,"headers":{"www_authenticate":"Bearer realm=x"}}}\n'
    )
    _patch_exec(monkeypatch, _FakeProc(stdout=jsonl), cap)
    eps = asyncio.run(tools.katana_crawl("http://t", proxy="http://localhost:8081"))
    assert [e["url"] for e in eps] == ["http://t/a", "http://t/b"]  # noise line dropped
    assert eps[0]["status"] == 200 and eps[0]["method"] == "GET" and eps[0]["body"] == "hi"
    assert eps[1]["status"] == 401 and eps[1]["method"] == "POST"
    # katana's snake_case header keys are normalised to the hyphen-lower form classify() reads
    assert eps[1]["headers"].get("www-authenticate") == "Bearer realm=x"
    assert "-jsonl" in cap["argv"]
    assert "-proxy" in cap["argv"] and "http://localhost:8081" in cap["argv"]
    assert cap["env"]["HTTP_PROXY"] == "http://localhost:8081"
    assert cap["env"]["HTTPS_PROXY"] == "http://localhost:8081"
    assert cap["env"]["NO_PROXY"] == ""


def test_katana_fail_closed_without_proxy(monkeypatch):
    monkeypatch.setattr(tools.shutil, "which", lambda n: "/usr/bin/" + n)
    ran = {"v": False}

    async def fake_exec(*a, **k):
        ran["v"] = True
        return _FakeProc()
    monkeypatch.setattr(tools.asyncio, "create_subprocess_exec", fake_exec)
    assert asyncio.run(tools.katana_crawl("http://t", proxy=None)) == []
    assert ran["v"] is False  # never spawned an unproxied crawl


def test_katana_missing_binary_returns_empty(monkeypatch):
    monkeypatch.setattr(tools.shutil, "which", lambda n: None)
    assert asyncio.run(tools.katana_crawl("http://t", proxy="http://p")) == []


def test_run_cli_nonzero_exit_raises(monkeypatch):
    _patch_exec(monkeypatch, _FakeProc(rc=1, stderr=b"boom"), {})
    with pytest.raises(RuntimeError):
        asyncio.run(tools._run_cli_async(["x"], timeout=1.0))


def test_run_cli_timeout_kills_and_reaps(monkeypatch):
    proc = _FakeProc(hang=True)
    _patch_exec(monkeypatch, proc, {})
    with pytest.raises(TimeoutError):
        asyncio.run(tools._run_cli_async(["x"], timeout=0.05))
    assert proc.killed is True
