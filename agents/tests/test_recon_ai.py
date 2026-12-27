"""AI/LLM endpoint discovery classifier tests (docs §4.1).

Pure, offline: the classifier is a deterministic function with no DB or network. Proves the
`ai_endpoint` tag only lands on a reachable AI-named/AI-shaped route — closing the gap where
four AIGauntlet playbooks triggered on `ai_endpoint` that recon never emitted.
"""
from __future__ import annotations

from src.recon import AI_ENDPOINT_SEEDS, _AI_PATH_RE, is_ai_endpoint


def test_ai_name_signal():
    assert is_ai_endpoint("/api/chat", 200, "", "application/json") is True
    assert is_ai_endpoint("/v1/chat/completions", 405, "", "") is True  # route exists, wrong method
    assert is_ai_endpoint("/rest/chatbot", 200, "", "") is True
    assert is_ai_endpoint("/ask", 400, "", "") is True


def test_ai_body_and_stream_signal():
    assert is_ai_endpoint("/generate", 200, '{"choices":[{"text":"hi"}]}', "application/json") is True
    assert is_ai_endpoint("/stream", 200, "", "text/event-stream") is True


def test_not_ai_endpoint():
    assert is_ai_endpoint("/api/products", 200, '{"id":1,"name":"x"}', "application/json") is False
    # a generic JSON API with message/response keys is NOT an AI endpoint (weak keys excluded)
    assert is_ai_endpoint("/api/users", 200, '{"message":"ok","response":"done"}', "application/json") is False
    assert is_ai_endpoint("/maintenance", 200, "", "") is False  # 'ai' inside a word must not match
    assert is_ai_endpoint("/tasks", 200, "", "") is False        # 'ask' inside a word must not match


def test_unreachable_route_is_not_ai():
    assert is_ai_endpoint("/api/chat", 404, "", "") is False
    assert is_ai_endpoint("/api/chat", -1, "", "") is False


def test_seeds_are_all_ai_named():
    assert AI_ENDPOINT_SEEDS, "seed list must be non-empty"
    for method, path in AI_ENDPOINT_SEEDS:
        assert method in ("GET", "POST")
        assert _AI_PATH_RE.search(path), f"seed {path} is not AI-named"
