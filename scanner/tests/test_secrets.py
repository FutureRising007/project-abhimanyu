"""Secret-scanner tests using non-provider fixtures."""
from __future__ import annotations

from src.secrets import PATTERNS, scan_text, shannon_entropy, validate
from src.secrets.scanner import SecretHit

BLOB = """
# config dump (synthetic)
DATABASE_URL = "postgres://user:secretpass@db.example.invalid:5432/app"
api_key = "aZ3kP9qeWmTx7bQ2rLuV8sYd"
-----BEGIN RSA PRIVATE KEY-----
MIIFakeFakeFake
-----END RSA PRIVATE KEY-----
nothing_here = "short"
"""


def test_corpus_is_substantial():
    assert len(PATTERNS) >= 30


def test_detects_planted_secrets():
    ids = {h.pattern_id for h in scan_text(BLOB, "config.env")}
    for expect in {"postgres-url", "generic-api-key", "private-key"}:
        assert expect in ids, f"missed {expect}: got {ids}"


def test_redaction_hides_the_value():
    fixture = "aZ3kP9qeWmTx7bQ2rLuV8sYd"
    hits = scan_text(f'api_key = "{fixture}"', "config.env")
    redacted = next(hit.match_redacted for hit in hits if hit.pattern_id == "generic-api-key")
    assert fixture not in redacted and "…" in redacted


def test_provider_examples_are_placeholders():
    text = "stripe = REPLACE_WITH_STRIPE_KEY\ngithub = REPLACE_WITH_GITHUB_TOKEN\n"
    ids = {hit.pattern_id for hit in scan_text(text, "config.env")}
    assert ids.isdisjoint({"stripe-secret", "github-pat"})


def test_entropy_filter_rejects_low_entropy_generic():
    # A low-entropy generic assignment should be filtered out.
    low = 'api_key = "aaaaaaaaaaaaaaaaaaaaaaaa"'
    ids = {h.pattern_id for h in scan_text(low, "x")}
    assert "generic-api-key" not in ids


def test_entropy_function():
    assert shannon_entropy("aaaa") < 1.0
    assert shannon_entropy("aZ3kP9qeWmTx7bQ2rLuV8sYd") > 3.2


def test_line_numbers_are_recorded():
    hits = scan_text(BLOB, "config.env")
    database = next(h for h in hits if h.pattern_id == "postgres-url")
    assert database.line == 3


def test_validation_is_detection_only():
    h = SecretHit("stripe-secret", "x", "critical", "f", 1, "sk…xx", validator="stripe")
    assert validate(h, enabled=False) == "unvalidated"
    assert validate(h, enabled=True) == "unvalidated"  # live calls intentionally not performed
