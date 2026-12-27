"""Secret-scanner tests (all planted values are FAKE / documented examples)."""
from __future__ import annotations

from src.secrets import PATTERNS, scan_text, shannon_entropy, validate
from src.secrets.scanner import SecretHit

BLOB = """
# config dump (synthetic)
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
github = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
stripe = "sk_live_0123456789abcdefghij1234"
DATABASE_URL = "postgres://user:secretpass@db.internal:5432/app"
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
    for expect in {"aws-access-key-id", "github-pat", "stripe-secret",
                   "postgres-url", "generic-api-key", "private-key"}:
        assert expect in ids, f"missed {expect}: got {ids}"


def test_redaction_hides_the_value():
    hits = scan_text('ghp_0123456789abcdefghijklmnopqrstuvwxyz', "x")
    assert hits
    red = hits[0].match_redacted
    assert "0123456789" not in red and "…" in red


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
    aws = next(h for h in hits if h.pattern_id == "aws-access-key-id")
    assert aws.line == 3  # the AWS line in BLOB


def test_validation_is_detection_only():
    h = SecretHit("stripe-secret", "x", "critical", "f", 1, "sk…xx", validator="stripe")
    assert validate(h, enabled=False) == "unvalidated"
    assert validate(h, enabled=True) == "unvalidated"  # live calls intentionally not performed
