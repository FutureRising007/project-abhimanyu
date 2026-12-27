"""Secret / credential detection corpus (Path B: vendor RedAmon's scanner shape).

A curated, high-signal regex set across the major providers plus generic keys and
private-key blocks. Each pattern names an optional live `validator` — but
validation is DETECTION-ONLY here and OFF by default (see scanner.py): we never
call out to a third party to confirm a key during a scan. The corpus is a
representative starter set, extensible toward the full RedAmon list.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Pattern:
    id: str
    description: str
    regex: re.Pattern
    severity: str              # critical | high | medium
    validator: str | None = None   # key into VALIDATORS (detection-only, gated)
    entropy: bool = False      # require a high-entropy match to reduce FPs


def _p(id, desc, rx, sev, validator=None, entropy=False):
    return Pattern(id, desc, re.compile(rx), sev, validator, entropy)


PATTERNS: list[Pattern] = [
    # --- Cloud providers ---
    _p("aws-access-key-id", "AWS Access Key ID", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "critical", "aws"),
    _p("aws-secret-key", "AWS Secret Access Key", r"(?i)aws.{0,40}['\"][0-9a-zA-Z/+]{40}['\"]", "critical", "aws", entropy=True),
    _p("gcp-api-key", "Google API Key", r"\bAIza[0-9A-Za-z\-_]{35}\b", "high", "gcp"),
    _p("gcp-sa-key", "GCP service-account private key id", r'"private_key_id"\s*:\s*"[0-9a-f]{40}"', "critical"),
    _p("azure-storage-key", "Azure Storage account key", r"(?i)AccountKey=[A-Za-z0-9+/=]{88}", "critical"),
    _p("azure-sas", "Azure SAS token", r"(?i)sig=[A-Za-z0-9%/+]{43,}%3D", "high"),
    # --- Payments ---
    _p("stripe-secret", "Stripe secret key", r"\bsk_live_[0-9a-zA-Z]{24,}\b", "critical", "stripe"),
    _p("stripe-restricted", "Stripe restricted key", r"\brk_live_[0-9a-zA-Z]{24,}\b", "high", "stripe"),
    _p("paypal-braintree", "Braintree access token", r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}", "critical"),
    _p("square-access", "Square access token", r"\bsq0atp-[0-9A-Za-z\-_]{22}\b", "high"),
    # --- Source / CI ---
    _p("github-pat", "GitHub personal access token", r"\bghp_[0-9A-Za-z]{36}\b", "critical", "github"),
    _p("github-oauth", "GitHub OAuth token", r"\bgho_[0-9A-Za-z]{36}\b", "high", "github"),
    _p("github-app", "GitHub app token", r"\b(ghu|ghs)_[0-9A-Za-z]{36}\b", "high"),
    _p("github-fine", "GitHub fine-grained PAT", r"\bgithub_pat_[0-9A-Za-z_]{82}\b", "critical", "github"),
    _p("gitlab-pat", "GitLab personal access token", r"\bglpat-[0-9A-Za-z\-_]{20}\b", "high"),
    _p("npm-token", "npm access token", r"\bnpm_[0-9A-Za-z]{36}\b", "high", "npm"),
    _p("pypi-token", "PyPI upload token", r"\bpypi-AgEIcHlwaS5vcmc[0-9A-Za-z\-_]{50,}\b", "high"),
    _p("dockerhub-pat", "Docker Hub PAT", r"\bdckr_pat_[0-9A-Za-z\-_]{27,}\b", "high"),
    # --- Messaging / comms ---
    _p("slack-token", "Slack token", r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b", "high", "slack"),
    _p("slack-webhook", "Slack incoming webhook", r"https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{24}", "medium", "slack_webhook"),
    _p("discord-webhook", "Discord webhook", r"https://discord(?:app)?\.com/api/webhooks/\d{17,19}/[0-9A-Za-z\-_]{60,}", "medium"),
    _p("twilio-sid", "Twilio Account SID", r"\bAC[0-9a-f]{32}\b", "high", "twilio"),
    _p("twilio-key", "Twilio API key", r"\bSK[0-9a-f]{32}\b", "high"),
    _p("sendgrid-key", "SendGrid API key", r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b", "high", "sendgrid"),
    _p("mailgun-key", "Mailgun API key", r"\bkey-[0-9a-f]{32}\b", "high"),
    _p("postmark-token", "Postmark server token", r"(?i)postmark.{0,20}['\"][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]", "medium"),
    # --- Backend-as-a-service (flagship territory) ---
    _p("supabase-url", "Supabase project URL", r"https://[a-z0-9]{20}\.supabase\.co", "medium"),
    _p("supabase-service", "Supabase service_role JWT", r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]*cm9sZSI6InNlcnZpY2Vfcm9sZS[A-Za-z0-9\-_]*\.[A-Za-z0-9\-_]+", "critical"),
    # (firebase-key removed: it was a byte-identical duplicate of gcp-api-key above and
    #  emitted a second Secret node for the same AIza... key.)
    _p("firebase-db", "Firebase RTDB URL", r"https://[a-z0-9\-]+\.firebaseio\.com", "medium"),
    _p("algolia-admin", "Algolia admin key", r"(?i)algolia.{0,20}['\"][0-9a-f]{32}['\"]", "high"),
    # --- Tokens / generic ---
    _p("jwt", "JSON Web Token", r"\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b", "medium", "jwt"),
    _p("openai-key", "OpenAI API key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b|\bsk-(?:proj|svcacct)-[A-Za-z0-9\-_]{40,}\b", "critical", "openai"),
    _p("anthropic-key", "Anthropic API key", r"\bsk-ant-[A-Za-z0-9\-_]{90,}\b", "critical"),
    _p("hf-token", "HuggingFace token", r"\bhf_[0-9A-Za-z]{34}\b", "medium"),
    _p("generic-api-key", "Generic API key assignment", r"(?i)(api[_-]?key|apikey|secret|token)\s*[:=]\s*['\"][0-9a-zA-Z\-_]{24,}['\"]", "medium", entropy=True),
    _p("basic-auth-url", "Credentials in URL", r"(?i)[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s:@]+@", "high"),
    # --- Databases ---
    _p("postgres-url", "Postgres connection URL w/ password", r"(?i)postgres(?:ql)?://[^:\s]+:[^@\s]+@[^/\s]+", "high"),
    _p("mysql-url", "MySQL connection URL w/ password", r"(?i)mysql://[^:\s]+:[^@\s]+@[^/\s]+", "high"),
    _p("mongodb-url", "MongoDB connection URL w/ password", r"(?i)mongodb(?:\+srv)?://[^:\s]+:[^@\s]+@[^/\s]+", "high"),
    _p("redis-url", "Redis URL w/ password", r"(?i)redis://[^:\s]*:[^@\s]+@[^/\s]+", "medium"),
    # --- Private keys ---
    # Covers OPENSSH too (optional group), so a separate ssh-privkey rule was removed —
    # it double-counted every OpenSSH key.
    _p("private-key", "Private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", "critical"),
    # Match a quoted keystore filename (KEYSTORE = 'server.p12'); the old anchor required
    # a trailing :/= right after the extension and missed that common form.
    _p("pkcs12", "PKCS12 / PFX reference", r"(?i)['\"][^'\"]*\.(p12|pfx)['\"]", "low"),
]


def pattern_ids() -> list[str]:
    return [p.id for p in PATTERNS]
