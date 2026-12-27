"""Secret-scanner engine over the corpus in patterns.py.

Detection-only by design: we locate and evidence leaked credentials but do NOT
call out to third parties to validate them during a scan (the validator registry
exists and is wired, but is OFF by default — turning it on would send traffic to
external hosts, which must stay out of scope). Findings are therefore labelled
`potential` unless a validator is explicitly enabled and passes.
"""
from __future__ import annotations

import base64
import binascii
import bisect
import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .patterns import PATTERNS, Pattern

_ENTROPY_THRESHOLD = 3.2
_MAX_FILE_BYTES = 2_000_000
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".next"}
_BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".jar", ".class", ".woff", ".woff2", ".ico"}


@dataclass
class SecretHit:
    pattern_id: str
    description: str
    severity: str
    file: str
    line: int
    match_redacted: str
    validator: str | None = None
    confidence: str = "potential"   # -> "confirmed" only if a live validator passes
    tags: list[str] = field(default_factory=lambda: ["secret_leak"])
    col: int = 0                    # 1-based column on line
    start_offset: int = 0           # exact char offset in file — disambiguates same-line hits


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


_CORE = re.compile(r"[A-Za-z0-9+/\-_]{12,}")


def _secret_core(token: str) -> str:
    # Entropy must be measured on the SECRET, not the wrapper: api_key="abcd…" includes
    # low-entropy chars (a,p,i,_,=,") that lift a weak value over the threshold. Use the
    # longest high-charset run (the key-looking part).
    runs = _CORE.findall(token)
    return max(runs, key=len) if runs else token


def _redact(s: str) -> str:
    # Never show the tail (it leaked DB host suffixes etc.) and cap leaked prefix at 3
    # chars so short secrets aren't >50% exposed.
    s = s.strip().strip("'\"")
    n = len(s)
    if n <= 8:
        return f"…({n} chars)"
    return f"{s[:3]}…({n} chars)"


def _jwt_role_is_service(token: str) -> bool:
    """Decode a JWT payload segment and check role == 'service_role'.

    Base64 regex alignment missed 2/3 of compact payloads and 100% of spaced JSON; decoding
    segment 1 directly is alignment- and whitespace-independent."""
    try:
        parts = token.strip().split(".")
        if len(parts) != 3 or not parts[1]:
            return False
        seg = parts[1]
        raw = base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
        claims = json.loads(raw.decode("utf-8"))
        return isinstance(claims, dict) and claims.get("role") == "service_role"
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return False


def _line_and_col(nl: list[int], pos: int) -> tuple[int, int]:
    # nl = [-1, index of each '\n']; bisect_right gives 1-based line, and exact 1-based column.
    line = bisect.bisect_right(nl, pos)
    col = pos - nl[line - 1]
    return line, col


def scan_text(text: str, path: str = "") -> list[SecretHit]:
    hits: list[SecretHit] = []
    seen: set[tuple] = set()
    nl = [-1] + [i for i, ch in enumerate(text) if ch == "\n"]
    pmap = {p.id: p for p in PATTERNS}

    # Pass 0: find JWTs whose decoded payload role == service_role (alignment-independent).
    service_starts: dict[int, tuple[int, str]] = {}
    jwt_pat = pmap.get("jwt")
    if jwt_pat is not None:
        for m in jwt_pat.regex.finditer(text):
            tok = m.group(0)
            if _jwt_role_is_service(tok):
                service_starts[m.start()] = (m.end(), tok)

    svc_pat = pmap.get("supabase-service")

    for p in PATTERNS:
        if p.id == "supabase-service":
            continue  # classified via JWT claim decoding below (never by fragile alignment regex)
        for m in p.regex.finditer(text):
            start = m.start()
            is_service_jwt = p.id == "jwt" and start in service_starts
            if is_service_jwt:
                assert svc_pat is not None
                pid, desc, sev, validator = (
                    svc_pat.id, "Supabase service_role JWT (verified payload claim)",
                    svc_pat.severity, svc_pat.validator or "jwt",
                )
                tok = service_starts[start][1]
            else:
                tok = m.group(0)
                if p.entropy and shannon_entropy(_secret_core(tok)) < _ENTROPY_THRESHOLD:
                    continue
                pid, desc, sev, validator = p.id, p.description, p.severity, p.validator

            # Dedup on the MATCH POSITION (and pattern for non-jwt classes), not redacted
            # text: two distinct secrets on one line never collapse.
            key = ("supabase-service" if is_service_jwt else pid, path, start)
            if key in seen:
                continue
            seen.add(key)
            line_no, col_no = _line_and_col(nl, start)
            hit = SecretHit(
                pattern_id=pid, description=desc, severity=sev,
                file=path, line=line_no, match_redacted=_redact(tok), validator=validator,
                col=col_no, start_offset=start,
            )
            if is_service_jwt:
                # Tag as supabase-service credential token (tags inherited from Pattern)
                hit.tags = list(getattr(svc_pat, "tags", None) or ["secret_leak"])
            hits.append(hit)
    hits.sort(key=lambda h: (h.start_offset, h.pattern_id))
    return hits


def scan_file(path: str | Path, root: Path | None = None) -> list[SecretHit]:
    path = Path(path)
    if path.suffix.lower() in _BINARY_EXT:
        return []
    try:
        # Containment: never follow a symlink out of --repo, and when root is known require
        # the resolved path to stay inside it (HIGH-12 — prevents exfiltrating host secrets).
        if path.is_symlink():
            return []
        if root is not None:
            try:
                path.resolve().relative_to(root)
            except (ValueError, OSError):
                return []
        if path.stat().st_size > _MAX_FILE_BYTES:
            return []
        text = path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, ValueError):
        return []
    return scan_text(text, str(path))


def scan_tree(root: str | Path) -> list[SecretHit]:
    try:
        root_res = Path(root).resolve(strict=True)
    except (OSError, ValueError) as e:
        raise ValueError(f"repo path does not exist: {root}") from e
    if not root_res.is_dir():
        raise ValueError(f"--repo must be a directory: {root}")
    out: list[SecretHit] = []
    for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False):
        dirnames[:] = [d for d in dirnames
                       if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink()]
        for fn in filenames:
            out.extend(scan_file(Path(dirpath) / fn, root=root_res))
    return out


# ---- live validators (DETECTION-ONLY: disabled by default) ---- #
# A validator would confirm a key is live (earning the `confirmed` label). We keep
# them off so a scan never sends credentials to an external host. If enabled, the
# call MUST route through the scope proxy and the target host be allowlisted.
VALIDATORS: dict[str, str] = {
    "aws": "sts:GetCallerIdentity", "gcp": "tokeninfo", "github": "GET /user",
    "stripe": "GET /v1/account", "slack": "auth.test", "twilio": "GET /Accounts",
    "sendgrid": "GET /v3/scopes", "openai": "GET /v1/models", "npm": "whoami",
    "slack_webhook": "POST (noop)", "jwt": "decode-claims",
}


def validate(hit: SecretHit, enabled: bool = False) -> str:
    """Return the validation verdict. Always 'unvalidated' unless explicitly enabled
    (we do not implement live calls here — detection-only)."""
    if not enabled or hit.validator not in VALIDATORS:
        return "unvalidated"
    return "unvalidated"  # live validation intentionally not performed in-scan
