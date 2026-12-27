"""White-box code analysis (AST-lite, zero-LLM).

When source is provided, extract the structural surface that matters for attacks:
routes (Endpoint), ORM models, dangerous sinks (CodeSink), and auth/secret
identities (AuthIdentity) — across Express/Fastify, Flask/FastAPI/Django, and a few
others. Regex-based rather than a full tree-sitter parse: fast, dependency-free,
good enough to seed the graph. tree-sitter/Semgrep slot in later behind the same
CodeItem interface.
"""
from __future__ import annotations

import bisect
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

SOURCE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rb", ".java", ".php", ".mjs", ".cjs"}
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".next"}
_MAX_FILE_BYTES = 2_000_000


@dataclass
class CodeItem:
    kind: str           # Endpoint | CodeSink | AuthIdentity | ORMModel | SourceReview
    value: str
    file: str
    line: int
    detail: str = ""
    tags: list[str] = field(default_factory=list)
    method: str = ""        # HTTP verb for route Endpoints ("" when unknown / non-route)
    line_text: str = ""     # actual source line(s) at match — concrete evidence snippet


@dataclass
class Rule:
    kind: str
    regex: re.Pattern
    detail: str
    tags: list[str]
    group: int = 1          # capture group holding the value
    extra_tag_numeric: bool = False  # add object_id_in_path if the route has an :id/{id}
    method_group: int = 0   # optional capture group holding HTTP verb (0 = none)


def _r(kind, rx, detail, tags, group=1, extra=False, method_group=0):
    return Rule(kind, re.compile(rx), detail, tags, group, extra, method_group)


# Routes --------------------------------------------------------------------
_ROUTE_RULES = [
    _r("Endpoint", r"""\b(?:app|router|r|bp|fastify)\.(get|post|put|patch|delete|all)\(\s*['"]([^'"]+)['"]""",
       "JS/TS route (Express/Fastify)", ["api"], group=2, extra=True, method_group=1),
    _r("Endpoint", r"""@(?:app|router|bp)\.(get|post|put|patch|delete|route)\(\s*['"]([^'"]+)['"]""",
       "Python route (Flask/FastAPI)", ["api"], group=2, extra=True, method_group=1),
    _r("Endpoint", r"""\b(?:path|re_path)\(\s*r?['"]([^'"]+)['"]""",
       "Django URL", ["api"], extra=True),  # dropped bare url( — it matched CSS url('...')
]

# ORM models ----------------------------------------------------------------
_ORM_RULES = [
    _r("ORMModel", r"""\bclass\s+(\w+)\s*\(\s*(?:models\.Model|Base|db\.Model)""", "ORM model class", ["orm"]),
    _r("ORMModel", r"""\bsequelize\.define\(\s*['"](\w+)['"]""", "Sequelize model", ["orm"]),
    _r("ORMModel", r"""\bmodel\s+(\w+)\s*\{""", "Prisma model", ["orm"]),
]

_SQL_DYNAMIC_RX = (
    r"""\.(?:execute|query)\s*\(\s*(?:
        (?:'[^'\n]*'|"[^"\n]*")[ \t]*\+
      | `[^`]*\$\{[^}\n]+\}[^`]*`
      | f['"][^'\n]*\{[^}\n]+\}[^'\n]*['"]
      | (['"])(?:(?!\1).)*%[sdi](?:(?!\1).)*\1[ \t]*%[ \t]*[A-Za-z_(]
    )"""
)

# Dangerous sinks -----------------------------------------------------------
_SINK_RULES = [
    _r("CodeSink", r"""\b(os\.system)\s*\(""", "OS command execution", ["cmd_injection"]),
    # Multiline + nested-call aware (bounded 200 chars window up to shell=True).
    Rule("CodeSink", re.compile(r"\b(?:subprocess\.)?(?:run|Popen|call|check_output|check_call)\s*\((?s:.{0,200}?)\bshell\s*=\s*True"),
         "subprocess shell=True", ["cmd_injection"], group=0),
    _r("CodeSink", r"""\b(child_process\.(?:exec|execSync|spawn))\s*\(""", "Node child_process exec", ["cmd_injection"]),
    _r("CodeSink", r"""(?<![.\w])(eval)\s*\(""", "eval()", ["code_injection"]),
    # Dynamic SQL construction: string concat outside quotes, `${}`/`{}` interpolation,
    # f-strings, or '%' formatting operator (NOT bound '%s' params or static '1+1').
    Rule("CodeSink", re.compile(_SQL_DYNAMIC_RX, re.IGNORECASE | re.VERBOSE),
         "SQL built from input", ["query_param", "sqli"], group=0),
    _r("CodeSink", r"""\.(raw|\$queryRawUnsafe)\(\s*[`'"][^`'"]*(?:\$\{|\+)""", "ORM raw()/queryRawUnsafe with interpolation", ["sqli"]),
    _r("CodeSink", r"""\b(pickle\.loads)\s*\(""", "Unsafe deserialization", ["deserialization"]),
    # yaml.load is unsafe unless an explicit SafeLoader/CSafeLoader kwarg appears in the call.
    Rule("CodeSink", re.compile(r"\byaml\.load\s*\((?![^;\n]{0,200}Loader\s*=\s*(?:yaml\.)?(?:C?SafeLoader))\s*[^;\n]{0,200}\)"),
         "Unsafe yaml.load (no SafeLoader)", ["deserialization"], group=0),
    _r("CodeSink", r"""\b(render_template_string)\s*\(""", "SSTI sink", ["ssti"]),
    _r("CodeSink", r"""\.(innerHTML)\s*=""", "DOM XSS sink (innerHTML)", ["xss"]),
    _r("CodeSink", r"""\b(dangerouslySetInnerHTML)\b""", "React XSS sink", ["xss"]),
    _r("CodeSink", r"""\b(send_file|sendFile|res\.sendFile)\s*\(""", "File send (path traversal risk)", ["file_param"]),
]

# Auth / secret identities --------------------------------------------------
_AUTH_RULES = [
    # Require an actual jwt.sign(...) CALL — the bare module name matched
    # require('jsonwebtoken') / import jsonwebtoken, tagging a file jwt just for importing.
    _r("AuthIdentity", r"""\b(jwt\.sign)\s*\(""", "JWT signing", ["jwt"], group=1),
    _r("AuthIdentity", r"""\bjwt\.verify\([^)]*algorithms?\s*[:=]\s*\[?['"]?(none|HS256)['"]?""", "JWT verify alg", ["jwt"], group=1),
    _r("AuthIdentity", r"""(?i)\b(?:secret|jwt_secret|signing_key)\s*[:=]\s*['"]([^'"]{6,})['"]""", "Hardcoded signing secret", ["jwt", "secret_leak"]),
]

ALL_RULES = _ROUTE_RULES + _ORM_RULES + _SINK_RULES + _AUTH_RULES

# Match an id-like path param only: :id, {id}, :userId, {user_id} — but NOT :grid/:slug
# (the old /:\w+ alternative tagged every param, and \w*id\w* matched "grid").
_NUMERIC_ROUTE = re.compile(r"[:{]\s*(?:id|[A-Za-z0-9]*(?:_id|Id|ID))\b")


# Match comments and strings first so examples inside them cannot become review findings.
_NON_CODE = (
    r'''(?://[^\n]*|/\*[\s\S]*?(?:\*/|$)|"""[\s\S]*?(?:"""|$)'''
    r'''|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\[\s\S]|[^\x60\\])*\x60)'''
)
_JAVA_OBJECT_INPUT = re.compile(
    _NON_CODE + r"|(?P<constructor>\bnew\s+(?:java\s*\.\s*io\s*\.\s*)?ObjectInputStream\s*\()"
)
_BROWSER_STORAGE_WRITE = re.compile(
    _NON_CODE + r"""|(?<![\w$.])(?:window\s*\.\s*)?(?P<storage>localStorage|sessionStorage)\s*
    \.\s*setItem\s*\(\s*(?P<quote>['"])(?P<key>[\w-]+)(?P=quote)\s*,""",
    re.VERBOSE,
)
_CREDENTIAL_STORAGE_KEYS = {
    "accesstoken", "refreshtoken", "idtoken", "authtoken", "sessiontoken", "sessionid", "password", "apikey",
}
_JS_SOURCE_EXTS = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}
_EMPTY_STORAGE_VALUE = re.compile(r"""\s*(['"])\1\s*[,)]""")


def _source_review_findings(text: str, path: str, newlines: list[int]) -> list[CodeItem]:
    suffix = Path(path).suffix.lower()
    if suffix == ".java":
        return [
            CodeItem("SourceReview", "java-deserialization-review", path,
                     bisect.bisect_right(newlines, match.start()),
                     "Source constructs an ObjectInputStream. Input provenance and filters were not evaluated.",
                     line_text="new ObjectInputStream(…)")
            for match in _JAVA_OBJECT_INPUT.finditer(text) if match["constructor"]
        ]
    if suffix not in _JS_SOURCE_EXTS:
        return []
    findings = []
    for match in _BROWSER_STORAGE_WRITE.finditer(text):
        key = match["key"]
        if not key or re.sub(r"[_-]", "", key).lower() not in _CREDENTIAL_STORAGE_KEYS:
            continue
        if _EMPTY_STORAGE_VALUE.match(text, match.end()):
            continue
        findings.append(CodeItem(
            "SourceReview", "browser-storage-review", path, bisect.bisect_right(newlines, match.start()),
            "Source writes to a credential-like browser storage key. The value was not inspected.",
            line_text=f'{match["storage"]}.setItem("{key}", …)',
        ))
    return findings


def extract(text: str, path: str = "") -> list[CodeItem]:
    items: list[CodeItem] = []
    # Precompute newline offsets and lines ONCE per text (O(n) total) instead of running
    # O(n) text.count("\n", 0, m.start()) for every match (quadratic on minified bundles).
    nl = [-1] + [i for i, ch in enumerate(text) if ch == "\n"]
    lines = text.splitlines()
    for rule in ALL_RULES:
        for m in rule.regex.finditer(text):
            value = m.group(rule.group) if rule.group <= m.re.groups else m.group(0)
            line = bisect.bisect_right(nl, m.start())
            line_text = lines[line - 1].strip()[:600] if 1 <= line <= len(lines) else value
            method = (m.group(rule.method_group).upper()
                      if rule.method_group and rule.method_group <= m.re.groups else "")
            tags = list(rule.tags)
            if rule.extra_tag_numeric and _NUMERIC_ROUTE.search(value):
                tags.append("object_id_in_path")
            if rule.kind == "Endpoint" and "graphql" in value.lower():
                tags.append("graphql")
            items.append(CodeItem(kind=rule.kind, value=value, file=path, line=line,
                                  detail=rule.detail, tags=tags, method=method,
                                  line_text=line_text))
    return items + _source_review_findings(text, path, nl)


def extract_file(path: str | Path, root: Path | None = None) -> list[CodeItem]:
    path = Path(path)
    if path.suffix.lower() not in SOURCE_EXT:
        return []
    try:
        # Never follow a symlink out of the repo (a target repo with src/x -> ~/.aws/creds
        # would otherwise read host files outside --repo). When root is known, also require
        # the resolved path to stay inside it (catches Windows junctions/reparse points that
        # is_symlink() misses). HIGH-12.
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
    return extract(text, str(path))


def extract_tree(root: str | Path) -> list[CodeItem]:
    # Fail loudly on a missing/non-dir root (e.g. a --repo URL or an unmounted path) instead
    # of silently scanning 0 files and exiting 0 (HIGH-12). Caller maps this to a clean exit.
    try:
        root_res = Path(root).resolve(strict=True)
    except (OSError, ValueError) as e:
        raise ValueError(f"repo path does not exist: {root}") from e
    if not root_res.is_dir():
        raise ValueError(f"--repo must be a directory: {root}")
    out: list[CodeItem] = []
    for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False):
        dirnames[:] = [d for d in dirnames
                       if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink()]
        for fn in filenames:
            out.extend(extract_file(Path(dirpath) / fn, root=root_res))
    return out
