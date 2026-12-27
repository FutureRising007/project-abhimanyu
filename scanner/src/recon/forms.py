"""HTML form / auth discovery (zero-LLM, dependency-free).

Learn a target's REAL login/signup endpoint and its field names from the page's
<form>s, instead of assuming Juice Shop's ``POST /rest/user/login`` + ``email`` shape.
Pure regex parse (``parse_forms``) so it is unit-testable with no network and no bs4.
"""
from __future__ import annotations

import html as _html
import re
from urllib.parse import urljoin, urlsplit

_FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_INPUT = re.compile(r"<(?:input|select|textarea)\b([^>]*)>", re.IGNORECASE)
_LOGIN_HINT = ("login", "signin", "sign-in", "log-in", "authenticate", "session", "auth")
_SIGNUP_HINT = ("signup", "sign-up", "register", "registration", "join", "create-account")


def _attr(attrs: str, name: str) -> str:
    m = re.search(name + r'\s*=\s*"([^"]*)"', attrs, re.IGNORECASE) or \
        re.search(name + r"\s*=\s*'([^']*)'", attrs, re.IGNORECASE)
    return _html.unescape(m.group(1).strip()) if m else ""


def parse_forms(html: str, base_url: str) -> list[dict]:
    """Extract same-origin forms as descriptors:
    {path, method, fields:[names], identity_field, password_field, kind} where kind is
    'login' | 'signup' | 'form'. ``path`` keeps a leading slash; off-origin actions dropped."""
    if not html:
        return []
    base = urlsplit(base_url)
    base_key = ((base.hostname or "").lower(), base.port or (443 if base.scheme == "https" else 80))
    out: list[dict] = []
    for fattrs, body in _FORM.findall(html):
        action = _attr(fattrs, "action")
        method = (_attr(fattrs, "method") or "POST").upper()
        # Resolve the action against the page; default to the page itself when absent.
        resolved = urlsplit(urljoin(base_url + ("" if base_url.endswith("/") else "/"),
                                    action or urlsplit(base_url).path or "/"))
        if resolved.scheme and resolved.scheme not in ("http", "https"):
            continue
        if resolved.hostname and ((resolved.hostname.lower(),
                                   resolved.port or (443 if resolved.scheme == "https" else 80)) != base_key):
            continue  # off-origin form POST — ignore
        path = resolved.path or "/"
        if resolved.query:
            path = path + "?" + resolved.query

        fields: list[str] = []
        identity_field = ""
        password_field = ""
        for iattrs in _INPUT.findall(body):
            name = _attr(iattrs, "name")
            itype = (_attr(iattrs, "type") or "text").lower()
            if not name:
                continue
            if name not in fields:
                fields.append(name)
            if itype == "password" and not password_field:
                password_field = name
            low = name.lower()
            if not identity_field and (itype == "email" or low in
                                       ("email", "username", "user", "login", "mail", "e-mail")):
                identity_field = name

        low_all = (action + " " + " ".join(fields)).lower()
        if password_field and any(h in low_all for h in _SIGNUP_HINT):
            kind = "signup"
        elif password_field or any(h in low_all for h in _LOGIN_HINT):
            kind = "login"
        else:
            kind = "form"
        # A login form must have an identity field; default to the first non-password field.
        if kind in ("login", "signup") and not identity_field:
            identity_field = next((f for f in fields if f != password_field), "")

        out.append({"path": path, "method": method, "fields": fields,
                    "identity_field": identity_field, "password_field": password_field,
                    "kind": kind, "source": "form"})
    return out
