"""Static resource-reference extraction: pull path-like refs from CSS url(), JS string literals
and JS comments (the references that never execute and are not href/src links), while rejecting
absolute URLs, data URIs and template/regex noise. Candidates are probed downstream, so breadth is
safe; these tests pin the shape of what we surface."""
from __future__ import annotations

from src.recon.static_refs import candidate_refs


def test_css_url_extracted():
    css = "@font-face { font-family: x; src: url('/css/font-face.found') format('woff'); }"
    assert "/css/font-face.found" in candidate_refs(css)


def test_css_url_unquoted_and_relative():
    refs = candidate_refs("body{background:url(../img/bg.found)} div{background:url(\"/a/b.found\")}")
    assert "../img/bg.found" in refs and "/a/b.found" in refs


def test_js_string_literal_path():
    js = 'const u = "/javascript/misc/string-variable.found"; fetch(u);'
    assert "/javascript/misc/string-variable.found" in candidate_refs(js)


def test_js_comment_path():
    js = "// the flag is served at /javascript/misc/comment.found when enabled\nconsole.log(1);"
    assert "/javascript/misc/comment.found" in candidate_refs(js)


def test_relative_dotslash_and_dotdotslash():
    js = "fetch('./dot-slash-prefix.found'); fetch('../dot-dot-slash-prefix.found');"
    refs = candidate_refs(js)
    assert "./dot-slash-prefix.found" in refs and "../dot-dot-slash-prefix.found" in refs


def test_known_extension_pdf():
    assert "/docs/string-known-extension.pdf" in candidate_refs('a="/docs/string-known-extension.pdf"')


def test_rejects_absolute_urls_and_data_uris():
    refs = candidate_refs('x="https://evil.com/a.found"; y="data:image/png;base64,AAAA"; z=url(//cdn/x.found)')
    assert not any(r.startswith(("http", "data:")) for r in refs)
    assert "https://evil.com/a.found" not in refs


def test_rejects_template_and_regex_noise():
    # Paths with interpolation / brace noise are not real static refs.
    refs = candidate_refs('x="/api/${id}/x.found"; re=/\\/foo\\/{2}/;')
    assert not any("$" in r or "{" in r for r in refs)


def test_empty_body():
    assert candidate_refs("") == []
