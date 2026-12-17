"""Static CSP, Obsidian Minimal design token, CSS alignment, and SVG icon tests."""

from __future__ import annotations

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "static"

EXPECTED_ICONS = (
    "lock",
    "unlock",
    "shield",
    "key",
    "sun",
    "moon",
    "globe",
    "search",
    "plus",
    "folder",
    "tag",
    "pin",
    "trash",
    "restore",
    "settings",
    "logout",
    "menu",
    "x",
    "chevron-left",
    "chevron-right",
    "eye",
    "eye-off",
    "copy",
    "check",
    "edit",
    "download",
    "upload",
    "alert",
    "code",
    "list",
    "check-square",
    "quote",
    "link",
    "heading",
    "bold",
    "italic",
    "strikethrough",
    "columns",
    "file-text",
    "sparkles",
    "refresh",
)


def test_index_html_has_no_inline_scripts_styles_or_external_urls(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert "style-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"

    html = r.text
    assert '<script type="module" src="/static/js/main.js"></script>' in html
    for css_rel in ("tokens.css", "base.css", "layout.css", "editor.css"):
        assert f'/static/css/{css_rel}' in html

    assert "style=" not in html
    assert "<style" not in html.lower()
    assert not re.search(r"<script(?![^>]*\bsrc=)", html, flags=re.IGNORECASE)
    assert not re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE)
    assert "http://" not in html and "https://" not in html


def test_css_contains_exact_obsidian_minimal_tokens_and_no_external_urls(client):
    tokens_path = STATIC / "css" / "tokens.css"
    tokens = tokens_path.read_text(encoding="utf-8").lower()
    assert '[data-theme="dark"]' in tokens
    assert '[data-theme="light"]' in tokens

    for hex_code in (
        "#0d1014",
        "#13171d",
        "#161b22",
        "#1f2630",
        "#e8ecf1",
        "#8b95a5",
        "#10b981",
        "#0a1411",
        "#f43f5e",
        "#faf9f6",
        "#f2f0eb",
        "#ffffff",
        "#e5e2db",
        "#171a1f",
        "#64748b",
        "#059669",
        "#ecfdf5",
        "#a7f3d0",
        "#dc2626",
    ):
        assert hex_code in tokens, f"Missing Obsidian Minimal color token {hex_code}"

    assert "rgba(16, 185, 129, 0.28)" in tokens or "rgba(16,185,129,0.28)" in tokens

    for name in ("tokens.css", "base.css", "layout.css", "editor.css"):
        css_file = STATIC / "css" / name
        assert css_file.is_file(), f"Missing CSS file {css_file}"
        content = css_file.read_text(encoding="utf-8")
        assert "http://" not in content and "https://" not in content
        assert "@import" not in content

        resp = client.get(f"/static/css/{name}")
        assert resp.status_code == 200
        assert "text/css" in resp.headers["content-type"]

    layout_css = (STATIC / "css" / "layout.css").read_text(encoding="utf-8")
    assert "grid-template-rows: minmax(0, 1fr);" in layout_css

    editor_css = (STATIC / "css" / "editor.css").read_text(encoding="utf-8")
    assert "grid-template-rows: minmax(0, 1fr);" in editor_css
    assert "grid-template-rows: minmax(0, 1fr) minmax(0, 1fr);" in editor_css
    for cls in (
        ".secret-card",
        ".secret-card.revealed",
        ".secret-card-value",
        ".is-masked",
        ".code-block",
        ".md-checklist",
        ".md-blockquote",
        ".md-inline-code",
        ".md-link",
        ".is-copied",
        ".note-secrets-section",
        ".note-secrets-divider",
        ".note-secrets-empty",
        ".note-secrets-list",
        ".editor-source-secrets-footer",
    ):
        assert cls in editor_css, f"Missing markdown class styling {cls} in editor.css"

    assert ".editor-body-wrap.mode-split .editor-source-secrets-footer" in editor_css


def test_icons_module_uses_pure_create_element_ns_and_implements_all_icons(client):
    icons_path = STATIC / "js" / "ui" / "icons.js"
    src = icons_path.read_text(encoding="utf-8")

    assert "export function createIcon" in src
    assert "createElementNS" in src
    assert "http://www.w3.org/2000/svg" in src
    assert "innerHTML" not in src
    assert "outerHTML" not in src
    assert "insertAdjacentHTML" not in src
    assert "DOMParser" not in src
    assert "style=" not in src
    assert ".style." not in src

    # Ensure only the SVG XML namespace string contains http:// (no external CDN URLs).
    cleaned = src.replace("http://www.w3.org/2000/svg", "")
    assert "http://" not in cleaned and "https://" not in cleaned

    for icon_name in EXPECTED_ICONS:
        assert re.search(
            rf'^\s*(?:"{re.escape(icon_name)}"|\'{re.escape(icon_name)}\'|{re.escape(icon_name)})\s*:',
            src,
            flags=re.MULTILINE,
        ), f"Missing icon definition {icon_name}"

    resp = client.get("/static/js/ui/icons.js")
    assert resp.status_code == 200
    assert "javascript" in resp.headers["content-type"]
    assert "script-src 'self'" in resp.headers["content-security-policy"]
