"""Tests validating the static showcase site, SEO metadata, Pages workflow, and Docker exclusion."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE_DIR = ROOT / "site"


def test_showcase_site_required_files_exist() -> None:
    expected = (
        SITE_DIR / "index.html",
        SITE_DIR / "css" / "tokens.css",
        SITE_DIR / "css" / "styles.css",
        SITE_DIR / "js" / "main.js",
        SITE_DIR / "assets" / "favicon.svg",
        SITE_DIR / "assets" / "og-preview.png",
        SITE_DIR / ".nojekyll",
        SITE_DIR / "robots.txt",
        ROOT / ".github" / "workflows" / "pages.yml",
    )
    for path in expected:
        assert path.is_file(), f"Missing required showcase file: {path}"


def test_showcase_html_uses_relative_assets_and_modern_meta() -> None:
    html = (SITE_DIR / "index.html").read_text(encoding="utf-8")

    # Relative asset links so GitHub Pages subpath (/personal-vault/) works cleanly
    assert 'href="./css/tokens.css"' in html
    assert 'href="./css/styles.css"' in html
    assert 'src="./js/main.js"' in html
    assert 'href="./assets/favicon.svg"' in html
    assert 'href="/static/' not in html
    assert 'src="/static/' not in html

    # Modern SEO, Open Graph, Twitter Card, and JSON-LD attributes
    for marker in (
        'rel="canonical"',
        'property="og:title"',
        'property="og:description"',
        'property="og:image"',
        'name="twitter:card"',
        'application/ld+json',
        "https://github.com/teodordanailov/personal-vault",
        'class="skip-link"',
    ):
        assert marker in html, f"Missing expected HTML marker: {marker}"


def test_showcase_js_uses_safe_dom_apis_only() -> None:
    js = (SITE_DIR / "js" / "main.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js
    assert "outerHTML" not in js
    assert "insertAdjacentHTML" not in js
    assert "document.write" not in js
    assert "eval(" not in js
    assert "pv_showcase_theme" in js


def test_showcase_css_matches_obsidian_minimal_tokens() -> None:
    tokens = (SITE_DIR / "css" / "tokens.css").read_text(encoding="utf-8")
    for token in (
        "--bg-canvas: #0D1014;",
        "--accent: #10B981;",
        "--bg-canvas: #FAF9F6;",
        "--accent: #059669;",
        "--secret-bg: #0A1411;",
    ):
        assert token in tokens

    styles = (SITE_DIR / "css" / "styles.css").read_text(encoding="utf-8")
    assert "prefers-reduced-motion" in styles


def test_og_image_is_valid_1200x630_png() -> None:
    raw = (SITE_DIR / "assets" / "og-preview.png").read_bytes()
    assert raw[:8] == b"\x89PNG\r\n\x1a\n"
    width = int.from_bytes(raw[16:20], "big")
    height = int.from_bytes(raw[20:24], "big")
    assert (width, height) == (1200, 630)


def test_pages_workflow_and_dockerignore_configured() -> None:
    workflow = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert "actions/checkout@v4" not in workflow
    assert "clone --depth=1" in workflow
    assert "actions/upload-pages-artifact@v3" in workflow
    assert "actions/deploy-pages@v4" in workflow
    assert re.search(r'path:\s*"?site"?', workflow)
    assert not (ROOT / ".github" / "workflows" / "static.yml").exists()

    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert "site/" in dockerignore
    assert ".github/" in dockerignore
