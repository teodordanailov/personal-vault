"""Static security, contract, and CSP serving tests for static/js/markdown.js."""

from __future__ import annotations

import re
from pathlib import Path

MD_PATH = Path(__file__).resolve().parents[1] / "static" / "js" / "markdown.js"


def test_markdown_blocks_xss_and_javascript_urls():
    src = MD_PATH.read_text(encoding="utf-8")
    assert "innerHTML" not in src
    assert "outerHTML" not in src
    assert "insertAdjacentHTML" not in src
    assert "createContextualFragment" not in src
    assert "DOMParser" not in src
    assert "document.write" not in src
    assert "style=" not in src
    assert ".style." not in src
    assert "createElement" in src
    assert "textContent" in src
    assert "https://" in src and "http://" in src and "mailto:" in src
    for fn in (
        "parseSecretBlocks",
        "stripSecretsForSearchAndPreview",
        "exportNoteMarkdown",
        "toggleCheckboxAtIndex",
        "renderMarkdownToDOM",
        "serializeSecretBlock",
        "replaceSecretBlock",
        "appendSecretBlock",
        "countNoteSecrets",
        "clearPendingClipboardTimer",
    ):
        assert f"export function {fn}" in src


def test_markdown_clipboard_fallback_catches_async_rejections_and_survives_cleanup():
    src = MD_PATH.read_text(encoding="utf-8")
    assert "writeText" in src
    assert "Promise.resolve" in src
    assert ".catch(" in src
    assert "pendingClipboardClearTimer" in src
    assert "scheduleFallbackClipboardClear" in src
    # Verify writeText is wrapped in safeClipboardWrite rather than called unguarded directly.
    direct_calls = [line for line in src.splitlines() if "writeText" in line]
    assert len(direct_calls) == 1, f"Expected single guarded writeText call site, found: {direct_calls}"


def test_markdown_has_no_external_urls_storage_or_forward_icon_import():
    src = MD_PATH.read_text(encoding="utf-8")
    assert not re.search(r"https?://[a-zA-Z0-9]", src), "External URL found in markdown.js"
    assert "localStorage" not in src and "sessionStorage" not in src and "indexedDB" not in src
    assert "ui/icons.js" not in src
    assert "createIcon" in src
    assert "./i18n/index.js" in src


def test_markdown_uses_i18n_keys_secret_masking_and_redacted_export():
    src = MD_PATH.read_text(encoding="utf-8")
    for key in (
        "secret.defaultLabel",
        "secret.maskedValue",
        "secret.reveal",
        "secret.hide",
        "secret.copy",
        "secret.edit",
        "common.copy",
        "common.copied",
        "export.redactedTemplate",
        "secret.section.title",
        "secret.section.count",
        "secret.section.emptyTitle",
        "secret.section.emptyHint",
        "secret.section.addAction",
    ):
        assert key in src, f"Missing i18n key {key} in markdown.js"

    assert "30000" in src
    assert "includeSecrets === true" in src


def test_markdown_module_served_with_strict_csp(client):
    resp = client.get("/static/js/markdown.js")
    assert resp.status_code == 200
    assert "javascript" in resp.headers["content-type"]
    assert "script-src 'self'" in resp.headers["content-security-policy"]
    assert resp.headers["x-content-type-options"] == "nosniff"
