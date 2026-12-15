"""Static CSP, security hygiene, and contract tests for auth and main bootstrap UI modules."""

from __future__ import annotations

import re
from pathlib import Path

JS_DIR = Path(__file__).resolve().parents[1] / "static" / "js"


def test_auth_and_main_modules_served_cleanly_without_innerhtml(client):
    for rel in (
        "js/main.js",
        "js/ui/auth.js",
        "js/crypto.js",
        "js/api.js",
        "js/store.js",
        "js/markdown.js",
        "js/ui/icons.js",
        "js/i18n/index.js",
    ):
        r = client.get(f"/static/{rel}")
        assert r.status_code == 200, f"Failed to serve /static/{rel}"
        assert "javascript" in r.headers["content-type"]
        assert "script-src 'self'" in r.headers["content-security-policy"]
        assert r.headers["x-content-type-options"] == "nosniff"
        src = (JS_DIR.parent / rel).read_text(encoding="utf-8")
        assert "innerHTML" not in src
        assert "outerHTML" not in src
        assert "insertAdjacentHTML" not in src


def test_auth_and_main_strict_csp_no_inline_styles_or_external_urls():
    for rel in ("main.js", "ui/auth.js"):
        src = (JS_DIR / rel).read_text(encoding="utf-8")
        assert "innerHTML" not in src
        assert "outerHTML" not in src
        assert "insertAdjacentHTML" not in src
        assert "createContextualFragment" not in src
        assert "DOMParser" not in src
        assert "document.write" not in src
        assert "style=" not in src
        assert ".style." not in src
        assert not re.search(r"https?://", src), f"External URL found in {rel}"


def test_auth_and_main_never_persist_vault_keys_or_secrets_in_storage():
    auth_src = (JS_DIR / "ui" / "auth.js").read_text(encoding="utf-8")
    assert "localStorage" not in auth_src
    assert "sessionStorage" not in auth_src
    assert "indexedDB" not in auth_src

    main_src = (JS_DIR / "main.js").read_text(encoding="utf-8")
    assert "sessionStorage" not in main_src
    assert "indexedDB" not in main_src
    storage_matches = re.findall(
        r'localStorage(?:\?\.|\.)(?:getItem|setItem|removeItem)(?:\?\.)?\(\s*(?:"([^"]+)"|\'([^\']+)\'|([A-Z0-9_]+))',
        main_src,
    )
    storage_keys = {next(part for part in m if part) for m in storage_matches}
    # Only non-sensitive preference keys (theme & autolock) may be accessed via localStorage.
    assert "vault_theme" in main_src
    assert "vault_autolock_min" in main_src
    assert storage_keys == {"THEME_STORAGE_KEY", "AUTOLOCK_STORAGE_KEY"}
    for key in ("vaultKey", "vault_key", "passphrase", "recoveryKey", "authKey"):
        assert f'"{key}"' not in main_src


def test_auth_module_covers_all_five_modes_and_required_flows():
    src = (JS_DIR / "ui" / "auth.js").read_text(encoding="utf-8")

    assert "export function renderAuthScreen" in src
    for mode in ('"setup"', '"login"', '"unlock"', '"recover"', '"force-2fa"'):
        assert mode in src, f"Missing auth mode {mode} in auth.js"

    for api_fn in (
        "apiSetupTotpPreview",
        "apiSetup",
        "apiSetupRestore",
        "apiAuthParams",
        "apiLogin",
        "apiRecoverVerify",
        "apiRecoverComplete",
        "apiVaultBundle",
        "apiRotate2faStart",
        "apiRotate2faConfirm",
    ):
        assert api_fn in src, f"Missing API call {api_fn} in auth.js"

    for crypto_fn in (
        "generateSalt",
        "generateVaultKey",
        "generateRecoveryKey",
        "derivePassphraseKeys",
        "deriveRecoveryKeys",
        "wrapVaultKey",
        "unwrapVaultKey",
        "decryptItem",
    ):
        assert crypto_fn in src, f"Missing crypto helper {crypto_fn} in auth.js"

    for cls in ("strength-weak", "strength-fair", "strength-good", "strength-strong"):
        assert cls in src, f"Missing strength CSS class {cls} in auth.js"

    assert "qrSvgDataUri" in src
    assert "backupCodes" in src
    assert "totpResetRequired" in src
    assert "429" in src
    assert "12" in src


def test_auth_safe_copy_and_restore_recovery_guards():
    src = (JS_DIR / "ui" / "auth.js").read_text(encoding="utf-8")
    assert 'typeof globalThis.navigator?.clipboard?.writeText !== "function"' in src
    assert "return false;" in src
    # Verify restore Step 2 sets busy/disabled and opens try/catch before derivePassphraseKeys.
    restore_step2 = src.split("if (state.restoreStep === 2)")[1].split("// Step 3 of Restore")[0]
    busy_idx = restore_step2.index("state.busy = true;")
    try_idx = restore_step2.index("try {", busy_idx)
    derive_idx = restore_step2.index("derivePassphraseKeys(newPass, kdfParams)")
    assert busy_idx < try_idx < derive_idx


def test_main_module_exports_lifecycle_helpers_and_autolock_wiring():
    src = (JS_DIR / "main.js").read_text(encoding="utf-8")

    for symbol in (
        "export function showToast",
        "export function getTheme",
        "export function setTheme",
        "export function getAutoLockMinutes",
        "export function setAutoLockMinutes",
        "export async function lockVault",
        "export async function logoutVault",
        "export async function loadAndDecryptVault",
        "export function mountWorkspace",
    ):
        assert symbol in src, f"Missing export in main.js: {symbol}"

    for event_name in ("pointerdown", "keydown", "mousemove", "touchstart", "visibilitychange"):
        assert event_name in src, f"Missing auto-lock activity event {event_name} in main.js"

    assert "wipeSecrets" in src
    assert "hashchange" in src
    assert "#recover" in src
    assert "shiftKey" in src
    assert "decryptItem" in src
    assert "apiVaultBundle" in src
    assert "apiStatus" in src
    assert "initI18n" in src
