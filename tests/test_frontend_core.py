"""Static contract and parity tests for browser core ES modules."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "static" / "js"

CORE_MODULES = (
    ROOT / "crypto.js",
    ROOT / "api.js",
    ROOT / "store.js",
    ROOT / "i18n" / "index.js",
    ROOT / "i18n" / "bg.js",
    ROOT / "i18n" / "en.js",
)


def _extract_i18n_entries(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    return dict(
        re.findall(
            r'^\s*"([a-zA-Z0-9_.-]+)"\s*:\s*"((?:[^"\\]|\\.)*)"\s*,?\s*$',
            text,
            flags=re.MULTILINE,
        )
    )


def _extract_i18n_keys(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8")
    return set(re.findall(r'^\s*"([a-zA-Z0-9_.-]+)"\s*:', text, flags=re.MULTILINE))


def test_crypto_module_uses_exact_spec_constants_and_no_storage():
    src = (ROOT / "crypto.js").read_text(encoding="utf-8")
    assert "600000" in src
    assert "PBKDF2" in src
    assert "HKDF" in src
    assert "AES-GCM" in src
    assert "vault-auth-v1" in src
    assert "vault-kek-v1" in src
    assert "vault-recovery-auth-v1" in src
    assert "vault-recovery-kek-v1" in src
    assert "localStorage" not in src and "sessionStorage" not in src and "indexedDB" not in src

    for symbol in (
        "export const KDF_ITERATIONS = 600000",
        'export const KDF_ALGORITHM = "PBKDF2-SHA256"',
        "export function generateSalt",
        "export async function generateVaultKey",
        "export function generateRecoveryKey",
        "export function normalizeRecoveryKey",
        "export async function derivePassphraseKeys",
        "export async function deriveRecoveryKeys",
        "export async function wrapVaultKey",
        "export async function unwrapVaultKey",
        "export async function encryptItem",
        "export async function decryptItem",
    ):
        assert symbol in src, f"Missing expected export in crypto.js: {symbol}"

    assert "item:${kind}:${id}:v${schemaVersion}" in src


def test_store_never_persists_vault_key():
    src = (ROOT / "store.js").read_text(encoding="utf-8")
    assert "wipeSecrets" in src
    assert "localStorage" not in src and "sessionStorage" not in src and "indexedDB" not in src

    for prop in (
        "vaultKey",
        "kdfParams",
        "wrappedVaultKeyPassphrase",
        "notes",
        "folders",
        "activeView",
        "activeFolderId",
        "activeTag",
        "activeNoteId",
        "subscribe",
        "notify",
        "wipeSecrets",
        "getFilteredNotes",
        "getTagCounts",
    ):
        assert prop in src, f"Missing expected store member in store.js: {prop}"


def test_bg_and_en_dictionaries_have_exact_key_parity():
    bg_keys = _extract_i18n_keys(ROOT / "i18n" / "bg.js")
    en_keys = _extract_i18n_keys(ROOT / "i18n" / "en.js")
    assert len(bg_keys) >= 60
    assert bg_keys == en_keys

    bg_entries = _extract_i18n_entries(ROOT / "i18n" / "bg.js")
    en_entries = _extract_i18n_entries(ROOT / "i18n" / "en.js")
    assert set(bg_entries.keys()) == bg_keys
    assert set(en_entries.keys()) == en_keys

    for key in en_keys:
        assert bg_entries[key].strip(), f"Empty BG translation for {key}"
        assert en_entries[key].strip(), f"Empty EN translation for {key}"
        bg_vars = set(re.findall(r"\{([a-zA-Z0-9_]+)\}", bg_entries[key]))
        en_vars = set(re.findall(r"\{([a-zA-Z0-9_]+)\}", en_entries[key]))
        assert bg_vars == en_vars, f"Placeholder mismatch for {key}: {bg_vars} vs {en_vars}"


def test_api_module_covers_all_backend_endpoints():
    src = (ROOT / "api.js").read_text(encoding="utf-8")
    for symbol in (
        "export class ApiError",
        "export async function apiStatus",
        "export async function apiSetupTotpPreview",
        "export async function apiSetup",
        "export async function apiSetupRestore",
        "export async function apiAuthParams",
        "export async function apiLogin",
        "export async function apiLogout",
        "export async function apiRecoverVerify",
        "export async function apiRecoverComplete",
        "export async function apiVaultBundle",
        "export async function apiPutItem",
        "export async function apiDeleteItem",
        "export async function apiChangePassphrase",
        "export async function apiRotate2faStart",
        "export async function apiRotate2faConfirm",
        "export async function apiRegenerateBackupCodes",
        "export async function apiBackupImport",
    ):
        assert symbol in src, f"Missing export in api.js: {symbol}"

    for endpoint in (
        "/api/status",
        "/api/setup/totp-preview",
        "/api/setup",
        "/api/setup/restore",
        "/api/auth/params",
        "/api/auth/login",
        "/api/auth/logout",
        "/api/auth/recover/verify",
        "/api/auth/recover/complete",
        "/api/vault/bundle",
        "/api/vault/items/",
        "/api/vault/passphrase",
        "/api/vault/2fa/rotate/start",
        "/api/vault/2fa/rotate/confirm",
        "/api/vault/2fa/backup-codes",
        "/api/vault/backup/import",
    ):
        assert endpoint in src, f"Missing endpoint path in api.js: {endpoint}"


def test_i18n_index_exports_and_locale_detection():
    src = (ROOT / "i18n" / "index.js").read_text(encoding="utf-8")
    for symbol in (
        "export function initI18n",
        "export function getLang",
        "export function setLang",
        "export function t",
    ):
        assert symbol in src, f"Missing export in i18n/index.js: {symbol}"

    assert "vault_lang" in src
    assert "navigator.language" in src
    assert "document.documentElement.lang" in src


def test_frontend_core_modules_have_no_innerhtml_or_external_urls():
    for module_path in CORE_MODULES:
        src = module_path.read_text(encoding="utf-8")
        assert "innerHTML" not in src, f"Forbidden innerHTML in {module_path}"
        assert "outerHTML" not in src, f"Forbidden outerHTML in {module_path}"
        assert "insertAdjacentHTML" not in src, f"Forbidden insertAdjacentHTML in {module_path}"
        assert "http://" not in src and "https://" not in src, f"Forbidden external URL in {module_path}"


def test_static_core_js_modules_served_with_csp_headers(client):
    for rel in (
        "js/crypto.js",
        "js/api.js",
        "js/store.js",
        "js/i18n/index.js",
        "js/i18n/bg.js",
        "js/i18n/en.js",
    ):
        resp = client.get(f"/static/{rel}")
        assert resp.status_code == 200, f"Failed to serve /static/{rel}"
        assert "javascript" in resp.headers["content-type"]
        assert "script-src 'self'" in resp.headers["content-security-policy"]
        assert resp.headers["x-content-type-options"] == "nosniff"
