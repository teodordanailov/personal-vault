/**
 * Zero-Knowledge client-side cryptography built exclusively on native Web Crypto API.
 * Never persists keys or secrets in browser storage.
 */

export const KDF_ITERATIONS = 600000;
export const KDF_ALGORITHM = "PBKDF2-SHA256";

const SALT_BYTES = 32;
const VAULT_KEY_BYTES = 32;
const RECOVERY_KEY_BYTES = 32;
const GCM_IV_BYTES = 12;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RECOVERY_KEY_CHAR_LENGTH = 52;
const BASE64_CHUNK_SIZE = 0x8000;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function getWebCrypto() {
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi || !cryptoApi.subtle || typeof cryptoApi.getRandomValues !== "function") {
    throw new Error("Web Crypto API is unavailable in this browser context");
  }
  return cryptoApi;
}

/**
 * Encode a Uint8Array into a standard Base64 string without call-stack limits.
 */
export function bytesToBase64(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("Expected Uint8Array");
  }
  const chunks = [];
  for (let offset = 0; offset < bytes.length; offset += BASE64_CHUNK_SIZE) {
    const slice = bytes.subarray(offset, offset + BASE64_CHUNK_SIZE);
    chunks.push(String.fromCharCode(...slice));
  }
  return btoa(chunks.join(""));
}

/**
 * Decode a standard Base64 string into a Uint8Array.
 */
export function base64ToBytes(base64) {
  if (typeof base64 !== "string" || base64.length === 0) {
    throw new Error("Invalid Base64 input");
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Generate a cryptographically random UUIDv4 identifier.
 */
export function generateUuid() {
  const cryptoApi = getWebCrypto();
  if (typeof cryptoApi.randomUUID === "function") {
    return cryptoApi.randomUUID();
  }
  const bytes = cryptoApi.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * Generate a 32-byte random KDF salt encoded as Base64.
 */
export function generateSalt() {
  const cryptoApi = getWebCrypto();
  const salt = cryptoApi.getRandomValues(new Uint8Array(SALT_BYTES));
  return bytesToBase64(salt);
}

/**
 * Generate a 256-bit extractable AES-GCM VaultKey (lives strictly in RAM).
 */
export async function generateVaultKey() {
  const { subtle } = getWebCrypto();
  return subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
}

/**
 * Encode raw bytes to unpadded RFC 4648 Base32.
 */
function encodeBase32(bytes) {
  let output = "";
  let buffer = 0;
  let bitsLeft = 0;

  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bitsLeft += 8;
    while (bitsLeft >= 5) {
      output += BASE32_ALPHABET[(buffer >>> (bitsLeft - 5)) & 0x1f];
      bitsLeft -= 5;
    }
  }

  if (bitsLeft > 0) {
    output += BASE32_ALPHABET[(buffer << (5 - bitsLeft)) & 0x1f];
  }
  return output;
}

/**
 * Normalize a user-entered Recovery Key by stripping whitespace, hyphens, and trailing padding.
 */
export function normalizeRecoveryKey(recoveryKey) {
  return String(recoveryKey ?? "")
    .trim()
    .toUpperCase()
    .replace(/[\s\-–—_]+/g, "")
    .replace(/=+$/g, "");
}

function decodeRecoveryKeyBytes(recoveryKey) {
  const normalized = normalizeRecoveryKey(recoveryKey);
  if (normalized.length !== RECOVERY_KEY_CHAR_LENGTH || !/^[A-Z2-7]+$/.test(normalized)) {
    throw new Error("Invalid recovery key format");
  }

  const out = new Uint8Array(RECOVERY_KEY_BYTES);
  let buffer = 0;
  let bitsLeft = 0;
  let offset = 0;

  for (const ch of normalized) {
    const val = BASE32_ALPHABET.indexOf(ch);
    if (val === -1) {
      throw new Error("Invalid recovery key character");
    }
    buffer = (buffer << 5) | val;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      out[offset] = (buffer >>> (bitsLeft - 8)) & 0xff;
      offset += 1;
      bitsLeft -= 8;
    }
  }

  // Ensure the 4 trailing zero-padded bits of 52-char Base32 (260 bits -> 256 bits) are clean.
  if (offset !== RECOVERY_KEY_BYTES || bitsLeft !== 4 || (buffer & 0x0f) !== 0) {
    throw new Error("Invalid recovery key checksum bits");
  }
  return out;
}

/**
 * Generate a 256-bit random Recovery Key formatted in 4-character Base32 groups.
 */
export function generateRecoveryKey() {
  const cryptoApi = getWebCrypto();
  const raw = cryptoApi.getRandomValues(new Uint8Array(RECOVERY_KEY_BYTES));
  const encoded = encodeBase32(raw);
  const groups = encoded.match(/.{1,4}/g) || [];
  return groups.join("-");
}

async function deriveKeyPairFromHkdf(masterRawBytes, authInfo, kekInfo) {
  const { subtle } = getWebCrypto();
  const hkdfKey = await subtle.importKey(
    "raw",
    masterRawBytes,
    "HKDF",
    false,
    ["deriveBits", "deriveKey"],
  );

  const emptySalt = new Uint8Array(0);
  const authBits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: emptySalt,
      info: textEncoder.encode(authInfo),
    },
    hkdfKey,
    256,
  );

  const kek = await subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: emptySalt,
      info: textEncoder.encode(kekInfo),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey", "unwrapKey"],
  );

  return {
    authKey: bytesToBase64(new Uint8Array(authBits)),
    kek,
  };
}

/**
 * Derive AuthKey (sent for server login verification) and KEK (browser-only wrapping key)
 * from the Master Passphrase using PBKDF2-SHA256 -> HKDF-SHA256.
 */
export async function derivePassphraseKeys(passphrase, kdfParams) {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("Passphrase is required");
  }
  if (!kdfParams || typeof kdfParams !== "object") {
    throw new Error("Missing KDF parameters");
  }
  if (kdfParams.algorithm !== KDF_ALGORITHM) {
    throw new Error(`Unsupported KDF algorithm: ${kdfParams.algorithm}`);
  }
  if (!Number.isInteger(kdfParams.iterations) || kdfParams.iterations < 100000) {
    throw new Error("Invalid KDF iteration count");
  }

  const saltBytes = base64ToBytes(kdfParams.salt);
  if (saltBytes.byteLength === 0) {
    throw new Error("Invalid KDF salt");
  }
  const { subtle } = getWebCrypto();

  const passphraseKey = await subtle.importKey(
    "raw",
    textEncoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveBits"],
  );

  const masterBits = await subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: saltBytes,
      iterations: kdfParams.iterations,
    },
    passphraseKey,
    VAULT_KEY_BYTES * 8,
  );

  return deriveKeyPairFromHkdf(masterBits, "vault-auth-v1", "vault-kek-v1");
}

/**
 * Derive RecoveryAuthKey and RecoveryKEK from a 256-bit Base32 Recovery Key.
 */
export async function deriveRecoveryKeys(recoveryKey) {
  const recoveryBytes = decodeRecoveryKeyBytes(recoveryKey);
  const { authKey, kek } = await deriveKeyPairFromHkdf(
    recoveryBytes,
    "vault-recovery-auth-v1",
    "vault-recovery-kek-v1",
  );
  return {
    recoveryAuthKey: authKey,
    recoveryKek: kek,
  };
}

/**
 * Wrap the VaultKey with a KEK (or RecoveryKEK) using AES-256-GCM and a fresh 12-byte IV.
 */
export async function wrapVaultKey(vaultKey, kek) {
  const cryptoApi = getWebCrypto();
  const iv = cryptoApi.getRandomValues(new Uint8Array(GCM_IV_BYTES));
  const wrapped = await cryptoApi.subtle.wrapKey(
    "raw",
    vaultKey,
    kek,
    { name: "AES-GCM", iv },
  );
  return {
    v: 1,
    iv: bytesToBase64(iv),
    ct: bytesToBase64(new Uint8Array(wrapped)),
  };
}

/**
 * Unwrap the VaultKey using a KEK (or RecoveryKEK), returning an extractable CryptoKey.
 */
export async function unwrapVaultKey(wrapped, kek) {
  if (
    !wrapped ||
    wrapped.v !== 1 ||
    typeof wrapped.iv !== "string" ||
    typeof wrapped.ct !== "string"
  ) {
    throw new Error("Malformed wrapped vault key payload");
  }

  const iv = base64ToBytes(wrapped.iv);
  if (iv.byteLength !== GCM_IV_BYTES) {
    throw new Error("Invalid wrapped vault key IV length");
  }
  const ct = base64ToBytes(wrapped.ct);

  const { subtle } = getWebCrypto();
  return subtle.unwrapKey(
    "raw",
    ct,
    kek,
    { name: "AES-GCM", iv },
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
}

function buildItemAad(kind, id, schemaVersion) {
  if (kind !== "note" && kind !== "folder") {
    throw new Error(`Invalid vault item kind: ${kind}`);
  }
  if (typeof id !== "string" || id.length === 0) {
    throw new Error("Vault item ID is required");
  }
  if (!Number.isInteger(schemaVersion) || schemaVersion < 1) {
    throw new Error("Invalid schema version");
  }
  return textEncoder.encode(`item:${kind}:${id}:v${schemaVersion}`);
}

/**
 * Encrypt a note or folder object with VaultKey using AES-256-GCM and bound AAD.
 */
export async function encryptItem(vaultKey, kind, id, data) {
  if (!data || typeof data !== "object") {
    throw new Error("Item plaintext payload must be an object");
  }
  const schemaVersion =
    Number.isInteger(data.schemaVersion) && data.schemaVersion >= 1 ? data.schemaVersion : 1;
  const additionalData = buildItemAad(kind, id, schemaVersion);

  const cryptoApi = getWebCrypto();
  const iv = cryptoApi.getRandomValues(new Uint8Array(GCM_IV_BYTES));
  const plaintext = textEncoder.encode(JSON.stringify(data));

  const ct = await cryptoApi.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData },
    vaultKey,
    plaintext,
  );

  return {
    v: schemaVersion,
    iv: bytesToBase64(iv),
    ct: bytesToBase64(new Uint8Array(ct)),
  };
}

/**
 * Decrypt an encrypted note or folder envelope with VaultKey and verify its AAD.
 */
export async function decryptItem(vaultKey, kind, id, payload) {
  if (
    !payload ||
    !Number.isInteger(payload.v) ||
    payload.v < 1 ||
    typeof payload.iv !== "string" ||
    typeof payload.ct !== "string"
  ) {
    throw new Error("Malformed encrypted item payload");
  }

  const schemaVersion = payload.v;
  const additionalData = buildItemAad(kind, id, schemaVersion);
  const iv = base64ToBytes(payload.iv);
  if (iv.byteLength !== GCM_IV_BYTES) {
    throw new Error("Invalid item IV length");
  }
  const ct = base64ToBytes(payload.ct);

  const { subtle } = getWebCrypto();
  const plaintext = await subtle.decrypt(
    { name: "AES-GCM", iv, additionalData },
    vaultKey,
    ct,
  );

  return JSON.parse(textDecoder.decode(plaintext));
}
