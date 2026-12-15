/**
 * Lightweight BG/EN localization runtime with localStorage preference and browser auto-detection.
 */

import bg from "./bg.js";
import en from "./en.js";

const STORAGE_KEY = "vault_lang";
const DICTIONARIES = { bg, en };
const SUPPORTED_LANGS = new Set(["bg", "en"]);
const listeners = new Set();

let currentLang = "en";

function readStoredLang() {
  try {
    const stored = globalThis.localStorage?.getItem?.(STORAGE_KEY);
    return SUPPORTED_LANGS.has(stored) ? stored : null;
  } catch {
    return null;
  }
}

function writeStoredLang(lang) {
  try {
    globalThis.localStorage?.setItem?.(STORAGE_KEY, lang);
  } catch {
    // Ignore storage quota or restricted-mode errors.
  }
}

function detectBrowserLang() {
  const candidate =
    globalThis.navigator?.language ||
    (Array.isArray(globalThis.navigator?.languages) ? globalThis.navigator.languages[0] : "") ||
    "";
  return String(candidate).toLowerCase().startsWith("bg") ? "bg" : "en";
}

function applyDocumentLang(lang) {
  if (typeof globalThis.document !== "undefined" && globalThis.document?.documentElement) {
    globalThis.document.documentElement.lang = lang;
  }
}

/**
 * Initialize active UI language from localStorage or browser locale and update <html lang>.
 */
export function initI18n() {
  currentLang = readStoredLang() || detectBrowserLang();
  applyDocumentLang(currentLang);
  return currentLang;
}

/**
 * Return the active language ("bg" | "en").
 */
export function getLang() {
  return currentLang;
}

/**
 * Switch the active language ("bg" | "en"), persist preference, and update <html lang>.
 */
export function setLang(lang) {
  const normalized = SUPPORTED_LANGS.has(lang) ? lang : "en";
  currentLang = normalized;
  writeStoredLang(normalized);
  applyDocumentLang(normalized);
  for (const fn of Array.from(listeners)) {
    fn(normalized);
  }
  return normalized;
}

/**
 * Subscribe to language changes. Returns an unsubscribe callback.
 */
export function subscribeI18n(fn) {
  if (typeof fn !== "function") {
    throw new TypeError("Subscriber must be a function");
  }
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

/**
 * Translate a localization key with optional `{name}` placeholder interpolation.
 */
export function t(key, vars = undefined) {
  const dict = DICTIONARIES[currentLang] || en;
  let template = Object.prototype.hasOwnProperty.call(dict, key)
    ? dict[key]
    : Object.prototype.hasOwnProperty.call(en, key)
      ? en[key]
      : key;

  if (!vars || typeof vars !== "object") {
    return template;
  }

  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name) => {
    if (
      Object.prototype.hasOwnProperty.call(vars, name) &&
      vars[name] !== undefined &&
      vars[name] !== null
    ) {
      return String(vars[name]);
    }
    return match;
  });
}
