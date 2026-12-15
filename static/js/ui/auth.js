/**
 * Zero-Knowledge authentication, setup wizard, clean .vault.json restore,
 * quick unlock, passphrase recovery, and forced 2FA re-enrollment UI.
 *
 * Security invariants:
 * - Pure DOM construction only (document.createElement / textContent / createIcon).
 * - Zero raw HTML parsing, inline styles, or external URLs.
 * - Never writes VaultKey, passphrases, or recovery keys to browser storage.
 */

import {
  KDF_ALGORITHM,
  KDF_ITERATIONS,
  decryptItem,
  derivePassphraseKeys,
  deriveRecoveryKeys,
  generateRecoveryKey,
  generateSalt,
  generateVaultKey,
  unwrapVaultKey,
  wrapVaultKey,
} from "../crypto.js";
import {
  ApiError,
  apiAuthParams,
  apiLogin,
  apiLogout,
  apiRecoverComplete,
  apiRecoverVerify,
  apiRotate2faConfirm,
  apiRotate2faStart,
  apiSetup,
  apiSetupRestore,
  apiSetupTotpPreview,
  apiVaultBundle,
} from "../api.js";
import { getLang, setLang, t } from "../i18n/index.js";
import { createIcon } from "./icons.js";

const VALID_MODES = new Set(["setup", "login", "unlock", "recover", "force-2fa"]);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs && typeof attrs === "object") {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null || value === false) {
        continue;
      }
      if (key === "class" || key === "className") {
        node.className = String(value);
      } else if (key === "text") {
        node.textContent = String(value);
      } else if (key === "checked") {
        node.checked = Boolean(value);
      } else if (key === "disabled") {
        node.disabled = Boolean(value);
      } else if (key === "value") {
        node.value = String(value);
      } else if (key === "onClick" && typeof value === "function") {
        node.addEventListener("click", value);
      } else if (key === "onInput" && typeof value === "function") {
        node.addEventListener("input", value);
      } else if (key === "onChange" && typeof value === "function") {
        node.addEventListener("change", value);
      } else {
        node.setAttribute(key, value === true ? "" : String(value));
      }
    }
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) {
      continue;
    }
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

function scorePassphrase(passphrase) {
  const value = typeof passphrase === "string" ? passphrase : "";
  if (value.length < 12) {
    return "weak";
  }
  let classes = 0;
  if (/[a-z]/.test(value)) classes += 1;
  if (/[A-Z]/.test(value)) classes += 1;
  if (/[0-9]/.test(value)) classes += 1;
  if (/[^a-zA-Z0-9]/.test(value)) classes += 1;

  if ((value.length >= 16 && classes >= 3) || (value.length >= 22 && classes >= 2)) {
    return "strong";
  }
  if ((value.length >= 14 && classes >= 2) || value.length >= 18) {
    return "good";
  }
  return "fair";
}

function formatApiError(err, fallbackKey = "error.generic", authFailKey = "error.unauthorized") {
  if (err instanceof ApiError || typeof err?.status === "number") {
    if (err.status === 429) {
      return t("error.rateLimited", { seconds: err.retryAfter || 60 });
    }
    if (err.status === 401) {
      return t(authFailKey);
    }
    if (err.status === 0) {
      return t("error.network");
    }
    if (typeof err.detail === "string" && err.detail.trim()) {
      return err.detail;
    }
  }
  return t(fallbackKey);
}

function buildAlert(variant, message, iconName = "alert") {
  const box = el("div", {
    class: `alert alert-${variant}`,
    role: variant === "danger" ? "alert" : "status",
  });
  box.appendChild(createIcon(iconName, "icon-sm"));
  box.appendChild(el("span", { text: message }));
  return box;
}

function buildErrorSlot() {
  return el("div", {
    class: "alert alert-danger hidden",
    role: "alert",
    "aria-live": "polite",
  });
}

function showSlotError(slot, message) {
  slot.replaceChildren();
  if (!message) {
    slot.classList.add("hidden");
    return;
  }
  slot.appendChild(createIcon("alert", "icon-sm"));
  slot.appendChild(el("span", { text: message }));
  slot.classList.remove("hidden");
}

function buildPassphraseField({
  id,
  label,
  placeholder,
  autocomplete = "current-password",
  value = "",
  onInput = null,
}) {
  const input = el("input", {
    id,
    class: "input",
    type: "password",
    autocomplete,
    placeholder,
    value,
  });
  if (typeof onInput === "function") {
    input.addEventListener("input", onInput);
  }

  let visible = false;
  const toggleBtn = el("button", {
    type: "button",
    class: "input-action-btn",
    "aria-label": t("secret.reveal"),
    title: t("secret.reveal"),
  });
  toggleBtn.appendChild(createIcon("eye", "icon-sm"));
  toggleBtn.addEventListener("click", () => {
    visible = !visible;
    input.type = visible ? "text" : "password";
    const actionLabel = visible ? t("secret.hide") : t("secret.reveal");
    toggleBtn.setAttribute("aria-label", actionLabel);
    toggleBtn.setAttribute("title", actionLabel);
    toggleBtn.replaceChildren(createIcon(visible ? "eye-off" : "eye", "icon-sm"));
    input.focus();
  });

  const wrap = el("div", { class: "input-with-action" }, input, toggleBtn);
  const field = el(
    "div",
    { class: "field" },
    el("label", { class: "field-label", for: id, text: label }),
    wrap,
  );
  return { field, input };
}

function buildStrengthMeter(initialValue = "") {
  const fill = el("div", { class: "strength-fill" });
  const levelSpan = el("span");
  const meter = el(
    "div",
    { class: "strength-meter" },
    el("div", { class: "strength-track" }, fill),
    el(
      "div",
      { class: "strength-label" },
      el("span", { text: t("setup.strength.label") }),
      levelSpan,
    ),
  );

  function update(passphrase) {
    fill.classList.remove("strength-weak", "strength-fair", "strength-good", "strength-strong");
    if (!passphrase) {
      levelSpan.textContent = "";
      return "weak";
    }
    const level = scorePassphrase(passphrase);
    fill.classList.add(`strength-${level}`);
    levelSpan.textContent = t(`setup.strength.${level}`);
    return level;
  }

  update(initialValue);
  return { meter, update };
}

function safeCopyText(text, buttonEl, idleLabel, onToast) {
  if (typeof globalThis.navigator?.clipboard?.writeText !== "function") {
    onToast?.(t("error.generic"), "error");
    return false;
  }
  Promise.resolve(globalThis.navigator.clipboard.writeText(text))
    .then(() => {
      if (buttonEl) {
        buttonEl.classList.add("is-copied");
        const copiedNodes = [createIcon("check", "icon-sm")];
        if (idleLabel) {
          copiedNodes.push(el("span", { text: t("common.copied") }));
        }
        buttonEl.replaceChildren(...copiedNodes);
        globalThis.setTimeout(() => {
          buttonEl.classList.remove("is-copied");
          const idleNodes = [createIcon("copy", "icon-sm")];
          if (idleLabel) {
            idleNodes.push(el("span", { text: idleLabel }));
          }
          buttonEl.replaceChildren(...idleNodes);
        }, 1600);
      }
      onToast?.(t("toast.codeCopied"), "success");
    })
    .catch(() => {
      onToast?.(t("error.generic"), "error");
    });
  return true;
}

function downloadTextFile(filename, text) {
  if (typeof globalThis.document === "undefined") {
    return;
  }
  const doc = globalThis.document;
  const link = doc.createElement("a");
  link.setAttribute("download", filename);

  let objectUrl = null;
  if (typeof Blob === "function" && typeof URL?.createObjectURL === "function") {
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    objectUrl = URL.createObjectURL(blob);
    link.setAttribute("href", objectUrl);
  } else {
    link.setAttribute("href", `data:text/plain;charset=utf-8,${encodeURIComponent(text)}`);
  }

  doc.body?.appendChild(link);
  link.click();
  link.remove();
  if (objectUrl && typeof URL?.revokeObjectURL === "function") {
    globalThis.setTimeout(() => URL.revokeObjectURL(objectUrl), 1500);
  }
}

function buildQrAndSecretSection({ qrSvgDataUri, secret, onRefreshQr = null, onToast = null }) {
  const qrWrap = el("div", { class: "qr-wrap" });
  const frame = el("div", { class: "qr-frame" });
  if (typeof qrSvgDataUri === "string" && qrSvgDataUri.startsWith("data:image/svg+xml;base64,")) {
    frame.appendChild(
      el("img", {
        src: qrSvgDataUri,
        alt: "TOTP QR Code",
        width: "176",
        height: "176",
      }),
    );
  }
  qrWrap.appendChild(frame);

  if (typeof onRefreshQr === "function") {
    const refreshBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-ghost btn-sm",
        onClick: onRefreshQr,
      },
      createIcon("refresh", "icon-xs"),
      el("span", { text: getLang() === "bg" ? "Нов QR" : "New QR" }),
    );
    qrWrap.appendChild(refreshBtn);
  }

  const copyBtn = el("button", {
    type: "button",
    class: "btn-icon",
    "aria-label": t("common.copy"),
    title: t("common.copy"),
  });
  copyBtn.appendChild(createIcon("copy", "icon-sm"));
  copyBtn.addEventListener("click", () => safeCopyText(secret || "", copyBtn, "", onToast));

  const secretRow = el(
    "div",
    { class: "field" },
    el("span", { class: "field-label", text: t("setup.totp.manualSecret") }),
    el(
      "div",
      { class: "totp-secret-row" },
      el("span", { class: "mono", text: secret || "" }),
      copyBtn,
    ),
  );

  return { qrWrap, secretRow };
}

function buildBackupCodesSection({ codes, title, description, onContinue, onToast }) {
  const grid = el("div", { class: "backup-codes-grid" });
  for (const code of codes) {
    grid.appendChild(el("div", { class: "backup-code-chip", text: code }));
  }

  const codesText = `${title}\n${"=".repeat(32)}\n\n${codes.join("\n")}\n`;

  const copyBtn = el(
    "button",
    { type: "button", class: "btn btn-secondary btn-sm" },
    createIcon("copy", "icon-sm"),
    el("span", { text: t("common.copy") }),
  );
  copyBtn.addEventListener("click", () =>
    safeCopyText(codes.join("\n"), copyBtn, t("common.copy"), onToast),
  );

  const downloadBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-secondary btn-sm",
      onClick: () => downloadTextFile(t("setup.backupCodes.filename"), codesText),
    },
    createIcon("download", "icon-sm"),
    el("span", { text: t("setup.backupCodes.download") }),
  );

  const continueBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-primary btn-block",
    },
    createIcon("unlock", "icon-sm"),
    el("span", { text: t("setup.backupCodes.enterVault") }),
  );
  let continuing = false;
  continueBtn.addEventListener("click", async () => {
    if (continuing) return;
    continuing = true;
    continueBtn.disabled = true;
    try {
      await onContinue?.();
    } finally {
      continuing = false;
      continueBtn.disabled = false;
    }
  });

  return el(
    "div",
    { class: "auth-form" },
    el(
      "div",
      { class: "auth-header" },
      el("h2", { class: "auth-title", text: title }),
      el("p", { class: "auth-subtitle", text: description }),
    ),
    grid,
    el("div", { class: "action-row" }, copyBtn, downloadBtn),
    continueBtn,
  );
}

function validateWrappedPayload(payload) {
  return (
    payload &&
    typeof payload === "object" &&
    Number.isInteger(payload.v) &&
    payload.v >= 1 &&
    typeof payload.iv === "string" &&
    payload.iv.length > 0 &&
    typeof payload.ct === "string" &&
    payload.ct.length > 0
  );
}

function validateBackupJson(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Invalid backup root");
  }
  const kdf = raw.kdfParams;
  if (
    !kdf ||
    typeof kdf !== "object" ||
    kdf.algorithm !== KDF_ALGORITHM ||
    !Number.isInteger(kdf.iterations) ||
    kdf.iterations < 100000 ||
    typeof kdf.salt !== "string" ||
    kdf.salt.length === 0
  ) {
    throw new Error("Invalid KDF params");
  }
  if (!validateWrappedPayload(raw.wrappedVaultKeyPassphrase)) {
    throw new Error("Invalid wrapped passphrase key");
  }
  if (
    raw.wrappedVaultKeyRecovery != null &&
    !validateWrappedPayload(raw.wrappedVaultKeyRecovery)
  ) {
    throw new Error("Invalid wrapped recovery key");
  }
  if (!Array.isArray(raw.items)) {
    throw new Error("Missing backup items array");
  }

  const seenIds = new Set();
  const normalizedItems = [];
  for (const item of raw.items) {
    if (
      !item ||
      typeof item !== "object" ||
      typeof item.id !== "string" ||
      !UUID_RE.test(item.id) ||
      (item.kind !== "note" && item.kind !== "folder") ||
      !Number.isInteger(item.revision) ||
      item.revision < 1 ||
      !validateWrappedPayload(item.payload)
    ) {
      throw new Error("Invalid backup item entry");
    }
    const lowerId = item.id.toLowerCase();
    if (seenIds.has(lowerId)) {
      throw new Error("Duplicate backup item ID");
    }
    seenIds.add(lowerId);
    normalizedItems.push({
      id: item.id,
      kind: item.kind,
      revision: item.revision,
      payload: {
        v: item.payload.v,
        iv: item.payload.iv,
        ct: item.payload.ct,
      },
    });
  }

  return {
    kdfParams: {
      algorithm: kdf.algorithm,
      iterations: kdf.iterations,
      salt: kdf.salt,
    },
    wrappedVaultKeyPassphrase: {
      v: raw.wrappedVaultKeyPassphrase.v,
      iv: raw.wrappedVaultKeyPassphrase.iv,
      ct: raw.wrappedVaultKeyPassphrase.ct,
    },
    wrappedVaultKeyRecovery: raw.wrappedVaultKeyRecovery
      ? {
          v: raw.wrappedVaultKeyRecovery.v,
          iv: raw.wrappedVaultKeyRecovery.iv,
          ct: raw.wrappedVaultKeyRecovery.ct,
        }
      : null,
    items: normalizedItems,
  };
}

async function verifyBackupItems(vaultKey, items) {
  for (const item of items) {
    await decryptItem(vaultKey, item.kind, item.id, item.payload);
  }
}

function getThemeIconName(theme) {
  if (theme === "light") return "sun";
  if (theme === "dark") return "moon";
  return "monitor";
}

function resolveCurrentTheme(callbacks) {
  if (typeof callbacks?.getTheme === "function") {
    return callbacks.getTheme();
  }
  const attr = globalThis.document?.documentElement?.getAttribute?.("data-theme");
  return attr === "light" || attr === "dark" ? attr : "system";
}

/**
 * Render the active authentication, setup, recovery, unlock, or forced-2FA screen.
 *
 * @param {HTMLElement} container Target shell container (#auth-view)
 * @param {"setup" | "login" | "unlock" | "recover" | "force-2fa"} mode Active auth flow
 * @param {{
 *   onUnlocked?: (ctx: object) => Promise<void> | void,
 *   onThemeToggle?: () => string | void,
 *   onLangToggle?: () => string | void,
 *   onLogout?: () => Promise<void> | void,
 *   onModeChange?: (mode: string, state?: object) => void,
 *   onToast?: (msg: string, variant?: string) => void,
 *   getTheme?: () => string,
 *   initialState?: object,
 * }} [callbacks]
 */
export function renderAuthScreen(container, mode, callbacks = {}) {
  if (!container) {
    throw new Error("Auth container element is required");
  }
  const activeMode = VALID_MODES.has(mode) ? mode : "login";
  const initial = callbacks?.initialState || {};

  const state = {
    mode: activeMode,
    theme: resolveCurrentTheme(callbacks),
    busy: false,

    // Setup wizard ("create" | "restore")
    setupTab: "create",
    createStep: 1,
    createPassphrase: "",
    createConfirm: "",
    createVaultKey: null,
    createRecoveryKey: "",
    createRecoverySaved: false,
    createSetupPreview: null,
    createBackupCodes: [],

    // Clean Restore
    restoreStep: 1,
    restoreFileName: "",
    restoreBackup: null,
    restoreKeyType: "passphrase",
    restorePassphrase: "",
    restoreRecoveryKey: "",
    restoreVaultKey: null,
    restoreNewRecoveryKey: "",
    restoreRecoverySaved: false,
    restoreNewPassphrase: "",
    restoreNewConfirm: "",
    restoreKdfParams: null,
    restoreAuthKey: "",
    restoreRecoveryAuthKey: "",
    restoreWrappedPass: null,
    restoreWrappedRec: null,
    restoreSetupPreview: null,
    restoreBackupCodes: [],

    // Login
    loginPassphrase: "",
    loginUseBackup: false,

    // Recovery
    recoverStep: 1,
    recoverKeyInput: "",
    recoverUseBackup: false,
    recoverToken: "",
    recoverVaultKey: null,

    // Force 2FA
    force2faStep: initial.rotateStart ? 2 : 1,
    force2faVaultKey: initial.vaultKey || null,
    force2faKek: null,
    force2faRotate: initial.rotateStart || null,
    force2faBackupCodes: [],
  };

  function clearSensitiveFlowState() {
    state.createPassphrase = "";
    state.createConfirm = "";
    state.createVaultKey = null;
    state.createRecoveryKey = "";
    state.createSetupPreview = null;
    state.createBackupCodes = [];

    state.restoreBackup = null;
    state.restorePassphrase = "";
    state.restoreRecoveryKey = "";
    state.restoreVaultKey = null;
    state.restoreNewRecoveryKey = "";
    state.restoreNewPassphrase = "";
    state.restoreNewConfirm = "";
    state.restoreAuthKey = "";
    state.restoreRecoveryAuthKey = "";
    state.restoreWrappedPass = null;
    state.restoreWrappedRec = null;
    state.restoreSetupPreview = null;
    state.restoreBackupCodes = [];

    state.loginPassphrase = "";

    state.recoverKeyInput = "";
    state.recoverToken = "";
    state.recoverVaultKey = null;

    state.force2faVaultKey = null;
    state.force2faKek = null;
    state.force2faRotate = null;
    state.force2faBackupCodes = [];
  }

  function switchMode(nextMode, nextInitial = null) {
    if (typeof callbacks?.onModeChange === "function") {
      clearSensitiveFlowState();
      callbacks.onModeChange(nextMode, nextInitial);
      return;
    }
    state.mode = nextMode;
    if (nextMode === "force-2fa" && nextInitial) {
      state.force2faStep = 1;
      state.force2faVaultKey = nextInitial.vaultKey || null;
      state.force2faKek = null;
      state.force2faRotate = null;
      state.force2faBackupCodes = [];
    }
    rerender();
  }

  function buildTopbar() {
    const lang = getLang();
    const langBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-ghost btn-sm",
        "aria-label": t("lang.switch"),
        title: t("lang.switch"),
      },
      createIcon("globe", "icon-sm"),
      el("span", { text: lang === "bg" ? t("lang.shortBg") : t("lang.shortEn") }),
    );
    langBtn.addEventListener("click", () => {
      if (typeof callbacks?.onLangToggle === "function") {
        callbacks.onLangToggle();
      } else {
        setLang(getLang() === "bg" ? "en" : "bg");
      }
      rerender();
    });

    const themeBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-ghost btn-sm",
        "aria-label": t("theme.toggle"),
        title: t("theme.toggle"),
      },
      createIcon(getThemeIconName(state.theme), "icon-sm"),
      el("span", { text: t(`theme.${state.theme}`) }),
    );
    themeBtn.addEventListener("click", () => {
      const next = callbacks?.onThemeToggle?.();
      if (typeof next === "string" && next) {
        state.theme = next;
      } else {
        state.theme = resolveCurrentTheme(callbacks);
      }
      rerender();
    });

    const version = typeof callbacks?.getAppVersion === "function" ? callbacks.getAppVersion() : "";
    const versionBadge = version
      ? el("span", {
          class: "badge badge-version",
          text: version,
          title: t("app.version", { version }),
        })
      : null;

    const brand = el(
      "div",
      { class: "brand-row" },
      el("span", { class: "brand-mark" }, createIcon("lock", "icon-sm")),
      el("span", { class: "brand-name", text: t("app.title") }),
      el("span", { class: "badge badge-aes", text: t("app.badge.aes") }),
      versionBadge,
    );

    return el(
      "header",
      { class: "auth-topbar" },
      brand,
      el("div", { class: "auth-topbar-actions" }, langBtn, themeBtn),
    );
  }

  function renderCreateVaultWizard(card) {
    const stepLabels = [
      t("setup.step.passphrase"),
      t("setup.step.recovery"),
      t("setup.step.totp"),
      t("setup.step.backupCodes"),
    ];
    const stepper = el("div", { class: "wizard-steps" });
    stepLabels.forEach((label, idx) => {
      const num = idx + 1;
      const cls =
        num === state.createStep
          ? "wizard-step active"
          : num < state.createStep
            ? "wizard-step done"
            : "wizard-step";
      stepper.appendChild(el("div", { class: cls, text: label }));
    });
    card.appendChild(stepper);

    const errorSlot = buildErrorSlot();

    if (state.createStep === 1) {
      const { meter, update: updateStrength } = buildStrengthMeter(state.createPassphrase);
      const passField = buildPassphraseField({
        id: "setup-passphrase",
        label: t("setup.passphrase.label"),
        placeholder: t("setup.passphrase.placeholder"),
        autocomplete: "new-password",
        value: state.createPassphrase,
        onInput: (e) => {
          state.createPassphrase = e.target.value;
          updateStrength(state.createPassphrase);
        },
      });
      const confirmField = buildPassphraseField({
        id: "setup-passphrase-confirm",
        label: t("setup.passphrase.confirmLabel"),
        placeholder: t("setup.passphrase.confirmPlaceholder"),
        autocomplete: "new-password",
        value: state.createConfirm,
        onInput: (e) => {
          state.createConfirm = e.target.value;
        },
      });

      const submitBtn = el(
        "button",
        { type: "submit", class: "btn btn-primary btn-block" },
        el("span", { text: t("common.continue") }),
      );

      const form = el(
        "form",
        { class: "auth-form" },
        passField.field,
        meter,
        confirmField.field,
        buildAlert("info", t("setup.passphrase.notice"), "shield"),
        errorSlot,
        submitBtn,
      );

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (state.busy) return;
        const pass = passField.input.value;
        const confirm = confirmField.input.value;
        if (pass.length < 12) {
          showSlotError(errorSlot, t("setup.passphrase.minLength"));
          return;
        }
        if (pass !== confirm) {
          showSlotError(errorSlot, t("setup.passphrase.mismatch"));
          return;
        }
        showSlotError(errorSlot, "");
        state.busy = true;
        submitBtn.disabled = true;
        try {
          state.createPassphrase = pass;
          state.createConfirm = confirm;
          if (!state.createVaultKey) {
            state.createVaultKey = await generateVaultKey();
          }
          if (!state.createRecoveryKey) {
            state.createRecoveryKey = generateRecoveryKey();
          }
          state.createStep = 2;
          rerender();
        } catch (err) {
          showSlotError(errorSlot, formatApiError(err));
        } finally {
          state.busy = false;
          submitBtn.disabled = false;
        }
      });

      card.appendChild(form);
      passField.input.focus();
      return;
    }

    if (state.createStep === 2) {
      const copyBtn = el(
        "button",
        { type: "button", class: "btn btn-secondary btn-sm" },
        createIcon("copy", "icon-sm"),
        el("span", { text: t("setup.recovery.copy") }),
      );
      copyBtn.addEventListener("click", () =>
        safeCopyText(
          state.createRecoveryKey,
          copyBtn,
          t("setup.recovery.copy"),
          callbacks?.onToast,
        ),
      );

      const kitContent = [
        `${t("app.title")} — ${t("setup.recovery.title")}`,
        "=========================================",
        `Recovery Key: ${state.createRecoveryKey}`,
        `Created: ${new Date().toISOString()}`,
        "",
        t("setup.recovery.warning"),
        "",
      ].join("\n");

      const downloadBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary btn-sm",
          onClick: () => downloadTextFile(t("setup.recovery.kitFilename"), kitContent),
        },
        createIcon("download", "icon-sm"),
        el("span", { text: t("setup.recovery.downloadKit") }),
      );

      const continueBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-primary",
          disabled: !state.createRecoverySaved,
        },
        el("span", { text: t("common.continue") }),
      );

      const checkbox = el("input", {
        type: "checkbox",
        checked: state.createRecoverySaved,
        onChange: (e) => {
          state.createRecoverySaved = Boolean(e.target.checked);
          continueBtn.disabled = !state.createRecoverySaved;
        },
      });

      const backBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary",
          onClick: () => {
            state.createStep = 1;
            rerender();
          },
        },
        el("span", { text: t("common.back") }),
      );

      continueBtn.addEventListener("click", async () => {
        if (state.busy || !state.createRecoverySaved) return;
        showSlotError(errorSlot, "");
        state.busy = true;
        continueBtn.disabled = true;
        continueBtn.textContent = t("common.loading");
        try {
          if (!state.createSetupPreview) {
            state.createSetupPreview = await apiSetupTotpPreview();
          }
          state.createStep = 3;
          rerender();
        } catch (err) {
          showSlotError(errorSlot, formatApiError(err));
          continueBtn.textContent = t("common.continue");
          continueBtn.disabled = !state.createRecoverySaved;
        } finally {
          state.busy = false;
        }
      });

      card.appendChild(
        el(
          "div",
          { class: "auth-form" },
          el(
            "div",
            { class: "auth-header" },
            el("h2", { class: "auth-title", text: t("setup.recovery.title") }),
            el("p", { class: "auth-subtitle", text: t("setup.recovery.description") }),
          ),
          buildAlert("warning", t("setup.recovery.warning"), "alert"),
          el("div", { class: "recovery-key-box", text: state.createRecoveryKey }),
          el("div", { class: "action-row" }, copyBtn, downloadBtn),
          el("label", { class: "checkbox-row" }, checkbox, el("span", { text: t("setup.recovery.confirmSaved") })),
          errorSlot,
          el("div", { class: "action-row" }, backBtn, continueBtn),
        ),
      );
      return;
    }

    if (state.createStep === 3) {
      const preview = state.createSetupPreview || {};
      const { qrWrap, secretRow } = buildQrAndSecretSection({
        qrSvgDataUri: preview.qrSvgDataUri,
        secret: preview.secret,
        onRefreshQr: async () => {
          if (state.busy) return;
          state.busy = true;
          try {
            state.createSetupPreview = await apiSetupTotpPreview();
            rerender();
          } catch (err) {
            showSlotError(errorSlot, formatApiError(err));
          } finally {
            state.busy = false;
          }
        },
        onToast: callbacks?.onToast,
      });

      const codeInput = el("input", {
        id: "setup-totp-code",
        class: "input input-totp",
        type: "text",
        inputmode: "numeric",
        autocomplete: "one-time-code",
        maxlength: "8",
        placeholder: t("setup.totp.codePlaceholder"),
      });

      const backBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary",
          onClick: () => {
            state.createStep = 2;
            rerender();
          },
        },
        el("span", { text: t("common.back") }),
      );

      const submitBtn = el(
        "button",
        { type: "submit", class: "btn btn-primary" },
        el("span", { text: t("setup.totp.verifyAndFinish") }),
      );

      const form = el(
        "form",
        { class: "auth-form" },
        el(
          "div",
          { class: "auth-header" },
          el("h2", { class: "auth-title", text: t("setup.totp.title") }),
          el("p", { class: "auth-subtitle", text: t("setup.totp.description") }),
        ),
        qrWrap,
        secretRow,
        el(
          "div",
          { class: "field" },
          el("label", { class: "field-label", for: "setup-totp-code", text: t("setup.totp.codeLabel") }),
          codeInput,
        ),
        errorSlot,
        el("div", { class: "action-row" }, backBtn, submitBtn),
      );

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (state.busy) return;
        const totpCode = codeInput.value.replace(/\s+/g, "");
        if (!/^\d{6}$/.test(totpCode)) {
          showSlotError(errorSlot, t("error.validation"));
          return;
        }
        showSlotError(errorSlot, "");
        state.busy = true;
        submitBtn.disabled = true;
        submitBtn.textContent = t("common.loading");
        try {
          const kdfParams = {
            algorithm: KDF_ALGORITHM,
            iterations: KDF_ITERATIONS,
            salt: generateSalt(),
          };
          const { authKey, kek } = await derivePassphraseKeys(state.createPassphrase, kdfParams);
          const { recoveryAuthKey, recoveryKek } = await deriveRecoveryKeys(state.createRecoveryKey);
          const wrappedVaultKeyPassphrase = await wrapVaultKey(state.createVaultKey, kek);
          const wrappedVaultKeyRecovery = await wrapVaultKey(state.createVaultKey, recoveryKek);

          const res = await apiSetup({
            kdfParams,
            authKey,
            recoveryAuthKey,
            wrappedVaultKeyPassphrase,
            wrappedVaultKeyRecovery,
            setupToken: preview.setupToken,
            totpCode,
          });
          state.createBackupCodes = Array.isArray(res.backupCodes) ? res.backupCodes : [];
          state.createPassphrase = "";
          state.createConfirm = "";
          state.createRecoveryKey = "";
          state.createStep = 4;
          rerender();
        } catch (err) {
          showSlotError(errorSlot, formatApiError(err, "error.generic", "error.unauthorized"));
          submitBtn.disabled = false;
          submitBtn.textContent = t("setup.totp.verifyAndFinish");
        } finally {
          state.busy = false;
        }
      });

      card.appendChild(form);
      codeInput.focus();
      return;
    }

    // Step 4: Backup Codes
    card.appendChild(
      buildBackupCodesSection({
        codes: state.createBackupCodes,
        title: t("setup.backupCodes.title"),
        description: t("setup.backupCodes.description"),
        onToast: callbacks?.onToast,
        onContinue: async () => {
          const vaultKey = state.createVaultKey;
          clearSensitiveFlowState();
          await callbacks?.onUnlocked?.({ vaultKey });
        },
      }),
    );
  }

  function renderRestoreWizard(card) {
    const errorSlot = buildErrorSlot();

    if (state.restoreStep === 1) {
      const fileInput = el("input", {
        id: "restore-file-input",
        type: "file",
        accept: ".json,.vault.json,application/json",
        class: "sr-only",
      });
      const fileNameSpan = el("span", {
        class: "file-picker-name",
        text: state.restoreFileName || t("restore.filePlaceholder"),
      });
      const chooseBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary btn-sm",
          onClick: () => fileInput.click(),
        },
        createIcon("upload", "icon-sm"),
        el("span", { text: t("restore.fileLabel") }),
      );

      fileInput.addEventListener("change", async () => {
        const file = fileInput.files?.[0];
        if (!file) return;
        try {
          const rawText = await file.text();
          const parsed = JSON.parse(rawText);
          state.restoreBackup = validateBackupJson(parsed);
          state.restoreFileName = file.name;
          fileNameSpan.textContent = file.name;
          showSlotError(errorSlot, "");
        } catch {
          state.restoreBackup = null;
          state.restoreFileName = "";
          fileNameSpan.textContent = t("restore.filePlaceholder");
          showSlotError(errorSlot, t("restore.invalidFile"));
        }
      });

      const keySwitch = el("div", { class: "segmented" });
      const btnPass = el("button", {
        type: "button",
        class: `segmented-btn${state.restoreKeyType === "passphrase" ? " active" : ""}`,
        text: t("restore.keyType.passphrase"),
        onClick: () => {
          state.restoreKeyType = "passphrase";
          rerender();
        },
      });
      const btnRec = el("button", {
        type: "button",
        class: `segmented-btn${state.restoreKeyType === "recovery" ? " active" : ""}`,
        text: t("restore.keyType.recovery"),
        onClick: () => {
          state.restoreKeyType = "recovery";
          rerender();
        },
      });
      keySwitch.appendChild(btnPass);
      keySwitch.appendChild(btnRec);

      const passField = buildPassphraseField({
        id: "restore-passphrase",
        label: t("restore.passphraseLabel"),
        placeholder: t("login.passphrasePlaceholder"),
        autocomplete: "current-password",
        value: state.restorePassphrase,
        onInput: (e) => {
          state.restorePassphrase = e.target.value;
        },
      });

      const recInput = el("input", {
        id: "restore-recovery-key",
        class: "input input-mono",
        type: "text",
        autocomplete: "off",
        placeholder: t("recover.recoveryKeyPlaceholder"),
        value: state.restoreRecoveryKey,
        onInput: (e) => {
          state.restoreRecoveryKey = e.target.value;
        },
      });
      const recField = el(
        "div",
        { class: "field" },
        el("label", {
          class: "field-label",
          for: "restore-recovery-key",
          text: t("restore.recoveryKeyLabel"),
        }),
        recInput,
      );

      const submitBtn = el(
        "button",
        { type: "submit", class: "btn btn-primary btn-block" },
        el("span", { text: t("restore.verifyBackup") }),
      );

      const form = el(
        "form",
        { class: "auth-form" },
        el(
          "div",
          { class: "auth-header" },
          el("h2", { class: "auth-title", text: t("restore.title") }),
          el("p", { class: "auth-subtitle", text: t("restore.description") }),
        ),
        el(
          "div",
          { class: "field" },
          el("span", { class: "field-label", text: t("restore.fileLabel") }),
          el("div", { class: "file-picker" }, fileNameSpan, chooseBtn, fileInput),
        ),
        keySwitch,
        state.restoreKeyType === "passphrase" ? passField.field : recField,
        errorSlot,
        submitBtn,
      );

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (state.busy) return;
        if (!state.restoreBackup) {
          showSlotError(errorSlot, t("restore.invalidFile"));
          return;
        }

        showSlotError(errorSlot, "");
        state.busy = true;
        submitBtn.disabled = true;
        submitBtn.textContent = t("common.loading");

        try {
          const backup = state.restoreBackup;
          let vaultKey = null;

          if (state.restoreKeyType === "passphrase") {
            const pass = passField.input.value;
            if (!pass) {
              showSlotError(errorSlot, t("error.validation"));
              return;
            }
            const { kek } = await derivePassphraseKeys(pass, backup.kdfParams);
            try {
              vaultKey = await unwrapVaultKey(backup.wrappedVaultKeyPassphrase, kek);
            } catch {
              showSlotError(errorSlot, t("error.wrongPassphrase"));
              return;
            }
            try {
              await verifyBackupItems(vaultKey, backup.items);
            } catch {
              showSlotError(errorSlot, t("error.decryptFailed"));
              return;
            }

            const newKdf = {
              algorithm: KDF_ALGORITHM,
              iterations: KDF_ITERATIONS,
              salt: generateSalt(),
            };
            const { authKey, kek: newKek } = await derivePassphraseKeys(pass, newKdf);
            const wrappedPass = await wrapVaultKey(vaultKey, newKek);

            const newRecoveryKey = generateRecoveryKey();
            const { recoveryAuthKey, recoveryKek } = await deriveRecoveryKeys(newRecoveryKey);
            const wrappedRec = await wrapVaultKey(vaultKey, recoveryKek);

            state.restoreVaultKey = vaultKey;
            state.restoreKdfParams = newKdf;
            state.restoreAuthKey = authKey;
            state.restoreWrappedPass = wrappedPass;
            state.restoreNewRecoveryKey = newRecoveryKey;
            state.restoreRecoverySaved = false;
            state.restoreRecoveryAuthKey = recoveryAuthKey;
            state.restoreWrappedRec = wrappedRec;
          } else {
            if (!backup.wrappedVaultKeyRecovery) {
              showSlotError(errorSlot, t("error.invalidRecoveryKey"));
              return;
            }
            let recKeys;
            try {
              recKeys = await deriveRecoveryKeys(recInput.value);
            } catch {
              showSlotError(errorSlot, t("error.invalidRecoveryKey"));
              return;
            }
            try {
              vaultKey = await unwrapVaultKey(backup.wrappedVaultKeyRecovery, recKeys.recoveryKek);
            } catch {
              showSlotError(errorSlot, t("error.invalidRecoveryKey"));
              return;
            }
            try {
              await verifyBackupItems(vaultKey, backup.items);
            } catch {
              showSlotError(errorSlot, t("error.decryptFailed"));
              return;
            }

            state.restoreVaultKey = vaultKey;
            state.restoreRecoveryAuthKey = recKeys.recoveryAuthKey;
            state.restoreWrappedRec = backup.wrappedVaultKeyRecovery;
            state.restoreNewPassphrase = "";
            state.restoreNewConfirm = "";
          }

          state.restoreSetupPreview = await apiSetupTotpPreview();
          state.restorePassphrase = "";
          state.restoreRecoveryKey = "";
          state.restoreStep = 2;
          rerender();
        } catch (err) {
          showSlotError(errorSlot, formatApiError(err, "error.decryptFailed"));
        } finally {
          state.busy = false;
          submitBtn.disabled = false;
          submitBtn.textContent = t("restore.verifyBackup");
        }
      });

      card.appendChild(form);
      return;
    }

    if (state.restoreStep === 2) {
      const backup = state.restoreBackup;
      const preview = state.restoreSetupPreview || {};
      const { qrWrap, secretRow } = buildQrAndSecretSection({
        qrSvgDataUri: preview.qrSvgDataUri,
        secret: preview.secret,
        onRefreshQr: async () => {
          if (state.busy) return;
          state.busy = true;
          try {
            state.restoreSetupPreview = await apiSetupTotpPreview();
            rerender();
          } catch (err) {
            showSlotError(errorSlot, formatApiError(err));
          } finally {
            state.busy = false;
          }
        },
        onToast: callbacks?.onToast,
      });

      const codeInput = el("input", {
        id: "restore-totp-code",
        class: "input input-totp",
        type: "text",
        inputmode: "numeric",
        autocomplete: "one-time-code",
        maxlength: "8",
        placeholder: t("setup.totp.codePlaceholder"),
      });

      const formChildren = [
        buildAlert(
          "success",
          t("restore.verifiedSummary", { count: backup.items.length }),
          "check",
        ),
      ];

      let newPassField = null;
      let newConfirmField = null;

      if (state.restoreKeyType === "passphrase") {
        const copyRecBtn = el(
          "button",
          { type: "button", class: "btn btn-secondary btn-sm" },
          createIcon("copy", "icon-sm"),
          el("span", { text: t("setup.recovery.copy") }),
        );
        copyRecBtn.addEventListener("click", () =>
          safeCopyText(
            state.restoreNewRecoveryKey,
            copyRecBtn,
            t("setup.recovery.copy"),
            callbacks?.onToast,
          ),
        );

        const kitText = [
          `${t("app.title")} — ${t("setup.recovery.title")}`,
          "=========================================",
          `Recovery Key: ${state.restoreNewRecoveryKey}`,
          `Created: ${new Date().toISOString()}`,
          "",
        ].join("\n");

        const dlRecBtn = el(
          "button",
          {
            type: "button",
            class: "btn btn-secondary btn-sm",
            onClick: () => downloadTextFile(t("setup.recovery.kitFilename"), kitText),
          },
          createIcon("download", "icon-sm"),
          el("span", { text: t("setup.recovery.downloadKit") }),
        );

        const recCheckbox = el("input", {
          type: "checkbox",
          checked: state.restoreRecoverySaved,
          onChange: (e) => {
            state.restoreRecoverySaved = Boolean(e.target.checked);
          },
        });

        formChildren.push(
          el("h3", { class: "settings-section-title", text: t("setup.recovery.title") }),
          el("div", { class: "recovery-key-box", text: state.restoreNewRecoveryKey }),
          el("div", { class: "action-row" }, copyRecBtn, dlRecBtn),
          el(
            "label",
            { class: "checkbox-row" },
            recCheckbox,
            el("span", { text: t("setup.recovery.confirmSaved") }),
          ),
        );
      } else {
        const { meter, update: updateStrength } = buildStrengthMeter(state.restoreNewPassphrase);
        newPassField = buildPassphraseField({
          id: "restore-new-pass",
          label: t("recover.newPassphraseLabel"),
          placeholder: t("setup.passphrase.placeholder"),
          autocomplete: "new-password",
          value: state.restoreNewPassphrase,
          onInput: (e) => {
            state.restoreNewPassphrase = e.target.value;
            updateStrength(state.restoreNewPassphrase);
          },
        });
        newConfirmField = buildPassphraseField({
          id: "restore-new-confirm",
          label: t("recover.confirmPassphraseLabel"),
          placeholder: t("setup.passphrase.confirmPlaceholder"),
          autocomplete: "new-password",
          value: state.restoreNewConfirm,
          onInput: (e) => {
            state.restoreNewConfirm = e.target.value;
          },
        });
        formChildren.push(newPassField.field, meter, newConfirmField.field);
      }

      const backBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary",
          onClick: () => {
            state.restoreStep = 1;
            rerender();
          },
        },
        el("span", { text: t("common.back") }),
      );
      const submitBtn = el(
        "button",
        { type: "submit", class: "btn btn-primary" },
        el("span", { text: t("restore.finish") }),
      );

      formChildren.push(
        el("h3", { class: "settings-section-title", text: t("restore.totpStepTitle") }),
        qrWrap,
        secretRow,
        el(
          "div",
          { class: "field" },
          el("label", { class: "field-label", for: "restore-totp-code", text: t("setup.totp.codeLabel") }),
          codeInput,
        ),
        errorSlot,
        el("div", { class: "action-row" }, backBtn, submitBtn),
      );

      const form = el("form", { class: "auth-form" }, ...formChildren);
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (state.busy) return;
        const totpCode = codeInput.value.replace(/\s+/g, "");
        if (!/^\d{6}$/.test(totpCode)) {
          showSlotError(errorSlot, t("error.validation"));
          return;
        }
        if (state.restoreKeyType === "passphrase" && !state.restoreRecoverySaved) {
          showSlotError(errorSlot, t("setup.recovery.confirmSaved"));
          return;
        }

        let newPass = "";
        if (state.restoreKeyType === "recovery") {
          newPass = newPassField.input.value;
          const confirmPass = newConfirmField.input.value;
          if (newPass.length < 12) {
            showSlotError(errorSlot, t("setup.passphrase.minLength"));
            return;
          }
          if (newPass !== confirmPass) {
            showSlotError(errorSlot, t("setup.passphrase.mismatch"));
            return;
          }
        }

        showSlotError(errorSlot, "");
        state.busy = true;
        submitBtn.disabled = true;
        submitBtn.textContent = t("common.loading");

        try {
          let kdfParams = state.restoreKdfParams;
          let authKey = state.restoreAuthKey;
          let wrappedVaultKeyPassphrase = state.restoreWrappedPass;

          if (state.restoreKeyType === "recovery") {
            kdfParams = {
              algorithm: KDF_ALGORITHM,
              iterations: KDF_ITERATIONS,
              salt: generateSalt(),
            };
            const derived = await derivePassphraseKeys(newPass, kdfParams);
            authKey = derived.authKey;
            wrappedVaultKeyPassphrase = await wrapVaultKey(state.restoreVaultKey, derived.kek);
          }

          const res = await apiSetupRestore({
            kdfParams,
            authKey,
            recoveryAuthKey: state.restoreRecoveryAuthKey,
            wrappedVaultKeyPassphrase,
            wrappedVaultKeyRecovery: state.restoreWrappedRec,
            setupToken: preview.setupToken,
            totpCode,
            items: backup.items,
          });
          newPass = "";
          state.restoreBackupCodes = Array.isArray(res.backupCodes) ? res.backupCodes : [];
          state.restoreNewRecoveryKey = "";
          state.restoreNewPassphrase = "";
          state.restoreNewConfirm = "";
          state.restoreStep = 3;
          rerender();
        } catch (err) {
          showSlotError(errorSlot, formatApiError(err));
          submitBtn.disabled = false;
          submitBtn.textContent = t("restore.finish");
        } finally {
          state.busy = false;
        }
      });

      card.appendChild(form);
      codeInput.focus();
      return;
    }

    // Step 3 of Restore: Backup Codes
    card.appendChild(
      buildBackupCodesSection({
        codes: state.restoreBackupCodes,
        title: t("setup.backupCodes.title"),
        description: t("setup.backupCodes.description"),
        onToast: callbacks?.onToast,
        onContinue: async () => {
          const vaultKey = state.restoreVaultKey;
          clearSensitiveFlowState();
          await callbacks?.onUnlocked?.({ vaultKey });
        },
      }),
    );
  }

  function renderSetupCard() {
    const card = el("div", { class: "auth-card auth-card-wide" });
    card.appendChild(
      el(
        "div",
        { class: "auth-header" },
        el("h1", { class: "auth-title", text: t("setup.title") }),
        el("p", { class: "auth-subtitle", text: t("setup.subtitle") }),
      ),
    );

    const tabs = el(
      "div",
      { class: "auth-tabs", role: "tablist" },
      el("button", {
        type: "button",
        role: "tab",
        class: `auth-tab${state.setupTab === "create" ? " active" : ""}`,
        "aria-selected": state.setupTab === "create" ? "true" : "false",
        text: t("setup.tab.create"),
        onClick: () => {
          state.setupTab = "create";
          rerender();
        },
      }),
      el("button", {
        type: "button",
        role: "tab",
        class: `auth-tab${state.setupTab === "restore" ? " active" : ""}`,
        "aria-selected": state.setupTab === "restore" ? "true" : "false",
        text: t("setup.tab.restore"),
        onClick: () => {
          state.setupTab = "restore";
          rerender();
        },
      }),
    );
    card.appendChild(tabs);

    if (state.setupTab === "create") {
      renderCreateVaultWizard(card);
    } else {
      renderRestoreWizard(card);
    }
    return card;
  }

  function renderLoginCard() {
    const card = el("div", { class: "auth-card" });
    card.appendChild(
      el(
        "div",
        { class: "auth-header" },
        el("h1", { class: "auth-title", text: t("login.title") }),
        el("p", { class: "auth-subtitle", text: t("login.subtitle") }),
      ),
    );

    const passField = buildPassphraseField({
      id: "login-passphrase",
      label: t("login.passphraseLabel"),
      placeholder: t("login.passphrasePlaceholder"),
      autocomplete: "current-password",
      value: state.loginPassphrase,
      onInput: (e) => {
        state.loginPassphrase = e.target.value;
      },
    });

    const codeInput = el("input", {
      id: "login-2fa-code",
      class: state.loginUseBackup ? "input input-mono" : "input input-totp",
      type: "text",
      inputmode: state.loginUseBackup ? "text" : "numeric",
      autocomplete: state.loginUseBackup ? "off" : "one-time-code",
      placeholder: state.loginUseBackup
        ? t("login.backupCodePlaceholder")
        : t("login.totpPlaceholder"),
    });

    const toggleFactorBtn = el("button", {
      type: "button",
      class: "btn-link",
      text: state.loginUseBackup ? t("login.useTotp") : t("login.useBackupCode"),
      onClick: () => {
        state.loginUseBackup = !state.loginUseBackup;
        rerender();
      },
    });

    const errorSlot = buildErrorSlot();
    const submitBtn = el(
      "button",
      { type: "submit", class: "btn btn-primary btn-block" },
      createIcon("unlock", "icon-sm"),
      el("span", { text: t("login.submit") }),
    );

    const form = el(
      "form",
      { class: "auth-form" },
      passField.field,
      el(
        "div",
        { class: "field" },
        el("label", {
          class: "field-label",
          for: "login-2fa-code",
          text: state.loginUseBackup ? t("login.backupCodeLabel") : t("login.totpLabel"),
        }),
        codeInput,
        el("div", { class: "action-row" }, toggleFactorBtn),
      ),
      errorSlot,
      submitBtn,
    );

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (state.busy) return;
      const passphrase = passField.input.value;
      const rawCode = codeInput.value.trim();
      if (!passphrase) {
        showSlotError(errorSlot, t("error.validation"));
        return;
      }

      showSlotError(errorSlot, "");
      state.busy = true;
      submitBtn.disabled = true;
      submitBtn.replaceChildren(el("span", { text: t("common.loading") }));

      try {
        const { kdfParams } = await apiAuthParams();
        const { authKey, kek } = await derivePassphraseKeys(passphrase, kdfParams);
        const body = { authKey };
        if (rawCode) {
          if (state.loginUseBackup) {
            body.backupCode = rawCode;
          } else {
            body.totpCode = rawCode.replace(/\s+/g, "");
          }
        }

        const res = await apiLogin(body);
        const vaultKey = await unwrapVaultKey(res.wrappedVaultKeyPassphrase, kek);
        state.loginPassphrase = "";
        passField.input.value = "";

        if (res.totpResetRequired === true) {
          switchMode("force-2fa", {
            vaultKey,
            kdfParams: res.kdfParams,
            wrappedVaultKeyPassphrase: res.wrappedVaultKeyPassphrase,
          });
          return;
        }

        await callbacks?.onUnlocked?.({
          vaultKey,
          kdfParams: res.kdfParams,
          wrappedVaultKeyPassphrase: res.wrappedVaultKeyPassphrase,
        });
      } catch (err) {
        showSlotError(errorSlot, formatApiError(err, "error.decryptFailed", "error.unauthorized"));
      } finally {
        state.busy = false;
        submitBtn.disabled = false;
        submitBtn.replaceChildren(
          createIcon("unlock", "icon-sm"),
          el("span", { text: t("login.submit") }),
        );
      }
    });

    const footer = el(
      "div",
      { class: "auth-footer-links" },
      el("button", {
        type: "button",
        class: "btn-link",
        text: t("login.forgotPassphrase"),
        onClick: () => {
          switchMode("recover");
          if (globalThis.location && globalThis.location.hash !== "#recover") {
            globalThis.location.hash = "#recover";
          }
        },
      }),
    );

    card.appendChild(form);
    card.appendChild(footer);
    passField.input.focus();
    return card;
  }

  function renderUnlockCard() {
    const card = el("div", { class: "auth-card" });
    card.appendChild(
      el(
        "div",
        { class: "auth-header" },
        el("h1", { class: "auth-title", text: t("unlock.title") }),
        el("p", { class: "auth-subtitle", text: t("unlock.subtitle") }),
      ),
    );

    const passField = buildPassphraseField({
      id: "unlock-passphrase",
      label: t("unlock.passphraseLabel"),
      placeholder: t("unlock.passphrasePlaceholder"),
      autocomplete: "current-password",
    });

    const errorSlot = buildErrorSlot();
    const submitBtn = el(
      "button",
      { type: "submit", class: "btn btn-primary btn-block" },
      createIcon("unlock", "icon-sm"),
      el("span", { text: t("unlock.submit") }),
    );

    const form = el("form", { class: "auth-form" }, passField.field, errorSlot, submitBtn);

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (state.busy) return;
      const passphrase = passField.input.value;
      if (!passphrase) {
        showSlotError(errorSlot, t("error.validation"));
        return;
      }

      showSlotError(errorSlot, "");
      state.busy = true;
      submitBtn.disabled = true;
      submitBtn.replaceChildren(el("span", { text: t("common.loading") }));

      try {
        const bundle = await apiVaultBundle();
        const { kek } = await derivePassphraseKeys(passphrase, bundle.kdfParams);
        let vaultKey;
        try {
          vaultKey = await unwrapVaultKey(bundle.wrappedVaultKeyPassphrase, kek);
        } catch {
          showSlotError(errorSlot, t("error.wrongPassphrase"));
          return;
        }
        passField.input.value = "";
        await callbacks?.onUnlocked?.({ vaultKey, bundle });
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          switchMode("login");
          return;
        }
        if (err instanceof ApiError && err.status === 403) {
          switchMode("force-2fa");
          return;
        }
        showSlotError(errorSlot, formatApiError(err));
      } finally {
        state.busy = false;
        submitBtn.disabled = false;
        submitBtn.replaceChildren(
          createIcon("unlock", "icon-sm"),
          el("span", { text: t("unlock.submit") }),
        );
      }
    });

    const footer = el(
      "div",
      { class: "auth-footer-links" },
      el("button", {
        type: "button",
        class: "btn-link",
        text: t("unlock.forgotPassphrase"),
        onClick: () => {
          switchMode("recover");
          if (globalThis.location && globalThis.location.hash !== "#recover") {
            globalThis.location.hash = "#recover";
          }
        },
      }),
      el(
        "button",
        {
          type: "button",
          class: "btn btn-ghost btn-sm",
          onClick: async () => {
            if (typeof callbacks?.onLogout === "function") {
              await callbacks.onLogout();
            } else {
              try {
                await apiLogout();
              } catch {
                // Ignore logout errors and drop back to login.
              }
              switchMode("login");
            }
          },
        },
        createIcon("logout", "icon-xs"),
        el("span", { text: t("unlock.logout") }),
      ),
    );

    card.appendChild(form);
    card.appendChild(footer);
    passField.input.focus();
    return card;
  }

  function renderRecoverCard() {
    const card = el("div", { class: "auth-card" });
    card.appendChild(
      el(
        "div",
        { class: "auth-header" },
        el("h1", { class: "auth-title", text: t("recover.title") }),
        el("p", { class: "auth-subtitle", text: t("recover.subtitle") }),
      ),
    );

    const errorSlot = buildErrorSlot();

    const backToLoginLink = el("button", {
      type: "button",
      class: "btn-link",
      text: t("recover.backToLogin"),
      onClick: () => {
        if (globalThis.history?.replaceState && globalThis.location?.hash === "#recover") {
          globalThis.history.replaceState(
            null,
            "",
            `${globalThis.location.pathname}${globalThis.location.search}`,
          );
        }
        switchMode("login");
      },
    });

    if (state.recoverStep === 1) {
      const recInput = el("input", {
        id: "recover-key-input",
        class: "input input-mono",
        type: "text",
        autocomplete: "off",
        placeholder: t("recover.recoveryKeyPlaceholder"),
        value: state.recoverKeyInput,
        onInput: (e) => {
          state.recoverKeyInput = e.target.value;
        },
      });

      const codeInput = el("input", {
        id: "recover-2fa-code",
        class: state.recoverUseBackup ? "input input-mono" : "input input-totp",
        type: "text",
        inputmode: state.recoverUseBackup ? "text" : "numeric",
        autocomplete: state.recoverUseBackup ? "off" : "one-time-code",
        placeholder: state.recoverUseBackup
          ? t("login.backupCodePlaceholder")
          : t("login.totpPlaceholder"),
      });

      const toggleFactorBtn = el("button", {
        type: "button",
        class: "btn-link",
        text: state.recoverUseBackup ? t("login.useTotp") : t("login.useBackupCode"),
        onClick: () => {
          state.recoverUseBackup = !state.recoverUseBackup;
          rerender();
        },
      });

      const submitBtn = el(
        "button",
        { type: "submit", class: "btn btn-primary btn-block" },
        createIcon("key", "icon-sm"),
        el("span", { text: t("recover.verify") }),
      );

      const form = el(
        "form",
        { class: "auth-form" },
        el(
          "div",
          { class: "field" },
          el("label", {
            class: "field-label",
            for: "recover-key-input",
            text: t("recover.recoveryKeyLabel"),
          }),
          recInput,
        ),
        el(
          "div",
          { class: "field" },
          el("label", {
            class: "field-label",
            for: "recover-2fa-code",
            text: state.recoverUseBackup ? t("login.backupCodeLabel") : t("recover.totpOrBackup"),
          }),
          codeInput,
          el("div", { class: "action-row" }, toggleFactorBtn),
        ),
        errorSlot,
        submitBtn,
      );

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (state.busy) return;
        const rawCode = codeInput.value.trim();
        if (!recInput.value.trim() || !rawCode) {
          showSlotError(errorSlot, t("error.validation"));
          return;
        }

        let recoveryKeys;
        try {
          recoveryKeys = await deriveRecoveryKeys(recInput.value);
        } catch {
          showSlotError(errorSlot, t("error.invalidRecoveryKey"));
          return;
        }

        showSlotError(errorSlot, "");
        state.busy = true;
        submitBtn.disabled = true;
        submitBtn.replaceChildren(el("span", { text: t("common.loading") }));

        try {
          const body = { recoveryAuthKey: recoveryKeys.recoveryAuthKey };
          if (state.recoverUseBackup) {
            body.backupCode = rawCode;
          } else {
            body.totpCode = rawCode.replace(/\s+/g, "");
          }
          const res = await apiRecoverVerify(body);
          const vaultKey = await unwrapVaultKey(
            res.wrappedVaultKeyRecovery,
            recoveryKeys.recoveryKek,
          );
          state.recoverToken = res.recoveryToken;
          state.recoverVaultKey = vaultKey;
          state.recoverKeyInput = "";
          recInput.value = "";
          state.recoverStep = 2;
          rerender();
        } catch (err) {
          showSlotError(
            errorSlot,
            formatApiError(err, "error.decryptFailed", "error.invalidRecoveryKey"),
          );
        } finally {
          state.busy = false;
          submitBtn.disabled = false;
          submitBtn.replaceChildren(
            createIcon("key", "icon-sm"),
            el("span", { text: t("recover.verify") }),
          );
        }
      });

      card.appendChild(form);
      card.appendChild(el("div", { class: "auth-footer-links" }, backToLoginLink));
      recInput.focus();
      return card;
    }

    // Recovery Step 2: Set new Master Passphrase
    const { meter, update: updateStrength } = buildStrengthMeter("");
    const newPassField = buildPassphraseField({
      id: "recover-new-passphrase",
      label: t("recover.newPassphraseLabel"),
      placeholder: t("setup.passphrase.placeholder"),
      autocomplete: "new-password",
      onInput: (e) => updateStrength(e.target.value),
    });
    const confirmPassField = buildPassphraseField({
      id: "recover-confirm-passphrase",
      label: t("recover.confirmPassphraseLabel"),
      placeholder: t("setup.passphrase.confirmPlaceholder"),
      autocomplete: "new-password",
    });

    const backBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-secondary",
        onClick: () => {
          state.recoverStep = 1;
          state.recoverToken = "";
          state.recoverVaultKey = null;
          rerender();
        },
      },
      el("span", { text: t("common.back") }),
    );
    const submitBtn = el(
      "button",
      { type: "submit", class: "btn btn-primary" },
      el("span", { text: t("recover.complete") }),
    );

    const form = el(
      "form",
      { class: "auth-form" },
      newPassField.field,
      meter,
      confirmPassField.field,
      errorSlot,
      el("div", { class: "action-row" }, backBtn, submitBtn),
    );

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (state.busy) return;
      const newPass = newPassField.input.value;
      const confirmPass = confirmPassField.input.value;
      if (newPass.length < 12) {
        showSlotError(errorSlot, t("setup.passphrase.minLength"));
        return;
      }
      if (newPass !== confirmPass) {
        showSlotError(errorSlot, t("setup.passphrase.mismatch"));
        return;
      }

      showSlotError(errorSlot, "");
      state.busy = true;
      submitBtn.disabled = true;
      submitBtn.textContent = t("common.loading");

      try {
        const kdfParams = {
          algorithm: KDF_ALGORITHM,
          iterations: KDF_ITERATIONS,
          salt: generateSalt(),
        };
        const { authKey: newAuthKey, kek: newKek } = await derivePassphraseKeys(newPass, kdfParams);
        const newWrappedVaultKeyPassphrase = await wrapVaultKey(state.recoverVaultKey, newKek);

        const res = await apiRecoverComplete({
          recoveryToken: state.recoverToken,
          kdfParams,
          newAuthKey,
          newWrappedVaultKeyPassphrase,
        });

        const vaultKey = state.recoverVaultKey;
        newPassField.input.value = "";
        confirmPassField.input.value = "";
        callbacks?.onToast?.(t("recover.success"), "success");

        if (globalThis.history?.replaceState && globalThis.location?.hash === "#recover") {
          globalThis.history.replaceState(
            null,
            "",
            `${globalThis.location.pathname}${globalThis.location.search}`,
          );
        }

        if (res.totpResetRequired === true) {
          switchMode("force-2fa", {
            vaultKey,
            kdfParams,
            wrappedVaultKeyPassphrase: newWrappedVaultKeyPassphrase,
          });
          return;
        }

        clearSensitiveFlowState();
        await callbacks?.onUnlocked?.({
          vaultKey,
          kdfParams,
          wrappedVaultKeyPassphrase: newWrappedVaultKeyPassphrase,
        });
      } catch (err) {
        showSlotError(errorSlot, formatApiError(err));
        submitBtn.disabled = false;
        submitBtn.textContent = t("recover.complete");
      } finally {
        state.busy = false;
      }
    });

    card.appendChild(form);
    card.appendChild(el("div", { class: "auth-footer-links" }, backToLoginLink));
    newPassField.input.focus();
    return card;
  }

  function renderForce2faCard() {
    const card = el("div", { class: "auth-card" });
    card.appendChild(
      el(
        "div",
        { class: "auth-header" },
        el("h1", { class: "auth-title", text: t("force2fa.title") }),
        el("p", { class: "auth-subtitle", text: t("force2fa.subtitle") }),
      ),
    );

    const errorSlot = buildErrorSlot();

    const logoutFooter = el(
      "div",
      { class: "auth-footer-links" },
      el(
        "button",
        {
          type: "button",
          class: "btn btn-ghost btn-sm",
          onClick: async () => {
            clearSensitiveFlowState();
            if (typeof callbacks?.onLogout === "function") {
              await callbacks.onLogout();
            } else {
              try {
                await apiLogout();
              } catch {
                // Ignore logout errors.
              }
              switchMode("login");
            }
          },
        },
        createIcon("logout", "icon-xs"),
        el("span", { text: t("unlock.logout") }),
      ),
    );

    if (state.force2faStep === 1) {
      const passField = buildPassphraseField({
        id: "force2fa-passphrase",
        label: t("force2fa.passphraseLabel"),
        placeholder: t("login.passphrasePlaceholder"),
        autocomplete: "current-password",
      });
      const submitBtn = el(
        "button",
        { type: "submit", class: "btn btn-primary btn-block" },
        createIcon("shield", "icon-sm"),
        el("span", { text: t("force2fa.start") }),
      );

      const form = el(
        "form",
        { class: "auth-form" },
        buildAlert("warning", t("force2fa.subtitle"), "alert"),
        passField.field,
        errorSlot,
        submitBtn,
      );

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (state.busy) return;
        const passphrase = passField.input.value;
        if (!passphrase) {
          showSlotError(errorSlot, t("error.validation"));
          return;
        }

        showSlotError(errorSlot, "");
        state.busy = true;
        submitBtn.disabled = true;
        submitBtn.replaceChildren(el("span", { text: t("common.loading") }));

        try {
          const { kdfParams } = await apiAuthParams();
          const { authKey, kek } = await derivePassphraseKeys(passphrase, kdfParams);
          const rotateStart = await apiRotate2faStart({ authKey });
          state.force2faKek = kek;
          state.force2faRotate = rotateStart;
          passField.input.value = "";
          state.force2faStep = 2;
          rerender();
        } catch (err) {
          if (err instanceof ApiError && err.status === 401) {
            if (err.detail === "Authentication required") {
              callbacks?.onToast?.(t("error.unauthorized"), "error");
              switchMode("login");
              return;
            }
            showSlotError(errorSlot, t("error.wrongPassphrase"));
          } else {
            showSlotError(errorSlot, formatApiError(err));
          }
          submitBtn.disabled = false;
          submitBtn.replaceChildren(
            createIcon("shield", "icon-sm"),
            el("span", { text: t("force2fa.start") }),
          );
        } finally {
          state.busy = false;
        }
      });

      card.appendChild(form);
      card.appendChild(logoutFooter);
      passField.input.focus();
      return card;
    }

    if (state.force2faStep === 2) {
      const rotate = state.force2faRotate || {};
      const { qrWrap, secretRow } = buildQrAndSecretSection({
        qrSvgDataUri: rotate.qrSvgDataUri,
        secret: rotate.secret,
        onToast: callbacks?.onToast,
      });

      const codeInput = el("input", {
        id: "force2fa-totp-code",
        class: "input input-totp",
        type: "text",
        inputmode: "numeric",
        autocomplete: "one-time-code",
        maxlength: "8",
        placeholder: t("setup.totp.codePlaceholder"),
      });

      const backBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary",
          onClick: () => {
            state.force2faStep = 1;
            rerender();
          },
        },
        el("span", { text: t("common.back") }),
      );
      const submitBtn = el(
        "button",
        { type: "submit", class: "btn btn-primary" },
        el("span", { text: t("force2fa.confirm") }),
      );

      const form = el(
        "form",
        { class: "auth-form" },
        el("h2", { class: "settings-section-title", text: t("force2fa.scanTitle") }),
        qrWrap,
        secretRow,
        el(
          "div",
          { class: "field" },
          el("label", {
            class: "field-label",
            for: "force2fa-totp-code",
            text: t("force2fa.codeLabel"),
          }),
          codeInput,
        ),
        errorSlot,
        el("div", { class: "action-row" }, backBtn, submitBtn),
      );

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (state.busy) return;
        const totpCode = codeInput.value.replace(/\s+/g, "");
        if (!/^\d{6}$/.test(totpCode)) {
          showSlotError(errorSlot, t("error.validation"));
          return;
        }

        showSlotError(errorSlot, "");
        state.busy = true;
        submitBtn.disabled = true;
        submitBtn.textContent = t("common.loading");

        try {
          const confirmRes = await apiRotate2faConfirm({
            rotateToken: rotate.rotateToken,
            totpCode,
          });
          state.force2faBackupCodes = Array.isArray(confirmRes.backupCodes)
            ? confirmRes.backupCodes
            : [];
          state.force2faStep = 3;
          rerender();
        } catch (err) {
          showSlotError(errorSlot, formatApiError(err));
          submitBtn.disabled = false;
          submitBtn.textContent = t("force2fa.confirm");
        } finally {
          state.busy = false;
        }
      });

      card.appendChild(form);
      card.appendChild(logoutFooter);
      codeInput.focus();
      return card;
    }

    // Step 3: Fresh backup codes -> enter vault
    card.appendChild(
      buildBackupCodesSection({
        codes: state.force2faBackupCodes,
        title: t("force2fa.backupCodesTitle"),
        description: t("setup.backupCodes.description"),
        onToast: callbacks?.onToast,
        onContinue: async () => {
          try {
            let bundle = null;
            let vaultKey = state.force2faVaultKey;
            if (!vaultKey) {
              bundle = await apiVaultBundle();
              vaultKey = await unwrapVaultKey(bundle.wrappedVaultKeyPassphrase, state.force2faKek);
            }
            clearSensitiveFlowState();
            await callbacks?.onUnlocked?.({ vaultKey, bundle });
          } catch (err) {
            callbacks?.onToast?.(formatApiError(err, "error.decryptFailed"), "error");
            switchMode("unlock");
          }
        },
      }),
    );
    return card;
  }

  function rerender() {
    let card;
    if (state.mode === "setup") {
      card = renderSetupCard();
    } else if (state.mode === "unlock") {
      card = renderUnlockCard();
    } else if (state.mode === "recover") {
      card = renderRecoverCard();
    } else if (state.mode === "force-2fa") {
      card = renderForce2faCard();
    } else {
      card = renderLoginCard();
    }

    container.replaceChildren(
      buildTopbar(),
      el("div", { class: "auth-center" }, card),
    );
  }

  rerender();
}
