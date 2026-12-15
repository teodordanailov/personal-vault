/**
 * Shared pure-DOM construction, modal orchestration, clipboard safety,
 * error formatting, and reusable credential helpers for the workspace UI.
 *
 * Security invariants:
 * - Zero raw HTML parsing or unsafe DOM injection.
 * - Zero inline styles or external URLs.
 * - Zero persistent browser storage access.
 */

import { ApiError } from "../api.js";
import { getLang, t } from "../i18n/index.js";
import { createIcon } from "./icons.js";

let activeModalCleanup = null;

/**
 * Create a DOM element cleanly using pure DOM node construction.
 */
export function el(tag, attrs = null, ...children) {
  const doc = globalThis.document;
  const node = doc.createElement(tag);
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
      } else if (key === "selected") {
        node.selected = Boolean(value);
      } else if (key === "readOnly") {
        node.readOnly = Boolean(value);
      } else if (key === "value") {
        node.value = String(value);
      } else if (key === "onClick" && typeof value === "function") {
        node.addEventListener("click", value);
      } else if (key === "onInput" && typeof value === "function") {
        node.addEventListener("input", value);
      } else if (key === "onChange" && typeof value === "function") {
        node.addEventListener("change", value);
      } else if (key === "onKeyDown" && typeof value === "function") {
        node.addEventListener("keydown", value);
      } else if (key === "onSubmit" && typeof value === "function") {
        node.addEventListener("submit", value);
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
      node.appendChild(doc.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

/**
 * Format an ApiError or runtime error into a localized user-facing message.
 */
export function formatApiError(
  err,
  fallbackKey = "error.generic",
  authFailKey = "error.unauthorized",
) {
  if (err instanceof ApiError || typeof err?.status === "number") {
    if (err.status === 429) {
      return t("error.rateLimited", { seconds: err.retryAfter || 60 });
    }
    if (err.status === 409) {
      return t("error.conflict");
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

export function buildAlert(variant, message, iconName = "alert") {
  return el(
    "div",
    {
      class: `alert alert-${variant}`,
      role: variant === "danger" ? "alert" : "status",
    },
    createIcon(iconName, "icon-sm"),
    el("span", { text: message }),
  );
}

export function buildErrorSlot() {
  return el("div", {
    class: "alert alert-danger hidden",
    role: "alert",
    "aria-live": "polite",
  });
}

export function showSlotError(slot, message) {
  if (!slot) return;
  slot.replaceChildren();
  if (!message) {
    slot.classList.add("hidden");
    return;
  }
  slot.appendChild(createIcon("alert", "icon-sm"));
  slot.appendChild(el("span", { text: message }));
  slot.classList.remove("hidden");
}

export function scorePassphrase(passphrase) {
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

export function buildStrengthMeter(initialValue = "") {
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

export function buildPassphraseField({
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
  const toggleBtn = el(
    "button",
    {
      type: "button",
      class: "input-action-btn",
      "aria-label": t("secret.reveal"),
      title: t("secret.reveal"),
    },
    createIcon("eye", "icon-sm"),
  );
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

/**
 * Safely copy text to clipboard when Clipboard API is available.
 * Never claims copy success if navigator.clipboard.writeText is absent or rejects.
 */
export function safeWriteClipboard(text) {
  if (typeof globalThis.navigator?.clipboard?.writeText !== "function") {
    return Promise.resolve(false);
  }
  return Promise.resolve(globalThis.navigator.clipboard.writeText(String(text ?? "")))
    .then(() => true)
    .catch(() => false);
}

export function safeCopyWithFeedback(text, buttonEl, idleLabel, onToast) {
  if (typeof globalThis.navigator?.clipboard?.writeText !== "function") {
    onToast?.(t("error.generic"), "error");
    return false;
  }
  Promise.resolve(globalThis.navigator.clipboard.writeText(String(text ?? "")))
    .then(() => {
      if (buttonEl) {
        buttonEl.classList.add("is-copied");
        const copiedNodes = [createIcon("check", "icon-sm")];
        if (idleLabel) {
          copiedNodes.push(el("span", { text: t("common.copied") }));
        }
        buttonEl.replaceChildren(...copiedNodes);
        globalThis.setTimeout(() => {
          if (!buttonEl.isConnected) return;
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

/**
 * Trigger a client-side file download from an in-memory Blob or data URI.
 */
export function downloadFile(filename, content, mimeType = "text/plain;charset=utf-8") {
  const doc = globalThis.document;
  if (!doc) {
    return;
  }
  const link = doc.createElement("a");
  link.setAttribute("download", filename);

  let objectUrl = null;
  if (typeof Blob === "function" && typeof URL?.createObjectURL === "function") {
    const blob = new Blob([content], { type: mimeType });
    objectUrl = URL.createObjectURL(blob);
    link.setAttribute("href", objectUrl);
  } else {
    link.setAttribute("href", `data:${mimeType},${encodeURIComponent(content)}`);
  }

  doc.body?.appendChild(link);
  link.click();
  link.remove();
  if (objectUrl && typeof URL?.revokeObjectURL === "function") {
    globalThis.setTimeout(() => URL.revokeObjectURL(objectUrl), 1500);
  }
}

export function getThemeIconName(theme) {
  if (theme === "light") return "sun";
  if (theme === "dark") return "moon";
  return "monitor";
}

export function formatShortTimestamp(isoString) {
  if (!isoString) {
    return "";
  }
  const ms = Date.parse(isoString);
  if (!Number.isFinite(ms)) {
    return "";
  }
  const diffMs = Date.now() - ms;
  if (diffMs >= 0 && diffMs < 60_000) {
    return t("notelist.updatedJustNow");
  }
  const locale = getLang() === "bg" ? "bg-BG" : "en-US";
  try {
    const date = new Date(ms);
    const now = new Date();
    const sameYear = date.getFullYear() === now.getFullYear();
    const sameDay =
      sameYear && date.getMonth() === now.getMonth() && date.getDate() === now.getDate();
    if (sameDay) {
      return new Intl.DateTimeFormat(locale, {
        hour: "2-digit",
        minute: "2-digit",
      }).format(date);
    }
    return new Intl.DateTimeFormat(locale, {
      month: "short",
      day: "numeric",
      ...(sameYear ? {} : { year: "numeric" }),
    }).format(date);
  } catch {
    return isoString.slice(0, 10);
  }
}

function getModalRoot(rootOverride = null) {
  return rootOverride || globalThis.document?.getElementById?.("modal-root") || null;
}

/**
 * Close any currently open modal and clean up listeners and DOM nodes.
 */
export function closeActiveModal(rootOverride = null) {
  const cleanup = activeModalCleanup;
  activeModalCleanup = null;
  if (typeof cleanup === "function") {
    cleanup();
  }
  const modalRoot = getModalRoot(rootOverride);
  if (modalRoot) {
    modalRoot.replaceChildren();
    modalRoot.classList.add("hidden");
    modalRoot.classList.remove("is-palette");
    modalRoot.setAttribute("aria-hidden", "true");
  }
}

/**
 * Open a modal inside #modal-root with backdrop click & Escape handling.
 */
export function openModal({
  modalRoot: rootOverride = null,
  dialogClass = "",
  isPalette = false,
  ariaLabel = "",
  buildContent,
  onClose = null,
}) {
  const modalRoot = getModalRoot(rootOverride);
  const doc = globalThis.document;
  if (!modalRoot || !doc) {
    return () => {};
  }

  closeActiveModal(modalRoot);

  const prevFocus = doc.activeElement;
  let closed = false;

  const dialog = el("div", {
    class: dialogClass ? `modal-dialog ${dialogClass}` : "modal-dialog",
    role: "dialog",
    "aria-modal": "true",
    "aria-label": ariaLabel || undefined,
    tabindex: "-1",
  });

  const backdrop = el("div", { class: "modal-backdrop" });

  const onKeyDown = (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      close();
    }
  };

  const cleanup = () => {
    if (closed) return;
    closed = true;
    doc.removeEventListener("keydown", onKeyDown, true);
    onClose?.();
    if (prevFocus && typeof prevFocus.focus === "function" && prevFocus.isConnected) {
      prevFocus.focus();
    }
  };

  const close = () => {
    if (closed) return;
    if (activeModalCleanup === cleanup) {
      closeActiveModal(modalRoot);
    } else {
      cleanup();
    }
  };

  activeModalCleanup = cleanup;
  backdrop.addEventListener("click", close);
  doc.addEventListener("keydown", onKeyDown, true);

  modalRoot.classList.toggle("is-palette", Boolean(isPalette));
  modalRoot.classList.remove("hidden");
  modalRoot.setAttribute("aria-hidden", "false");
  modalRoot.replaceChildren(backdrop, dialog);

  const focusTarget = buildContent?.(dialog, close);
  if (focusTarget && typeof focusTarget.focus === "function") {
    focusTarget.focus();
  } else {
    dialog.focus();
  }

  return close;
}

/**
 * Open a standardized confirmation modal with Cancel & Confirm actions.
 */
export function openConfirmModal({
  title,
  message,
  confirmLabel = t("common.confirm"),
  cancelLabel = t("common.cancel"),
  danger = false,
  onConfirm,
  modalRoot = null,
}) {
  return openModal({
    modalRoot,
    ariaLabel: title,
    buildContent(dialog, close) {
      const errorSlot = buildErrorSlot();
      let busy = false;

      const cancelBtn = el("button", {
        type: "button",
        class: "btn btn-secondary",
        text: cancelLabel,
        onClick: () => {
          if (!busy) close();
        },
      });

      const confirmBtn = el("button", {
        type: "button",
        class: danger ? "btn btn-danger-solid" : "btn btn-primary",
        text: confirmLabel,
      });

      confirmBtn.addEventListener("click", async () => {
        if (busy) return;
        busy = true;
        cancelBtn.disabled = true;
        confirmBtn.disabled = true;
        showSlotError(errorSlot, "");
        try {
          await onConfirm?.();
          close();
        } catch (err) {
          showSlotError(errorSlot, formatApiError(err));
          busy = false;
          cancelBtn.disabled = false;
          confirmBtn.disabled = false;
        }
      });

      const closeIconBtn = el(
        "button",
        {
          type: "button",
          class: "icon-btn",
          "aria-label": t("common.close"),
          onClick: () => {
            if (!busy) close();
          },
        },
        createIcon("x", "icon-sm"),
      );

      dialog.appendChild(
        el(
          "div",
          { class: "modal-header" },
          el("h2", { class: "modal-title", text: title }),
          closeIconBtn,
        ),
      );
      dialog.appendChild(
        el(
          "div",
          { class: "modal-body" },
          el("p", { class: "auth-subtitle", text: message }),
          errorSlot,
        ),
      );
      dialog.appendChild(el("div", { class: "modal-footer" }, cancelBtn, confirmBtn));
      return confirmBtn;
    },
  });
}

export function buildQrAndSecretSection({ qrSvgDataUri, secret, onToast = null }) {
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

  const copyBtn = el(
    "button",
    {
      type: "button",
      class: "btn-icon",
      "aria-label": t("common.copy"),
      title: t("common.copy"),
    },
    createIcon("copy", "icon-sm"),
  );
  copyBtn.addEventListener("click", () => safeCopyWithFeedback(secret || "", copyBtn, "", onToast));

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

export function buildBackupCodesDisplay({ codes, title, description, onToast }) {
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
    safeCopyWithFeedback(codes.join("\n"), copyBtn, t("common.copy"), onToast),
  );

  const downloadBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-secondary btn-sm",
      onClick: () => downloadFile(t("setup.backupCodes.filename"), codesText),
    },
    createIcon("download", "icon-sm"),
    el("span", { text: t("setup.backupCodes.download") }),
  );

  return el(
    "div",
    { class: "auth-form" },
    buildAlert("success", description, "check"),
    grid,
    el("div", { class: "action-row" }, copyBtn, downloadBtn),
  );
}
