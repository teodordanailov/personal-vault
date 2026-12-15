/**
 * Application bootstrap, theme & localization persistence, inactivity auto-lock,
 * global keyboard shortcuts, toast notifications, and RAM-only vault lifecycle.
 *
 * Security invariants:
 * - Zero raw HTML parsing, inline styles, or external URLs.
 * - localStorage holds ONLY non-sensitive UI preferences (vault_theme, vault_lang, vault_autolock_min).
 * - VaultKey and decrypted records live strictly in RAM (store.js) and are wiped on lock/logout.
 */

import {
  ApiError,
  apiLogout,
  apiStatus,
  apiVaultBundle,
} from "./api.js";
import { decryptItem } from "./crypto.js";
import { getLang, initI18n, setLang, subscribeI18n, t } from "./i18n/index.js";
import { clearPendingClipboardTimer } from "./markdown.js";
import { store } from "./store.js";
import { renderAuthScreen } from "./ui/auth.js";
import { createIcon } from "./ui/icons.js";

const THEME_STORAGE_KEY = "vault_theme";
const AUTOLOCK_STORAGE_KEY = "vault_autolock_min";
const VALID_THEMES = new Set(["system", "dark", "light"]);
const THEME_CYCLE = ["system", "dark", "light"];
const VALID_AUTOLOCK_MINUTES = new Set([5, 15, 30, 0]);
const DEFAULT_AUTOLOCK_MINUTES = 15;
const TOAST_DURATION_MS = 4200;
const MAX_TOASTS = 4;
const ACTIVITY_THROTTLE_MS = 1000;

let currentView = "boot"; // "boot" | "auth" | "workspace"
let currentAuthMode = null;
let setupCompletedFlag = false;
let autoLockTimerId = null;
let lastActivityAt = Date.now();
let lastTimerScheduleAt = 0;
let workspaceI18nUnsub = null;
let initialized = false;
let lockInFlight = false;

function el(tag, attrs = null, ...children) {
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
      } else if (key === "disabled") {
        node.disabled = Boolean(value);
      } else if (key === "onClick" && typeof value === "function") {
        node.addEventListener("click", value);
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

function getEl(id) {
  return globalThis.document?.getElementById?.(id) || null;
}

function resolveSystemTheme() {
  try {
    if (globalThis.matchMedia?.("(prefers-color-scheme: dark)")?.matches) {
      return "dark";
    }
    if (globalThis.matchMedia?.("(prefers-color-scheme: light)")?.matches) {
      return "light";
    }
  } catch {
    // Ignore matchMedia errors in non-browser contexts.
  }
  return "dark";
}

function applyThemeToDocument(theme) {
  const resolved = theme === "system" ? resolveSystemTheme() : theme;
  if (globalThis.document?.documentElement) {
    globalThis.document.documentElement.setAttribute("data-theme", resolved);
  }
}

/**
 * Return the persisted UI theme preference ("system" | "dark" | "light").
 */
export function getTheme() {
  try {
    const stored = globalThis.localStorage?.getItem?.(THEME_STORAGE_KEY);
    return VALID_THEMES.has(stored) ? stored : "system";
  } catch {
    return "system";
  }
}

/**
 * Persist and apply the active UI theme ("system" | "dark" | "light").
 */
export function setTheme(theme) {
  const normalized = VALID_THEMES.has(theme) ? theme : "system";
  try {
    globalThis.localStorage?.setItem?.(THEME_STORAGE_KEY, normalized);
  } catch {
    // Ignore storage errors in restricted environments.
  }
  applyThemeToDocument(normalized);
  return normalized;
}

function cycleTheme() {
  const current = getTheme();
  const idx = THEME_CYCLE.indexOf(current);
  const next = THEME_CYCLE[(idx + 1) % THEME_CYCLE.length];
  return setTheme(next);
}

function toggleLang() {
  const next = getLang() === "bg" ? "en" : "bg";
  return setLang(next);
}

/**
 * Return the persisted inactivity auto-lock duration in minutes (5 | 15 | 30 | 0).
 */
export function getAutoLockMinutes() {
  try {
    const raw = globalThis.localStorage?.getItem?.(AUTOLOCK_STORAGE_KEY);
    if (raw !== null && raw !== undefined && raw !== "") {
      const parsed = Number.parseInt(raw, 10);
      if (VALID_AUTOLOCK_MINUTES.has(parsed)) {
        return parsed;
      }
    }
  } catch {
    // Ignore storage errors.
  }
  return DEFAULT_AUTOLOCK_MINUTES;
}

/**
 * Persist the inactivity auto-lock duration (5 | 15 | 30 | 0 minutes) and reschedule timer.
 */
export function setAutoLockMinutes(minutes) {
  const parsed = Number.parseInt(String(minutes), 10);
  const normalized = VALID_AUTOLOCK_MINUTES.has(parsed) ? parsed : DEFAULT_AUTOLOCK_MINUTES;
  try {
    globalThis.localStorage?.setItem?.(AUTOLOCK_STORAGE_KEY, String(normalized));
  } catch {
    // Ignore storage errors.
  }
  if (store.vaultKey) {
    resetAutoLockTimer(true);
  } else {
    stopAutoLockTimer();
  }
  return normalized;
}

/**
 * Display a transient toast notification in #toast-root.
 *
 * @param {string} message
 * @param {"info" | "success" | "warning" | "error"} [variant]
 */
export function showToast(message, variant = "info") {
  const root = getEl("toast-root");
  if (!root || !globalThis.document) {
    return null;
  }

  const safeVariant =
    variant === "success" || variant === "warning" || variant === "error"
      ? variant
      : "info";
  const iconName =
    safeVariant === "success"
      ? "check"
      : safeVariant === "warning" || safeVariant === "error"
        ? "alert"
        : "shield";

  while (root.children.length >= MAX_TOASTS) {
    root.firstElementChild?.remove?.();
  }

  const toast = el(
    "div",
    {
      class: `toast toast-${safeVariant}`,
      role: safeVariant === "error" ? "alert" : "status",
    },
    el("span", { class: "toast-icon" }, createIcon(iconName, "icon-sm")),
    el("span", { text: String(message ?? "") }),
  );

  let dismissed = false;
  const dismiss = () => {
    if (dismissed) return;
    dismissed = true;
    toast.remove();
  };

  toast.addEventListener("click", dismiss);
  root.appendChild(toast);
  globalThis.setTimeout(dismiss, TOAST_DURATION_MS);
  return toast;
}

function stopAutoLockTimer() {
  if (autoLockTimerId !== null) {
    globalThis.clearTimeout(autoLockTimerId);
    autoLockTimerId = null;
  }
}

function scheduleAutoLockCheck(delayMs) {
  stopAutoLockTimer();
  const minutes = getAutoLockMinutes();
  if (!store.vaultKey || minutes <= 0) {
    return;
  }
  const waitMs = Math.max(250, delayMs ?? minutes * 60_000);
  autoLockTimerId = globalThis.setTimeout(() => {
    autoLockTimerId = null;
    const activeMinutes = getAutoLockMinutes();
    if (!store.vaultKey || activeMinutes <= 0) {
      return;
    }
    const elapsed = Date.now() - lastActivityAt;
    const threshold = activeMinutes * 60_000;
    if (elapsed >= threshold) {
      lockVault("auto");
    } else {
      scheduleAutoLockCheck(threshold - elapsed);
    }
  }, waitMs);
}

function resetAutoLockTimer(force = false) {
  const now = Date.now();
  lastActivityAt = now;
  if (!store.vaultKey) {
    stopAutoLockTimer();
    return;
  }
  const minutes = getAutoLockMinutes();
  if (minutes <= 0) {
    stopAutoLockTimer();
    return;
  }
  if (!force && now - lastTimerScheduleAt < ACTIVITY_THROTTLE_MS && autoLockTimerId !== null) {
    return;
  }
  lastTimerScheduleAt = now;
  scheduleAutoLockCheck(minutes * 60_000);
}

function clearWorkspaceDom() {
  workspaceI18nUnsub?.();
  workspaceI18nUnsub = null;

  for (const id of ["sidebar-pane", "notelist-pane", "editor-pane", "modal-root"]) {
    const node = getEl(id);
    if (node) {
      node.replaceChildren();
    }
  }
  const modalRoot = getEl("modal-root");
  if (modalRoot) {
    modalRoot.classList.add("hidden");
    modalRoot.setAttribute("aria-hidden", "true");
  }
  const backdrop = getEl("sidebar-backdrop");
  if (backdrop) {
    backdrop.classList.add("hidden");
    backdrop.classList.remove("open");
  }
}

function clearRecoverHash() {
  try {
    if (globalThis.location?.hash === "#recover" && globalThis.history?.replaceState) {
      globalThis.history.replaceState(
        null,
        "",
        `${globalThis.location.pathname}${globalThis.location.search}`,
      );
    }
  } catch {
    // Ignore history errors.
  }
}

function hideBootScreen() {
  const boot = getEl("boot-screen");
  if (boot) {
    boot.classList.add("hidden");
  }
}

function showAuth(mode, initialState = null) {
  const authView = getEl("auth-view");
  const workspaceView = getEl("workspace-view");
  hideBootScreen();
  clearWorkspaceDom();

  if (workspaceView) {
    workspaceView.classList.add("hidden");
  }
  if (authView) {
    authView.classList.remove("hidden");
  }

  currentView = "auth";
  currentAuthMode = mode;
  stopAutoLockTimer();

  if (authView) {
    renderAuthScreen(authView, mode, {
      initialState,
      getTheme,
      onThemeToggle: () => cycleTheme(),
      onLangToggle: () => toggleLang(),
      onToast: (msg, variant) => showToast(msg, variant),
      onLogout: () => logoutVault(),
      onModeChange: (nextMode, nextState) => showAuth(nextMode, nextState || null),
      onUnlocked: async (ctx) => {
        await handleUnlocked(ctx);
      },
    });
  }
}

/**
 * Fetch (if needed) and decrypt all vault notes and folders into the RAM-only store.
 *
 * @param {CryptoKey} vaultKey
 * @param {object|null} [preloadedBundle]
 */
export async function loadAndDecryptVault(vaultKey, preloadedBundle = null) {
  if (!vaultKey) {
    throw new Error("VaultKey is required");
  }

  const bundle = preloadedBundle ?? (await apiVaultBundle());
  const items = Array.isArray(bundle?.items) ? bundle.items : [];

  const nextNotes = new Map();
  const nextFolders = new Map();

  const decrypted = await Promise.all(
    items.map(async (item) => ({
      item,
      data: await decryptItem(vaultKey, item.kind, item.id, item.payload),
    })),
  );

  for (const { item, data } of decrypted) {
    if (item.kind === "folder") {
      nextFolders.set(item.id, {
        id: item.id,
        revision: item.revision,
        createdAt: item.createdAt,
        updatedAt: item.updatedAt,
        schemaVersion: data.schemaVersion || 1,
        name: typeof data.name === "string" ? data.name : "",
        sortOrder: Number.isFinite(data.sortOrder) ? data.sortOrder : 0,
      });
    } else if (item.kind === "note") {
      nextNotes.set(item.id, {
        id: item.id,
        revision: item.revision,
        createdAt: item.createdAt,
        updatedAt: item.updatedAt,
        schemaVersion: data.schemaVersion || 1,
        title: typeof data.title === "string" ? data.title : "",
        folderId: data.folderId ?? null,
        tags: Array.isArray(data.tags) ? data.tags : [],
        pinned: Boolean(data.pinned),
        trashed: Boolean(data.trashed),
        trashedAt: data.trashedAt ?? null,
        markdown: typeof data.markdown === "string" ? data.markdown : "",
      });
    }
  }

  store.notes.clear();
  for (const [id, note] of nextNotes) {
    store.notes.set(id, note);
  }
  store.folders.clear();
  for (const [id, folder] of nextFolders) {
    store.folders.set(id, folder);
  }

  store.vaultKey = vaultKey;
  store.kdfParams = bundle?.kdfParams || null;
  store.wrappedVaultKeyPassphrase = bundle?.wrappedVaultKeyPassphrase || null;
  store.activeView = "all";
  store.activeFolderId = null;
  store.activeTag = null;
  const filtered = store.getFilteredNotes();
  store.activeNoteId = filtered.length > 0 ? filtered[0].id : null;
  store.notify();

  return bundle;
}

async function handleUnlocked(ctx = {}) {
  const { vaultKey, bundle = null, kdfParams = null, wrappedVaultKeyPassphrase = null } = ctx;
  try {
    await loadAndDecryptVault(vaultKey, bundle);
  } catch (err) {
    if (err instanceof ApiError && err.status === 403) {
      showAuth("force-2fa", { vaultKey, kdfParams, wrappedVaultKeyPassphrase });
      return;
    }
    if (err instanceof ApiError && err.status === 401) {
      store.wipeSecrets();
      showToast(t("error.unauthorized"), "error");
      showAuth("login");
      return;
    }
    store.wipeSecrets();
    showToast(t("error.decryptFailed"), "error");
    showAuth("unlock");
    return;
  }

  setupCompletedFlag = true;
  clearRecoverHash();
  hideBootScreen();

  const authView = getEl("auth-view");
  const workspaceView = getEl("workspace-view");
  if (authView) {
    authView.replaceChildren();
    authView.classList.add("hidden");
  }
  if (workspaceView) {
    workspaceView.classList.remove("hidden");
  }

  currentView = "workspace";
  currentAuthMode = null;
  resetAutoLockTimer(true);
  mountWorkspace();
}

/**
 * Mount the unlocked vault workspace (placeholder shell wired in Task 8; full 3-pane workspace in Task 9).
 */
export function mountWorkspace() {
  const sidebarPane = getEl("sidebar-pane");
  const notelistPane = getEl("notelist-pane");
  const editorPane = getEl("editor-pane");
  if (!sidebarPane || !notelistPane || !editorPane) {
    return;
  }

  const renderPlaceholder = () => {
    const noteCount = store.notes.size;
    const folderCount = store.folders.size;
    const theme = getTheme();
    const lang = getLang();

    const sidebarHeader = el(
      "div",
      { class: "sidebar-header" },
      el(
        "div",
        { class: "brand-row" },
        el("span", { class: "brand-mark" }, createIcon("lock", "icon-sm")),
        el("span", { class: "brand-name", text: t("app.title") }),
      ),
      el("span", { class: "badge badge-aes", text: t("app.badge.aes") }),
    );

    const sidebarBody = el(
      "div",
      { class: "sidebar-scroll" },
      el(
        "div",
        { class: "sidebar-section" },
        el("div", { class: "sidebar-section-header" }, el("span", { class: "sidebar-section-title", text: t("sidebar.views") })),
        el(
          "div",
          { class: "nav-item active" },
          el("span", { class: "nav-item-main" }, createIcon("file-text", "icon-sm"), el("span", { class: "nav-item-label", text: t("sidebar.allNotes") })),
          el("span", { class: "nav-item-count", text: String(noteCount) }),
        ),
        el(
          "div",
          { class: "nav-item" },
          el("span", { class: "nav-item-main" }, createIcon("folder", "icon-sm"), el("span", { class: "nav-item-label", text: t("sidebar.folders") })),
          el("span", { class: "nav-item-count", text: String(folderCount) }),
        ),
      ),
    );

    const langBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-secondary btn-sm",
        onClick: () => toggleLang(),
      },
      createIcon("globe", "icon-xs"),
      el("span", { text: lang === "bg" ? t("lang.shortBg") : t("lang.shortEn") }),
    );
    const themeBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-secondary btn-sm",
        onClick: () => {
          cycleTheme();
          renderPlaceholder();
        },
      },
      createIcon(theme === "light" ? "sun" : theme === "dark" ? "moon" : "monitor", "icon-xs"),
      el("span", { text: t(`theme.${theme}`) }),
    );
    const lockBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-primary btn-sm",
        onClick: () => lockVault("manual"),
      },
      createIcon("lock", "icon-xs"),
      el("span", { text: t("sidebar.lock") }),
    );
    const logoutBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-ghost btn-sm",
        onClick: () => logoutVault(),
      },
      createIcon("logout", "icon-xs"),
      el("span", { text: t("sidebar.logout") }),
    );

    const sidebarFooter = el(
      "div",
      { class: "sidebar-footer" },
      el("div", { class: "sidebar-footer-actions" }, langBtn, themeBtn),
      el("div", { class: "sidebar-footer-actions" }, lockBtn, logoutBtn),
    );

    sidebarPane.replaceChildren(sidebarHeader, sidebarBody, sidebarFooter);

    const mobileLockBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-secondary btn-sm",
        onClick: () => lockVault("manual"),
      },
      createIcon("lock", "icon-xs"),
      el("span", { text: t("sidebar.lock") }),
    );
    notelistPane.replaceChildren(
      el(
        "div",
        { class: "notelist-header" },
        el(
          "div",
          { class: "notelist-title-row" },
          el("h2", { class: "notelist-view-title", text: t("sidebar.allNotes") }),
          mobileLockBtn,
        ),
      ),
      el(
        "div",
        { class: "notelist-empty" },
        createIcon("shield", "icon-lg"),
        el("span", { text: t("app.subtitle") }),
      ),
    );

    const editorLockBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-secondary",
        onClick: () => lockVault("manual"),
      },
      createIcon("lock", "icon-sm"),
      el("span", { text: t("sidebar.lock") }),
      el("span", { class: "kbd", text: "⌘⇧L" }),
    );
    editorPane.replaceChildren(
      el(
        "div",
        { class: "editor-empty" },
        el("span", { class: "brand-mark brand-mark-lg" }, createIcon("unlock", "icon-md")),
        el("h2", { class: "editor-empty-title", text: t("app.title") }),
        el("p", { class: "editor-empty-subtitle", text: t("editor.emptySubtitle") }),
        el("span", { class: "badge badge-aes", text: t("app.badge.zk") }),
        editorLockBtn,
      ),
    );
  };

  workspaceI18nUnsub?.();
  workspaceI18nUnsub = subscribeI18n(() => {
    if (currentView === "workspace") {
      renderPlaceholder();
    }
  });
  renderPlaceholder();
}

/**
 * Immediately wipe VaultKey and decrypted records from RAM and return to Quick Unlock / Login.
 *
 * @param {"manual" | "auto"} [reason]
 */
export async function lockVault(reason = "manual") {
  if (lockInFlight) {
    return;
  }
  lockInFlight = true;
  try {
    clearPendingClipboardTimer();
    store.wipeSecrets();
    clearWorkspaceDom();
    stopAutoLockTimer();

    let nextMode = "unlock";
    try {
      const status = await apiStatus();
      setupCompletedFlag = Boolean(status.setupCompleted);
      if (!status.setupCompleted) {
        nextMode = "setup";
      } else if (!status.authenticated) {
        nextMode = "login";
      } else if (status.totpResetRequired) {
        nextMode = "force-2fa";
      } else {
        nextMode = "unlock";
      }
    } catch {
      nextMode = "unlock";
    }

    showAuth(nextMode);
    if (reason === "auto") {
      showToast(t("toast.autoLocked"), "warning");
    } else if (reason === "manual") {
      showToast(t("toast.locked"), "info");
    }
  } finally {
    lockInFlight = false;
  }
}

/**
 * Clear RAM secrets, destroy the server session cookie, and navigate to Login.
 */
export async function logoutVault() {
  clearPendingClipboardTimer();
  store.wipeSecrets();
  clearWorkspaceDom();
  stopAutoLockTimer();

  try {
    await apiLogout();
  } catch {
    // Local wipe already completed even if network request fails.
  }

  showAuth(setupCompletedFlag ? "login" : "setup");
  showToast(t("toast.loggedOut"), "info");
}

function renderFatalBootCard(message, retryFn = null) {
  const authView = getEl("auth-view");
  const workspaceView = getEl("workspace-view");
  hideBootScreen();
  workspaceView?.classList.add("hidden");
  if (!authView) {
    return;
  }
  authView.classList.remove("hidden");

  const card = el(
    "div",
    { class: "auth-card" },
    el(
      "div",
      { class: "auth-header" },
      el("h1", { class: "auth-title", text: t("app.title") }),
    ),
    el("div", { class: "alert alert-danger", role: "alert" }, createIcon("alert", "icon-sm"), el("span", { text: message })),
  );

  if (typeof retryFn === "function") {
    card.appendChild(
      el(
        "button",
        {
          type: "button",
          class: "btn btn-primary btn-block",
          onClick: retryFn,
        },
        createIcon("refresh", "icon-sm"),
        el("span", { text: t("common.continue") }),
      ),
    );
  }

  authView.replaceChildren(el("div", { class: "auth-center" }, card));
}

function bindGlobalListeners() {
  const doc = globalThis.document;
  const win = globalThis.window || globalThis;
  if (!doc || !win) {
    return;
  }

  try {
    const media = win.matchMedia?.("(prefers-color-scheme: dark)");
    media?.addEventListener?.("change", () => {
      if (getTheme() === "system") {
        applyThemeToDocument("system");
      }
    });
  } catch {
    // Ignore unsupported matchMedia listeners.
  }

  const onActivity = () => {
    if (store.vaultKey) {
      resetAutoLockTimer(false);
    }
  };
  for (const eventName of ["pointerdown", "keydown", "mousemove", "touchstart"]) {
    doc.addEventListener(eventName, onActivity, { passive: true });
  }

  doc.addEventListener("visibilitychange", () => {
    if (doc.visibilityState !== "visible" || !store.vaultKey) {
      return;
    }
    const minutes = getAutoLockMinutes();
    if (minutes > 0 && Date.now() - lastActivityAt >= minutes * 60_000) {
      lockVault("auto");
    }
  });

  doc.addEventListener("keydown", (e) => {
    if (
      (e.metaKey || e.ctrlKey) &&
      e.shiftKey &&
      !e.altKey &&
      (e.key === "l" || e.key === "L")
    ) {
      if (store.vaultKey) {
        e.preventDefault();
        lockVault("manual");
      }
    }
  });

  win.addEventListener?.("hashchange", () => {
    if (!setupCompletedFlag || store.vaultKey) {
      return;
    }
    if (win.location?.hash === "#recover" && currentAuthMode !== "recover") {
      showAuth("recover");
    } else if (win.location?.hash !== "#recover" && currentAuthMode === "recover") {
      showAuth("login");
    }
  });
}

async function bootstrap() {
  if (initialized) {
    return;
  }
  initialized = true;

  initI18n();
  setTheme(getTheme());
  bindGlobalListeners();

  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    renderFatalBootCard(t("error.webCryptoUnavailable"));
    return;
  }

  const runBootStatus = async () => {
    try {
      const status = await apiStatus();
      setupCompletedFlag = Boolean(status.setupCompleted);
      if (!status.setupCompleted) {
        showAuth("setup");
      } else if (globalThis.location?.hash === "#recover") {
        showAuth("recover");
      } else if (!status.authenticated) {
        showAuth("login");
      } else if (status.totpResetRequired) {
        showAuth("force-2fa");
      } else {
        showAuth("unlock");
      }
    } catch {
      renderFatalBootCard(t("error.network"), runBootStatus);
    }
  };

  await runBootStatus();
}

if (typeof globalThis.document !== "undefined" && globalThis.document.getElementById("app")) {
  if (globalThis.document.readyState === "loading") {
    globalThis.document.addEventListener("DOMContentLoaded", () => {
      bootstrap();
    });
  } else {
    bootstrap();
  }
}
