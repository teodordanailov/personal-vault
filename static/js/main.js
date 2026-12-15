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
  apiPutItem,
  apiStatus,
  apiVaultBundle,
} from "./api.js";
import { decryptItem, encryptItem, generateUuid } from "./crypto.js";
import { getLang, initI18n, setLang, subscribeI18n, t } from "./i18n/index.js";
import { clearPendingClipboardTimer } from "./markdown.js";
import { store } from "./store.js";
import { renderAuthScreen } from "./ui/auth.js";
import {
  cleanupEditor,
  flushPendingEditorSave,
  focusEditorTitle,
  renderEditor,
} from "./ui/editor.js";
import { createIcon } from "./ui/icons.js";
import { renderNoteList } from "./ui/notelist.js";
import { openCommandPalette } from "./ui/palette.js";
import { openSettingsModal } from "./ui/settings.js";
import { closeActiveModal, el, formatApiError } from "./ui/shared.js";
import { renderSidebar, resetSidebarState } from "./ui/sidebar.js";

const THEME_STORAGE_KEY = "vault_theme";
const AUTOLOCK_STORAGE_KEY = "vault_autolock_min";
const VALID_THEMES = new Set(["system", "dark", "light"]);
const THEME_CYCLE = ["system", "dark", "light"];
const EDITOR_MODES = ["edit", "split", "preview"];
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
let workspaceStoreUnsub = null;
let initialized = false;
let lockInFlight = false;
let sidebarCollapsed = false;
let mobileDrawerOpen = false;
let mobileEditorOpen = false;
let editorMode = "split";
let creatingNote = false;
let activeWorkspaceActions = null;
let appVersion = "";

export function getAppVersion() {
  return appVersion;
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

function syncWorkspaceShellClasses() {
  const workspaceView = getEl("workspace-view");
  const sidebarPane = getEl("sidebar-pane");
  const backdrop = getEl("sidebar-backdrop");
  if (workspaceView) {
    workspaceView.classList.toggle("sidebar-collapsed", Boolean(sidebarCollapsed));
    workspaceView.classList.toggle("mobile-editor-open", Boolean(mobileEditorOpen));
  }
  if (sidebarPane) {
    sidebarPane.classList.toggle("open", Boolean(mobileDrawerOpen));
  }
  if (backdrop) {
    backdrop.classList.toggle("hidden", !mobileDrawerOpen);
    backdrop.classList.toggle("open", Boolean(mobileDrawerOpen));
    backdrop.setAttribute("aria-hidden", mobileDrawerOpen ? "false" : "true");
  }
}

function clearWorkspaceDom({ clearClipboard = false } = {}) {
  workspaceI18nUnsub?.();
  workspaceI18nUnsub = null;
  workspaceStoreUnsub?.();
  workspaceStoreUnsub = null;
  activeWorkspaceActions = null;

  closeActiveModal();
  cleanupEditor({ clearClipboard });
  resetSidebarState();

  sidebarCollapsed = false;
  mobileDrawerOpen = false;
  mobileEditorOpen = false;
  syncWorkspaceShellClasses();

  for (const id of ["sidebar-pane", "notelist-pane", "editor-pane", "modal-root"]) {
    const node = getEl(id);
    if (node) {
      node.replaceChildren();
    }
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
      getAppVersion,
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
 * Mount the full 3-pane Obsidian Minimal vault workspace.
 */
export function mountWorkspace() {
  const sidebarPane = getEl("sidebar-pane");
  const notelistPane = getEl("notelist-pane");
  const editorPane = getEl("editor-pane");
  if (!sidebarPane || !notelistPane || !editorPane) {
    return;
  }

  currentView = "workspace";
  currentAuthMode = null;

  const ensureValidActiveNote = () => {
    const filtered = store.getFilteredNotes();
    if (!filtered.some((note) => note.id === store.activeNoteId)) {
      store.activeNoteId = filtered.length > 0 ? filtered[0].id : null;
    }
  };

  const renderNavigationPanes = () => {
    if (currentView !== "workspace" || !store.vaultKey) {
      return;
    }
    renderSidebar(sidebarPane, actions);
    renderNoteList(notelistPane, actions);
  };

  const renderAllPanes = () => {
    if (currentView !== "workspace" || !store.vaultKey) {
      return;
    }
    syncWorkspaceShellClasses();
    renderSidebar(sidebarPane, actions);
    renderNoteList(notelistPane, actions);
    renderEditor(editorPane, actions);
  };

  const actions = {
    getTheme,
    getAppVersion,
    setTheme: (nextTheme) => {
      const resolved = setTheme(nextTheme);
      renderNavigationPanes();
      return resolved;
    },
    onThemeToggle: () => {
      const next = cycleTheme();
      renderNavigationPanes();
      return next;
    },
    getLang,
    setLang: (nextLang) => setLang(nextLang),
    onLangToggle: () => toggleLang(),
    getAutoLockMinutes,
    setAutoLockMinutes,
    onToast: (msg, variant) => showToast(msg, variant),
    onLock: () => lockVault("manual"),
    onLogout: () => logoutVault(),
    onReloadVault: async () => {
      if (!store.vaultKey) return;
      cleanupEditor({ clearClipboard: false });
      await loadAndDecryptVault(store.vaultKey);
    },
    onFlushPendingSave: () => flushPendingEditorSave(),
    isSidebarCollapsed: () => sidebarCollapsed,
    onToggleSidebarCollapse: () => {
      sidebarCollapsed = !sidebarCollapsed;
      syncWorkspaceShellClasses();
      renderNavigationPanes();
    },
    onToggleMobileMenu: () => {
      mobileDrawerOpen = !mobileDrawerOpen;
      syncWorkspaceShellClasses();
    },
    onCloseMobileDrawer: () => {
      mobileDrawerOpen = false;
      syncWorkspaceShellClasses();
    },
    onMobileBack: () => {
      mobileEditorOpen = false;
      syncWorkspaceShellClasses();
    },
    getEditorMode: () => editorMode,
    onSetEditorMode: (nextMode) => {
      if (!EDITOR_MODES.includes(nextMode)) return;
      editorMode = nextMode;
      renderEditor(editorPane, actions);
    },
    onCycleEditorMode: () => {
      const idx = EDITOR_MODES.indexOf(editorMode);
      editorMode = EDITOR_MODES[(idx + 1) % EDITOR_MODES.length];
      renderEditor(editorPane, actions);
    },
    onSelectView: async (view) => {
      await flushPendingEditorSave();
      store.activeView = view;
      store.activeFolderId = null;
      store.activeTag = null;
      ensureValidActiveNote();
      mobileDrawerOpen = false;
      mobileEditorOpen = false;
      syncWorkspaceShellClasses();
      store.notify();
    },
    onSelectFolder: async (folderId) => {
      await flushPendingEditorSave();
      store.activeView = "all";
      store.activeFolderId = folderId;
      store.activeTag = null;
      ensureValidActiveNote();
      mobileDrawerOpen = false;
      mobileEditorOpen = false;
      syncWorkspaceShellClasses();
      store.notify();
    },
    onSelectTag: async (tag) => {
      await flushPendingEditorSave();
      store.activeView = "all";
      store.activeFolderId = null;
      store.activeTag = tag;
      ensureValidActiveNote();
      mobileDrawerOpen = false;
      mobileEditorOpen = false;
      syncWorkspaceShellClasses();
      store.notify();
    },
    onSelectNote: (noteId) => {
      mobileDrawerOpen = false;
      mobileEditorOpen = true;
      syncWorkspaceShellClasses();
      store.setActiveNote(noteId);
    },
    onCreateNote: async () => {
      if (creatingNote || !store.vaultKey) return;
      creatingNote = true;
      try {
        await flushPendingEditorSave();
        const id = generateUuid();
        const nowIso = new Date().toISOString();
        const folderId =
          store.activeFolderId && store.activeFolderId !== "__unfiled__"
            ? store.activeFolderId
            : null;
        const tags = store.activeTag ? [store.activeTag] : [];
        const pinned = store.activeView === "pinned";

        if (store.activeView === "trash" || store.activeView === "secrets") {
          store.activeView = "all";
          store.activeFolderId = null;
          store.activeTag = null;
        }

        const data = {
          schemaVersion: 1,
          title: "",
          folderId,
          tags,
          pinned,
          trashed: false,
          trashedAt: null,
          markdown: "",
        };
        const payload = await encryptItem(store.vaultKey, "note", id, data);
        const res = await apiPutItem(id, {
          kind: "note",
          expectedRevision: 0,
          payload,
        });
        store.notes.set(id, {
          id,
          revision: res.revision,
          createdAt: res.createdAt || nowIso,
          updatedAt: res.updatedAt || nowIso,
          ...data,
        });
        store.activeNoteId = id;
        mobileDrawerOpen = false;
        mobileEditorOpen = true;
        if (editorMode === "preview") {
          editorMode = "edit";
        }
        syncWorkspaceShellClasses();
        store.notify();
        focusEditorTitle();
      } catch (err) {
        showToast(formatApiError(err), "error");
      } finally {
        creatingNote = false;
      }
    },
    onNoteDraftUpdated: () => {
      renderNavigationPanes();
    },
    onNoteSaved: () => {
      renderNavigationPanes();
    },
    onOpenPalette: () => {
      openCommandPalette(actions);
    },
    onOpenSettings: () => {
      mobileDrawerOpen = false;
      syncWorkspaceShellClasses();
      openSettingsModal(actions);
    },
  };

  activeWorkspaceActions = actions;

  workspaceStoreUnsub?.();
  workspaceStoreUnsub = store.subscribe(() => {
    renderAllPanes();
  });

  workspaceI18nUnsub?.();
  workspaceI18nUnsub = subscribeI18n(() => {
    renderAllPanes();
  });

  renderAllPanes();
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
    clearPendingClipboardTimer({ clearClipboard: true });
    clearWorkspaceDom({ clearClipboard: true });
    store.wipeSecrets();
    stopAutoLockTimer();

    let nextMode = "unlock";
    try {
      const status = await apiStatus();
      appVersion = typeof status.version === "string" ? status.version.trim() : "";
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
  clearPendingClipboardTimer({ clearClipboard: true });
  clearWorkspaceDom({ clearClipboard: true });
  store.wipeSecrets();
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

  const backdrop = getEl("sidebar-backdrop");
  backdrop?.addEventListener("click", () => {
    mobileDrawerOpen = false;
    syncWorkspaceShellClasses();
  });

  doc.addEventListener("keydown", (e) => {
    const mod = e.metaKey || e.ctrlKey;
    if (!mod || e.altKey || !store.vaultKey) {
      return;
    }

    const lower = typeof e.key === "string" ? e.key.toLowerCase() : "";
    if (e.shiftKey && lower === "l") {
      e.preventDefault();
      lockVault("manual");
      return;
    }

    if (currentView !== "workspace" || e.shiftKey) {
      return;
    }

    if (lower === "k") {
      e.preventDefault();
      activeWorkspaceActions?.onOpenPalette?.();
    } else if (lower === "e") {
      e.preventDefault();
      activeWorkspaceActions?.onCycleEditorMode?.();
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
      appVersion = typeof status.version === "string" ? status.version.trim() : "";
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
