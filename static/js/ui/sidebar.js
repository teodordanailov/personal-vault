/**
 * Workspace Left Sidebar: Brand + AES-256 badge, views, Folders CRUD, Tags,
 * BG/EN switcher, Theme toggle, Settings, Lock, and Logout.
 *
 * Security invariants:
 * - Pure DOM construction only; zero raw HTML parsing, inline styles, or external URLs.
 * - Deleting a folder re-encrypts affected notes with folderId: null (never deletes notes).
 */

import { ApiError, apiDeleteItem, apiPutItem } from "../api.js";
import { encryptItem, generateUuid } from "../crypto.js";
import { getLang, setLang, t } from "../i18n/index.js";
import { store } from "../store.js";
import { createIcon } from "./icons.js";
import {
  el,
  formatApiError,
  getThemeIconName,
  openConfirmModal,
} from "./shared.js";

const uiState = {
  creatingFolder: false,
  newFolderName: "",
  renamingFolderId: null,
  renameDraft: "",
  pendingFocus: false,
  busy: false,
};

export function resetSidebarState() {
  uiState.creatingFolder = false;
  uiState.newFolderName = "";
  uiState.renamingFolderId = null;
  uiState.renameDraft = "";
  uiState.pendingFocus = false;
  uiState.busy = false;
}

function getFolderNoteCounts() {
  const counts = new Map();
  for (const note of store.notes.values()) {
    if (note.trashed || !note.folderId) {
      continue;
    }
    counts.set(note.folderId, (counts.get(note.folderId) || 0) + 1);
  }
  return counts;
}

function nextFolderSortOrder() {
  let maxOrder = -1;
  for (const folder of store.folders.values()) {
    if (Number.isFinite(folder.sortOrder) && folder.sortOrder > maxOrder) {
      maxOrder = folder.sortOrder;
    }
  }
  return maxOrder + 1;
}

function buildNavButton({ iconName, label, count = null, active = false, onClick }) {
  const main = el(
    "span",
    { class: "nav-item-main" },
    createIcon(iconName, "icon-sm"),
    el("span", { class: "nav-item-label", text: label }),
  );
  const children = [main];
  if (count !== null && count !== undefined) {
    children.push(el("span", { class: "nav-item-count", text: String(count) }));
  }
  return el(
    "button",
    {
      type: "button",
      class: active ? "nav-item active" : "nav-item",
      "aria-current": active ? "page" : undefined,
      onClick,
    },
    ...children,
  );
}

/**
 * Render the workspace left sidebar into #sidebar-pane.
 *
 * @param {HTMLElement} container
 * @param {object} [actions]
 */
export function renderSidebar(container, actions = {}) {
  if (!container) {
    return;
  }
  if (!store.vaultKey) {
    resetSidebarState();
    container.replaceChildren();
    return;
  }

  let focusTarget = null;
  const rerenderSelf = () => renderSidebar(container, actions);

  const selectView = (view) => {
    if (typeof actions?.onSelectView === "function") {
      actions.onSelectView(view);
    } else {
      store.setView(view);
    }
  };

  const selectFolder = (folderId) => {
    if (typeof actions?.onSelectFolder === "function") {
      actions.onSelectFolder(folderId);
    } else {
      store.setFolder(folderId);
    }
  };

  const selectTag = (tag) => {
    if (typeof actions?.onSelectTag === "function") {
      actions.onSelectTag(tag);
    } else {
      store.setTag(tag);
    }
  };

  const handleCreateFolder = async (rawName) => {
    const name = String(rawName ?? "").trim();
    if (!name || uiState.busy || !store.vaultKey) {
      return;
    }
    uiState.busy = true;
    try {
      const id = generateUuid();
      const sortOrder = nextFolderSortOrder();
      const data = { schemaVersion: 1, name, sortOrder };
      const payload = await encryptItem(store.vaultKey, "folder", id, data);
      const res = await apiPutItem(id, {
        kind: "folder",
        expectedRevision: 0,
        payload,
      });
      uiState.creatingFolder = false;
      uiState.newFolderName = "";
      store.upsertFolder({
        id,
        revision: res.revision,
        createdAt: res.createdAt,
        updatedAt: res.updatedAt,
        schemaVersion: 1,
        name,
        sortOrder,
      });
    } catch (err) {
      actions?.onToast?.(formatApiError(err), "error");
    } finally {
      uiState.busy = false;
      rerenderSelf();
    }
  };

  const handleRenameFolder = async (folder, rawName) => {
    const name = String(rawName ?? "").trim();
    if (!name || uiState.busy || !store.vaultKey) {
      return;
    }
    if (name === folder.name) {
      uiState.renamingFolderId = null;
      uiState.renameDraft = "";
      rerenderSelf();
      return;
    }
    uiState.busy = true;
    try {
      const sortOrder = Number.isFinite(folder.sortOrder) ? folder.sortOrder : 0;
      const data = { schemaVersion: folder.schemaVersion || 1, name, sortOrder };
      const payload = await encryptItem(store.vaultKey, "folder", folder.id, data);
      const res = await apiPutItem(folder.id, {
        kind: "folder",
        expectedRevision: folder.revision,
        payload,
      });
      uiState.renamingFolderId = null;
      uiState.renameDraft = "";
      store.upsertFolder({
        ...folder,
        revision: res.revision,
        updatedAt: res.updatedAt,
        name,
        sortOrder,
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        actions?.onToast?.(t("error.conflict"), "warning");
        await actions?.onReloadVault?.();
      } else {
        actions?.onToast?.(formatApiError(err), "error");
      }
    } finally {
      uiState.busy = false;
      rerenderSelf();
    }
  };

  const confirmDeleteFolder = (folder) => {
    openConfirmModal({
      title: t("sidebar.deleteFolder"),
      message: t("sidebar.deleteFolderConfirm", { name: folder.name }),
      confirmLabel: t("common.delete"),
      cancelLabel: t("common.cancel"),
      danger: true,
      async onConfirm() {
        if (!store.vaultKey) return;
        await actions?.onFlushPendingSave?.();

        const affectedNotes = [];
        for (const note of store.notes.values()) {
          if (note.folderId === folder.id) {
            affectedNotes.push(note);
          }
        }

        for (const note of affectedNotes) {
          const updatedData = {
            schemaVersion: note.schemaVersion || 1,
            title: note.title || "",
            folderId: null,
            tags: Array.isArray(note.tags) ? note.tags : [],
            pinned: Boolean(note.pinned),
            trashed: Boolean(note.trashed),
            trashedAt: note.trashedAt ?? null,
            markdown: typeof note.markdown === "string" ? note.markdown : "",
          };
          const payload = await encryptItem(store.vaultKey, "note", note.id, updatedData);
          const res = await apiPutItem(note.id, {
            kind: "note",
            expectedRevision: note.revision,
            payload,
          });
          store.notes.set(note.id, {
            ...note,
            folderId: null,
            revision: res.revision,
            updatedAt: res.updatedAt,
          });
        }

        await apiDeleteItem(folder.id);
        store.removeFolder(folder.id);
      },
    });
  };

  const buildInlineFolderForm = ({ initialValue, onSubmit, onCancel, onDraft }) => {
    const input = el("input", {
      type: "text",
      class: "input sidebar-folder-input",
      placeholder: t("sidebar.folderPlaceholder"),
      value: initialValue,
      disabled: uiState.busy,
      onInput: (e) => onDraft?.(e.target.value),
      onKeyDown: (e) => {
        if (e.key === "Escape") {
          e.preventDefault();
          onCancel();
        }
      },
    });
    const saveBtn = el(
      "button",
      {
        type: "submit",
        class: "icon-btn",
        title: t("common.save"),
        "aria-label": t("common.save"),
        disabled: uiState.busy,
      },
      createIcon("check", "icon-xs"),
    );
    const cancelBtn = el(
      "button",
      {
        type: "button",
        class: "icon-btn",
        title: t("common.cancel"),
        "aria-label": t("common.cancel"),
        disabled: uiState.busy,
        onClick: onCancel,
      },
      createIcon("x", "icon-xs"),
    );
    const form = el(
      "form",
      {
        class: "sidebar-folder-form",
        onSubmit: async (e) => {
          e.preventDefault();
          await onSubmit(input.value);
        },
      },
      input,
      saveBtn,
      cancelBtn,
    );
    focusTarget = input;
    return form;
  };

  // Header
  const brand = el(
    "div",
    { class: "brand-row" },
    el("span", { class: "brand-mark" }, createIcon("lock", "icon-sm")),
    el("span", { class: "brand-name", text: t("app.title") }),
    el(
      "span",
      { class: "badge badge-aes" },
      createIcon("lock", "icon-xs"),
      el("span", { text: t("app.badge.aes") }),
    ),
  );

  const collapseBtn = el(
    "button",
    {
      type: "button",
      class: "icon-btn desktop-only",
      title: t("sidebar.menu"),
      "aria-label": t("sidebar.menu"),
      onClick: () => actions?.onToggleSidebarCollapse?.(),
    },
    createIcon("sidebar", "icon-sm"),
  );

  const mobileCloseBtn = el(
    "button",
    {
      type: "button",
      class: "icon-btn mobile-only",
      title: t("common.close"),
      "aria-label": t("common.close"),
      onClick: () => actions?.onCloseMobileDrawer?.(),
    },
    createIcon("x", "icon-sm"),
  );

  const header = el("div", { class: "sidebar-header" }, brand, collapseBtn, mobileCloseBtn);

  // Views Section
  const counts = store.getViewCounts();
  const isAllViewActive =
    store.activeView === "all" && !store.activeFolderId && !store.activeTag;

  const viewsList = el(
    "ul",
    { class: "nav-list" },
    el(
      "li",
      null,
      buildNavButton({
        iconName: "file-text",
        label: t("sidebar.allNotes"),
        count: counts.all,
        active: isAllViewActive,
        onClick: () => selectView("all"),
      }),
    ),
    el(
      "li",
      null,
      buildNavButton({
        iconName: "pin",
        label: t("sidebar.pinned"),
        count: counts.pinned,
        active: store.activeView === "pinned",
        onClick: () => selectView("pinned"),
      }),
    ),
    el(
      "li",
      null,
      buildNavButton({
        iconName: "key",
        label: t("sidebar.secretsOnly"),
        count: counts.secrets,
        active: store.activeView === "secrets",
        onClick: () => selectView("secrets"),
      }),
    ),
    el(
      "li",
      null,
      buildNavButton({
        iconName: "trash",
        label: t("sidebar.trash"),
        count: counts.trash,
        active: store.activeView === "trash",
        onClick: () => selectView("trash"),
      }),
    ),
  );

  const viewsSection = el(
    "section",
    { class: "sidebar-section" },
    el(
      "div",
      { class: "sidebar-section-header" },
      el("span", { class: "sidebar-section-title", text: t("sidebar.views") }),
    ),
    viewsList,
  );

  // Folders Section
  const newFolderBtn = el(
    "button",
    {
      type: "button",
      class: "icon-btn",
      title: t("sidebar.newFolder"),
      "aria-label": t("sidebar.newFolder"),
      onClick: () => {
        uiState.renamingFolderId = null;
        uiState.creatingFolder = !uiState.creatingFolder;
        uiState.newFolderName = "";
        uiState.pendingFocus = uiState.creatingFolder;
        rerenderSelf();
      },
    },
    createIcon("plus", "icon-xs"),
  );

  const folders = store.getSortedFolders();
  const folderCounts = getFolderNoteCounts();
  const folderItems = [];

  if (folders.length > 0) {
    folderItems.push(
      el(
        "li",
        null,
        buildNavButton({
          iconName: "folder",
          label: t("sidebar.unfiled"),
          count: counts.unfiled,
          active: store.activeFolderId === "__unfiled__",
          onClick: () => selectFolder("__unfiled__"),
        }),
      ),
    );
  }

  for (const folder of folders) {
    if (uiState.renamingFolderId === folder.id) {
      folderItems.push(
        el(
          "li",
          null,
          buildInlineFolderForm({
            initialValue: uiState.renameDraft,
            onDraft: (val) => {
              uiState.renameDraft = val;
            },
            onSubmit: (val) => handleRenameFolder(folder, val),
            onCancel: () => {
              uiState.renamingFolderId = null;
              uiState.renameDraft = "";
              rerenderSelf();
            },
          }),
        ),
      );
      continue;
    }

    const isActive = store.activeFolderId === folder.id;
    const count = folderCounts.get(folder.id) || 0;

    const renameBtn = el(
      "button",
      {
        type: "button",
        class: "icon-btn",
        title: t("sidebar.renameFolder"),
        "aria-label": t("sidebar.renameFolder"),
        onClick: (e) => {
          e.stopPropagation();
          uiState.creatingFolder = false;
          uiState.renamingFolderId = folder.id;
          uiState.renameDraft = folder.name;
          uiState.pendingFocus = true;
          rerenderSelf();
        },
      },
      createIcon("edit", "icon-xs"),
    );

    const deleteBtn = el(
      "button",
      {
        type: "button",
        class: "icon-btn",
        title: t("sidebar.deleteFolder"),
        "aria-label": t("sidebar.deleteFolder"),
        onClick: (e) => {
          e.stopPropagation();
          confirmDeleteFolder(folder);
        },
      },
      createIcon("trash", "icon-xs"),
    );

    const row = el(
      "div",
      {
        class: isActive ? "nav-item active" : "nav-item",
        role: "button",
        tabindex: "0",
        "aria-current": isActive ? "page" : undefined,
        onClick: () => selectFolder(folder.id),
        onKeyDown: (e) => {
          if (e.target === row && (e.key === "Enter" || e.key === " ")) {
            e.preventDefault();
            selectFolder(folder.id);
          }
        },
      },
      el(
        "span",
        { class: "nav-item-main" },
        createIcon("folder", "icon-sm"),
        el("span", { class: "nav-item-label", text: folder.name }),
      ),
      el("span", { class: "nav-item-actions" }, renameBtn, deleteBtn),
      el("span", { class: "nav-item-count", text: String(count) }),
    );

    folderItems.push(el("li", null, row));
  }

  const folderSectionChildren = [
    el(
      "div",
      { class: "sidebar-section-header" },
      el("span", { class: "sidebar-section-title", text: t("sidebar.folders") }),
      newFolderBtn,
    ),
  ];

  if (uiState.creatingFolder) {
    folderSectionChildren.push(
      buildInlineFolderForm({
        initialValue: uiState.newFolderName,
        onDraft: (val) => {
          uiState.newFolderName = val;
        },
        onSubmit: (val) => handleCreateFolder(val),
        onCancel: () => {
          uiState.creatingFolder = false;
          uiState.newFolderName = "";
          rerenderSelf();
        },
      }),
    );
  }

  if (folderItems.length > 0) {
    folderSectionChildren.push(el("ul", { class: "nav-list" }, ...folderItems));
  } else if (!uiState.creatingFolder) {
    folderSectionChildren.push(
      el("div", { class: "sidebar-empty-hint", text: t("common.none") }),
    );
  }

  const foldersSection = el("section", { class: "sidebar-section" }, ...folderSectionChildren);

  // Tags Section
  const tagCounts = store.getTagCounts();
  const tagChildren = [
    el(
      "div",
      { class: "sidebar-section-header" },
      el("span", { class: "sidebar-section-title", text: t("sidebar.tags") }),
    ),
  ];
  if (tagCounts.size === 0) {
    tagChildren.push(el("div", { class: "sidebar-empty-hint", text: t("sidebar.noTags") }));
  } else {
    const tagItems = [];
    for (const [tag, count] of tagCounts.entries()) {
      tagItems.push(
        el(
          "li",
          null,
          buildNavButton({
            iconName: "tag",
            label: `#${tag}`,
            count,
            active: store.activeTag === tag,
            onClick: () => selectTag(tag),
          }),
        ),
      );
    }
    tagChildren.push(el("ul", { class: "nav-list" }, ...tagItems));
  }
  const tagsSection = el("section", { class: "sidebar-section" }, ...tagChildren);

  const scrollBody = el(
    "div",
    { class: "sidebar-scroll" },
    viewsSection,
    foldersSection,
    tagsSection,
  );

  // Footer
  const lang = getLang();
  const theme = typeof actions?.getTheme === "function" ? actions.getTheme() : "system";

  const langBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-secondary btn-sm",
      title: t("lang.switch"),
      "aria-label": t("lang.switch"),
      onClick: () => {
        if (typeof actions?.onLangToggle === "function") {
          actions.onLangToggle();
        } else {
          setLang(lang === "bg" ? "en" : "bg");
        }
      },
    },
    createIcon("globe", "icon-xs"),
    el("span", { text: lang === "bg" ? t("lang.shortBg") : t("lang.shortEn") }),
  );

  const themeBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-secondary btn-sm",
      title: t("theme.toggle"),
      "aria-label": t("theme.toggle"),
      onClick: () => {
        actions?.onThemeToggle?.();
        rerenderSelf();
      },
    },
    createIcon(getThemeIconName(theme), "icon-xs"),
    el("span", { text: t(`theme.${theme}`) }),
  );

  const settingsBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-secondary btn-sm",
      onClick: () => actions?.onOpenSettings?.(),
    },
    createIcon("settings", "icon-xs"),
    el("span", { text: t("sidebar.settings") }),
  );

  const lockBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-primary btn-sm",
      onClick: () => actions?.onLock?.(),
    },
    createIcon("lock", "icon-xs"),
    el("span", { text: t("sidebar.lock") }),
  );

  const logoutBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-ghost btn-sm btn-block",
      onClick: () => actions?.onLogout?.(),
    },
    createIcon("logout", "icon-xs"),
    el("span", { text: t("sidebar.logout") }),
  );

  const version = typeof actions?.getAppVersion === "function" ? actions.getAppVersion() : "";
  const versionRow = version
    ? el("div", {
        class: "sidebar-version",
        text: `${t("app.title")} · ${version}`,
        title: t("app.version", { version }),
      })
    : null;

  const footer = el(
    "div",
    { class: "sidebar-footer" },
    el("div", { class: "sidebar-footer-actions" }, langBtn, themeBtn),
    el("div", { class: "sidebar-footer-actions" }, settingsBtn, lockBtn),
    el("div", { class: "sidebar-footer-row" }, logoutBtn),
    versionRow,
  );

  container.replaceChildren(header, scrollBody, footer);
  if (uiState.pendingFocus && focusTarget && typeof focusTarget.focus === "function") {
    uiState.pendingFocus = false;
    focusTarget.focus();
    if (typeof focusTarget.select === "function") {
      focusTarget.select();
    }
  } else {
    uiState.pendingFocus = false;
  }
}
