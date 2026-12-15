/**
 * Workspace Note List Pane: View header, mobile menu trigger, ⌘K search trigger,
 * + New Note, Empty Trash, and sanitized sorted note cards.
 *
 * Security invariants:
 * - Pure DOM construction only; zero raw HTML parsing, inline styles, or external URLs.
 * - Previews strictly pass through stripSecretsForSearchAndPreview (never leak secret values).
 */

import { apiDeleteItem } from "../api.js";
import { t } from "../i18n/index.js";
import { stripSecretsForSearchAndPreview } from "../markdown.js";
import { store } from "../store.js";
import { createIcon } from "./icons.js";
import {
  el,
  formatShortTimestamp,
  openConfirmModal,
} from "./shared.js";

function resolveViewTitle() {
  if (store.activeView === "trash") {
    return t("sidebar.trash");
  }
  if (store.activeView === "pinned") {
    return t("sidebar.pinned");
  }
  if (store.activeView === "secrets") {
    return t("sidebar.secretsOnly");
  }
  if (store.activeFolderId === "__unfiled__") {
    return t("sidebar.unfiled");
  }
  if (store.activeFolderId) {
    const folder = store.folders.get(store.activeFolderId);
    return folder?.name || t("sidebar.folders");
  }
  if (store.activeTag) {
    return `#${store.activeTag}`;
  }
  return t("sidebar.allNotes");
}

function buildNoteCard(note, isActive, onSelect) {
  const { previewText, hasSecrets } = stripSecretsForSearchAndPreview(note.markdown || "");
  const displayTitle = note.title?.trim() ? note.title.trim() : t("notelist.untitled");

  const badges = [];
  if (note.pinned) {
    badges.push(
      el(
        "span",
        {
          class: "note-card-pin",
          title: t("notelist.pinnedBadge"),
          "aria-label": t("notelist.pinnedBadge"),
        },
        createIcon("pin", "icon-xs"),
      ),
    );
  }
  if (hasSecrets) {
    badges.push(
      el(
        "span",
        { class: "note-card-secret-pill" },
        createIcon("lock", "icon-xs"),
        el("span", { text: t("notelist.secretBadge") }),
      ),
    );
  }

  const cardChildren = [
    el(
      "div",
      { class: "note-card-header" },
      el("h3", { class: "note-card-title", text: displayTitle }),
      badges.length > 0 ? el("div", { class: "note-card-badges" }, ...badges) : null,
    ),
  ];

  const safePreview = previewText || (hasSecrets ? t("notelist.secretsHiddenPreview") : "");
  if (safePreview) {
    cardChildren.push(el("p", { class: "note-card-preview", text: safePreview }));
  }

  const cleanTags = Array.isArray(note.tags)
    ? note.tags.map((tag) => String(tag).trim()).filter(Boolean)
    : [];
  const tagChips = cleanTags.slice(0, 3).map((tag) =>
    el("span", { class: "note-card-tag", text: `#${tag}` }),
  );
  if (cleanTags.length > 3) {
    tagChips.push(el("span", { class: "note-card-tag", text: `+${cleanTags.length - 3}` }));
  }

  cardChildren.push(
    el(
      "div",
      { class: "note-card-meta" },
      el("span", { text: formatShortTimestamp(note.updatedAt) }),
      tagChips.length > 0 ? el("div", { class: "note-card-tags" }, ...tagChips) : null,
    ),
  );

  return el(
    "button",
    {
      type: "button",
      class: isActive ? "note-card active" : "note-card",
      "aria-current": isActive ? "true" : undefined,
      onClick: () => onSelect(note.id),
    },
    ...cardChildren,
  );
}

/**
 * Render the note list pane into #notelist-pane.
 *
 * @param {HTMLElement} container
 * @param {object} [actions]
 */
export function renderNoteList(container, actions = {}) {
  if (!container) {
    return;
  }
  if (!store.vaultKey) {
    container.replaceChildren();
    return;
  }

  const notes = store.getFilteredNotes();
  const isTrashView = store.activeView === "trash";

  const titleGroupChildren = [
    el(
      "button",
      {
        type: "button",
        class: "icon-btn mobile-only",
        title: t("sidebar.menu"),
        "aria-label": t("sidebar.menu"),
        onClick: () => actions?.onToggleMobileMenu?.(),
      },
      createIcon("menu", "icon-sm"),
    ),
  ];

  if (typeof actions?.isSidebarCollapsed === "function" && actions.isSidebarCollapsed()) {
    titleGroupChildren.push(
      el(
        "button",
        {
          type: "button",
          class: "icon-btn desktop-only",
          title: t("sidebar.menu"),
          "aria-label": t("sidebar.menu"),
          onClick: () => actions?.onToggleSidebarCollapse?.(),
        },
        createIcon("sidebar", "icon-sm"),
      ),
    );
  }

  titleGroupChildren.push(
    el("h2", { class: "notelist-view-title", text: resolveViewTitle() }),
  );

  let rightActionBtn;
  if (isTrashView) {
    rightActionBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-danger btn-sm",
        disabled: notes.length === 0,
        onClick: () => {
          const trashedNotes = notes.slice();
          if (trashedNotes.length === 0) return;
          openConfirmModal({
            title: t("sidebar.emptyTrash"),
            message: t("sidebar.emptyTrashConfirm", { count: trashedNotes.length }),
            confirmLabel: t("sidebar.emptyTrash"),
            cancelLabel: t("common.cancel"),
            danger: true,
            async onConfirm() {
              for (const note of trashedNotes) {
                await apiDeleteItem(note.id);
                store.notes.delete(note.id);
                if (store.activeNoteId === note.id) {
                  store.activeNoteId = null;
                }
              }
              store.notify();
            },
          });
        },
      },
      createIcon("trash", "icon-xs"),
      el("span", { text: t("sidebar.emptyTrash") }),
    );
  } else {
    rightActionBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-primary btn-sm",
        onClick: () => actions?.onCreateNote?.(),
      },
      createIcon("plus", "icon-xs"),
      el("span", { text: t("notelist.newNote") }),
    );
  }

  const searchTrigger = el(
    "button",
    {
      type: "button",
      class: "search-trigger",
      onClick: () => actions?.onOpenPalette?.(),
    },
    el(
      "span",
      { class: "search-trigger-left" },
      createIcon("search", "icon-sm"),
      el("span", { class: "search-trigger-text", text: t("notelist.searchTrigger") }),
    ),
    el("span", { class: "kbd", text: t("notelist.searchShortcut") }),
  );

  const header = el(
    "div",
    { class: "notelist-header" },
    el(
      "div",
      { class: "notelist-title-row" },
      el("div", { class: "notelist-title-group" }, ...titleGroupChildren),
      rightActionBtn,
    ),
    el("div", { class: "notelist-controls" }, searchTrigger),
  );

  let bodyEl;
  if (notes.length === 0) {
    const emptyChildren = [
      createIcon(isTrashView ? "trash" : "file-text", "icon-lg"),
      el("span", { text: isTrashView ? t("notelist.emptyTrash") : t("notelist.empty") }),
    ];
    if (!isTrashView && typeof actions?.onCreateNote === "function") {
      emptyChildren.push(
        el(
          "button",
          {
            type: "button",
            class: "btn btn-secondary btn-sm",
            onClick: () => actions.onCreateNote(),
          },
          createIcon("plus", "icon-xs"),
          el("span", { text: t("notelist.newNote") }),
        ),
      );
    }
    bodyEl = el("div", { class: "notelist-empty" }, ...emptyChildren);
  } else {
    const onSelect = (noteId) => {
      if (typeof actions?.onSelectNote === "function") {
        actions.onSelectNote(noteId);
      } else {
        store.setActiveNote(noteId);
      }
    };
    const cards = notes.map((note) =>
      buildNoteCard(note, note.id === store.activeNoteId, onSelect),
    );
    bodyEl = el("div", { class: "notelist-scroll" }, ...cards);
  }

  const version = typeof actions?.getAppVersion === "function" ? actions.getAppVersion() : "";
  const versionFooter = version
    ? el("div", {
        class: "notelist-version",
        text: version,
        title: t("app.version", { version }),
      })
    : null;

  if (versionFooter) {
    container.replaceChildren(header, bodyEl, versionFooter);
  } else {
    container.replaceChildren(header, bodyEl);
  }
}
