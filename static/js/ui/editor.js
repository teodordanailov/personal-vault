/**
 * Workspace Markdown & Secret Block Editor Pane:
 * Title, folder selector, tag pills, Pin/Trash/Restore/Delete controls,
 * Edit/Split/Preview switcher (⌘E), formatting toolbar + Secret/Link modals,
 * interactive checklists, 409 Conflict banner, 600ms debounced AES-256-GCM autosave,
 * and 30s reveal auto-hide / clipboard auto-clear.
 *
 * Security invariants:
 * - Pure DOM construction only; zero raw HTML parsing, inline styles, or external URLs.
 * - Links validated strictly to safe HTTP(S) and mailto schemes.
 * - Clipboard calls guard navigator.clipboard.writeText and chain .catch(() => {}).
 */

import { ApiError, apiDeleteItem, apiPutItem, apiVaultBundle } from "../api.js";
import { decryptItem, encryptItem } from "../crypto.js";
import { getLang, t } from "../i18n/index.js";
import {
  appendSecretBlock,
  clearPendingClipboardTimer,
  countNoteSecrets,
  renderMarkdownToDOM,
  replaceSecretBlock,
  serializeSecretBlock,
  toggleCheckboxAtIndex,
} from "../markdown.js";
import { store } from "../store.js";
import { createIcon } from "./icons.js";
import {
  buildErrorSlot,
  el,
  formatApiError,
  openConfirmModal,
  openModal,
  showSlotError,
} from "./shared.js";

const AUTOSAVE_DEBOUNCE_MS = 600;
const CLIPBOARD_CLEAR_MS = 30_000;
const SAFE_LINK_RE = /^(https?:\/\/|mailto:)/i;

const editorState = {
  container: null,
  actions: {},
  mountedNoteId: null,
  mountedNoteRef: null,
  mountedLang: null,
  mountedTrashed: null,
  saveTimers: new Map(),
  inFlightSaves: new Map(),
  queuedResaves: new Set(),
  statusByNote: new Map(),
  previewCleanups: [],
  clipboardTimerId: null,
  refs: null,
};

function runPreviewCleanups() {
  while (editorState.previewCleanups.length > 0) {
    const fn = editorState.previewCleanups.pop();
    try {
      fn?.();
    } catch {
      // Ignore cleanup errors on detached nodes.
    }
  }
}

function clearClipboardAutoWipe({ clearClipboard = false } = {}) {
  if (editorState.clipboardTimerId !== null) {
    globalThis.clearTimeout(editorState.clipboardTimerId);
    editorState.clipboardTimerId = null;
  }
  clearPendingClipboardTimer({ clearClipboard });
  if (clearClipboard && typeof globalThis.navigator?.clipboard?.writeText === "function") {
    const doc = globalThis.document;
    if (!doc || typeof doc.hasFocus !== "function" || doc.hasFocus()) {
      Promise.resolve(globalThis.navigator.clipboard.writeText("")).catch(() => {});
    }
  }
}

/**
 * Cancel all pending timers, hide any revealed secrets, and clear editor state on lock/logout.
 */
export function cleanupEditor({ clearClipboard = false } = {}) {
  for (const timerId of editorState.saveTimers.values()) {
    globalThis.clearTimeout(timerId);
  }
  editorState.saveTimers.clear();
  editorState.queuedResaves.clear();
  editorState.statusByNote.clear();
  runPreviewCleanups();
  clearClipboardAutoWipe({ clearClipboard });
  editorState.mountedNoteId = null;
  editorState.mountedNoteRef = null;
  editorState.mountedLang = null;
  editorState.mountedTrashed = null;
  editorState.refs = null;
  editorState.container = null;
}

/**
 * Flush any pending debounced autosave (waiting for in-flight saves if needed).
 */
export async function flushPendingEditorSave() {
  while (editorState.saveTimers.size > 0 || editorState.inFlightSaves.size > 0) {
    const pendingIds = Array.from(editorState.saveTimers.keys());
    for (const noteId of pendingIds) {
      const timerId = editorState.saveTimers.get(noteId);
      if (timerId !== undefined) {
        globalThis.clearTimeout(timerId);
        editorState.saveTimers.delete(noteId);
      }
    }
    const tasks = [
      ...pendingIds.map((noteId) => persistNote(noteId, editorState.actions)),
      ...Array.from(editorState.inFlightSaves.values()),
    ];
    if (tasks.length === 0) {
      break;
    }
    await Promise.allSettled(tasks);
  }
}

/**
 * Focus the note title input if an active note is mounted.
 */
export function focusEditorTitle() {
  const input = editorState.refs?.titleInput;
  if (input && input.isConnected) {
    input.focus();
    input.select?.();
  }
}

function getNoteStatus(noteId) {
  return editorState.statusByNote.get(noteId) || { state: "saved" };
}

function setNoteStatus(noteId, nextStatus) {
  editorState.statusByNote.set(noteId, nextStatus);
  if (editorState.mountedNoteId === noteId && editorState.refs) {
    updateStatusPill(editorState.refs.statusPill, nextStatus);
    updateConflictBanner(noteId);
  }
}

function updateStatusPill(pill, status) {
  if (!pill) return;
  pill.classList.remove("is-saving", "is-saved", "is-conflict");

  if (status.state === "saving") {
    pill.classList.add("is-saving");
    pill.replaceChildren(el("span", { text: t("editor.status.saving") }));
  } else if (status.state === "unsaved") {
    pill.replaceChildren(el("span", { text: t("editor.status.unsaved") }));
  } else if (status.state === "conflict") {
    pill.classList.add("is-conflict");
    pill.replaceChildren(
      createIcon("alert", "icon-xs"),
      el("span", { text: t("editor.status.conflict") }),
    );
  } else if (status.state === "error") {
    pill.classList.add("is-conflict");
    pill.replaceChildren(
      createIcon("alert", "icon-xs"),
      el("span", { text: status.message || t("error.generic") }),
    );
  } else {
    pill.classList.add("is-saved");
    pill.replaceChildren(
      createIcon("check", "icon-xs"),
      el("span", { text: t("editor.status.saved") }),
    );
  }
}

function buildNoteSnapshot(note) {
  return {
    schemaVersion: note.schemaVersion || 1,
    title: typeof note.title === "string" ? note.title : "",
    folderId: note.folderId ?? null,
    tags: Array.isArray(note.tags) ? [...note.tags] : [],
    pinned: Boolean(note.pinned),
    trashed: Boolean(note.trashed),
    trashedAt: note.trashedAt ?? null,
    markdown: typeof note.markdown === "string" ? note.markdown : "",
  };
}

async function persistNote(noteId, actions = editorState.actions) {
  if (!store.vaultKey) {
    return false;
  }
  const existingTimer = editorState.saveTimers.get(noteId);
  if (existingTimer !== undefined) {
    globalThis.clearTimeout(existingTimer);
    editorState.saveTimers.delete(noteId);
  }

  const currentStatus = getNoteStatus(noteId);
  if (currentStatus.state === "conflict") {
    return false;
  }

  if (editorState.inFlightSaves.has(noteId)) {
    editorState.queuedResaves.add(noteId);
    return editorState.inFlightSaves.get(noteId);
  }

  const note = store.notes.get(noteId);
  if (!note) {
    return false;
  }

  const runSave = async () => {
    while (true) {
      if (getNoteStatus(noteId).state === "conflict") {
        editorState.queuedResaves.delete(noteId);
        return false;
      }

      setNoteStatus(noteId, { state: "saving" });

      try {
        const latestNote = store.notes.get(noteId);
        if (!latestNote || !store.vaultKey) {
          editorState.queuedResaves.delete(noteId);
          return false;
        }

        const snapshot = buildNoteSnapshot(latestNote);
        const expectedRevision = latestNote.revision ?? 0;

        const payload = await encryptItem(store.vaultKey, "note", noteId, snapshot);
        if (!store.vaultKey) {
          editorState.queuedResaves.delete(noteId);
          return false;
        }
        const res = await apiPutItem(noteId, {
          kind: "note",
          expectedRevision,
          payload,
        });

        if (!store.vaultKey) {
          editorState.queuedResaves.delete(noteId);
          return false;
        }
        const currentAfter = store.notes.get(noteId);
        if (currentAfter) {
          currentAfter.revision = res.revision;
          currentAfter.updatedAt = res.updatedAt || currentAfter.updatedAt;
          if (!currentAfter.createdAt && res.createdAt) {
            currentAfter.createdAt = res.createdAt;
          }
        }

        if (editorState.queuedResaves.has(noteId)) {
          editorState.queuedResaves.delete(noteId);
          continue;
        }

        setNoteStatus(noteId, { state: "saved" });
        actions?.onNoteSaved?.(currentAfter);
        return true;
      } catch (err) {
        editorState.queuedResaves.delete(noteId);
        if (err instanceof ApiError && err.status === 409) {
          const serverRev = typeof err.currentRevision === "number" ? err.currentRevision : 0;
          setNoteStatus(noteId, { state: "conflict", currentRevision: serverRev });
          actions?.onToast?.(t("error.conflict"), "warning");
        } else {
          const message = formatApiError(err);
          setNoteStatus(noteId, { state: "error", message });
          actions?.onToast?.(message, "error");
        }
        return false;
      }
    }
  };

  const currentPromise = runSave();
  editorState.inFlightSaves.set(noteId, currentPromise);
  try {
    return await currentPromise;
  } finally {
    if (editorState.inFlightSaves.get(noteId) === currentPromise) {
      editorState.inFlightSaves.delete(noteId);
    }
  }
}

function scheduleSave(noteId, actions) {
  if (getNoteStatus(noteId).state === "conflict") {
    return;
  }
  const existingTimer = editorState.saveTimers.get(noteId);
  if (existingTimer !== undefined) {
    globalThis.clearTimeout(existingTimer);
  }
  const timerId = globalThis.setTimeout(() => {
    editorState.saveTimers.delete(noteId);
    persistNote(noteId, actions);
  }, AUTOSAVE_DEBOUNCE_MS);
  editorState.saveTimers.set(noteId, timerId);
}

function markNoteEdited(noteId, actions, { immediateSave = false } = {}) {
  const note = store.notes.get(noteId);
  if (!note) return;
  if (getNoteStatus(noteId).state === "conflict") {
    actions?.onNoteDraftUpdated?.(note);
    return;
  }
  setNoteStatus(noteId, { state: "unsaved" });
  actions?.onNoteDraftUpdated?.(note);
  if (immediateSave) {
    return persistNote(noteId, actions);
  }
  scheduleSave(noteId, actions);
}

function syncPinButton(pinBtn, pinned) {
  if (!pinBtn) return;
  const isPinned = Boolean(pinned);
  const pinLabel = isPinned ? t("editor.unpin") : t("editor.pin");
  pinBtn.classList.toggle("active", isPinned);
  pinBtn.setAttribute("aria-pressed", isPinned ? "true" : "false");
  pinBtn.setAttribute("aria-label", pinLabel);
  pinBtn.setAttribute("title", pinLabel);
}

async function overwriteServerConflict(noteId, actions) {
  const status = getNoteStatus(noteId);
  const targetRev = typeof status.currentRevision === "number" ? status.currentRevision : 0;
  editorState.statusByNote.set(noteId, { state: "unsaved" });
  updateConflictBanner(noteId);

  const note = store.notes.get(noteId);
  if (!note || !store.vaultKey) return;

  try {
    setNoteStatus(noteId, { state: "saving" });
    const snapshot = buildNoteSnapshot(note);
    const payload = await encryptItem(store.vaultKey, "note", noteId, snapshot);
    const res = await apiPutItem(noteId, {
      kind: "note",
      expectedRevision: targetRev,
      payload,
    });
    note.revision = res.revision;
    note.updatedAt = res.updatedAt || note.updatedAt;
    setNoteStatus(noteId, { state: "saved" });
    actions?.onNoteSaved?.(note);
  } catch (err) {
    if (err instanceof ApiError && err.status === 409) {
      setNoteStatus(noteId, {
        state: "conflict",
        currentRevision: typeof err.currentRevision === "number" ? err.currentRevision : 0,
      });
      actions?.onToast?.(t("error.conflict"), "warning");
    } else {
      const msg = formatApiError(err);
      setNoteStatus(noteId, { state: "error", message: msg });
      actions?.onToast?.(msg, "error");
    }
  }
}

async function reloadServerVersion(noteId, actions) {
  if (!store.vaultKey) return;
  try {
    const bundle = await apiVaultBundle();
    const items = Array.isArray(bundle?.items) ? bundle.items : [];
    const folderItems = items.filter((item) => item.kind === "folder");
    for (const fItem of folderItems) {
      const fData = await decryptItem(store.vaultKey, "folder", fItem.id, fItem.payload);
      store.folders.set(fItem.id, {
        id: fItem.id,
        revision: fItem.revision,
        createdAt: fItem.createdAt,
        updatedAt: fItem.updatedAt,
        schemaVersion: fData.schemaVersion || 1,
        name: typeof fData.name === "string" ? fData.name : "",
        sortOrder: Number.isFinite(fData.sortOrder) ? fData.sortOrder : 0,
      });
    }
    const serverItem = items.find((item) => item.id === noteId && item.kind === "note");
    if (!serverItem) {
      setNoteStatus(noteId, { state: "conflict", currentRevision: 0 });
      actions?.onToast?.(t("error.conflict"), "warning");
      return;
    }

    const data = await decryptItem(store.vaultKey, "note", serverItem.id, serverItem.payload);
    const updatedNote = {
      id: serverItem.id,
      revision: serverItem.revision,
      createdAt: serverItem.createdAt,
      updatedAt: serverItem.updatedAt,
      schemaVersion: data.schemaVersion || 1,
      title: typeof data.title === "string" ? data.title : "",
      folderId: data.folderId ?? null,
      tags: Array.isArray(data.tags) ? data.tags : [],
      pinned: Boolean(data.pinned),
      trashed: Boolean(data.trashed),
      trashedAt: data.trashedAt ?? null,
      markdown: typeof data.markdown === "string" ? data.markdown : "",
    };
    store.notes.set(noteId, updatedNote);
    editorState.statusByNote.set(noteId, { state: "saved" });
    editorState.mountedNoteId = null;
    editorState.mountedNoteRef = null;
    store.notify();
  } catch (err) {
    actions?.onToast?.(formatApiError(err, "error.decryptFailed"), "error");
  }
}

function updateConflictBanner(noteId) {
  const bannerSlot = editorState.refs?.bannerSlot;
  const note = store.notes.get(noteId);
  if (!bannerSlot || !note) return;

  const status = getNoteStatus(noteId);
  const children = [];

  if (note.trashed) {
    const restoreBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-secondary btn-sm",
        onClick: async () => {
          if (getNoteStatus(note.id).state === "conflict") {
            editorState.actions?.onToast?.(t("error.conflict"), "warning");
            return;
          }
          const prevTrashed = note.trashed;
          const prevTrashedAt = note.trashedAt;
          const prevUpdatedAt = note.updatedAt;
          const prevActiveView = store.activeView;
          note.trashed = false;
          note.trashedAt = null;
          note.updatedAt = new Date().toISOString();
          if (store.activeView === "trash") {
            store.activeView = "all";
          }
          const saved = await persistNote(note.id, editorState.actions);
          if (!saved) {
            note.trashed = prevTrashed;
            note.trashedAt = prevTrashedAt;
            note.updatedAt = prevUpdatedAt;
            store.activeView = prevActiveView;
            updateConflictBanner(note.id);
            return;
          }
          editorState.mountedNoteId = null;
          editorState.mountedNoteRef = null;
          store.notify();
        },
      },
      createIcon("restore", "icon-xs"),
      el("span", { text: t("editor.restoreNote") }),
    );

    const deleteBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-danger btn-sm",
        onClick: () => confirmPermanentDelete(note, editorState.actions),
      },
      createIcon("trash", "icon-xs"),
      el("span", { text: t("editor.deleteForever") }),
    );

    children.push(
      el(
        "div",
        { class: "editor-trash-banner" },
        el(
          "div",
          { class: "editor-trash-text" },
          createIcon("trash", "icon-sm"),
          el("span", { text: t("sidebar.trash") }),
        ),
        el("div", { class: "editor-trash-actions" }, restoreBtn, deleteBtn),
      ),
    );
  }

  if (status.state === "conflict") {
    const reloadBtn = el("button", {
      type: "button",
      class: "btn btn-secondary btn-sm",
      text: t("editor.conflict.reload"),
      onClick: () => reloadServerVersion(noteId, editorState.actions),
    });
    const overwriteBtn = el("button", {
      type: "button",
      class: "btn btn-danger btn-sm",
      text: t("editor.conflict.overwrite"),
      onClick: () => overwriteServerConflict(noteId, editorState.actions),
    });

    children.push(
      el(
        "div",
        { class: "editor-conflict-banner conflict-banner", role: "alert" },
        el(
          "div",
          { class: "editor-conflict-text" },
          createIcon("alert", "icon-sm"),
          el("span", {
            text: t("editor.conflict.banner", { revision: status.currentRevision ?? 0 }),
          }),
        ),
        el("div", { class: "editor-conflict-actions" }, reloadBtn, overwriteBtn),
      ),
    );
  }

  bannerSlot.replaceChildren(...children);
}

function confirmPermanentDelete(note, actions) {
  const displayTitle = note.title?.trim() || t("notelist.untitled");
  openConfirmModal({
    title: t("editor.deleteForever"),
    message: t("editor.deleteForeverConfirm", { title: displayTitle }),
    confirmLabel: t("editor.deleteForever"),
    cancelLabel: t("common.cancel"),
    danger: true,
    async onConfirm() {
      const existingTimer = editorState.saveTimers.get(note.id);
      if (existingTimer !== undefined) {
        globalThis.clearTimeout(existingTimer);
        editorState.saveTimers.delete(note.id);
      }
      await apiDeleteItem(note.id);
      store.notes.delete(note.id);
      const nextFiltered = store.getFilteredNotes();
      store.activeNoteId = nextFiltered.length > 0 ? nextFiltered[0].id : null;
      if (!store.activeNoteId) {
        actions?.onMobileBack?.();
      }
      store.notify();
    },
  });
}

function insertTextIntoTextarea(textarea, textToInsert, { selectStartOffset = null, selectEndOffset = null } = {}) {
  const value = textarea.value;
  const start = typeof textarea.selectionStart === "number" ? textarea.selectionStart : value.length;
  const end = typeof textarea.selectionEnd === "number" ? textarea.selectionEnd : start;
  const nextValue = value.slice(0, start) + textToInsert + value.slice(end);
  textarea.value = nextValue;
  const cursorStart =
    selectStartOffset !== null ? start + selectStartOffset : start + textToInsert.length;
  const cursorEnd =
    selectEndOffset !== null ? start + selectEndOffset : cursorStart;
  textarea.focus();
  textarea.setSelectionRange?.(cursorStart, cursorEnd);
  return nextValue;
}

function applyLinePrefix(textarea, prefix) {
  const value = textarea.value;
  const pos = typeof textarea.selectionStart === "number" ? textarea.selectionStart : value.length;
  const lineStart = value.lastIndexOf("\n", Math.max(0, pos - 1)) + 1;
  const nextValue = value.slice(0, lineStart) + prefix + value.slice(lineStart);
  textarea.value = nextValue;
  const nextCursor = pos + prefix.length;
  textarea.focus();
  textarea.setSelectionRange?.(nextCursor, nextCursor);
  return nextValue;
}

function wrapSelection(textarea, before, after, placeholder) {
  const value = textarea.value;
  const start = typeof textarea.selectionStart === "number" ? textarea.selectionStart : value.length;
  const end = typeof textarea.selectionEnd === "number" ? textarea.selectionEnd : start;
  const selected = value.slice(start, end) || placeholder;
  const inserted = `${before}${selected}${after}`;
  const nextValue = value.slice(0, start) + inserted + value.slice(end);
  textarea.value = nextValue;
  textarea.focus();
  textarea.setSelectionRange?.(start + before.length, start + before.length + selected.length);
  return nextValue;
}

function insertSecretBlockAtCursor(textarea, serializedBlock) {
  const value = textarea.value;
  const start = typeof textarea.selectionStart === "number" ? textarea.selectionStart : value.length;
  const end = typeof textarea.selectionEnd === "number" ? textarea.selectionEnd : start;
  const before = value.slice(0, start);
  const after = value.slice(end);
  const leading = before.length === 0 || before.endsWith("\n") ? "" : "\n";
  const trailing = after.length === 0 || after.startsWith("\n") ? "" : "\n";
  const blockWithBounds = `${leading}${serializedBlock}${trailing}`;
  const nextValue = before + blockWithBounds + after;
  textarea.value = nextValue;
  const caret = before.length + blockWithBounds.length;
  textarea.focus();
  textarea.setSelectionRange?.(caret, caret);
  return nextValue;
}

function openLinkModal(textarea, onApplied) {
  const start = typeof textarea.selectionStart === "number" ? textarea.selectionStart : 0;
  const end = typeof textarea.selectionEnd === "number" ? textarea.selectionEnd : start;
  const selectedText = textarea.value.slice(start, end);

  openModal({
    ariaLabel: t("editor.toolbar.link"),
    buildContent(dialog, close) {
      const textInput = el("input", {
        id: "link-modal-text",
        type: "text",
        class: "input",
        value: selectedText,
        placeholder: t("editor.link.promptText"),
      });
      const urlInput = el("input", {
        id: "link-modal-url",
        type: "url",
        class: "input input-mono",
        placeholder: t("editor.link.promptUrl"),
      });
      const errorSlot = buildErrorSlot();

      const form = el(
        "form",
        {
          class: "auth-form",
          onSubmit: (e) => {
            e.preventDefault();
            const rawUrl = urlInput.value.trim();
            if (!SAFE_LINK_RE.test(rawUrl)) {
              showSlotError(errorSlot, t("editor.link.invalidUrl"));
              return;
            }
            let safeHref = rawUrl;
            try {
              const parsed = new URL(rawUrl);
              if (
                parsed.protocol !== "https:" &&
                parsed.protocol !== "http:" &&
                parsed.protocol !== "mailto:"
              ) {
                showSlotError(errorSlot, t("editor.link.invalidUrl"));
                return;
              }
              safeHref = parsed.href;
            } catch {
              showSlotError(errorSlot, t("editor.link.invalidUrl"));
              return;
            }
            const label = textInput.value.trim() || safeHref;
            const nextMd = insertTextIntoTextarea(textarea, `[${label}](${safeHref})`);
            close();
            onApplied?.(nextMd);
          },
        },
        el(
          "div",
          { class: "modal-header" },
          el("h2", { class: "modal-title", text: t("editor.toolbar.link") }),
          el(
            "button",
            {
              type: "button",
              class: "icon-btn",
              "aria-label": t("common.close"),
              onClick: close,
            },
            createIcon("x", "icon-sm"),
          ),
        ),
        el(
          "div",
          { class: "modal-body" },
          el(
            "div",
            { class: "field" },
            el("label", { class: "field-label", for: "link-modal-text", text: t("editor.link.promptText") }),
            textInput,
          ),
          el(
            "div",
            { class: "field" },
            el("label", { class: "field-label", for: "link-modal-url", text: t("editor.link.promptUrl") }),
            urlInput,
          ),
          errorSlot,
        ),
        el(
          "div",
          { class: "modal-footer" },
          el("button", { type: "button", class: "btn btn-secondary", text: t("common.cancel"), onClick: close }),
          el("button", { type: "submit", class: "btn btn-primary", text: t("common.confirm") }),
        ),
      );
      dialog.appendChild(form);
      return urlInput;
    },
  });
}

function openSecretModal({ mode = "create", initialLabel = "", initialValue = "", onSave }) {
  const isEdit = mode === "edit";
  let currentLabel = String(initialLabel ?? "");
  let currentValue = String(initialValue ?? "");
  let multiline = currentValue.includes("\n");
  let revealed = false;

  openModal({
    ariaLabel: isEdit ? t("secret.modal.editTitle") : t("secret.modal.createTitle"),
    buildContent(dialog, close) {
      const labelInput = el("input", {
        id: "secret-modal-label",
        type: "text",
        class: "input",
        value: currentLabel,
        placeholder: t("secret.modal.labelPlaceholder"),
        onInput: (e) => {
          currentLabel = e.target.value;
        },
      });

      let activeValueInput = null;
      const valueSlot = el("div", { class: "field" });
      const multilineToggle = el("input", {
        id: "secret-modal-multiline",
        type: "checkbox",
        checked: multiline,
        onChange: (e) => {
          if (activeValueInput && activeValueInput.isConnected) {
            currentValue = activeValueInput.value;
          }
          multiline = Boolean(e.target.checked);
          if (!isEdit && multiline) {
            revealed = true;
          }
          renderValueControl();
        },
      });

      function renderValueControl() {
        if (activeValueInput && activeValueInput.isConnected) {
          currentValue = activeValueInput.value;
        }
        activeValueInput = null;
        valueSlot.replaceChildren();
        const headerRow = el(
          "div",
          { class: "settings-row" },
          el("label", {
            class: "field-label",
            for: "secret-modal-value",
            text: t("secret.modal.valueField"),
          }),
          el(
            "label",
            { class: "checkbox-row" },
            multilineToggle,
            el("span", { text: getLang() === "bg" ? "Многоредов текст" : "Multi-line" }),
          ),
        );
        valueSlot.appendChild(headerRow);

        const toggleRevealBtn = el(
          "button",
          {
            type: "button",
            class: "btn btn-ghost btn-sm",
            "aria-label": revealed ? t("secret.hide") : t("secret.reveal"),
            onClick: () => {
              revealed = !revealed;
              renderValueControl();
            },
          },
          createIcon(revealed ? "eye-off" : "eye", "icon-xs"),
          el("span", { text: revealed ? t("secret.hide") : t("secret.reveal") }),
        );

        if (multiline) {
          if (revealed) {
            const area = el("textarea", {
              id: "secret-modal-value",
              class: "textarea textarea-mono",
              rows: "5",
              placeholder: t("secret.modal.valuePlaceholder"),
              value: currentValue,
              onInput: (e) => {
                currentValue = e.target.value;
              },
            });
            activeValueInput = area;
            valueSlot.appendChild(area);
            valueSlot.appendChild(el("div", { class: "action-row" }, toggleRevealBtn));
            return area;
          }
          const maskedBox = el(
            "div",
            { class: "secret-card-body" },
            el("pre", {
              class: "secret-card-value is-masked",
              text: t("secret.maskedValue"),
            }),
          );
          valueSlot.appendChild(
            el("div", { class: "secret-card" }, maskedBox),
          );
          valueSlot.appendChild(el("div", { class: "action-row" }, toggleRevealBtn));
          return toggleRevealBtn;
        }

        const singleInput = el("input", {
          id: "secret-modal-value",
          class: "input input-mono",
          type: revealed ? "text" : "password",
          autocomplete: "off",
          placeholder: t("secret.modal.valuePlaceholder"),
          value: currentValue,
          onInput: (e) => {
            currentValue = e.target.value;
          },
        });
        activeValueInput = singleInput;

        const eyeBtn = el(
          "button",
          {
            type: "button",
            class: "input-action-btn",
            "aria-label": revealed ? t("secret.hide") : t("secret.reveal"),
            title: revealed ? t("secret.hide") : t("secret.reveal"),
            onClick: () => {
              revealed = !revealed;
              singleInput.type = revealed ? "text" : "password";
              const nextLabel = revealed ? t("secret.hide") : t("secret.reveal");
              eyeBtn.setAttribute("aria-label", nextLabel);
              eyeBtn.setAttribute("title", nextLabel);
              eyeBtn.replaceChildren(createIcon(revealed ? "eye-off" : "eye", "icon-sm"));
              singleInput.focus();
            },
          },
          createIcon(revealed ? "eye-off" : "eye", "icon-sm"),
        );

        valueSlot.appendChild(el("div", { class: "input-with-action" }, singleInput, eyeBtn));
        return singleInput;
      }

      const initialFocusEl = renderValueControl();

      const form = el(
        "form",
        {
          class: "auth-form",
          onSubmit: (e) => {
            e.preventDefault();
            const finalLabel = labelInput.value;
            const finalValue =
              activeValueInput && activeValueInput.isConnected
                ? activeValueInput.value
                : currentValue;
            onSave?.({ label: finalLabel, value: finalValue });
            close();
          },
        },
        el(
          "div",
          { class: "modal-header" },
          el("h2", {
            class: "modal-title",
            text: isEdit ? t("secret.modal.editTitle") : t("secret.modal.createTitle"),
          }),
          el(
            "button",
            {
              type: "button",
              class: "icon-btn",
              "aria-label": t("common.close"),
              onClick: close,
            },
            createIcon("x", "icon-sm"),
          ),
        ),
        el(
          "div",
          { class: "modal-body" },
          el(
            "div",
            { class: "field" },
            el("label", {
              class: "field-label",
              for: "secret-modal-label",
              text: t("secret.modal.labelField"),
            }),
            labelInput,
          ),
          valueSlot,
        ),
        el(
          "div",
          { class: "modal-footer" },
          el("button", {
            type: "button",
            class: "btn btn-secondary",
            text: t("common.cancel"),
            onClick: close,
          }),
          el("button", {
            type: "submit",
            class: "btn btn-primary",
            text: isEdit ? t("secret.modal.update") : t("secret.modal.insert"),
          }),
        ),
      );

      dialog.appendChild(form);
      return isEdit ? labelInput : initialFocusEl;
    },
  });
}

function renderSourceSecretsFooter(footerEl, note, onAddSecret) {
  if (!footerEl || !note) {
    return;
  }
  const count = countNoteSecrets(note.markdown || "");
  const canAdd = !note.trashed && typeof onAddSecret === "function";
  footerEl.setAttribute("data-secrets-count", String(count));

  const buildAddBtn = () =>
    el(
      "button",
      {
        type: "button",
        class: "btn btn-secondary btn-sm note-secrets-add-btn",
        "aria-label": t("secret.section.addAction"),
        onClick: () => onAddSecret(),
      },
      createIcon("lock", "icon-xs"),
      el("span", { class: "btn-label", text: t("secret.section.addAction") }),
    );

  const divider = el("hr", { class: "md-hr note-secrets-divider" });
  const header = el(
    "div",
    { class: "note-secrets-header" },
    el(
      "div",
      { class: "note-secrets-heading" },
      createIcon("lock", "icon-xs"),
      el("span", {
        class: "note-secrets-title",
        text: count > 0 ? t("secret.section.count", { count }) : t("secret.section.title"),
      }),
    ),
    count > 0 && canAdd ? buildAddBtn() : null,
  );

  if (count === 0) {
    const emptyBox = el(
      "div",
      { class: "note-secrets-empty" },
      el(
        "div",
        { class: "note-secrets-empty-copy" },
        el("p", { class: "note-secrets-empty-title", text: t("secret.section.emptyTitle") }),
        el("p", { class: "note-secrets-empty-hint", text: t("secret.section.emptyHint") }),
      ),
      canAdd ? buildAddBtn() : null,
    );
    footerEl.replaceChildren(divider, header, emptyBox);
    return;
  }

  footerEl.replaceChildren(divider, header);
}

function renderPreviewContent(previewContent, note, textarea, actions, onAddSecret = null) {
  if (!previewContent || !note) {
    return;
  }
  runPreviewCleanups();

  const doc = globalThis.document;
  const fragment = renderMarkdownToDOM(note.markdown || "", {
    document: doc,
    createIcon,
    readOnly: Boolean(note.trashed),
    onAddSecret: !note.trashed && typeof onAddSecret === "function" ? onAddSecret : undefined,
    registerCleanup: (fn) => editorState.previewCleanups.push(fn),
    onToggleCheckbox: (checkboxIndex) => {
      if (note.trashed) return;
      const nextMd = toggleCheckboxAtIndex(note.markdown || "", checkboxIndex);
      if (nextMd === note.markdown) return;
      note.markdown = nextMd;
      note.updatedAt = new Date().toISOString();
      if (textarea) {
        textarea.value = nextMd;
      }
      renderPreviewContent(previewContent, note, textarea, actions, onAddSecret);
      markNoteEdited(note.id, actions, { immediateSave: true });
    },
    onCopySecret: ({ value, clearAfterMs }) => {
      if (typeof globalThis.navigator?.clipboard?.writeText !== "function") {
        actions?.onToast?.(t("error.generic"), "error");
        return;
      }
      const delayMs =
        typeof clearAfterMs === "number" && clearAfterMs >= 0
          ? clearAfterMs
          : CLIPBOARD_CLEAR_MS;
      const seconds = Math.max(1, Math.round(delayMs / 1000));

      Promise.resolve(globalThis.navigator.clipboard.writeText(String(value ?? "")))
        .then(() => {
          actions?.onToast?.(t("secret.copiedToast", { seconds }), "info");
          if (editorState.clipboardTimerId !== null) {
            globalThis.clearTimeout(editorState.clipboardTimerId);
          }
          editorState.clipboardTimerId = globalThis.setTimeout(() => {
            editorState.clipboardTimerId = null;
            if (!doc || typeof doc.hasFocus !== "function" || doc.hasFocus()) {
              Promise.resolve(globalThis.navigator.clipboard.writeText("")).catch(() => {});
            }
            actions?.onToast?.(t("toast.clipboardCleared"), "info");
          }, delayMs);
        })
        .catch(() => {
          actions?.onToast?.(t("error.generic"), "error");
        });
    },
    onCopyCode: (code) => {
      if (typeof globalThis.navigator?.clipboard?.writeText !== "function") {
        actions?.onToast?.(t("error.generic"), "error");
        return;
      }
      Promise.resolve(globalThis.navigator.clipboard.writeText(String(code ?? "")))
        .then(() => {
          actions?.onToast?.(t("toast.codeCopied"), "success");
        })
        .catch(() => {
          actions?.onToast?.(t("error.generic"), "error");
        });
    },
    onEditSecret: ({ index, label, value }) => {
      if (note.trashed) return;
      openSecretModal({
        mode: "edit",
        initialLabel: label,
        initialValue: value,
        onSave: ({ label: nextLabel, value: nextValue }) => {
          const nextMd = replaceSecretBlock(note.markdown || "", index, {
            label: nextLabel,
            value: nextValue,
          });
          note.markdown = nextMd;
          note.updatedAt = new Date().toISOString();
          if (textarea) {
            textarea.value = nextMd;
          }
          renderSourceSecretsFooter(editorState.refs?.sourceSecretsFooter, note, onAddSecret);
          renderPreviewContent(previewContent, note, textarea, actions, onAddSecret);
          markNoteEdited(note.id, actions, { immediateSave: true });
        },
      });
    },
  });

  previewContent.replaceChildren(fragment);
}

function populateFolderOptions(folderSelect, note) {
  if (!folderSelect || !note) return;
  const options = [
    el("option", {
      value: "",
      text: `${t("editor.folder")}: ${t("sidebar.unfiled")}`,
    }),
  ];
  for (const folder of store.getSortedFolders()) {
    options.push(
      el("option", {
        value: folder.id,
        text: folder.name,
      }),
    );
  }
  folderSelect.replaceChildren(...options);
  folderSelect.value = note.folderId && store.folders.has(note.folderId) ? note.folderId : "";
}

function renderTagsRow(tagsRow, note, actions) {
  if (!tagsRow || !note) return;
  const tags = Array.isArray(note.tags) ? note.tags : [];
  const children = tags.map((tag) =>
    el(
      "span",
      { class: "tag-pill" },
      el("span", { text: `#${tag}` }),
      !note.trashed
        ? el(
            "button",
            {
              type: "button",
              class: "tag-remove-btn",
              title: t("editor.removeTag", { tag }),
              "aria-label": t("editor.removeTag", { tag }),
              onClick: () => {
                note.tags = tags.filter((existing) => existing !== tag);
                note.updatedAt = new Date().toISOString();
                renderTagsRow(tagsRow, note, actions);
                markNoteEdited(note.id, actions, { immediateSave: true });
              },
            },
            createIcon("x", "icon-xs"),
          )
        : null,
    ),
  );

  if (!note.trashed) {
    const addInput = el("input", {
      type: "text",
      class: "tag-add-input",
      placeholder: t("editor.addTagPlaceholder"),
      "aria-label": t("editor.tags"),
    });
    const commitTag = () => {
      const cleaned = addInput.value.replace(/^#+/, "").trim();
      addInput.value = "";
      if (!cleaned) return;
      const current = Array.isArray(note.tags) ? note.tags : [];
      if (current.includes(cleaned)) return;
      note.tags = [...current, cleaned];
      note.updatedAt = new Date().toISOString();
      renderTagsRow(tagsRow, note, actions);
      markNoteEdited(note.id, actions, { immediateSave: true });
    };
    addInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === ",") {
        e.preventDefault();
        commitTag();
      }
    });
    addInput.addEventListener("blur", commitTag);
    children.push(addInput);
  }

  tagsRow.replaceChildren(...children);
}

function applyModeToEditorRefs(refs, mode, note, textarea, actions) {
  if (!refs) return;
  refs.bodyWrap.classList.remove("mode-edit", "mode-split", "mode-preview");
  refs.bodyWrap.classList.add(`mode-${mode}`);

  for (const [btnMode, btn] of Object.entries(refs.modeButtons)) {
    btn.classList.toggle("active", btnMode === mode);
    btn.setAttribute("aria-pressed", btnMode === mode ? "true" : "false");
  }

  if (refs.toolbar) {
    refs.toolbar.classList.toggle("hidden", mode === "preview" || Boolean(note.trashed));
  }

  renderSourceSecretsFooter(refs.sourceSecretsFooter, note, refs.onAddSecret);

  if (mode === "split" || mode === "preview") {
    renderPreviewContent(refs.previewContent, note, textarea, actions, refs.onAddSecret);
  } else {
    runPreviewCleanups();
  }
}

/**
 * Render the Markdown & Secret Block editor into #editor-pane.
 *
 * @param {HTMLElement} container
 * @param {object} [actions]
 */
export function renderEditor(container, actions = {}) {
  if (!container) {
    return;
  }
  editorState.container = container;
  editorState.actions = actions;

  if (!store.vaultKey) {
    cleanupEditor({ clearClipboard: false });
    container.replaceChildren();
    return;
  }

  const note = store.activeNoteId ? store.notes.get(store.activeNoteId) : null;
  const lang = getLang();
  const mode =
    typeof actions?.getEditorMode === "function" ? actions.getEditorMode() : "split";

  if (!note) {
    runPreviewCleanups();
    editorState.mountedNoteId = null;
    editorState.mountedNoteRef = null;
    editorState.mountedLang = lang;
    editorState.mountedTrashed = null;
    editorState.refs = null;

    const backBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-ghost btn-sm mobile-only",
        onClick: () => actions?.onMobileBack?.(),
      },
      createIcon("chevron-left", "icon-sm"),
      el("span", { text: t("common.back") }),
    );

    const newNoteBtn =
      store.activeView !== "trash" && typeof actions?.onCreateNote === "function"
        ? el(
            "button",
            {
              type: "button",
              class: "btn btn-primary",
              onClick: () => actions.onCreateNote(),
            },
            createIcon("plus", "icon-sm"),
            el("span", { text: t("notelist.newNote") }),
          )
        : null;

    container.replaceChildren(
      el(
        "div",
        { class: "editor-empty" },
        backBtn,
        el("span", { class: "brand-mark brand-mark-lg" }, createIcon("file-text", "icon-md")),
        el("h2", { class: "editor-empty-title", text: t("editor.emptyTitle") }),
        el("p", { class: "editor-empty-subtitle", text: t("editor.emptySubtitle") }),
        el("span", { class: "badge badge-aes", text: t("app.badge.zk") }),
        newNoteBtn,
      ),
    );
    return;
  }

  // Same note & same language/trashed state: patch non-input chrome without stealing cursor focus.
  if (
    editorState.mountedNoteId === note.id &&
    editorState.mountedNoteRef === note &&
    editorState.mountedLang === lang &&
    editorState.mountedTrashed === Boolean(note.trashed) &&
    editorState.refs?.root?.isConnected
  ) {
    const refs = editorState.refs;
    updateStatusPill(refs.statusPill, getNoteStatus(note.id));
    updateConflictBanner(note.id);
    populateFolderOptions(refs.folderSelect, note);
    renderTagsRow(refs.tagsRow, note, actions);
    syncPinButton(refs.pinBtn, note.pinned);

    if (editorState.mountedMode !== mode) {
      editorState.mountedMode = mode;
      applyModeToEditorRefs(refs, mode, note, refs.textarea, actions);
    }
    return;
  }

  // Switching away from a different note: clear active secret reveals and flush pending save.
  if (editorState.mountedNoteId && editorState.mountedNoteId !== note.id) {
    const previousId = editorState.mountedNoteId;
    runPreviewCleanups();
    if (editorState.saveTimers.has(previousId)) {
      persistNote(previousId, actions);
    }
  }

  editorState.mountedNoteId = note.id;
  editorState.mountedNoteRef = note;
  editorState.mountedLang = lang;
  editorState.mountedTrashed = Boolean(note.trashed);
  editorState.mountedMode = mode;

  const backBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-ghost btn-sm mobile-only",
      onClick: () => actions?.onMobileBack?.(),
    },
    createIcon("chevron-left", "icon-sm"),
    el("span", { text: t("common.back") }),
  );

  const statusPill = el("span", { class: "save-status", "aria-live": "polite" });
  updateStatusPill(statusPill, getNoteStatus(note.id));

  const modeButtons = {};
  const modeSegmented = el("div", { class: "segmented", role: "group" });
  for (const [modeKey, iconName, labelKey] of [
    ["edit", "edit", "editor.mode.edit"],
    ["split", "columns", "editor.mode.split"],
    ["preview", "eye", "editor.mode.preview"],
  ]) {
    const btn = el(
      "button",
      {
        type: "button",
        class: mode === modeKey ? "segmented-btn active" : "segmented-btn",
        "aria-pressed": mode === modeKey ? "true" : "false",
        title: `${t(labelKey)} (⌘E)`,
        onClick: () => actions?.onSetEditorMode?.(modeKey),
      },
      createIcon(iconName, "icon-xs"),
      el("span", { text: t(labelKey) }),
    );
    modeButtons[modeKey] = btn;
    modeSegmented.appendChild(btn);
  }

  const pinBtn = el(
    "button",
    {
      type: "button",
      class: "icon-btn",
      disabled: Boolean(note.trashed),
      onClick: () => {
        if (note.trashed) return;
        note.pinned = !note.pinned;
        note.updatedAt = new Date().toISOString();
        syncPinButton(pinBtn, note.pinned);
        markNoteEdited(note.id, actions, { immediateSave: true });
      },
    },
    createIcon("pin", "icon-sm"),
  );
  syncPinButton(pinBtn, note.pinned);

  const trashBtn = !note.trashed
    ? el(
        "button",
        {
          type: "button",
          class: "icon-btn",
          title: t("editor.moveToTrash"),
          "aria-label": t("editor.moveToTrash"),
          onClick: async () => {
            if (getNoteStatus(note.id).state === "conflict") {
              actions?.onToast?.(t("error.conflict"), "warning");
              return;
            }
            const prevTrashed = note.trashed;
            const prevTrashedAt = note.trashedAt;
            const prevUpdatedAt = note.updatedAt;
            note.trashed = true;
            note.trashedAt = new Date().toISOString();
            note.updatedAt = note.trashedAt;
            const saved = await persistNote(note.id, actions);
            if (!saved) {
              note.trashed = prevTrashed;
              note.trashedAt = prevTrashedAt;
              note.updatedAt = prevUpdatedAt;
              updateConflictBanner(note.id);
              return;
            }
            const remaining = store.getFilteredNotes();
            store.activeNoteId = remaining.length > 0 ? remaining[0].id : null;
            if (!store.activeNoteId) {
              actions?.onMobileBack?.();
            }
            store.notify();
          },
        },
        createIcon("trash", "icon-sm"),
      )
    : null;

  const version = typeof actions?.getAppVersion === "function" ? actions.getAppVersion() : "";
  const mobileVersionBadge = version
    ? el("span", {
        class: "badge badge-version mobile-only",
        text: version,
        title: t("app.version", { version }),
      })
    : null;

  const topbar = el(
    "div",
    { class: "editor-topbar" },
    el("div", { class: "editor-topbar-left" }, backBtn, statusPill, mobileVersionBadge),
    el("div", { class: "editor-topbar-right" }, modeSegmented, pinBtn, trashBtn),
  );

  const bannerSlot = el("div");

  // Metadata Bar
  const folderSelect = el("select", {
    class: "select editor-folder-select",
    "aria-label": t("editor.folder"),
    disabled: Boolean(note.trashed),
    onChange: () => {
      note.folderId = folderSelect.value || null;
      note.updatedAt = new Date().toISOString();
      markNoteEdited(note.id, actions, { immediateSave: true });
    },
  });
  populateFolderOptions(folderSelect, note);

  const tagsRow = el("div", { class: "editor-tags-row" });
  renderTagsRow(tagsRow, note, actions);

  const metaBar = el("div", { class: "editor-meta-bar" }, folderSelect, tagsRow);

  // Title & Body Controls
  const titleInput = el("input", {
    type: "text",
    class: "editor-title-input",
    placeholder: t("editor.titlePlaceholder"),
    "aria-label": t("editor.titlePlaceholder"),
    value: note.title || "",
    readOnly: Boolean(note.trashed),
  });

  const textarea = el("textarea", {
    class: "editor-textarea",
    placeholder: t("editor.bodyPlaceholder"),
    "aria-label": t("editor.bodyPlaceholder"),
    value: note.markdown || "",
    readOnly: Boolean(note.trashed),
  });

  const previewContent = el("div", { class: "md-preview-content" });
  const sourceSecretsFooter = el("section", {
    class: "note-secrets-section editor-source-secrets-footer",
  });

  let openAppendSecret = null;

  const handleMarkdownMutation = (nextMd, { immediateSave = false } = {}) => {
    note.markdown = nextMd;
    note.updatedAt = new Date().toISOString();
    renderSourceSecretsFooter(sourceSecretsFooter, note, openAppendSecret);
    const activeMode =
      typeof actions?.getEditorMode === "function" ? actions.getEditorMode() : mode;
    if (activeMode === "split" || activeMode === "preview") {
      renderPreviewContent(previewContent, note, textarea, actions, openAppendSecret);
    }
    markNoteEdited(note.id, actions, { immediateSave });
  };

  openAppendSecret = () => {
    if (note.trashed) return;
    openSecretModal({
      mode: "create",
      onSave: ({ label, value }) => {
        const nextMd = appendSecretBlock(note.markdown || "", { label, value });
        textarea.value = nextMd;
        handleMarkdownMutation(nextMd, { immediateSave: true });
      },
    });
  };

  titleInput.addEventListener("input", () => {
    if (note.trashed) return;
    note.title = titleInput.value;
    note.updatedAt = new Date().toISOString();
    markNoteEdited(note.id, actions);
  });

  textarea.addEventListener("input", () => {
    if (note.trashed) return;
    handleMarkdownMutation(textarea.value);
  });

  // Formatting Toolbar
  const makeToolbarBtn = (label, iconName, title, onClick, extraClass = "") =>
    el(
      "button",
      {
        type: "button",
        class: extraClass ? `toolbar-btn ${extraClass}` : "toolbar-btn",
        title,
        "aria-label": title,
        onClick,
      },
      iconName ? createIcon(iconName, "icon-xs") : null,
      label ? el("span", { text: label }) : null,
    );

  const toolbar = el(
    "div",
    { class: "editor-toolbar" },
    makeToolbarBtn("H1", null, t("editor.toolbar.h1"), () =>
      handleMarkdownMutation(applyLinePrefix(textarea, "# ")),
    ),
    makeToolbarBtn("H2", null, t("editor.toolbar.h2"), () =>
      handleMarkdownMutation(applyLinePrefix(textarea, "## ")),
    ),
    makeToolbarBtn("H3", null, t("editor.toolbar.h3"), () =>
      handleMarkdownMutation(applyLinePrefix(textarea, "### ")),
    ),
    el("span", { class: "toolbar-divider", "aria-hidden": "true" }),
    makeToolbarBtn(null, "bold", t("editor.toolbar.bold"), () =>
      handleMarkdownMutation(wrapSelection(textarea, "**", "**", "bold")),
    ),
    makeToolbarBtn(null, "italic", t("editor.toolbar.italic"), () =>
      handleMarkdownMutation(wrapSelection(textarea, "*", "*", "italic")),
    ),
    makeToolbarBtn(null, "strikethrough", t("editor.toolbar.strike"), () =>
      handleMarkdownMutation(wrapSelection(textarea, "~~", "~~", "text")),
    ),
    el("span", { class: "toolbar-divider", "aria-hidden": "true" }),
    makeToolbarBtn(null, "list", t("editor.toolbar.bulletList"), () =>
      handleMarkdownMutation(applyLinePrefix(textarea, "- ")),
    ),
    makeToolbarBtn(null, "check-square", t("editor.toolbar.checklist"), () =>
      handleMarkdownMutation(applyLinePrefix(textarea, "- [ ] ")),
    ),
    makeToolbarBtn(null, "code", t("editor.toolbar.codeBlock"), () =>
      handleMarkdownMutation(wrapSelection(textarea, "```\n", "\n```", "code")),
    ),
    makeToolbarBtn(null, "quote", t("editor.toolbar.quote"), () =>
      handleMarkdownMutation(applyLinePrefix(textarea, "> ")),
    ),
    makeToolbarBtn(null, "link", t("editor.toolbar.link"), () =>
      openLinkModal(textarea, (nextMd) => handleMarkdownMutation(nextMd)),
    ),
    makeToolbarBtn(
      t("editor.toolbar.addSecret"),
      "lock",
      t("editor.toolbar.addSecret"),
      () => {
        openSecretModal({
          mode: "create",
          onSave: ({ label, value }) => {
            const block = serializeSecretBlock({ label, value });
            const nextMd = insertSecretBlockAtCursor(textarea, block);
            handleMarkdownMutation(nextMd, { immediateSave: true });
          },
        });
      },
      "btn-add-secret",
    ),
  );

  const bodyWrap = el(
    "div",
    { class: `editor-body-wrap mode-${mode}` },
    el("div", { class: "editor-title-wrap" }, titleInput),
    el(
      "div",
      { class: "editor-panes" },
      el(
        "div",
        { class: "editor-source-pane" },
        el("div", { class: "editor-source-inner" }, textarea, sourceSecretsFooter),
      ),
      el(
        "div",
        { class: "editor-preview-pane" },
        el("div", { class: "editor-preview-inner" }, previewContent),
      ),
    ),
  );

  editorState.refs = {
    root: topbar,
    statusPill,
    bannerSlot,
    folderSelect,
    tagsRow,
    toolbar,
    bodyWrap,
    titleInput,
    textarea,
    sourceSecretsFooter,
    onAddSecret: openAppendSecret,
    previewContent,
    pinBtn,
    modeButtons,
  };

  updateConflictBanner(note.id);
  applyModeToEditorRefs(editorState.refs, mode, note, textarea, actions);

  // Mount children directly into container (which already carries .editor-pane).
  container.replaceChildren(topbar, bannerSlot, metaBar, toolbar, bodyWrap);
}
