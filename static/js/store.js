/**
 * Strictly RAM-only reactive vault state store.
 * Sensitive keys and decrypted contents are never written to persistent browser storage.
 */

const listeners = new Set();

function noteContainsSecretBlock(markdown) {
  if (typeof markdown !== "string" || !markdown.includes(":::secret")) {
    return false;
  }
  const lines = markdown.split(/\r?\n/);
  let inCodeFence = false;
  let inSecretBlock = false;

  for (const line of lines) {
    if (!inSecretBlock && /^```/.test(line)) {
      inCodeFence = !inCodeFence;
      continue;
    }
    if (inCodeFence) {
      continue;
    }
    if (!inSecretBlock) {
      if (/^:::secret(?:\s|$)/.test(line)) {
        inSecretBlock = true;
      }
    } else if (/^:::\s*$/.test(line)) {
      return true;
    }
  }
  return false;
}

function isSecretNote(note) {
  if (!note) {
    return false;
  }
  if (typeof note.hasSecrets === "boolean") {
    return note.hasSecrets;
  }
  return noteContainsSecretBlock(note.markdown);
}

function parseTimestamp(value) {
  if (!value) {
    return 0;
  }
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : 0;
}

export const store = {
  vaultKey: null,
  kdfParams: null,
  wrappedVaultKeyPassphrase: null,
  notes: new Map(),
  folders: new Map(),
  activeView: "all",
  activeFolderId: null,
  activeTag: null,
  activeNoteId: null,

  /**
   * Subscribe to store updates. Returns an unsubscribe callback.
   */
  subscribe(fn) {
    if (typeof fn !== "function") {
      throw new TypeError("Subscriber must be a function");
    }
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  },

  /**
   * Notify all active subscribers of a state change.
   */
  notify() {
    for (const fn of Array.from(listeners)) {
      fn(store);
    }
  },

  /**
   * Clear the unlocked VaultKey and all decrypted notes/folders from RAM immediately.
   */
  wipeSecrets() {
    store.vaultKey = null;
    store.kdfParams = null;
    store.wrappedVaultKeyPassphrase = null;
    store.notes.clear();
    store.folders.clear();
    store.activeView = "all";
    store.activeFolderId = null;
    store.activeTag = null;
    store.activeNoteId = null;
    store.notify();
  },

  setView(view) {
    store.activeView = view;
    store.activeFolderId = null;
    store.activeTag = null;
    store.notify();
  },

  setFolder(folderId) {
    store.activeView = "all";
    store.activeFolderId = folderId;
    store.activeTag = null;
    store.notify();
  },

  setTag(tag) {
    store.activeView = "all";
    store.activeFolderId = null;
    store.activeTag = tag;
    store.notify();
  },

  setActiveNote(noteId) {
    store.activeNoteId = noteId;
    store.notify();
  },

  upsertNote(note) {
    store.notes.set(note.id, note);
    store.notify();
  },

  removeNote(id) {
    store.notes.delete(id);
    if (store.activeNoteId === id) {
      store.activeNoteId = null;
    }
    store.notify();
  },

  upsertFolder(folder) {
    store.folders.set(folder.id, folder);
    store.notify();
  },

  removeFolder(id) {
    store.folders.delete(id);
    if (store.activeFolderId === id) {
      store.activeFolderId = null;
    }
    store.notify();
  },

  /**
   * Return notes matching the active view/folder/tag filter,
   * sorted with pinned notes first, then updatedAt descending.
   */
  getFilteredNotes() {
    const result = [];
    for (const note of store.notes.values()) {
      if (store.activeView === "trash") {
        if (!note.trashed) {
          continue;
        }
      } else {
        if (note.trashed) {
          continue;
        }
        if (store.activeView === "pinned" && !note.pinned) {
          continue;
        }
        if (store.activeView === "secrets" && !isSecretNote(note)) {
          continue;
        }
        if (store.activeFolderId !== null && store.activeFolderId !== undefined) {
          if (store.activeFolderId === "__unfiled__") {
            if (note.folderId) {
              continue;
            }
          } else if (note.folderId !== store.activeFolderId) {
            continue;
          }
        }
        if (store.activeTag !== null && store.activeTag !== undefined) {
          if (!Array.isArray(note.tags) || !note.tags.includes(store.activeTag)) {
            continue;
          }
        }
      }
      result.push(note);
    }

    result.sort((a, b) => {
      const pinDiff = (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0);
      if (pinDiff !== 0) {
        return pinDiff;
      }
      const timeDiff = parseTimestamp(b.updatedAt) - parseTimestamp(a.updatedAt);
      if (timeDiff !== 0) {
        return timeDiff;
      }
      return String(a.id).localeCompare(String(b.id));
    });

    return result;
  },

  /**
   * Aggregate non-trashed tag frequencies sorted alphabetically by tag name.
   * @returns {Map<string, number>}
   */
  getTagCounts() {
    const counts = new Map();
    for (const note of store.notes.values()) {
      if (note.trashed || !Array.isArray(note.tags)) {
        continue;
      }
      const uniqueTags = new Set();
      for (const rawTag of note.tags) {
        const tag = typeof rawTag === "string" ? rawTag.trim() : "";
        if (tag) {
          uniqueTags.add(tag);
        }
      }
      for (const tag of uniqueTags) {
        counts.set(tag, (counts.get(tag) || 0) + 1);
      }
    }

    const sorted = new Map();
    const keys = Array.from(counts.keys()).sort((a, b) => a.localeCompare(b));
    for (const key of keys) {
      sorted.set(key, counts.get(key));
    }
    return sorted;
  },

  /**
   * Return summary counts for sidebar built-in views.
   */
  getViewCounts() {
    let all = 0;
    let pinned = 0;
    let secrets = 0;
    let trash = 0;
    let unfiled = 0;

    for (const note of store.notes.values()) {
      if (note.trashed) {
        trash += 1;
        continue;
      }
      all += 1;
      if (note.pinned) {
        pinned += 1;
      }
      if (isSecretNote(note)) {
        secrets += 1;
      }
      if (!note.folderId) {
        unfiled += 1;
      }
    }

    return { all, pinned, secrets, trash, unfiled };
  },

  /**
   * Return folders sorted by sortOrder ascending, then name alphabetically.
   */
  getSortedFolders() {
    return Array.from(store.folders.values()).sort((a, b) => {
      const orderDiff = (a.sortOrder ?? 0) - (b.sortOrder ?? 0);
      if (orderDiff !== 0) {
        return orderDiff;
      }
      return String(a.name || "").localeCompare(String(b.name || ""));
    });
  },
};
