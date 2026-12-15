/**
 * Command Palette (⌘K / Ctrl+K): Instant client-side search across decrypted titles,
 * sanitized body text, tags, and secret block labels (NEVER secret values), plus Quick Actions.
 *
 * Security invariants:
 * - Pure DOM construction only; zero raw HTML parsing, inline styles, or external URLs.
 * - Secret values inside :::secret blocks are excluded via stripSecretsForSearchAndPreview.
 */

import { getLang, setLang, t } from "../i18n/index.js";
import { stripSecretsForSearchAndPreview } from "../markdown.js";
import { store } from "../store.js";
import { createIcon } from "./icons.js";
import { el, getThemeIconName, openModal } from "./shared.js";

function buildSearchIndex() {
  const entries = [];
  for (const note of store.notes.values()) {
    if (note.trashed) {
      continue;
    }
    const title = typeof note.title === "string" ? note.title.trim() : "";
    const tags = Array.isArray(note.tags)
      ? note.tags.map((tag) => String(tag).trim()).filter(Boolean)
      : [];
    const { previewText, searchableText, secretLabels, hasSecrets } =
      stripSecretsForSearchAndPreview(note.markdown || "");

    entries.push({
      note,
      title: title || t("notelist.untitled"),
      titleLower: title.toLowerCase(),
      tags,
      tagsLower: tags.map((tag) => tag.toLowerCase()),
      secretLabels,
      secretLabelsLower: secretLabels.map((lbl) => lbl.toLowerCase()),
      bodyLower: searchableText.toLowerCase(),
      previewText,
      hasSecrets,
      updatedMs: Date.parse(note.updatedAt || "") || 0,
    });
  }

  entries.sort((a, b) => {
    const pinDiff = (b.note.pinned ? 1 : 0) - (a.note.pinned ? 1 : 0);
    if (pinDiff !== 0) return pinDiff;
    return b.updatedMs - a.updatedMs;
  });

  return entries;
}

function scoreEntry(entry, terms) {
  if (terms.length === 0) {
    return { score: entry.note.pinned ? 10 : 0, matchedSecretLabel: null };
  }

  let score = 0;
  let matchedSecretLabel = null;

  for (const term of terms) {
    let matchedTerm = false;

    if (entry.titleLower.includes(term)) {
      score += entry.titleLower.startsWith(term) ? 40 : 25;
      matchedTerm = true;
    }

    if (entry.tagsLower.some((tag) => tag.includes(term))) {
      score += 18;
      matchedTerm = true;
    }

    const secretIdx = entry.secretLabelsLower.findIndex((lbl) => lbl.includes(term));
    if (secretIdx !== -1) {
      score += 16;
      if (!matchedSecretLabel) {
        matchedSecretLabel = entry.secretLabels[secretIdx];
      }
      matchedTerm = true;
    }

    if (entry.bodyLower.includes(term)) {
      score += 8;
      matchedTerm = true;
    }

    if (!matchedTerm) {
      return null;
    }
  }

  if (entry.note.pinned) {
    score += 3;
  }

  return { score, matchedSecretLabel };
}

function buildQuickActions(actions, close) {
  const theme = typeof actions?.getTheme === "function" ? actions.getTheme() : "system";
  const lang = getLang();

  return [
    {
      kind: "action",
      id: "new-note",
      icon: "plus",
      title: t("palette.newNoteAction"),
      snippet: t("notelist.newNote"),
      keywords: "new note create новата нова бележка",
      run: () => {
        close();
        actions?.onCreateNote?.();
      },
    },
    {
      kind: "action",
      id: "toggle-theme",
      icon: getThemeIconName(theme),
      title: t("theme.toggle"),
      snippet: `${t("theme.label")}: ${t(`theme.${theme}`)}`,
      keywords: "theme dark light system тема тъмна светла",
      run: () => {
        close();
        actions?.onThemeToggle?.();
      },
    },
    {
      kind: "action",
      id: "toggle-lang",
      icon: "globe",
      title: t("lang.switch"),
      snippet: lang === "bg" ? "BG → EN" : "EN → BG",
      keywords: "language bg en bulgarian english език български",
      run: () => {
        close();
        if (typeof actions?.onLangToggle === "function") {
          actions.onLangToggle();
        } else {
          setLang(lang === "bg" ? "en" : "bg");
        }
      },
    },
    {
      kind: "action",
      id: "open-settings",
      icon: "settings",
      title: t("sidebar.settings"),
      snippet: t("settings.title"),
      keywords: "settings passphrase 2fa backup export настройки парола архив",
      run: () => {
        close();
        actions?.onOpenSettings?.();
      },
    },
    {
      kind: "action",
      id: "lock-vault",
      icon: "lock",
      title: t("sidebar.lock"),
      snippet: t("app.title"),
      kbd: "⌘⇧L",
      keywords: "lock vault security заключи трезор",
      run: () => {
        close();
        actions?.onLock?.();
      },
    },
  ];
}

/**
 * Open the ⌘K / Ctrl+K command palette modal.
 *
 * @param {object} [actions]
 */
export function openCommandPalette(actions = {}) {
  if (!store.vaultKey) {
    return () => {};
  }

  const index = buildSearchIndex();
  let items = [];
  let activeIndex = 0;

  return openModal({
    modalRoot: actions?.modalRoot || null,
    isPalette: true,
    dialogClass: "palette-dialog",
    ariaLabel: t("common.search"),
    buildContent(dialog, close) {
      const quickActions = buildQuickActions(actions, close);

      const input = el("input", {
        type: "text",
        class: "palette-input",
        placeholder: t("palette.placeholder"),
        "aria-label": t("palette.placeholder"),
        autocomplete: "off",
      });

      const resultsEl = el("div", {
        class: "palette-results",
        role: "listbox",
      });

      let rowEls = [];

      const updateActiveRow = (nextIdx) => {
        if (rowEls.length === 0) {
          activeIndex = 0;
          return;
        }
        const bounded = ((nextIdx % rowEls.length) + rowEls.length) % rowEls.length;
        rowEls[activeIndex]?.classList.remove("active");
        rowEls[activeIndex]?.setAttribute("aria-selected", "false");
        activeIndex = bounded;
        const activeRow = rowEls[activeIndex];
        if (activeRow) {
          activeRow.classList.add("active");
          activeRow.setAttribute("aria-selected", "true");
          activeRow.scrollIntoView?.({ block: "nearest" });
        }
      };

      const renderResults = (rawQuery) => {
        const query = String(rawQuery ?? "").trim().toLowerCase();
        const terms = query ? query.split(/\s+/).filter(Boolean) : [];

        const matchedNotes = [];
        for (const entry of index) {
          const hit = scoreEntry(entry, terms);
          if (!hit) continue;
          matchedNotes.push({ entry, ...hit });
        }

        if (terms.length > 0) {
          matchedNotes.sort((a, b) => {
            if (b.score !== a.score) return b.score - a.score;
            return b.entry.updatedMs - a.entry.updatedMs;
          });
        }

        const noteResults = matchedNotes.slice(0, 30).map(({ entry, matchedSecretLabel }) => {
          let snippet = "";
          if (matchedSecretLabel) {
            snippet = t("palette.secretLabelMatch", { label: matchedSecretLabel });
          } else if (entry.previewText) {
            snippet = entry.previewText;
          } else if (entry.hasSecrets) {
            snippet = t("notelist.secretsHiddenPreview");
          } else if (entry.tags.length > 0) {
            snippet = entry.tags.map((tag) => `#${tag}`).join(" ");
          }

          return {
            kind: "note",
            icon: entry.hasSecrets ? "key" : "file-text",
            title: entry.title,
            snippet,
            kbd: entry.note.pinned ? t("notelist.pinnedBadge") : null,
            run: () => {
              close();
              if (store.activeView === "trash") {
                store.activeView = "all";
              }
              if (typeof actions?.onSelectNote === "function") {
                actions.onSelectNote(entry.note.id);
              } else {
                store.setActiveNote(entry.note.id);
              }
            },
          };
        });

        const matchedActions =
          terms.length === 0
            ? quickActions
            : quickActions.filter((action) => {
                const hay = `${action.title} ${action.snippet} ${action.keywords}`.toLowerCase();
                return terms.every((term) => hay.includes(term));
              });

        items = [...noteResults, ...matchedActions];
        activeIndex = 0;
        rowEls = [];

        if (items.length === 0) {
          resultsEl.replaceChildren(
            el(
              "div",
              { class: "notelist-empty" },
              createIcon("search", "icon-md"),
              el("span", { text: t("palette.noResults") }),
            ),
          );
          return;
        }

        const nodes = items.map((item, idx) => {
          const btn = el(
            "button",
            {
              type: "button",
              role: "option",
              class: idx === 0 ? "palette-item active" : "palette-item",
              "aria-selected": idx === 0 ? "true" : "false",
              onClick: () => item.run(),
            },
            createIcon(item.icon, "icon-sm"),
            el(
              "div",
              { class: "palette-item-body" },
              el("span", { class: "palette-item-title", text: item.title }),
              item.snippet
                ? el("span", { class: "palette-item-snippet", text: item.snippet })
                : null,
            ),
            item.kbd ? el("span", { class: "kbd", text: item.kbd }) : null,
          );
          rowEls.push(btn);
          return btn;
        });

        resultsEl.replaceChildren(...nodes);
      };

      input.addEventListener("input", () => renderResults(input.value));
      input.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown") {
          e.preventDefault();
          updateActiveRow(activeIndex + 1);
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          updateActiveRow(activeIndex - 1);
        } else if (e.key === "Enter") {
          if (items.length > 0 && items[activeIndex]) {
            e.preventDefault();
            items[activeIndex].run();
          }
        }
      });

      const searchRow = el(
        "div",
        { class: "palette-search-row" },
        createIcon("search", "icon-sm"),
        input,
        el("span", { class: "kbd", text: "Esc" }),
      );

      const footer = el(
        "div",
        { class: "palette-footer" },
        el(
          "div",
          { class: "palette-hints" },
          el("span", { text: t("palette.hintNavigate") }),
          el("span", { text: t("palette.hintOpen") }),
          el("span", { text: t("palette.hintClose") }),
        ),
        el("span", { class: "badge badge-aes", text: t("app.badge.aes") }),
      );

      renderResults("");
      dialog.appendChild(searchRow);
      dialog.appendChild(resultsEl);
      dialog.appendChild(footer);
      return input;
    },
  });
}
