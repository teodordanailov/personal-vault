/**
 * Personal vault Showcase Site — Interactive Preview, Theme Switcher & Quickstart Controls.
 * Uses pure DOM APIs (createElement / createElementNS) with zero external dependencies.
 */

const SVG_NS = "http://www.w3.org/2000/svg";
const THEME_STORAGE_KEY = "pv_showcase_theme";

const DEMO_NOTES = [
  {
    id: "deploy-runbook",
    title: "Production Deploy Runbook",
    folder: "Infrastructure",
    pinned: true,
    rev: 4,
    updated: "2m ago",
    tags: ["#deploy", "#prod"],
    excerpt: "Zero-downtime Docker Compose update steps and Caddy TLS token.",
    lead: "Deploy Personal vault behind Caddy with non-root UID 1000:1000 and read-only container hardening.",
    secret: {
      label: "Caddy DNS API Token (Synthetic Demo)",
      value: "pv_demo_tok_9f3c7e2a4b81d60e",
    },
    checklist: [
      { text: "Verify COOKIE_SECURE=true and TRUST_PROXY=true in .env", done: true },
      { text: "Run WAL-consistent SQLite snapshot before upgrading", done: true },
      { text: "Confirm /api/health returns ok after container restart", done: false },
    ],
    codeLang: "bash",
    code: "docker compose up -d --build && curl -fsS http://127.0.0.1:8000/api/health",
  },
  {
    id: "recovery-protocol",
    title: "Emergency Recovery Protocol",
    folder: "Security",
    pinned: true,
    rev: 2,
    updated: "Yesterday",
    tags: ["#recovery", "#2fa"],
    excerpt: "Offline recovery key verification and host-level 2FA reset reference.",
    lead: "Your 256-bit Base32 Recovery Key wraps a second independent copy of the VaultKey for zero-knowledge passphrase recovery.",
    secret: {
      label: "Recovery Key (Synthetic Demo)",
      value: "DEMO-7K4M-9X2P-Q8RN-V3WT-L6HJ-5B9C-2F4Y",
    },
    checklist: [
      { text: "Store printed Recovery Key in offline fireproof envelope", done: true },
      { text: "Keep 8 single-use TOTP backup codes separate from phone", done: true },
      { text: "Test .vault.json encrypted export restore on staging", done: false },
    ],
    codeLang: "bash",
    code: "docker compose exec vault python -m app.cli reset-2fa",
  },
  {
    id: "sqlite-snapshots",
    title: "SQLite WAL Snapshot Notes",
    folder: "Infrastructure",
    pinned: false,
    rev: 6,
    updated: "3d ago",
    tags: ["#backup", "#sqlite"],
    excerpt: "Live VACUUM INTO snapshots without stopping the FastAPI server.",
    lead: "Never copy a live WAL database file directly. Use the built-in snapshot command to emit a consistent single-file backup.",
    secret: {
      label: "Offsite Backup Passphrase (Synthetic Demo)",
      value: "pv_demo_restic_44c1a0e9b712",
    },
    checklist: [
      { text: "Back up both vault.db snapshot and .server-secret", done: true },
      { text: "Schedule weekly encrypted .vault.json browser export", done: false },
    ],
    codeLang: "bash",
    code: "docker compose exec vault python -m app.cli snapshot /data/backup-$(date +%F).db",
  },
];

const state = {
  filter: "all",
  selectedNoteId: DEMO_NOTES[0].id,
  revealedSecrets: new Set(),
  paletteOpen: false,
};

function createSvgIcon(paths, sizeClass = "icon-xs") {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", `icon ${sizeClass}`);
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.9");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  for (const [tag, attrs] of paths) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [key, val] of Object.entries(attrs)) {
      el.setAttribute(key, val);
    }
    svg.appendChild(el);
  }
  return svg;
}

const ICONS = {
  lock: [
    ["rect", { x: "3", y: "11", width: "18", height: "11", rx: "2", ry: "2" }],
    ["path", { d: "M7 11V7a5 5 0 0 1 10 0v4" }],
  ],
  eye: [
    ["path", { d: "M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0" }],
    ["circle", { cx: "12", cy: "12", r: "3" }],
  ],
  eyeOff: [
    ["path", { d: "M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49" }],
    ["path", { d: "M14.084 14.158a3 3 0 0 1-4.242-4.242" }],
    ["path", { d: "M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143" }],
    ["path", { d: "m2 2 20 20" }],
  ],
  copy: [
    ["rect", { x: "8", y: "8", width: "14", height: "14", rx: "2", ry: "2" }],
    ["path", { d: "M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2" }],
  ],
  check: [["polyline", { points: "20 6 9 17 4 12" }]],
};

function showToast(message) {
  const root = document.getElementById("toast-root");
  if (!root) return;

  const toast = document.createElement("div");
  toast.className = "toast";
  toast.appendChild(createSvgIcon(ICONS.check, "icon-xs"));
  const text = document.createElement("span");
  text.textContent = message;
  toast.appendChild(text);

  root.appendChild(toast);
  window.setTimeout(() => {
    toast.remove();
  }, 2400);
}

async function copyText(text, triggerButton, toastMessage) {
  let copied = false;
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {
      copied = false;
    }
  }

  if (!copied) {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      copied = document.execCommand("copy");
    } catch {
      copied = false;
    }
    area.remove();
  }

  if (triggerButton) {
    triggerButton.classList.add("is-copied");
    const labelSpan = triggerButton.querySelector("span");
    const original = labelSpan ? labelSpan.textContent : null;
    if (labelSpan) labelSpan.textContent = "Copied";
    window.setTimeout(() => {
      triggerButton.classList.remove("is-copied");
      if (labelSpan && original) labelSpan.textContent = original;
    }, 1600);
  }

  showToast(copied ? toastMessage : "Selected text ready to copy");
}

/* Theme Switching */
function applyTheme(theme) {
  const normalized = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", normalized);
  const toggleBtn = document.getElementById("theme-toggle");
  if (toggleBtn) {
    const nextLabel = normalized === "dark" ? "Switch to light theme" : "Switch to dark theme";
    toggleBtn.setAttribute("aria-label", nextLabel);
    toggleBtn.setAttribute("title", nextLabel);
  }
}

function initTheme() {
  let saved = null;
  try {
    saved = window.localStorage.getItem(THEME_STORAGE_KEY);
  } catch {
    saved = null;
  }

  if (saved === "dark" || saved === "light") {
    applyTheme(saved);
  } else {
    applyTheme("dark");
  }

  const toggleBtn = document.getElementById("theme-toggle");
  if (!toggleBtn) return;

  toggleBtn.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme") || "dark";
    const next = current === "dark" ? "light" : "dark";
    applyTheme(next);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // Ignore storage errors in private contexts
    }
  });
}

/* Mobile Drawer */
function initMobileMenu() {
  const openBtn = document.getElementById("mobile-menu-btn");
  const closeBtn = document.getElementById("mobile-menu-close");
  const drawer = document.getElementById("mobile-drawer");
  const backdrop = document.getElementById("mobile-backdrop");
  if (!openBtn || !drawer || !backdrop) return;

  const setOpen = (isOpen) => {
    drawer.classList.toggle("hidden", !isOpen);
    backdrop.classList.toggle("hidden", !isOpen);
    openBtn.setAttribute("aria-expanded", String(isOpen));
    document.body.style.overflow = isOpen ? "hidden" : "";
  };

  openBtn.addEventListener("click", () => setOpen(true));
  if (closeBtn) closeBtn.addEventListener("click", () => setOpen(false));
  backdrop.addEventListener("click", () => setOpen(false));
  drawer.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => setOpen(false));
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !drawer.classList.contains("hidden")) {
      setOpen(false);
    }
  });
}

/* Interactive 3-Pane Workspace Preview */
function getFilteredNotes() {
  if (state.filter === "pinned") {
    return DEMO_NOTES.filter((note) => note.pinned);
  }
  if (state.filter.startsWith("folder:")) {
    const folder = state.filter.slice("folder:".length);
    return DEMO_NOTES.filter((note) => note.folder === folder);
  }
  return DEMO_NOTES;
}

function getFilterHeading() {
  if (state.filter === "pinned") return "Pinned";
  if (state.filter.startsWith("folder:")) return state.filter.slice("folder:".length);
  return "All Notes";
}

function renderDemoNoteList() {
  const listEl = document.getElementById("demo-notelist");
  const headingEl = document.getElementById("demo-list-heading");
  const countEl = document.getElementById("demo-list-count");
  if (!listEl) return;

  const notes = getFilteredNotes();
  if (!notes.some((n) => n.id === state.selectedNoteId) && notes.length > 0) {
    state.selectedNoteId = notes[0].id;
  }

  if (headingEl) headingEl.textContent = getFilterHeading();
  if (countEl) countEl.textContent = String(notes.length);

  listEl.replaceChildren();
  for (const note of notes) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "mock-note-item";
    btn.setAttribute("role", "option");
    const isSelected = note.id === state.selectedNoteId;
    if (isSelected) btn.classList.add("is-selected");
    btn.setAttribute("aria-selected", String(isSelected));

    const titleRow = document.createElement("div");
    titleRow.className = "mock-note-title-row";
    const titleSpan = document.createElement("span");
    titleSpan.className = "mock-note-title";
    titleSpan.textContent = note.title;
    titleRow.appendChild(titleSpan);

    if (note.pinned) {
      const pin = document.createElement("span");
      pin.className = "mock-pin-badge mono";
      pin.textContent = "PIN";
      titleRow.appendChild(pin);
    }

    const excerpt = document.createElement("p");
    excerpt.className = "mock-note-excerpt";
    excerpt.textContent = note.excerpt;

    const foot = document.createElement("div");
    foot.className = "mock-note-foot mono";
    const folderSpan = document.createElement("span");
    folderSpan.textContent = note.folder;
    const updatedSpan = document.createElement("span");
    updatedSpan.textContent = note.updated;
    foot.append(folderSpan, updatedSpan);

    btn.append(titleRow, excerpt, foot);
    btn.addEventListener("click", () => {
      state.selectedNoteId = note.id;
      renderDemoNoteList();
      renderDemoEditor();
    });

    listEl.appendChild(btn);
  }
}

function renderDemoEditor() {
  const note = DEMO_NOTES.find((n) => n.id === state.selectedNoteId) || DEMO_NOTES[0];
  const folderEl = document.getElementById("demo-editor-folder");
  const saveEl = document.getElementById("demo-save-badge");
  const tagsEl = document.getElementById("demo-editor-tags");
  const canvasEl = document.getElementById("demo-editor-canvas");
  if (!canvasEl) return;

  if (folderEl) folderEl.textContent = note.folder;
  if (saveEl) saveEl.textContent = `Encrypted & synced · rev ${note.rev}`;

  if (tagsEl) {
    tagsEl.replaceChildren();
    for (const tag of note.tags) {
      const pill = document.createElement("span");
      pill.className = "tag-pill";
      pill.textContent = tag;
      tagsEl.appendChild(pill);
    }
  }

  canvasEl.replaceChildren();

  const title = document.createElement("h3");
  title.className = "mock-doc-title";
  title.textContent = note.title;

  const lead = document.createElement("p");
  lead.className = "mock-doc-lead";
  lead.textContent = note.lead;

  // Emerald Secret Card
  const isRevealed = state.revealedSecrets.has(note.id);
  const secretCard = document.createElement("div");
  secretCard.className = isRevealed ? "secret-card revealed" : "secret-card";

  const secretHeader = document.createElement("div");
  secretHeader.className = "secret-card-header";

  const secretTitle = document.createElement("span");
  secretTitle.className = "secret-card-title";
  secretTitle.appendChild(createSvgIcon(ICONS.lock, "icon-xs"));
  const secretLabelText = document.createElement("span");
  secretLabelText.textContent = note.secret.label;
  secretTitle.appendChild(secretLabelText);

  const secretActions = document.createElement("div");
  secretActions.className = "secret-card-actions";

  const revealBtn = document.createElement("button");
  revealBtn.type = "button";
  revealBtn.className = "btn btn-xs btn-ghost";
  revealBtn.appendChild(createSvgIcon(isRevealed ? ICONS.eyeOff : ICONS.eye, "icon-xs"));
  const revealSpan = document.createElement("span");
  revealSpan.textContent = isRevealed ? "Hide" : "Reveal";
  revealBtn.appendChild(revealSpan);
  revealBtn.addEventListener("click", () => {
    if (state.revealedSecrets.has(note.id)) {
      state.revealedSecrets.delete(note.id);
    } else {
      state.revealedSecrets.add(note.id);
    }
    renderDemoEditor();
  });

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn btn-xs btn-ghost";
  copyBtn.appendChild(createSvgIcon(ICONS.copy, "icon-xs"));
  const copySpan = document.createElement("span");
  copySpan.textContent = "Copy";
  copyBtn.appendChild(copySpan);
  copyBtn.addEventListener("click", () => {
    copyText(note.secret.value, copyBtn, "Synthetic demo secret copied");
  });

  secretActions.append(revealBtn, copyBtn);
  secretHeader.append(secretTitle, secretActions);

  const secretBody = document.createElement("div");
  secretBody.className = "secret-card-body";
  const secretVal = document.createElement("pre");
  secretVal.className = isRevealed ? "secret-card-value" : "secret-card-value is-masked";
  secretVal.textContent = isRevealed
    ? note.secret.value
    : "\u2022".repeat(Math.min(note.secret.value.length, 28));
  secretBody.appendChild(secretVal);
  secretCard.append(secretHeader, secretBody);

  // Interactive Checklist
  const checklist = document.createElement("ul");
  checklist.className = "mock-checklist";
  note.checklist.forEach((item) => {
    const li = document.createElement("li");
    li.className = item.done ? "mock-check-item is-done" : "mock-check-item";

    const label = document.createElement("label");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = item.done;
    checkbox.addEventListener("change", () => {
      item.done = checkbox.checked;
      note.rev += 1;
      renderDemoEditor();
      showToast(`Re-encrypted locally · rev ${note.rev}`);
    });

    const text = document.createElement("span");
    text.textContent = item.text;

    label.append(checkbox, text);
    li.appendChild(label);
    checklist.appendChild(li);
  });

  // Code Block
  const codeBlock = document.createElement("div");
  codeBlock.className = "code-block";
  const codeHeader = document.createElement("div");
  codeHeader.className = "code-block-header";
  const codeLang = document.createElement("span");
  codeLang.className = "code-block-lang mono";
  codeLang.textContent = note.codeLang;
  const codeCopyBtn = document.createElement("button");
  codeCopyBtn.type = "button";
  codeCopyBtn.className = "btn btn-xs btn-ghost";
  codeCopyBtn.appendChild(createSvgIcon(ICONS.copy, "icon-xs"));
  const codeCopySpan = document.createElement("span");
  codeCopySpan.textContent = "Copy";
  codeCopyBtn.appendChild(codeCopySpan);
  codeCopyBtn.addEventListener("click", () => {
    copyText(note.code, codeCopyBtn, "Command copied to clipboard");
  });
  codeHeader.append(codeLang, codeCopyBtn);

  const pre = document.createElement("pre");
  pre.className = "code-block-pre";
  const codeEl = document.createElement("code");
  codeEl.className = "code-block-code mono";
  codeEl.textContent = note.code;
  pre.appendChild(codeEl);
  codeBlock.append(codeHeader, pre);

  canvasEl.append(title, lead, secretCard, checklist, codeBlock);
}

function initDemoWorkspace() {
  document.querySelectorAll(".mock-nav-item[data-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const filter = btn.getAttribute("data-filter") || "all";
      state.filter = filter;
      document.querySelectorAll(".mock-nav-item[data-filter]").forEach((item) => {
        item.classList.toggle("is-active", item === btn);
      });
      renderDemoNoteList();
      renderDemoEditor();
    });
  });

  renderDemoNoteList();
  renderDemoEditor();
}

/* Interactive Command Palette Demo (⌘K / Ctrl+K) */
function renderPaletteResults(query) {
  const resultsEl = document.getElementById("demo-palette-results");
  if (!resultsEl) return;

  const q = query.trim().toLowerCase();
  const matches = DEMO_NOTES.filter((note) => {
    if (!q) return true;
    const haystack = [
      note.title,
      note.folder,
      note.excerpt,
      note.secret.label,
      ...note.tags,
    ]
      .join(" ")
      .toLowerCase();
    // Intentionally excludes note.secret.value — mirrors Personal vault invariant.
    return haystack.includes(q);
  });

  resultsEl.replaceChildren();

  if (matches.length === 0) {
    const empty = document.createElement("div");
    empty.className = "palette-empty";
    const searchedSecretValue = DEMO_NOTES.some((n) =>
      n.secret.value.toLowerCase().includes(q)
    );
    empty.textContent = searchedSecretValue
      ? "No matches — secret values are intentionally excluded from search indexes."
      : `No notes matching "${query.trim()}".`;
    resultsEl.appendChild(empty);
    return;
  }

  matches.forEach((note, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = idx === 0 ? "palette-item is-active" : "palette-item";
    btn.setAttribute("role", "option");

    const left = document.createElement("div");
    const title = document.createElement("div");
    title.className = "palette-item-title";
    title.textContent = note.title;
    const sub = document.createElement("div");
    sub.className = "palette-item-sub";
    sub.textContent = `${note.folder} · ${note.tags.join(" ")}`;
    left.append(title, sub);

    const pill = document.createElement("span");
    pill.className = "tag-pill mono";
    pill.textContent = `rev ${note.rev}`;

    btn.append(left, pill);
    btn.addEventListener("click", () => {
      state.filter = "all";
      state.selectedNoteId = note.id;
      document.querySelectorAll(".mock-nav-item[data-filter]").forEach((item) => {
        item.classList.toggle("is-active", item.getAttribute("data-filter") === "all");
      });
      renderDemoNoteList();
      renderDemoEditor();
      closePalette();
      const previewEl = document.getElementById("preview");
      if (previewEl) previewEl.scrollIntoView({ behavior: "smooth", block: "center" });
    });

    resultsEl.appendChild(btn);
  });
}

function openPalette() {
  const modal = document.getElementById("demo-palette-modal");
  const input = document.getElementById("demo-palette-input");
  if (!modal || !input) return;

  state.paletteOpen = true;
  modal.classList.remove("hidden");
  input.value = "";
  renderPaletteResults("");
  window.setTimeout(() => input.focus(), 20);
}

function closePalette() {
  const modal = document.getElementById("demo-palette-modal");
  if (!modal) return;

  state.paletteOpen = false;
  modal.classList.add("hidden");
}

function initPalette() {
  const modal = document.getElementById("demo-palette-modal");
  const input = document.getElementById("demo-palette-input");
  const topTrigger = document.getElementById("demo-open-palette-btn");
  const sidebarTrigger = document.getElementById("demo-sidebar-search");

  if (topTrigger) topTrigger.addEventListener("click", openPalette);
  if (sidebarTrigger) sidebarTrigger.addEventListener("click", openPalette);

  if (input) {
    input.addEventListener("input", () => renderPaletteResults(input.value));
  }

  if (modal) {
    modal.addEventListener("click", (event) => {
      if (event.target === modal) closePalette();
    });
  }

  document.addEventListener("keydown", (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      if (state.paletteOpen) {
        closePalette();
      } else {
        openPalette();
      }
    } else if (event.key === "Escape" && state.paletteOpen) {
      closePalette();
    }
  });
}

/* Deployment Quickstart Tabs & Copy Buttons */
function initDeployTabs() {
  const tabs = document.querySelectorAll(".code-tab[data-tab]");
  const panels = document.querySelectorAll(".code-panel[data-panel]");

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const selected = tab.getAttribute("data-tab");
      tabs.forEach((t) => {
        const active = t === tab;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", String(active));
      });
      panels.forEach((panel) => {
        const match = panel.getAttribute("data-panel") === selected;
        panel.classList.toggle("hidden", !match);
      });
    });
  });

  document.querySelectorAll(".copy-code-btn[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-copy-target");
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target) return;
      copyText(target.textContent || "", btn, "Snippet copied to clipboard");
    });
  });
}

/* Motion-Safe Scroll Reveal */
function initScrollReveal() {
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const targets = document.querySelectorAll("[data-reveal]");
  if (reducedMotion || !("IntersectionObserver" in window)) {
    targets.forEach((el) => el.classList.add("is-visible"));
    return;
  }

  document.documentElement.classList.add("js-reveal-ready");
  const revealVisible = () => {
    const viewH = window.innerHeight || 900;
    targets.forEach((el) => {
      const rect = el.getBoundingClientRect();
      if (rect.top <= viewH + 80) {
        el.classList.add("is-visible");
      }
    });
  };

  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      }
    },
    { threshold: 0.01, rootMargin: "0px 0px 80px 0px" }
  );

  targets.forEach((el) => observer.observe(el));
  revealVisible();
  window.addEventListener("hashchange", () => window.setTimeout(revealVisible, 60));
}

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  initMobileMenu();
  initDemoWorkspace();
  initPalette();
  initDeployTabs();
  initScrollReveal();
});
