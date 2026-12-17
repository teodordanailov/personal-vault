"""DOM and behavioral tests for the Note Secrets split section (Ticket #15)."""

from __future__ import annotations

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_node_module(script: str) -> str:
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Node ES module test failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def test_note_secrets_section_markdown_dom_and_append_edge_cases():
    script = """
import assert from "node:assert/strict";
import { setLang } from "./static/js/i18n/index.js";
import {
  appendSecretBlock,
  countNoteSecrets,
  parseSecretBlocks,
  renderMarkdownToDOM,
} from "./static/js/markdown.js";

class FakeClassList {
  constructor(node) {
    this._node = node;
  }
  _set() {
    return new Set((this._node.className || "").split(/\\s+/).filter(Boolean));
  }
  _sync(s) {
    this._node.className = Array.from(s).join(" ");
  }
  add(...tokens) {
    const s = this._set();
    for (const t of tokens) if (t) s.add(t);
    this._sync(s);
  }
  remove(...tokens) {
    const s = this._set();
    for (const t of tokens) s.delete(t);
    this._sync(s);
  }
  contains(token) {
    return this._set().has(token);
  }
  toggle(token, force) {
    const s = this._set();
    const shouldAdd = force === undefined ? !s.has(token) : Boolean(force);
    if (shouldAdd) s.add(token);
    else s.delete(token);
    this._sync(s);
    return shouldAdd;
  }
}

class FakeNode {
  constructor(tagName, text = null) {
    this.tagName = tagName;
    this.className = "";
    this.attributes = new Map();
    this.children = [];
    this.parentNode = null;
    this.listeners = new Map();
    this._text = text;
    this.type = "";
    this.checked = false;
    this.disabled = false;
    this.value = "";
    this.readOnly = false;
    this.classList = new FakeClassList(this);
  }
  get firstChild() {
    return this.children[0] || null;
  }
  get textContent() {
    if (this.tagName === "#text") return this._text ?? "";
    if (this._text !== null && this.children.length === 0) return this._text;
    return this.children.map((c) => c.textContent).join("");
  }
  set textContent(val) {
    this.children = [];
    this._text = String(val ?? "");
  }
  appendChild(child) {
    if (!child) return child;
    if (child.tagName === "#fragment") {
      for (const grand of [...child.children]) {
        this.appendChild(grand);
      }
      child.children = [];
      return child;
    }
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx !== -1) {
      this.children.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }
  replaceChildren(...nodes) {
    this.children = [];
    this._text = null;
    for (const n of nodes) {
      if (n !== null && n !== undefined) {
        this.appendChild(typeof n === "string" ? new FakeNode("#text", n) : n);
      }
    }
  }
  setAttribute(k, v) {
    if (k === "class") this.className = String(v);
    else this.attributes.set(k, String(v));
  }
  getAttribute(k) {
    if (k === "class") return this.className;
    return this.attributes.has(k) ? this.attributes.get(k) : null;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  click() {
    for (const fn of this.listeners.get("click") || []) {
      fn({ preventDefault() {}, target: this });
    }
  }
  queryAll(predicate, acc = []) {
    if (predicate(this)) acc.push(this);
    for (const c of this.children) c.queryAll(predicate, acc);
    return acc;
  }
  byClass(cls) {
    return this.queryAll((n) => n.classList && n.classList.contains(cls));
  }
}

const fakeDoc = {
  createElement: (tag) => new FakeNode(tag.toUpperCase()),
  createElementNS: (_ns, tag) => new FakeNode(tag.toUpperCase()),
  createTextNode: (txt) => new FakeNode("#text", String(txt ?? "")),
  createDocumentFragment: () => new FakeNode("#fragment"),
  hasFocus: () => true,
};

const renderToRoot = (md, extra = {}) => {
  const root = new FakeNode("DIV");
  root.appendChild(renderMarkdownToDOM(md, { document: fakeDoc, ...extra }));
  return root;
};

setLang("en");

// 1. Empty markdown renders horizontal divider + empty state + clickable + Add Secret action
let addClicks = 0;
const emptyRoot = renderToRoot("", { onAddSecret: () => { addClicks += 1; } });
const emptySections = emptyRoot.byClass("note-secrets-section");
assert.equal(emptySections.length, 1);
assert.equal(emptySections[0].getAttribute("data-secrets-count"), "0");
assert.equal(emptySections[0].byClass("note-secrets-divider").length, 1);
assert.equal(emptySections[0].byClass("note-secrets-divider")[0].tagName, "HR");
assert.equal(emptySections[0].byClass("note-secrets-empty-title")[0].textContent, "No secrets added yet");
assert.equal(
  emptySections[0].byClass("note-secrets-empty-hint")[0].textContent,
  "Add passwords, API keys, or tokens to this note."
);
const emptyAddBtns = emptySections[0].byClass("note-secrets-add-btn");
assert.equal(emptyAddBtns.length, 1);
emptyAddBtns[0].click();
assert.equal(addClicks, 1);

// 2. Inline secret between two paragraphs renders prose above divider and secret card inside .note-secrets-list
const mixedMd = "Intro paragraph\\n\\n:::secret DB Pass\\ns3cr3t\\n:::\\n\\nOutro paragraph";
const mixedRoot = renderToRoot(mixedMd, { onAddSecret: () => {} });
assert.equal(mixedRoot.children.length, 3);
assert.equal(mixedRoot.children[0].tagName, "P");
assert.equal(mixedRoot.children[0].textContent, "Intro paragraph");
assert.equal(mixedRoot.children[1].tagName, "P");
assert.equal(mixedRoot.children[1].textContent, "Outro paragraph");
assert.equal(mixedRoot.children[2].classList.contains("note-secrets-section"), true);
assert.equal(mixedRoot.children[2].getAttribute("data-secrets-count"), "1");
assert.equal(mixedRoot.children[2].byClass("note-secrets-title")[0].textContent, "Secrets (1)");
assert.equal(mixedRoot.children[2].byClass("note-secrets-empty").length, 0);
const listCards = mixedRoot.children[2].byClass("note-secrets-list")[0].byClass("secret-card");
assert.equal(listCards.length, 1);
assert.equal(listCards[0].getAttribute("data-secret-index"), "0");
assert.equal(mixedRoot.children[2].byClass("note-secrets-add-btn").length, 1);

// 3. Fenced code block containing literal :::secret stays in prose above divider and counts as 0 secrets
const codeFenceMd = "```md\\n:::secret Example\\nnot-a-secret\\n:::\\n```";
assert.equal(countNoteSecrets(codeFenceMd), 0);
const codeRoot = renderToRoot(codeFenceMd, { onAddSecret: () => {} });
assert.equal(codeRoot.children[0].classList.contains("code-block"), true);
assert.equal(codeRoot.children[1].getAttribute("data-secrets-count"), "0");
assert.equal(codeRoot.children[1].byClass("note-secrets-empty").length, 1);

// 4. Unclosed :::secret tail counts as 1 pending card in .note-secrets-list and appendSecretBlock closes it cleanly
const unclosedMd = "Server notes\\n:::secret Draft\\npartial-val";
assert.equal(countNoteSecrets(unclosedMd), 1);
const unclosedRoot = renderToRoot(unclosedMd, { onAddSecret: () => {} });
const unclosedSection = unclosedRoot.byClass("note-secrets-section")[0];
assert.equal(unclosedSection.getAttribute("data-secrets-count"), "1");
assert.equal(unclosedSection.byClass("note-secrets-empty").length, 0);
assert.equal(unclosedSection.byClass("secret-card-pending").length, 1);

const closedAndAppended = appendSecretBlock(unclosedMd, { label: "API Key", value: "tok_123" });
const parsedTwo = parseSecretBlocks(closedAndAppended);
assert.equal(parsedTwo.length, 2);
assert.deepEqual(
  parsedTwo.map((b) => ({ label: b.label, value: b.value })),
  [
    { label: "Draft", value: "partial-val" },
    { label: "API Key", value: "tok_123" },
  ]
);

// 5. Empty, whitespace-only, and CRLF markdown appending
assert.equal(appendSecretBlock("", { label: "K", value: "V" }), ":::secret K\\nV\\n:::");
assert.equal(appendSecretBlock("   \\n  ", { label: "K", value: "V" }), ":::secret K\\nV\\n:::");
const crlfResult = appendSecretBlock("# Heading\\r\\n", { label: "K", value: "V" });
assert.equal(crlfResult, "# Heading\\r\\n\\r\\n:::secret K\\r\\nV\\r\\n:::");

// 6. readOnly=true omits + Add Secret button and Edit button on secret cards while keeping Reveal & Copy
const roEmpty = renderToRoot("", { readOnly: true, onAddSecret: () => {} });
assert.equal(roEmpty.byClass("note-secrets-add-btn").length, 0);
const roPopulated = renderToRoot(mixedMd, { readOnly: true, onAddSecret: () => {} });
assert.equal(roPopulated.byClass("note-secrets-add-btn").length, 0);
assert.equal(roPopulated.byClass("secret-btn-edit").length, 0);
assert.equal(roPopulated.byClass("secret-btn-reveal").length, 1);
assert.equal(roPopulated.byClass("secret-btn-copy").length, 1);

// 7. Bulgarian localization renders exact BG strings
setLang("bg");
const bgEmpty = renderToRoot("", { onAddSecret: () => {} });
assert.equal(
  bgEmpty.byClass("note-secrets-empty-title")[0].textContent,
  "Все още няма добавени тайни"
);
assert.equal(
  bgEmpty.byClass("note-secrets-add-btn")[0].textContent,
  "+ Добави тайна"
);
setLang("en");
"""
    _run_node_module(script)


def test_editor_secrets_footer_modes_trash_and_live_typing():
    script = """
import assert from "node:assert/strict";
import { setLang } from "./static/js/i18n/index.js";
import { store } from "./static/js/store.js";

class FakeClassList {
  constructor(node) {
    this._node = node;
  }
  _set() {
    return new Set((this._node.className || "").split(/\\s+/).filter(Boolean));
  }
  _sync(s) {
    this._node.className = Array.from(s).join(" ");
  }
  add(...tokens) {
    const s = this._set();
    for (const t of tokens) if (t) s.add(t);
    this._sync(s);
  }
  remove(...tokens) {
    const s = this._set();
    for (const t of tokens) s.delete(t);
    this._sync(s);
  }
  contains(token) {
    return this._set().has(token);
  }
  toggle(token, force) {
    const s = this._set();
    const shouldAdd = force === undefined ? !s.has(token) : Boolean(force);
    if (shouldAdd) s.add(token);
    else s.delete(token);
    this._sync(s);
    return shouldAdd;
  }
}

let activeElement = null;

class FakeNode {
  constructor(tagName, text = null) {
    this.tagName = tagName;
    this.className = "";
    this.attributes = new Map();
    this.children = [];
    this.parentNode = null;
    this.listeners = new Map();
    this._text = text;
    this.type = "";
    this.checked = false;
    this.disabled = false;
    this.selected = false;
    this.value = "";
    this.readOnly = false;
    this.isConnected = true;
    this.classList = new FakeClassList(this);
  }
  get id() {
    return this.attributes.get("id") || "";
  }
  set id(val) {
    this.attributes.set("id", String(val));
  }
  get firstChild() {
    return this.children[0] || null;
  }
  get textContent() {
    if (this.tagName === "#text") return this._text ?? "";
    if (this._text !== null && this.children.length === 0) return this._text;
    return this.children.map((c) => c.textContent).join("");
  }
  set textContent(val) {
    this.children = [];
    this._text = String(val ?? "");
  }
  focus() {
    activeElement = this;
  }
  select() {}
  setSelectionRange() {}
  appendChild(child) {
    if (!child) return child;
    if (child.tagName === "#fragment") {
      for (const grand of [...child.children]) {
        this.appendChild(grand);
      }
      child.children = [];
      return child;
    }
    child.parentNode = this;
    child.isConnected = true;
    this.children.push(child);
    return child;
  }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx !== -1) {
      this.children.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }
  replaceChildren(...nodes) {
    this.children = [];
    this._text = null;
    for (const n of nodes) {
      if (n !== null && n !== undefined) {
        this.appendChild(typeof n === "string" ? new FakeNode("#text", n) : n);
      }
    }
  }
  setAttribute(k, v) {
    if (k === "class") this.className = String(v);
    else this.attributes.set(k, String(v));
  }
  getAttribute(k) {
    if (k === "class") return this.className;
    return this.attributes.has(k) ? this.attributes.get(k) : null;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const arr = this.listeners.get(type);
    if (!arr) return;
    const idx = arr.indexOf(fn);
    if (idx !== -1) arr.splice(idx, 1);
  }
  dispatch(type, extra = {}) {
    for (const fn of [...(this.listeners.get(type) || [])]) {
      fn({ preventDefault() {}, stopPropagation() {}, target: this, ...extra });
    }
  }
  click() {
    this.dispatch("click");
  }
  queryAll(predicate, acc = []) {
    if (predicate(this)) acc.push(this);
    for (const c of this.children) c.queryAll(predicate, acc);
    return acc;
  }
  byClass(cls) {
    return this.queryAll((n) => n.classList && n.classList.contains(cls));
  }
  byId(targetId) {
    return this.queryAll((n) => n.id === targetId)[0] || null;
  }
}

const modalRoot = new FakeNode("DIV");
modalRoot.id = "modal-root";
const editorContainer = new FakeNode("MAIN");

globalThis.document = {
  get activeElement() {
    return activeElement;
  },
  createElement: (tag) => new FakeNode(tag.toUpperCase()),
  createElementNS: (_ns, tag) => new FakeNode(tag.toUpperCase()),
  createTextNode: (txt) => new FakeNode("#text", String(txt ?? "")),
  createDocumentFragment: () => new FakeNode("#fragment"),
  getElementById: (id) => (id === "modal-root" ? modalRoot : null),
  addEventListener: () => {},
  removeEventListener: () => {},
  hasFocus: () => true,
};

const { cleanupEditor, renderEditor } = await import("./static/js/ui/editor.js");

setLang("en");
let mode = "edit";
store.vaultKey = {};
const note = {
  id: "note-1",
  revision: 1,
  title: "Deploy runbook",
  folderId: null,
  tags: [],
  pinned: false,
  trashed: false,
  trashedAt: null,
  markdown: "Initial prose",
};
store.notes.set(note.id, note);
store.activeNoteId = note.id;

const actions = {
  getEditorMode: () => mode,
  onSetEditorMode: (m) => {
    mode = m;
    renderEditor(editorContainer, actions);
  },
};

// 1. Edit mode renders .editor-source-secrets-footer below .editor-textarea with empty prompt & + Add Secret
renderEditor(editorContainer, actions);
const sourcePane = editorContainer.byClass("editor-source-inner")[0];
const textarea = sourcePane.byClass("editor-textarea")[0];
const footer = sourcePane.byClass("editor-source-secrets-footer")[0];
assert.ok(footer, "Expected .editor-source-secrets-footer in Edit mode");
assert.equal(footer.getAttribute("data-secrets-count"), "0");
assert.equal(footer.byClass("note-secrets-divider").length, 1);
assert.equal(footer.byClass("note-secrets-empty-title")[0].textContent, "No secrets added yet");
assert.equal(footer.byClass("note-secrets-add-btn").length, 1);

// 2. Live typing a :::secret block in Edit mode updates footer to Secrets (1) without replacing or blurring textarea
textarea.focus();
textarea.value = "Initial prose\\n\\n:::secret Token\\nabc\\n:::";
textarea.dispatch("input");
const currentTextarea = editorContainer.byClass("editor-textarea")[0];
assert.equal(currentTextarea, textarea);
assert.equal(globalThis.document.activeElement, textarea);
assert.equal(footer.getAttribute("data-secrets-count"), "1");
assert.equal(footer.byClass("note-secrets-title")[0].textContent, "Secrets (1)");
assert.equal(footer.byClass("note-secrets-empty").length, 0);

// 3. Clicking + Add Secret in Preview mode opens modal and appends new secret block cleanly
mode = "preview";
renderEditor(editorContainer, actions);
const previewPane = editorContainer.byClass("editor-preview-inner")[0];
const previewAddBtn = previewPane.byClass("note-secrets-add-btn")[0];
assert.ok(previewAddBtn, "Expected + Add Secret button in Preview mode");
previewAddBtn.click();

const labelInput = modalRoot.byId("secret-modal-label");
const valueInput = modalRoot.byId("secret-modal-value");
assert.ok(labelInput && valueInput, "Expected Secret modal inputs to mount");
labelInput.value = "DB Password";
labelInput.dispatch("input");
valueInput.value = "hunter2";
valueInput.dispatch("input");
const modalForm = modalRoot.queryAll((n) => n.tagName === "FORM")[0];
modalForm.dispatch("submit");

assert.match(note.markdown, /:::secret Token\\nabc\\n:::\\n\\n:::secret DB Password\\nhunter2\\n:::/);
assert.equal(previewPane.byClass("note-secrets-section")[0].getAttribute("data-secrets-count"), "2");

// 4. Trashed note in Edit and Preview modes omits all + Add Secret and Edit buttons while keeping divider
cleanupEditor();
store.vaultKey = {};
const trashedNote = {
  ...note,
  id: "note-trashed",
  trashed: true,
  trashedAt: "2026-12-17T15:00:00Z",
};
store.notes.set(trashedNote.id, trashedNote);
store.activeNoteId = trashedNote.id;

mode = "edit";
renderEditor(editorContainer, actions);
const trashedFooter = editorContainer.byClass("editor-source-secrets-footer")[0];
assert.equal(trashedFooter.byClass("note-secrets-divider").length, 1);
assert.equal(trashedFooter.byClass("note-secrets-add-btn").length, 0);

mode = "preview";
renderEditor(editorContainer, actions);
const trashedPreview = editorContainer.byClass("editor-preview-inner")[0];
assert.equal(trashedPreview.byClass("note-secrets-divider").length, 1);
assert.equal(trashedPreview.byClass("note-secrets-add-btn").length, 0);
assert.equal(trashedPreview.byClass("secret-btn-edit").length, 0);
assert.equal(trashedPreview.byClass("secret-btn-reveal").length, 2);

cleanupEditor();
"""
    _run_node_module(script)


def test_append_secret_closes_trailing_unclosed_code_fences():
    script = """
import assert from "node:assert/strict";
import {
  appendSecretBlock,
  countNoteSecrets,
  exportNoteMarkdown,
  parseSecretBlocks,
  stripSecretsForSearchAndPreview,
} from "./static/js/markdown.js";

for (const sample of [
  "```sh\\ncurl -I https://example.internal",
  "````md\\n```nested\\nstill open\\n",
  "~~~yaml\\nenv: staging\\r\\n",
]) {
  const updated = appendSecretBlock(sample, {
    label: "Prod Token",
    value: "super_secret_val_42",
  });
  assert.equal(countNoteSecrets(updated), 1, `Expected 1 secret for sample: ${sample}`);
  const blocks = parseSecretBlocks(updated);
  assert.equal(blocks.length, 1);
  assert.equal(blocks[0].label, "Prod Token");
  assert.equal(blocks[0].value, "super_secret_val_42");

  const stripped = stripSecretsForSearchAndPreview(updated);
  assert.equal(stripped.hasSecrets, true);
  assert.ok(!stripped.searchableText.includes("super_secret_val_42"));
  assert.ok(!stripped.previewText.includes("super_secret_val_42"));

  const exported = exportNoteMarkdown(
    { title: "Runbook", markdown: updated },
    { includeSecrets: false }
  );
  assert.ok(!exported.includes("super_secret_val_42"));
}
"""
    _run_node_module(script)
