/**
 * XSS-safe Markdown-to-DOM renderer, :::secret block engine,
 * sanitized search/preview extractor, and redacted Markdown exporter.
 *
 * Security invariants:
 * - Constructs all DOM elements solely via createElement / createTextNode / textContent.
 * - Never parses raw HTML or assigns inline styles.
 * - Links strictly allowlist https://, http://, and mailto: URLs.
 * - Secret values remain masked by default and never enter search or preview outputs.
 */

import { t } from "./i18n/index.js";

const SECRET_REVEAL_TIMEOUT_MS = 30000;
const SECRET_CLIPBOARD_CLEAR_MS = 30000;
const COPY_FEEDBACK_MS = 1500;
const PREVIEW_MAX_LENGTH = 220;
const MAX_INLINE_DEPTH = 16;

const SECRET_OPEN_RE = /^:::secret(?:\s+(.*))?$/;
const SECRET_CLOSE_RE = /^:::\s*$/;
const ESCAPED_SECRET_FENCE_RE = /^\\(\\*:::\s*)$/;
const RAW_SECRET_FENCE_RE = /^\\*:::\s*$/;
const HR_RE = /^\s{0,3}([-*_])(?:\s*\1){2,}\s*$/;
const HEADING_RE = /^(#{1,6})\s+(.+?)(?:\s+#+)?\s*$/;
const BLOCKQUOTE_RE = /^\s{0,3}>\s?(.*)$/;
const CHECKBOX_LINE_RE = /^(\s*)(?:[-*+]|\d+[.)])\s+\[([ xX])\](?:\s+(.*)|\s*)$/;
const BULLET_LINE_RE = /^(\s*)[-*+]\s+(.*)$/;
const ORDERED_LINE_RE = /^(\s*)(\d+)[.)]\s+(.*)$/;
const CHECKBOX_TOGGLE_RE = /^((?:\s*>\s*)*\s*(?:[-*+]|\d+[.)])\s+\[)([ xX])(\](?:\s+.*|\s*))$/;
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const ESCAPABLE_PUNCTUATION_RE = /^[*_~`\\[\]()#>-]/;

let pendingClipboardClearTimer = null;
let pendingClipboardClearCallback = null;

function safeClipboardWrite(text) {
  try {
    const result = globalThis.navigator?.clipboard?.writeText?.(text);
    return Promise.resolve(result).catch(() => {});
  } catch {
    return Promise.resolve();
  }
}

function scheduleFallbackClipboardClear(doc, delayMs, onClearClipboard) {
  if (pendingClipboardClearTimer !== null) {
    globalThis.clearTimeout(pendingClipboardClearTimer);
    pendingClipboardClearTimer = null;
  }
  pendingClipboardClearCallback = typeof onClearClipboard === "function" ? onClearClipboard : null;
  pendingClipboardClearTimer = globalThis.setTimeout(() => {
    pendingClipboardClearTimer = null;
    const cb = pendingClipboardClearCallback;
    pendingClipboardClearCallback = null;
    if (!doc || typeof doc.hasFocus !== "function" || doc.hasFocus()) {
      safeClipboardWrite("");
    }
    cb?.();
  }, delayMs);
}

/**
 * Cancel any pending fallback clipboard-clear timer (for example on vault lock),
 * optionally wiping the clipboard immediately while the document is focused.
 */
export function clearPendingClipboardTimer({ clearClipboard = false, document: docOverride = null } = {}) {
  if (pendingClipboardClearTimer !== null) {
    globalThis.clearTimeout(pendingClipboardClearTimer);
    pendingClipboardClearTimer = null;
  }
  const cb = pendingClipboardClearCallback;
  pendingClipboardClearCallback = null;
  if (clearClipboard) {
    const targetDoc = docOverride || globalThis.document;
    if (!targetDoc || typeof targetDoc.hasFocus !== "function" || targetDoc.hasFocus()) {
      safeClipboardWrite("");
    }
    cb?.();
  }
}

function matchCodeFenceOpen(line) {
  const backticks = line.match(/^(`{3,})([^`]*)$/);
  if (backticks) {
    return { char: "`", len: backticks[1].length, lang: backticks[2].trim() };
  }
  const tildes = line.match(/^(~{3,})(.*)$/);
  if (tildes) {
    return { char: "~", len: tildes[1].length, lang: tildes[2].trim() };
  }
  return null;
}

function isCodeFenceClose(line, fence) {
  if (!line.startsWith(fence.char.repeat(fence.len))) {
    return false;
  }
  let idx = fence.len;
  while (idx < line.length && line[idx] === fence.char) {
    idx += 1;
  }
  return /^\s*$/.test(line.slice(idx));
}

function unescapeSecretLines(lines) {
  return lines.map((line) => {
    const match = line.match(ESCAPED_SECRET_FENCE_RE);
    return match ? match[1] : line;
  });
}

function escapeSecretLines(value) {
  const normalized = String(value ?? "").replace(/\r\n/g, "\n");
  return normalized
    .split("\n")
    .map((line) => (RAW_SECRET_FENCE_RE.test(line) ? `\\${line}` : line));
}

/**
 * Serialize a secret block into canonical `:::secret` Markdown syntax,
 * escaping internal `:::` fence lines so secret bodies cannot break out.
 */
export function serializeSecretBlock({ label = "", value = "" } = {}) {
  const cleanLabel = String(label ?? "")
    .replace(/[\r\n]+/g, " ")
    .trim();
  const header = cleanLabel ? `:::secret ${cleanLabel}` : ":::secret";
  const rawValue = String(value ?? "");
  if (rawValue === "") {
    return `${header}\n:::`;
  }
  const escapedLines = escapeSecretLines(rawValue);
  return `${header}\n${escapedLines.join("\n")}\n:::`;
}

/**
 * Parse block-level Markdown AST while keeping line indices synchronized
 * across renderer, secret extraction, redaction, and checkbox toggling.
 */
function parseBlockLines(entries, state, { allowFences = false } = {}) {
  const blocks = [];
  let i = 0;

  while (i < entries.length) {
    const { text: line, lineIndex } = entries[i];

    if (allowFences) {
      const secretMatch = line.match(SECRET_OPEN_RE);
      if (secretMatch) {
        const label = (secretMatch[1] || "").trim();
        let closeIdx = -1;
        for (let j = i + 1; j < entries.length; j += 1) {
          if (SECRET_CLOSE_RE.test(entries[j].text)) {
            closeIdx = j;
            break;
          }
        }
        if (closeIdx !== -1) {
          const innerLines = entries.slice(i + 1, closeIdx).map((e) => e.text);
          const value = unescapeSecretLines(innerLines).join("\n");
          blocks.push({
            type: "secret",
            index: state.secretIndex,
            label,
            value,
            startLine: lineIndex,
            endLine: entries[closeIdx].lineIndex,
          });
          state.secretIndex += 1;
          i = closeIdx + 1;
          continue;
        }

        // Unclosed :::secret tail: never leak raw text as plaintext Markdown.
        blocks.push({
          type: "unclosed-secret",
          label,
          startLine: lineIndex,
          endLine: entries[entries.length - 1].lineIndex,
        });
        break;
      }

      const fence = matchCodeFenceOpen(line);
      if (fence) {
        let closeIdx = entries.length;
        for (let j = i + 1; j < entries.length; j += 1) {
          if (isCodeFenceClose(entries[j].text, fence)) {
            closeIdx = j;
            break;
          }
        }
        const codeLines = entries.slice(i + 1, closeIdx).map((e) => e.text);
        const endLineIndex =
          closeIdx < entries.length
            ? entries[closeIdx].lineIndex
            : entries[entries.length - 1].lineIndex;
        blocks.push({
          type: "code",
          lang: fence.lang,
          code: codeLines.join("\n"),
          fence: fence.char.repeat(fence.len),
          unclosed: closeIdx >= entries.length,
          startLine: lineIndex,
          endLine: endLineIndex,
        });
        i = closeIdx < entries.length ? closeIdx + 1 : entries.length;
        continue;
      }
    }

    if (/^\s*$/.test(line)) {
      i += 1;
      continue;
    }

    if (HR_RE.test(line)) {
      blocks.push({ type: "hr", startLine: lineIndex, endLine: lineIndex });
      i += 1;
      continue;
    }

    const headingMatch = line.match(HEADING_RE);
    if (headingMatch) {
      blocks.push({
        type: "heading",
        level: headingMatch[1].length,
        text: headingMatch[2],
        startLine: lineIndex,
        endLine: lineIndex,
      });
      i += 1;
      continue;
    }

    if (BLOCKQUOTE_RE.test(line)) {
      const quoteEntries = [];
      let j = i;
      while (j < entries.length) {
        if (allowFences && (SECRET_OPEN_RE.test(entries[j].text) || matchCodeFenceOpen(entries[j].text))) {
          break;
        }
        const qMatch = entries[j].text.match(BLOCKQUOTE_RE);
        if (!qMatch) {
          break;
        }
        quoteEntries.push({ text: qMatch[1], lineIndex: entries[j].lineIndex });
        j += 1;
      }
      const children = parseBlockLines(quoteEntries, state, { allowFences: false });
      blocks.push({
        type: "blockquote",
        children,
        startLine: lineIndex,
        endLine: entries[j - 1].lineIndex,
      });
      i = j;
      continue;
    }

    const listMatch = matchListLine(line);
    if (listMatch) {
      const listKind = listMatch.kind;
      const items = [];
      let j = i;
      while (j < entries.length) {
        if (allowFences && (SECRET_OPEN_RE.test(entries[j].text) || matchCodeFenceOpen(entries[j].text))) {
          break;
        }
        const candidate = matchListLine(entries[j].text);
        if (!candidate || candidate.kind !== listKind) {
          break;
        }
        const item = {
          text: candidate.text,
          indent: candidate.indent,
          lineIndex: entries[j].lineIndex,
        };
        if (listKind === "checklist") {
          item.checked = candidate.checked;
          item.checkboxIndex = state.checkboxIndex;
          state.checkboxIndex += 1;
        } else if (listKind === "ordered") {
          item.order = candidate.order;
        }
        items.push(item);
        j += 1;
      }
      blocks.push({
        type: "list",
        kind: listKind,
        items,
        startLine: lineIndex,
        endLine: entries[j - 1].lineIndex,
      });
      i = j;
      continue;
    }

    // Accumulate consecutive non-special lines into a paragraph.
    const paraLines = [];
    let j = i;
    while (j < entries.length) {
      const current = entries[j].text;
      if (/^\s*$/.test(current)) {
        break;
      }
      if (allowFences && (SECRET_OPEN_RE.test(current) || matchCodeFenceOpen(current))) {
        break;
      }
      if (
        HR_RE.test(current) ||
        HEADING_RE.test(current) ||
        BLOCKQUOTE_RE.test(current) ||
        matchListLine(current)
      ) {
        break;
      }
      paraLines.push(current);
      j += 1;
    }
    blocks.push({
      type: "paragraph",
      text: paraLines.join(" "),
      startLine: lineIndex,
      endLine: entries[j - 1].lineIndex,
    });
    i = j;
  }

  return blocks;
}

function matchListLine(line) {
  const cb = line.match(CHECKBOX_LINE_RE);
  if (cb) {
    return {
      kind: "checklist",
      indent: cb[1].length,
      checked: cb[2].toLowerCase() === "x",
      text: (cb[3] || "").trim(),
    };
  }
  const ul = line.match(BULLET_LINE_RE);
  if (ul) {
    return {
      kind: "bullet",
      indent: ul[1].length,
      text: ul[2].trim(),
    };
  }
  const ol = line.match(ORDERED_LINE_RE);
  if (ol) {
    return {
      kind: "ordered",
      indent: ol[1].length,
      order: Number.parseInt(ol[2], 10),
      text: ol[3].trim(),
    };
  }
  return null;
}

function parseMarkdownAST(markdown) {
  if (typeof markdown !== "string" || markdown.length === 0) {
    return [];
  }
  const rawLines = markdown.split(/\r?\n/);
  const entries = rawLines.map((text, lineIndex) => ({ text, lineIndex }));
  const state = { secretIndex: 0, checkboxIndex: 0 };
  return parseBlockLines(entries, state, { allowFences: true });
}

/**
 * Parse all closed `:::secret [Label] ... :::` blocks outside fenced code blocks.
 * @returns {Array<{ index: number, label: string, value: string, startLine: number, endLine: number }>}
 */
export function parseSecretBlocks(markdown) {
  const blocks = parseMarkdownAST(markdown);
  const secrets = [];
  for (const block of blocks) {
    if (block.type === "secret") {
      secrets.push({
        index: block.index,
        label: block.label,
        value: block.value,
        startLine: block.startLine,
        endLine: block.endLine,
      });
    }
  }
  return secrets;
}

/**
 * Count all secret blocks (both closed `:::secret` and pending unclosed `:::secret` tails)
 * outside fenced code blocks in a note's Markdown.
 */
export function countNoteSecrets(markdown) {
  const blocks = parseMarkdownAST(markdown);
  let count = 0;
  for (const block of blocks) {
    if (block.type === "secret" || block.type === "unclosed-secret") {
      count += 1;
    }
  }
  return count;
}

/**
 * Append a new canonical `:::secret` block at the end of a note's Markdown,
 * closing any trailing unclosed `:::secret` fence first and preserving line endings.
 */
export function appendSecretBlock(markdown, { label = "", value = "" } = {}) {
  const src = typeof markdown === "string" ? markdown : "";
  const eol = src.includes("\r\n") ? "\r\n" : "\n";
  const canonical = serializeSecretBlock({ label, value });
  const serialized = eol === "\r\n" ? canonical.replace(/\n/g, "\r\n") : canonical;
  if (!src.trim()) {
    return serialized;
  }
  const blocks = parseMarkdownAST(src);
  const lastBlock = blocks.length > 0 ? blocks[blocks.length - 1] : null;
  if (lastBlock && lastBlock.type === "unclosed-secret") {
    const closedSrc = /\r?\n$/.test(src) ? `${src}:::` : `${src}${eol}:::`;
    return `${closedSrc}${eol}${eol}${serialized}`;
  }
  if (lastBlock && lastBlock.type === "code" && lastBlock.unclosed) {
    const closedSrc = /\r?\n$/.test(src)
      ? `${src}${lastBlock.fence}`
      : `${src}${eol}${lastBlock.fence}`;
    return `${closedSrc}${eol}${eol}${serialized}`;
  }
  const trimmed = src.replace(/\s+$/, "");
  return `${trimmed}${eol}${eol}${serialized}`;
}

/**
 * Replace a single secret block identified by 0-based `blockIndex` with updated label/value.
 */
export function replaceSecretBlock(markdown, blockIndex, { label, value } = {}) {
  const src = typeof markdown === "string" ? markdown : "";
  const secrets = parseSecretBlocks(src);
  const target = secrets.find((block) => block.index === blockIndex);
  if (!target) {
    return src;
  }
  const nextLabel = label === undefined ? target.label : label;
  const nextValue = value === undefined ? target.value : value;
  const eol = src.includes("\r\n") ? "\r\n" : "\n";
  const lines = src.split(/\r?\n/);
  const replacementLines = serializeSecretBlock({ label: nextLabel, value: nextValue }).split("\n");
  lines.splice(target.startLine, target.endLine - target.startLine + 1, ...replacementLines);
  return lines.join(eol);
}

/**
 * Strictly allowlist URLs to `https://`, `http://`, and `mailto:`.
 * Returns normalized href string if safe, or null otherwise.
 */
function sanitizeSafeUrl(rawUrl) {
  if (typeof rawUrl !== "string") {
    return null;
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) {
    return null;
  }
  const candidate =
    trimmed.startsWith("<") && trimmed.endsWith(">")
      ? trimmed.slice(1, -1).trim()
      : trimmed;

  if (!/^(https?:\/\/|mailto:)/i.test(candidate)) {
    return null;
  }

  try {
    const parsed = new URL(candidate);
    const protocol = parsed.protocol.toLowerCase();
    if (protocol === "https:" || protocol === "http:") {
      return parsed.hostname ? parsed.href : null;
    }
    if (protocol === "mailto:") {
      return parsed.pathname || parsed.search ? parsed.href : null;
    }
    return null;
  } catch {
    return null;
  }
}

function findClosingInlineCode(text, startPos, tickLen) {
  let i = startPos;
  while (i < text.length) {
    if (text[i] === "`") {
      let runLen = 0;
      while (i + runLen < text.length && text[i + runLen] === "`") {
        runLen += 1;
      }
      if (runLen === tickLen) {
        return i;
      }
      i += runLen;
      continue;
    }
    i += 1;
  }
  return -1;
}

function findInlineLinkEnd(text, startPos) {
  // Parse `[label](url)` starting at '[' without catastrophic backtracking.
  let i = startPos + 1;
  let bracketDepth = 1;
  while (i < text.length && bracketDepth > 0) {
    if (text[i] === "\\" && i + 1 < text.length) {
      i += 2;
      continue;
    }
    if (text[i] === "[") {
      bracketDepth += 1;
    } else if (text[i] === "]") {
      bracketDepth -= 1;
      if (bracketDepth === 0) {
        break;
      }
    }
    i += 1;
  }
  if (bracketDepth !== 0 || text[i + 1] !== "(") {
    return null;
  }
  const labelEnd = i;
  let j = labelEnd + 2;
  let parenDepth = 1;
  while (j < text.length && parenDepth > 0) {
    if (text[j] === "\\" && j + 1 < text.length) {
      j += 2;
      continue;
    }
    if (text[j] === "(") {
      parenDepth += 1;
    } else if (text[j] === ")") {
      parenDepth -= 1;
      if (parenDepth === 0) {
        break;
      }
    }
    j += 1;
  }
  if (parenDepth !== 0) {
    return null;
  }
  return {
    label: text.slice(startPos + 1, labelEnd),
    url: text.slice(labelEnd + 2, j),
    endPos: j + 1,
  };
}

function isWordChar(ch) {
  return Boolean(ch) && /[a-zA-Z0-9_]/.test(ch);
}

function findClosingDelimiter(text, startPos, delim, requireWordBoundary) {
  const len = delim.length;
  let i = startPos;
  while (i + len <= text.length) {
    if (text[i] === "\\" && i + 1 < text.length) {
      i += 2;
      continue;
    }
    if (text[i] === "`") {
      let tickLen = 0;
      while (i + tickLen < text.length && text[i + tickLen] === "`") {
        tickLen += 1;
      }
      const closeCode = findClosingInlineCode(text, i + tickLen, tickLen);
      if (closeCode !== -1) {
        i = closeCode + tickLen;
        continue;
      }
      i += tickLen;
      continue;
    }
    if (text.startsWith(delim, i)) {
      if (len === 2 && i + 2 < text.length && text[i + 2] === delim[0]) {
        // Align closing `**` / `__` with the end of a `***` / `___` run so nested `*em*` closes properly.
        i += 1;
        continue;
      }
      const prevChar = i > 0 ? text[i - 1] : "";
      const nextChar = i + len < text.length ? text[i + len] : "";
      const inner = text.slice(startPos, i);
      if (inner.length > 0 && !/\s/.test(inner[inner.length - 1])) {
        if (len === 1 && delim === "*" && nextChar === "*") {
          i += 2;
          continue;
        }
        if (len === 1 && delim === "_" && nextChar === "_") {
          i += 2;
          continue;
        }
        if (!requireWordBoundary || !isWordChar(nextChar)) {
          return i;
        }
      }
      if (len === 1 && prevChar === delim) {
        i += 1;
        continue;
      }
    }
    i += 1;
  }
  return -1;
}

function tryConsumeDelimitedSpan(text, pos, delim, requireWordBoundary, onMatch) {
  if (!text.startsWith(delim, pos)) {
    return -1;
  }
  const len = delim.length;
  if (requireWordBoundary) {
    const prevChar = pos > 0 ? text[pos - 1] : "";
    if (isWordChar(prevChar)) {
      return -1;
    }
  }
  if (pos + len < text.length && !/\s/.test(text[pos + len])) {
    const closeIdx = findClosingDelimiter(text, pos + len, delim, requireWordBoundary);
    if (closeIdx !== -1) {
      onMatch(text.slice(pos + len, closeIdx));
      return closeIdx + len;
    }
  }
  return -1;
}

const INLINE_DELIMITER_RULES = [
  { delim: "**", requireWordBoundary: false, emit: (v, inner, d) => v.onStrong(inner, d) },
  { delim: "~~", requireWordBoundary: false, emit: (v, inner, d) => v.onStrike(inner, d) },
  { delim: "__", requireWordBoundary: true, emit: (v, inner, d) => v.onStrong(inner, d) },
  { delim: "*", requireWordBoundary: false, emit: (v, inner, d) => v.onEmphasis(inner, d) },
  { delim: "_", requireWordBoundary: true, emit: (v, inner, d) => v.onEmphasis(inner, d) },
];

/**
 * Parse inline Markdown tokens via callback visitor (used by both DOM renderer and plain-text extractor).
 */
function visitInlineTokens(text, visitor, depth = 0) {
  if (!text) {
    return;
  }
  if (depth >= MAX_INLINE_DEPTH) {
    visitor.onText(text);
    return;
  }

  let plain = "";
  const flushPlain = () => {
    if (plain) {
      visitor.onText(plain);
      plain = "";
    }
  };

  let pos = 0;
  while (pos < text.length) {
    const ch = text[pos];

    if (ch === "\\" && pos + 1 < text.length && ESCAPABLE_PUNCTUATION_RE.test(text[pos + 1])) {
      plain += text[pos + 1];
      pos += 2;
      continue;
    }

    if (ch === "!" && text[pos + 1] === "[") {
      plain += "![";
      pos += 2;
      continue;
    }

    if (ch === "`") {
      let tickLen = 0;
      while (pos + tickLen < text.length && text[pos + tickLen] === "`") {
        tickLen += 1;
      }
      const closeIdx = findClosingInlineCode(text, pos + tickLen, tickLen);
      if (closeIdx !== -1) {
        flushPlain();
        let code = text.slice(pos + tickLen, closeIdx);
        if (code.length >= 2 && code.startsWith(" ") && code.endsWith(" ") && /[^ ]/.test(code)) {
          code = code.slice(1, -1);
        }
        visitor.onCode(code);
        pos = closeIdx + tickLen;
        continue;
      }
      plain += text.slice(pos, pos + tickLen);
      pos += tickLen;
      continue;
    }

    if (ch === "[") {
      const link = findInlineLinkEnd(text, pos);
      if (link) {
        const safeUrl = sanitizeSafeUrl(link.url);
        if (safeUrl) {
          flushPlain();
          visitor.onLink(link.label, safeUrl, depth + 1);
        } else {
          plain += text.slice(pos, link.endPos);
        }
        pos = link.endPos;
        continue;
      }
    }

    let matchedRule = false;
    for (const rule of INLINE_DELIMITER_RULES) {
      if (!text.startsWith(rule.delim, pos)) {
        continue;
      }
      const nextPos = tryConsumeDelimitedSpan(
        text,
        pos,
        rule.delim,
        rule.requireWordBoundary,
        (inner) => {
          flushPlain();
          rule.emit(visitor, inner, depth + 1);
        }
      );
      if (nextPos !== -1) {
        pos = nextPos;
      } else {
        plain += rule.delim;
        pos += rule.delim.length;
      }
      matchedRule = true;
      break;
    }
    if (matchedRule) {
      continue;
    }

    plain += ch;
    pos += 1;
  }

  flushPlain();
}

function extractInlinePlainText(text, depth = 0) {
  let out = "";
  visitInlineTokens(
    text,
    {
      onText(chunk) {
        out += chunk;
      },
      onCode(code) {
        out += code;
      },
      onLink(label, _url, nextDepth) {
        out += extractInlinePlainText(label, nextDepth);
      },
      onStrong(inner, nextDepth) {
        out += extractInlinePlainText(inner, nextDepth);
      },
      onEmphasis(inner, nextDepth) {
        out += extractInlinePlainText(inner, nextDepth);
      },
      onStrike(inner, nextDepth) {
        out += extractInlinePlainText(inner, nextDepth);
      },
    },
    depth
  );
  return out;
}

function collectSearchTextParts(blocks, parts) {
  for (const block of blocks) {
    if (block.type === "secret" || block.type === "unclosed-secret" || block.type === "hr") {
      continue;
    }
    if (block.type === "code") {
      if (block.code.trim()) {
        parts.push(block.code.trim());
      }
      continue;
    }
    if (block.type === "heading" || block.type === "paragraph") {
      const plain = extractInlinePlainText(block.text).trim();
      if (plain) {
        parts.push(plain);
      }
      continue;
    }
    if (block.type === "list") {
      for (const item of block.items) {
        const plain = extractInlinePlainText(item.text).trim();
        if (plain) {
          parts.push(plain);
        }
      }
      continue;
    }
    if (block.type === "blockquote") {
      collectSearchTextParts(block.children, parts);
    }
  }
}

/**
 * Strip all secret blocks from Markdown for safe note-list previews and `⌘K` search indexing.
 * Secret bodies are completely omitted and never appear in `previewText` or `searchableText`.
 */
export function stripSecretsForSearchAndPreview(markdown) {
  const blocks = parseMarkdownAST(markdown);
  const secretLabels = [];
  let hasSecrets = false;

  for (const block of blocks) {
    if (block.type === "secret") {
      hasSecrets = true;
      if (block.label) {
        secretLabels.push(block.label);
      }
    }
  }

  const parts = [];
  collectSearchTextParts(blocks, parts);

  const searchableText = parts.join("\n").trim();
  const collapsed = searchableText.replace(/\s+/g, " ").trim();
  const previewText =
    collapsed.length > PREVIEW_MAX_LENGTH
      ? `${collapsed.slice(0, PREVIEW_MAX_LENGTH - 1).trimEnd()}…`
      : collapsed;

  return {
    previewText,
    searchableText,
    secretLabels,
    hasSecrets,
  };
}

/**
 * Export a note to Markdown. Secret block bodies are redacted by default unless
 * `includeSecrets === true` is explicitly passed.
 */
export function exportNoteMarkdown(note = {}, options = {}) {
  const includeSecrets = options?.includeSecrets === true;
  const redactTemplate = options?.redactTemplate;

  const title =
    typeof note?.title === "string" && note.title.trim()
      ? note.title.trim()
      : t("notelist.untitled");

  const cleanTags = Array.isArray(note?.tags)
    ? note.tags.map((tag) => (typeof tag === "string" ? tag.trim() : "")).filter(Boolean)
    : [];

  const rawMarkdown = typeof note?.markdown === "string" ? note.markdown : "";
  let exportedBody = rawMarkdown;

  if (!includeSecrets && rawMarkdown) {
    const blocks = parseMarkdownAST(rawMarkdown);
    const secretSpans = blocks.filter(
      (b) => b.type === "secret" || b.type === "unclosed-secret"
    );
    if (secretSpans.length > 0) {
      const eol = rawMarkdown.includes("\r\n") ? "\r\n" : "\n";
      const lines = rawMarkdown.split(/\r?\n/);
      for (let idx = secretSpans.length - 1; idx >= 0; idx -= 1) {
        const span = secretSpans[idx];
        const displayLabel = span.label || t("secret.defaultLabel");
        const replacement =
          typeof redactTemplate === "function"
            ? String(redactTemplate(displayLabel))
            : `> 🔒 ${t("export.redactedTemplate", { label: displayLabel })}`;
        const replacementLines = replacement.split(/\r?\n/);
        lines.splice(span.startLine, span.endLine - span.startLine + 1, ...replacementLines);
      }
      exportedBody = lines.join(eol);
    }
  }

  const sections = [`# ${title}`];
  if (cleanTags.length > 0) {
    sections.push(`Tags: ${cleanTags.join(", ")}`);
  }
  if (exportedBody.trim()) {
    sections.push(exportedBody.trimEnd());
  }

  return `${sections.join("\n\n")}\n`;
}

function findCheckboxLineIndex(blocks, targetIndex) {
  for (const block of blocks) {
    if (block.type === "list" && block.kind === "checklist") {
      for (const item of block.items) {
        if (item.checkboxIndex === targetIndex) {
          return item.lineIndex;
        }
      }
    } else if (block.type === "blockquote") {
      const nested = findCheckboxLineIndex(block.children, targetIndex);
      if (nested !== -1) {
        return nested;
      }
    }
  }
  return -1;
}

/**
 * Toggle the Nth rendered interactive checkbox (`- [ ]` <-> `- [x]`) directly in Markdown source.
 * Checkboxes inside fenced code blocks or `:::secret` blocks are ignored.
 */
export function toggleCheckboxAtIndex(markdown, checkboxIndex) {
  if (typeof markdown !== "string") {
    return "";
  }
  if (!Number.isInteger(checkboxIndex) || checkboxIndex < 0) {
    return markdown;
  }

  const blocks = parseMarkdownAST(markdown);
  const lineIndex = findCheckboxLineIndex(blocks, checkboxIndex);
  if (lineIndex === -1) {
    return markdown;
  }

  const parts = markdown.split(/(\r?\n)/);
  const targetPartIdx = lineIndex * 2;
  if (targetPartIdx >= parts.length) {
    return markdown;
  }

  const match = parts[targetPartIdx].match(CHECKBOX_TOGGLE_RE);
  if (!match) {
    return markdown;
  }
  const nextMark = match[2].toLowerCase() === "x" ? " " : "x";
  parts[targetPartIdx] = `${match[1]}${nextMark}${match[3]}`;
  return parts.join("");
}

function appendInlineNodes(parentEl, text, doc, depth = 0) {
  visitInlineTokens(
    text,
    {
      onText(chunk) {
        parentEl.appendChild(doc.createTextNode(chunk));
      },
      onCode(code) {
        const codeEl = doc.createElement("code");
        codeEl.className = "md-inline-code";
        codeEl.textContent = code;
        parentEl.appendChild(codeEl);
      },
      onLink(label, safeUrl, nextDepth) {
        const anchor = doc.createElement("a");
        anchor.className = "md-link";
        anchor.setAttribute("href", safeUrl);
        if (safeUrl.startsWith("http://") || safeUrl.startsWith("https://")) {
          anchor.setAttribute("target", "_blank");
          anchor.setAttribute("rel", "noopener noreferrer");
        }
        if (label) {
          appendInlineNodes(anchor, label, doc, nextDepth);
        } else {
          anchor.textContent = safeUrl;
        }
        parentEl.appendChild(anchor);
      },
      onStrong(inner, nextDepth) {
        const strong = doc.createElement("strong");
        appendInlineNodes(strong, inner, doc, nextDepth);
        parentEl.appendChild(strong);
      },
      onEmphasis(inner, nextDepth) {
        const em = doc.createElement("em");
        appendInlineNodes(em, inner, doc, nextDepth);
        parentEl.appendChild(em);
      },
      onStrike(inner, nextDepth) {
        const del = doc.createElement("del");
        appendInlineNodes(del, inner, doc, nextDepth);
        parentEl.appendChild(del);
      },
    },
    depth
  );
}

function setButtonContent(button, doc, handlers, iconName, labelText) {
  while (button.firstChild) {
    button.removeChild(button.firstChild);
  }
  const iconNode =
    typeof handlers?.createIcon === "function" ? handlers.createIcon(iconName, "icon-sm") : null;
  if (iconNode) {
    button.appendChild(iconNode);
  }
  const span = doc.createElement("span");
  span.className = "btn-label";
  span.textContent = labelText;
  button.appendChild(span);
}

function createCopyFeedbackController(button, doc, handlers, defaultLabelKey) {
  let feedbackTimer = null;
  return {
    trigger() {
      if (feedbackTimer !== null) {
        globalThis.clearTimeout(feedbackTimer);
      }
      button.classList.add("is-copied");
      setButtonContent(button, doc, handlers, "check", t("common.copied"));
      feedbackTimer = globalThis.setTimeout(() => {
        feedbackTimer = null;
        button.classList.remove("is-copied");
        setButtonContent(button, doc, handlers, "copy", t(defaultLabelKey));
      }, COPY_FEEDBACK_MS);
    },
    clear() {
      if (feedbackTimer !== null) {
        globalThis.clearTimeout(feedbackTimer);
        feedbackTimer = null;
      }
    },
  };
}

function createSecretCardShell(block, doc, handlers, extraClass = "") {
  const card = doc.createElement("div");
  card.className = extraClass ? `secret-card ${extraClass}` : "secret-card";

  const header = doc.createElement("div");
  header.className = "secret-card-header";

  const titleWrap = doc.createElement("div");
  titleWrap.className = "secret-card-title";

  const lockIcon =
    typeof handlers?.createIcon === "function" ? handlers.createIcon("lock", "icon-sm") : null;
  if (lockIcon) {
    titleWrap.appendChild(lockIcon);
  } else {
    const badge = doc.createElement("span");
    badge.className = "secret-card-lock-glyph";
    badge.textContent = "🔒";
    titleWrap.appendChild(badge);
  }

  const labelEl = doc.createElement("span");
  labelEl.className = "secret-card-label";
  labelEl.textContent = block.label || t("secret.defaultLabel");
  titleWrap.appendChild(labelEl);
  header.appendChild(titleWrap);
  card.appendChild(header);

  const body = doc.createElement("div");
  body.className = "secret-card-body";
  const valueEl = doc.createElement("pre");
  valueEl.className = "secret-card-value is-masked";
  valueEl.textContent = t("secret.maskedValue");
  body.appendChild(valueEl);
  card.appendChild(body);

  return { card, header, valueEl };
}

function renderSecretCard(block, doc, handlers) {
  const { card, header, valueEl } = createSecretCardShell(block, doc, handlers);
  card.setAttribute("data-secret-index", String(block.index));

  const actions = doc.createElement("div");
  actions.className = "secret-card-actions";

  const revealBtn = doc.createElement("button");
  revealBtn.type = "button";
  revealBtn.className = "btn-icon secret-btn secret-btn-reveal";
  revealBtn.setAttribute("aria-pressed", "false");
  revealBtn.setAttribute("aria-label", t("secret.reveal"));
  setButtonContent(revealBtn, doc, handlers, "eye", t("secret.reveal"));

  const copyBtn = doc.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn-icon secret-btn secret-btn-copy";
  copyBtn.setAttribute("aria-label", t("secret.copy"));
  setButtonContent(copyBtn, doc, handlers, "copy", t("secret.copy"));

  const isReadOnly = handlers?.readOnly === true;

  actions.appendChild(revealBtn);
  actions.appendChild(copyBtn);
  if (!isReadOnly) {
    const editBtn = doc.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn-icon secret-btn secret-btn-edit";
    editBtn.setAttribute("aria-label", t("secret.edit"));
    setButtonContent(editBtn, doc, handlers, "edit", t("secret.edit"));
    editBtn.addEventListener("click", () => {
      handlers?.onEditSecret?.({
        index: block.index,
        label: block.label,
        value: block.value,
        startLine: block.startLine,
        endLine: block.endLine,
      });
    });
    actions.appendChild(editBtn);
  }
  header.appendChild(actions);

  let isRevealed = false;
  let autoHideTimer = null;
  const copyFeedback = createCopyFeedbackController(copyBtn, doc, handlers, "secret.copy");

  const revealTimeoutMs =
    typeof handlers?.revealTimeoutMs === "number" && handlers.revealTimeoutMs >= 0
      ? handlers.revealTimeoutMs
      : SECRET_REVEAL_TIMEOUT_MS;
  const clipboardClearMs =
    typeof handlers?.clipboardClearMs === "number" && handlers.clipboardClearMs >= 0
      ? handlers.clipboardClearMs
      : SECRET_CLIPBOARD_CLEAR_MS;

  const hideSecret = () => {
    if (autoHideTimer !== null) {
      globalThis.clearTimeout(autoHideTimer);
      autoHideTimer = null;
    }
    isRevealed = false;
    card.classList.remove("revealed");
    valueEl.classList.add("is-masked");
    valueEl.textContent = t("secret.maskedValue");
    revealBtn.setAttribute("aria-pressed", "false");
    revealBtn.setAttribute("aria-label", t("secret.reveal"));
    setButtonContent(revealBtn, doc, handlers, "eye", t("secret.reveal"));
  };

  const showSecret = () => {
    if (autoHideTimer !== null) {
      globalThis.clearTimeout(autoHideTimer);
    }
    isRevealed = true;
    card.classList.add("revealed");
    valueEl.classList.remove("is-masked");
    valueEl.textContent = block.value;
    revealBtn.setAttribute("aria-pressed", "true");
    revealBtn.setAttribute("aria-label", t("secret.hide"));
    setButtonContent(revealBtn, doc, handlers, "eye-off", t("secret.hide"));
    autoHideTimer = globalThis.setTimeout(hideSecret, revealTimeoutMs);
  };

  revealBtn.addEventListener("click", () => {
    if (isRevealed) {
      hideSecret();
      handlers?.onHideSecret?.({
        index: block.index,
        label: block.label,
      });
    } else {
      showSecret();
      handlers?.onRevealSecret?.({
        index: block.index,
        label: block.label,
        revealed: true,
        hide: hideSecret,
      });
    }
  });

  copyBtn.addEventListener("click", () => {
    if (typeof handlers?.onCopySecret === "function") {
      handlers.onCopySecret({
        index: block.index,
        label: block.label,
        value: block.value,
        clearAfterMs: clipboardClearMs,
      });
    } else {
      safeClipboardWrite(block.value);
      scheduleFallbackClipboardClear(doc, clipboardClearMs, handlers?.onClearClipboard);
    }

    copyFeedback.trigger();
  });

  if (typeof handlers?.registerCleanup === "function") {
    handlers.registerCleanup(() => {
      hideSecret();
      copyFeedback.clear();
    });
  }

  return card;
}

function renderCodeBlock(block, doc, handlers) {
  const wrapper = doc.createElement("div");
  wrapper.className = "code-block";

  const header = doc.createElement("div");
  header.className = "code-block-header";

  const langEl = doc.createElement("span");
  langEl.className = "code-block-lang";
  langEl.textContent = block.lang || "code";
  header.appendChild(langEl);

  const copyBtn = doc.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn-icon code-block-copy";
  copyBtn.setAttribute("aria-label", t("common.copy"));
  setButtonContent(copyBtn, doc, handlers, "copy", t("common.copy"));

  const copyFeedback = createCopyFeedbackController(copyBtn, doc, handlers, "common.copy");
  copyBtn.addEventListener("click", () => {
    if (typeof handlers?.onCopyCode === "function") {
      handlers.onCopyCode(block.code);
    } else {
      safeClipboardWrite(block.code);
    }
    copyFeedback.trigger();
  });

  if (typeof handlers?.registerCleanup === "function") {
    handlers.registerCleanup(() => {
      copyFeedback.clear();
    });
  }

  header.appendChild(copyBtn);
  wrapper.appendChild(header);

  const pre = doc.createElement("pre");
  pre.className = "code-block-pre";
  const code = doc.createElement("code");
  code.className = "code-block-code";
  code.textContent = block.code;
  pre.appendChild(code);
  wrapper.appendChild(pre);

  return wrapper;
}

function renderBlocksInto(container, blocks, doc, handlers) {
  for (const block of blocks) {
    if (block.type === "secret") {
      container.appendChild(renderSecretCard(block, doc, handlers));
      continue;
    }

    if (block.type === "unclosed-secret") {
      container.appendChild(
        createSecretCardShell(block, doc, handlers, "secret-card-pending").card
      );
      continue;
    }

    if (block.type === "code") {
      container.appendChild(renderCodeBlock(block, doc, handlers));
      continue;
    }

    if (block.type === "hr") {
      const hr = doc.createElement("hr");
      hr.className = "md-hr";
      container.appendChild(hr);
      continue;
    }

    if (block.type === "heading") {
      const h = doc.createElement(`h${block.level}`);
      h.className = `md-heading md-h${block.level}`;
      appendInlineNodes(h, block.text, doc);
      container.appendChild(h);
      continue;
    }

    if (block.type === "blockquote") {
      const bq = doc.createElement("blockquote");
      bq.className = "md-blockquote";
      renderBlocksInto(bq, block.children, doc, handlers);
      container.appendChild(bq);
      continue;
    }

    if (block.type === "list") {
      if (block.kind === "checklist") {
        const ul = doc.createElement("ul");
        ul.className = "md-checklist";
        for (const item of block.items) {
          const li = doc.createElement("li");
          li.className = item.checked ? "md-checklist-item is-checked" : "md-checklist-item";

          const label = doc.createElement("label");
          label.className = "md-checklist-label";

          const checkbox = doc.createElement("input");
          checkbox.type = "checkbox";
          checkbox.className = "md-checklist-checkbox";
          checkbox.checked = item.checked;
          checkbox.setAttribute("data-checkbox-index", String(item.checkboxIndex));
          checkbox.addEventListener("change", () => {
            li.classList.toggle("is-checked", Boolean(checkbox.checked));
            handlers?.onToggleCheckbox?.(item.checkboxIndex, Boolean(checkbox.checked));
          });

          const textSpan = doc.createElement("span");
          textSpan.className = "md-checklist-text";
          appendInlineNodes(textSpan, item.text, doc);

          label.appendChild(checkbox);
          label.appendChild(textSpan);
          li.appendChild(label);
          ul.appendChild(li);
        }
        container.appendChild(ul);
        continue;
      }

      const listEl = doc.createElement(block.kind === "ordered" ? "ol" : "ul");
      listEl.className = block.kind === "ordered" ? "md-list md-ol" : "md-list md-ul";
      if (block.kind === "ordered" && block.items.length > 0 && block.items[0].order !== 1) {
        listEl.setAttribute("start", String(block.items[0].order));
      }
      for (const item of block.items) {
        const li = doc.createElement("li");
        li.className = "md-list-item";
        appendInlineNodes(li, item.text, doc);
        listEl.appendChild(li);
      }
      container.appendChild(listEl);
      continue;
    }

    if (block.type === "paragraph") {
      const p = doc.createElement("p");
      p.className = "md-p";
      appendInlineNodes(p, block.text, doc);
      container.appendChild(p);
    }
  }
}

function createSecretsSectionAddButton(doc, handlers) {
  const btn = doc.createElement("button");
  btn.type = "button";
  btn.className = "btn btn-secondary btn-sm note-secrets-add-btn";
  const labelText = t("secret.section.addAction");
  btn.setAttribute("aria-label", labelText);
  const iconNode =
    typeof handlers?.createIcon === "function" ? handlers.createIcon("lock", "icon-xs") : null;
  if (iconNode) {
    btn.appendChild(iconNode);
  }
  const span = doc.createElement("span");
  span.className = "btn-label";
  span.textContent = labelText;
  btn.appendChild(span);
  btn.addEventListener("click", () => {
    handlers?.onAddSecret?.();
  });
  return btn;
}

function renderSecretsSection(secretBlocks, doc, handlers) {
  const count = secretBlocks.length;
  const canAdd = handlers?.readOnly !== true && typeof handlers?.onAddSecret === "function";

  const section = doc.createElement("section");
  section.className = "note-secrets-section";
  section.setAttribute("data-secrets-count", String(count));

  const divider = doc.createElement("hr");
  divider.className = "md-hr note-secrets-divider";
  section.appendChild(divider);

  const header = doc.createElement("div");
  header.className = "note-secrets-header";

  const heading = doc.createElement("div");
  heading.className = "note-secrets-heading";
  const lockIcon =
    typeof handlers?.createIcon === "function" ? handlers.createIcon("lock", "icon-xs") : null;
  if (lockIcon) {
    heading.appendChild(lockIcon);
  } else {
    const glyph = doc.createElement("span");
    glyph.className = "secret-card-lock-glyph";
    glyph.setAttribute("aria-hidden", "true");
    glyph.textContent = "🔒";
    heading.appendChild(glyph);
  }
  const titleEl = doc.createElement("span");
  titleEl.className = "note-secrets-title";
  titleEl.textContent =
    count > 0 ? t("secret.section.count", { count }) : t("secret.section.title");
  heading.appendChild(titleEl);
  header.appendChild(heading);

  if (count > 0 && canAdd) {
    header.appendChild(createSecretsSectionAddButton(doc, handlers));
  }
  section.appendChild(header);

  if (count === 0) {
    const emptyBox = doc.createElement("div");
    emptyBox.className = "note-secrets-empty";

    const copyWrap = doc.createElement("div");
    copyWrap.className = "note-secrets-empty-copy";

    const emptyTitle = doc.createElement("p");
    emptyTitle.className = "note-secrets-empty-title";
    emptyTitle.textContent = t("secret.section.emptyTitle");
    copyWrap.appendChild(emptyTitle);

    const emptyHint = doc.createElement("p");
    emptyHint.className = "note-secrets-empty-hint";
    emptyHint.textContent = t("secret.section.emptyHint");
    copyWrap.appendChild(emptyHint);

    emptyBox.appendChild(copyWrap);
    if (canAdd) {
      emptyBox.appendChild(createSecretsSectionAddButton(doc, handlers));
    }
    section.appendChild(emptyBox);
    return section;
  }

  const listEl = doc.createElement("div");
  listEl.className = "note-secrets-list";
  for (const block of secretBlocks) {
    if (block.type === "secret") {
      listEl.appendChild(renderSecretCard(block, doc, handlers));
    } else if (block.type === "unclosed-secret") {
      listEl.appendChild(
        createSecretCardShell(block, doc, handlers, "secret-card-pending").card
      );
    }
  }
  section.appendChild(listEl);
  return section;
}

/**
 * Render Markdown safely into a `DocumentFragment` using pure DOM node construction.
 * Prose renders above a default horizontal divider, and secret blocks (or the empty-state prompt)
 * render inside a dedicated `.note-secrets-section` below the divider.
 */
export function renderMarkdownToDOM(markdown, handlers = {}) {
  const doc = handlers?.document || globalThis.document;
  if (!doc || typeof doc.createDocumentFragment !== "function") {
    throw new Error("DOM document is required for renderMarkdownToDOM");
  }
  const fragment = doc.createDocumentFragment();
  const blocks = parseMarkdownAST(markdown);
  const proseBlocks = [];
  const secretBlocks = [];
  for (const block of blocks) {
    if (block.type === "secret" || block.type === "unclosed-secret") {
      secretBlocks.push(block);
    } else {
      proseBlocks.push(block);
    }
  }
  renderBlocksInto(fragment, proseBlocks, doc, handlers);
  fragment.appendChild(renderSecretsSection(secretBlocks, doc, handlers));
  return fragment;
}
