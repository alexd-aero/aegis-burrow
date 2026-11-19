// Just enough YAML for the app store (aegis/appstore.mjs): reading Docker
// Compose files (our own catalog's templates, and CasaOS store apps when they
// are imported), and writing them back out. No dependency, no surprises.
//
// What it reads: block mappings and sequences (the "- key: value" form too),
// plain, 'single' and "double" quoted scalars, | and > block scalars with
// their chomping (|- |+ >-), small flow collections ([a, b] and {a: 1}),
// comments, and a leading --- document marker. Scalars follow YAML 1.2's
// core schema: true/false, null/~, integers and floats; anything else is a
// string, so "8080:80" stays a string.
//
// What it refuses, loudly instead of guessing: anchors and aliases (&x, *x,
// <<), tags (!!str), complex keys (?), tabs in indentation and a second
// document. Compose files almost never need them; a CasaOS app that does is
// reported, not half-read.

export class YamlError extends Error {}

const fail = (n, msg) => { throw new YamlError(n ? `line ${n}: ${msg}` : msg); };

export function parseYaml(text) {
  const p = new Parser(String(text ?? "").replace(/^﻿/, "").split(/\r?\n/));
  const first = p.peek();
  if (!first) return null;
  const v = p.block(first.indent);
  const rest = p.peek();
  if (rest) fail(rest.n, `unexpected "${rest.text.slice(0, 40)}" (wrong indentation?)`);
  return v;
}

// A sequence entry: "-" alone, or "- " and something.
const isSeq = (t) => t === "-" || t.startsWith("- ");

class Parser {
  constructor(lines) {
    this.lines = lines;
    this.i = 0;
    this.virtual = null;          // the rest of a "- key: v" line, seen as a line of its own
    this.started = false;
  }

  // The next line that means something, without taking it: {indent, text, n}.
  peek() {
    if (this.virtual) return this.virtual;
    while (this.i < this.lines.length) {
      const raw = this.lines[this.i];
      const t = raw.trim();
      if (t === "" || t.startsWith("#")) { this.i++; continue; }
      if (/^(---|\.\.\.)(\s|$)/.test(raw)) {
        if (this.started && raw.startsWith("---")) fail(this.i + 1, "only one document per file");
        if (raw.slice(3).trim() && !raw.slice(3).trim().startsWith("#")) fail(this.i + 1, "put the document on the lines after ---");
        this.i++; continue;
      }
      const lead = raw.length - raw.trimStart().length;
      if (raw.slice(0, lead).includes("\t")) fail(this.i + 1, "tabs can't indent YAML; use spaces");
      return { indent: lead, text: stripComment(raw.slice(lead)).trimEnd(), n: this.i + 1 };
    }
    return null;
  }
  take() { this.started = true; if (this.virtual) this.virtual = null; else this.i++; }

  // The node whose first line is next, at exactly this indent.
  block(indent) {
    const l = this.peek();
    if (isSeq(l.text)) return this.seq(indent);
    if (splitKey(l.text, l.n)) return this.map(indent);
    this.take();
    // a scalar on lines of its own: the lines below at the same indent continue it
    return this.inline(l.text, indent - 1, l);
  }

  map(indent) {
    const out = {};
    for (let l = this.peek(); l && l.indent >= indent; l = this.peek()) {
      if (l.indent > indent) fail(l.n, "unexpected indentation");
      if (isSeq(l.text)) fail(l.n, "a list item where a key was expected");
      const kv = splitKey(l.text, l.n);
      if (!kv) fail(l.n, `expected "key: value", found "${l.text.slice(0, 40)}"`);
      if (kv.key === "<<") fail(l.n, "merge keys (<<) aren't supported");
      if (Object.prototype.hasOwnProperty.call(out, kv.key)) fail(l.n, `"${kv.key}" appears twice`);
      this.take();
      out[kv.key] = this.value(kv.rest, indent, l);
    }
    return out;
  }

  seq(indent) {
    const out = [];
    for (let l = this.peek(); l && l.indent >= indent; l = this.peek()) {
      if (l.indent > indent) fail(l.n, "unexpected indentation");
      if (!isSeq(l.text)) break;                     // a key at the same indent ends a compact list
      this.take();
      const after = l.text.slice(1), rest = after.trimStart();
      const at = indent + 1 + (after.length - rest.length);
      if (rest === "") {
        const nx = this.peek();
        out.push(nx && nx.indent > indent ? this.block(nx.indent) : null);
      } else if (isSeq(rest) || (splitKey(rest, l.n) && !/^[[{]/.test(rest))) {
        // "- - a" or "- key: v": the rest is a node of its own, one column in
        this.virtual = { indent: at, text: rest, n: l.n };
        out.push(this.block(at));
      } else {
        out.push(this.value(rest, indent, l));
      }
    }
    return out;
  }

  // What follows "key:" (or "- "): nothing (a nested node), a block scalar, or a scalar.
  value(rest, indent, l) {
    rest = rest.trim();
    if (rest === "") {
      const nx = this.peek();
      if (!nx) return null;
      if (nx.indent > indent) return this.block(nx.indent);
      if (nx.indent === indent && isSeq(nx.text)) return this.seq(indent);
      return null;
    }
    if (rest[0] === "|" || rest[0] === ">") return this.blockScalar(rest, indent, l);
    return this.inline(rest, indent, l);
  }

  // A scalar or flow collection, with its continuation lines when it has any.
  inline(s, indent, l) {
    if (/^["']/.test(s) && !closedQuote(s)) {
      // a quoted string that goes on: fold the raw lines that follow until it closes
      while (!closedQuote(s)) {
        if (this.virtual || this.i >= this.lines.length) fail(l.n, "a quoted string never closes");
        s += " " + this.lines[this.i++].trim();
      }
      s = stripComment(s).trim();
    } else if (!/^["'[{]/.test(s)) {
      // a plain scalar may fold onto more-indented lines
      for (let nx = this.peek(); nx && nx.indent > indent && !this.virtual; nx = this.peek()) {
        if (isSeq(nx.text) || splitKey(nx.text, nx.n)) fail(nx.n, "unexpected indentation");
        this.take();
        s += " " + nx.text.trim();
      }
    }
    return scalar(s, l.n);
  }

  blockScalar(header, indent, l) {
    const m = /^([|>])([+-]?)([1-9]?)([+-]?)\s*(?:#.*)?$/.exec(header);
    if (!m) fail(l.n, `can't read the block scalar header "${header}"`);
    const style = m[1], chomp = m[2] || m[4], explicit = Number(m[3]) || 0;
    let at = explicit ? indent + explicit : null;
    const body = [];
    while (this.i < this.lines.length) {
      const raw = this.lines[this.i];
      if (raw.trim() === "") { body.push(""); this.i++; continue; }
      const lead = raw.length - raw.trimStart().length;
      if (at === null) { if (lead <= indent) break; at = lead; }
      if (lead < at) break;
      body.push(raw.slice(at));
      this.i++;
    }
    let trailing = 0;
    while (body.length && body[body.length - 1] === "") { body.pop(); trailing++; }
    let text;
    if (style === "|") text = body.join("\n");
    else {
      // folded: lines of one paragraph join with a space; blank lines and more-indented lines keep their breaks
      text = "";
      let blank = true;
      for (const line of body) {
        if (line === "") { text += "\n"; blank = true; continue; }
        if (text === "" || blank) text += line;
        else text += (line.startsWith(" ") ? "\n" : " ") + line;
        blank = false;
      }
    }
    if (!body.length) return chomp === "+" ? "\n".repeat(trailing) : "";
    if (chomp === "-") return text;
    if (chomp === "+") return text + "\n" + "\n".repeat(trailing);
    return text + "\n";
  }
}

// "key: rest" -> {key, rest}, or null when the line isn't a mapping entry.
function splitKey(t, n) {
  if (t.startsWith("? ")) fail(n, "complex keys (?) aren't supported");
  if (t[0] === '"' || t[0] === "'") {
    const end = quoteEnd(t, 0);
    if (end < 0) return null;
    const after = t.slice(end + 1);
    const m = /^\s*:(?:\s+|$)/.exec(after);
    if (!m) return null;
    return { key: String(scalar(t.slice(0, end + 1), n)), rest: after.slice(m[0].length) };
  }
  if (/^[[{]/.test(t) || isSeq(t)) return null;
  const m = /:(?:\s+|$)/.exec(t);
  if (!m || m.index === 0) return null;
  const key = t.slice(0, m.index).trim();
  if (/^[&*!]/.test(key)) fail(n, "anchors, aliases and tags aren't supported");
  return { key, rest: t.slice(m.index + m[0].length) };
}

// Where the quoted string that starts at i ends (its closing quote), or -1.
function quoteEnd(s, i) {
  const q = s[i];
  for (let j = i + 1; j < s.length; j++) {
    if (q === '"' && s[j] === "\\") { j++; continue; }
    if (s[j] === q) {
      if (q === "'" && s[j + 1] === "'") { j++; continue; }
      return j;
    }
  }
  return -1;
}
const closedQuote = (s) => quoteEnd(s, 0) >= 0;

// A comment starts at a # that follows whitespace (or starts the text), outside quotes.
function stripComment(t) {
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if ((c === '"' || c === "'") && (i === 0 || /[\s:[{,-]/.test(t[i - 1]))) {
      const end = quoteEnd(t, i);
      if (end < 0) return t;
      i = end;
      continue;
    }
    if (c === "#" && (i === 0 || /\s/.test(t[i - 1]))) return t.slice(0, i);
  }
  return t;
}

function scalar(s, n) {
  s = s.trim();
  if (s[0] === '"' || s[0] === "'") {
    const end = quoteEnd(s, 0);
    if (end < 0) fail(n, "a quoted string never closes");
    if (end !== s.length - 1) fail(n, `text after a quoted string: "${s.slice(end + 1, end + 20)}"`);
    return s[0] === '"' ? unescapeDouble(s.slice(1, -1), n) : s.slice(1, -1).replace(/''/g, "'");
  }
  if (s[0] === "[" || s[0] === "{") {
    const r = new Flow(s, n);
    const v = r.value();
    r.ws();
    if (r.i < s.length) fail(n, `text after a flow collection: "${s.slice(r.i, r.i + 20)}"`);
    return v;
  }
  if (/^[&*!]/.test(s)) fail(n, "anchors, aliases and tags aren't supported");
  if (/^[@`]/.test(s)) fail(n, `"${s[0]}" can't start a plain value; quote it`);
  return plain(s);
}

// YAML 1.2 core schema
export function plain(s) {
  if (s === "" || s === "~" || /^(null|Null|NULL)$/.test(s)) return null;
  if (/^(true|True|TRUE)$/.test(s)) return true;
  if (/^(false|False|FALSE)$/.test(s)) return false;
  if (/^[-+]?[0-9]+$/.test(s)) { const v = Number(s); return Number.isSafeInteger(v) ? v : s; }
  if (/^0x[0-9a-fA-F]+$/.test(s)) return parseInt(s.slice(2), 16);
  if (/^0o[0-7]+$/.test(s)) return parseInt(s.slice(2), 8);
  if (/^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$/.test(s)) return Number(s);
  return s;
}

const ESC = { "0": "\0", a: "\x07", b: "\b", t: "\t", "\t": "\t", n: "\n", v: "\v", f: "\f", r: "\r", e: "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", N: "\u0085", _: " " };
function unescapeDouble(s, n) {
  return s.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)/g, (_, e) => {
    if (e.length > 1) return String.fromCodePoint(parseInt(e.slice(1), 16));
    if (!(e in ESC)) fail(n, `unknown escape \\${e}`);
    return ESC[e];
  });
}

// [a, "b", {c: 1}] and {a: 1, b: [x]} on one line
class Flow {
  constructor(s, n) { this.s = s; this.i = 0; this.n = n; }
  ws() { while (this.i < this.s.length && /\s/.test(this.s[this.i])) this.i++; }
  value(stops = ",]}") {
    this.ws();
    const c = this.s[this.i];
    if (c === "[") {
      this.i++; const out = [];
      for (;;) {
        this.ws();
        if (this.s[this.i] === "]") { this.i++; return out; }
        out.push(this.value());
        this.ws();
        if (this.s[this.i] === ",") { this.i++; continue; }
        if (this.s[this.i] === "]") { this.i++; return out; }
        fail(this.n, "a flow list needs , or ]");
      }
    }
    if (c === "{") {
      this.i++; const out = {};
      for (;;) {
        this.ws();
        if (this.s[this.i] === "}") { this.i++; return out; }
        const k = this.value(",:}");
        this.ws();
        if (this.s[this.i] !== ":") fail(this.n, "a flow mapping needs key: value");
        this.i++;
        out[String(k)] = this.value();
        this.ws();
        if (this.s[this.i] === ",") { this.i++; continue; }
        if (this.s[this.i] === "}") { this.i++; return out; }
        fail(this.n, "a flow mapping needs , or }");
      }
    }
    if (c === '"' || c === "'") {
      const end = quoteEnd(this.s, this.i);
      if (end < 0) fail(this.n, "a quoted string never closes");
      const v = scalar(this.s.slice(this.i, end + 1), this.n);
      this.i = end + 1;
      return v;
    }
    const start = this.i;
    while (this.i < this.s.length) {
      const ch = this.s[this.i];
      if (stops.includes(ch) && (ch !== ":" || /[\s,}\]]/.test(this.s[this.i + 1] ?? " "))) break;
      this.i++;
    }
    return scalar(this.s.slice(start, this.i), this.n);
  }
}

// ------------------------------------------------------------------ writing
// Block style, two spaces, keys in the order given. Strings are left plain
// only when YAML would read them back as the same string; anything else is
// written as a JSON string, which is valid double-quoted YAML.

const SAFE_PLAIN = /^[A-Za-z0-9_./=+~-](?:[A-Za-z0-9_./=+~@-]| (?! ))*$/;
const SAFE_KEY = /^[A-Za-z0-9_][A-Za-z0-9_./-]*$/;

function fmt(v) {
  if (v === null || v === undefined) return "null";
  if (typeof v === "boolean") return String(v);
  if (typeof v === "number") { if (!Number.isFinite(v)) throw new YamlError("numbers have to be finite"); return String(v); }
  const s = String(v);
  if (SAFE_PLAIN.test(s) && !s.endsWith(" ") && !/^-(\s|$)/.test(s) && plain(s) === s) return s;
  return JSON.stringify(s);
}
const fmtKey = (k) => (SAFE_KEY.test(k) && plain(k) === k ? k : JSON.stringify(k));
const isNode = (v) => v && typeof v === "object" && (Array.isArray(v) ? v.length > 0 : Object.keys(v).length > 0);
const empty = (v) => (Array.isArray(v) ? "[]" : "{}");

function emit(v, pad, out) {
  const sp = " ".repeat(pad);
  if (Array.isArray(v)) {
    for (const item of v) {
      if (!isNode(item)) { out.push(`${sp}- ${item && typeof item === "object" ? empty(item) : fmt(item)}`); continue; }
      const sub = [];
      emit(item, pad + 2, sub);
      if (Array.isArray(item)) { out.push(`${sp}-`); out.push(...sub); }
      else { out.push(`${sp}- ${sub[0].slice(pad + 2)}`); out.push(...sub.slice(1)); }
    }
    return out;
  }
  for (const [k, val] of Object.entries(v)) {
    if (val === undefined) continue;
    if (!isNode(val)) { out.push(`${sp}${fmtKey(k)}: ${val && typeof val === "object" ? empty(val) : fmt(val)}`); continue; }
    out.push(`${sp}${fmtKey(k)}:`);
    emit(val, pad + 2, out);
  }
  return out;
}

export function toYaml(v) {
  if (!isNode(v)) return (v && typeof v === "object" ? empty(v) : fmt(v)) + "\n";
  return emit(v, 0, []).join("\n") + "\n";
}
