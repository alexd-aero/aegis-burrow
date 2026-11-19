// Backups: tar, written and read by hand (no dependencies), streaming both ways.
//
// What is written is POSIX ustar (pax, 2001): a 512-byte header per entry,
// the body in 512-byte blocks, two zero blocks at the end. A name that won't
// fit ustar's 100 + 155 bytes, a link target over 100 bytes, a file of 8 GiB
// or more and an id over 2097151 go in a PAX extended header ("x") right
// before the entry, which GNU tar, bsdtar, busybox and Python all read.
// User and group are kept as numbers only (no names): restored by root they
// come back as the same ids, whatever /etc/passwd says on that machine.
//
// What is read: ustar, PAX ("x"; "g" is skipped), and GNU's long names ("L",
// "K") and base-256 numbers, since an app's folder read through Docker comes
// from busybox's tar, which writes those. Every header's checksum is checked.
//
// Extractor puts entries on disk without ever leaving its folder: no absolute
// names, no "..", nothing written through a symbolic link (each parent is
// checked with lstat), files opened with O_NOFOLLOW|O_EXCL. Ownership is left
// to whoever runs it (a plain user can't give files away).

import { constants as fsc } from "node:fs";
import { lstat, mkdir, open, symlink, link, unlink, rmdir, chmod, utimes, lutimes } from "node:fs/promises";
import { join, resolve, sep } from "node:path";

export const BLOCK = 512;
export const END = Buffer.alloc(BLOCK * 2);
const TYPEFLAG = { file: "0", hardlink: "1", symlink: "2", dir: "5" };
const TYPE_OF = { "0": "file", "\0": "file", "7": "file", "1": "hardlink", "2": "symlink", "5": "dir", "3": "char", "4": "block", "6": "fifo" };
const MAX_OCTAL_11 = 0o77777777777;          // size and mtime fields: 11 digits
const MAX_OCTAL_7 = 0o7777777;               // mode, uid, gid: 7 digits
const PAX_MAX = 1 << 20;                     // an extended header bigger than this is a broken archive, not a long name

export class TarError extends Error {}
const fail = (m) => { throw new TarError(m); };

// ------------------------------------------------------------------ bytes in

// Pulls exact byte counts out of an async iterable of Buffers. Shared with the
// decryption (aegis/backups/crypt.mjs), which reads fixed-size chunks the same way.
export class Bytes {
  constructor(source) {
    this.it = source[Symbol.asyncIterator] ? source[Symbol.asyncIterator]() : source[Symbol.iterator]();
    this.parts = []; this.len = 0; this.done = false; this.pos = 0;
  }
  // true once at least n bytes are buffered (false: the source ended first)
  async fill(n) {
    while (this.len < n && !this.done) {
      const r = await this.it.next();
      if (r.done) { this.done = true; break; }
      const b = Buffer.isBuffer(r.value) ? r.value : Buffer.from(r.value);
      if (b.length) { this.parts.push(b); this.len += b.length; }
    }
    return this.len >= n;
  }
  // n bytes out of what's buffered (call fill first)
  take(n) {
    n = Math.min(n, this.len);
    let out;
    if (this.parts[0] && this.parts[0].length >= n) {
      out = this.parts[0].subarray(0, n);
      if (this.parts[0].length === n) this.parts.shift(); else this.parts[0] = this.parts[0].subarray(n);
    } else {
      out = Buffer.allocUnsafe(n);
      let o = 0;
      while (o < n) {
        const p = this.parts[0], k = Math.min(p.length, n - o);
        p.copy(out, o, 0, k); o += k;
        if (k === p.length) this.parts.shift(); else this.parts[0] = p.subarray(k);
      }
    }
    this.len -= n; this.pos += n;
    return out;
  }
  async read(n) { await this.fill(n); return this.take(n); }
  // what's buffered first, then straight from the source: n bytes in all
  async *chunks(n) {
    let left = n;
    while (left > 0) {
      if (!this.len && !(await this.fill(1))) fail("The archive ends in the middle of a file.");
      const b = this.take(Math.min(left, this.parts[0].length));
      left -= b.length;
      yield b;
    }
  }
  async skip(n) { for await (const _ of this.chunks(n)) { /* dropped */ } }
  async close() { try { await this.it.return?.(); } catch { /* already closed */ } }
}

// ------------------------------------------------------------------ writing

const padLen = (n) => (BLOCK - (n % BLOCK)) % BLOCK;
export const pad = (n) => Buffer.alloc(padLen(n));

function octal(buf, off, width, n) {
  buf.write(Math.floor(n).toString(8).padStart(width - 1, "0") + "\0", off, width, "latin1");
}
function str(buf, off, width, s) {
  const b = Buffer.from(String(s), "utf8");
  b.copy(buf, off, 0, Math.min(b.length, width));
}
// The longest start of s that fits in max bytes, never cutting a UTF-8 sequence.
function fitBytes(s, max) {
  const b = Buffer.from(s, "utf8");
  if (b.length <= max) return s;
  let end = max;
  while (end > 0 && (b[end] & 0xc0) === 0x80) end--;
  return b.subarray(0, end).toString("utf8");
}
// ustar keeps a long name as prefix "/" name: the split has to land on a slash.
function splitName(name) {
  for (let i = name.length - 2; i > 0; i--) {
    if (name[i] !== "/") continue;
    const prefix = name.slice(0, i), rest = name.slice(i + 1);
    if (Buffer.byteLength(prefix) <= 155 && Buffer.byteLength(rest) <= 100 && rest) return [prefix, rest];
  }
  return null;
}
// "<len> key=value\n", where len counts itself
export function paxRecord(k, v) {
  const body = ` ${k}=${v}\n`, bl = Buffer.byteLength(body);
  let n = bl + String(bl).length;
  if (String(n).length > String(bl).length) n = bl + String(n).length;
  return Buffer.from(`${n}${body}`, "utf8");
}

function block({ name, prefix = "", typeflag, size = 0, mode = 0o644, uid = 0, gid = 0, mtime = 0, linkname = "" }) {
  const h = Buffer.alloc(BLOCK);
  str(h, 0, 100, name);
  octal(h, 100, 8, mode & 0o7777);
  octal(h, 108, 8, Math.min(uid, MAX_OCTAL_7));
  octal(h, 116, 8, Math.min(gid, MAX_OCTAL_7));
  octal(h, 124, 12, Math.min(size, MAX_OCTAL_11));
  octal(h, 136, 12, Math.max(0, Math.min(mtime, MAX_OCTAL_11)));
  h.write("        ", 148, 8, "latin1");
  h.write(typeflag, 156, 1, "latin1");
  str(h, 157, 100, linkname);
  h.write("ustar\0", 257, 6, "latin1");
  h.write("00", 263, 2, "latin1");
  octal(h, 329, 8, 0);
  octal(h, 337, 8, 0);
  str(h, 345, 155, prefix);
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += h[i];
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "latin1");
  return h;
}

// The header block(s) of one entry: {name, type: file|dir|symlink|hardlink,
// size, mode, uid, gid, mtime (seconds), linkname}. A dir's name gets its "/".
export function header(e) {
  const type = e.type || "file";
  const typeflag = TYPEFLAG[type];
  if (!typeflag) fail(`Can't write a ${type} entry.`);
  let name = String(e.name);
  if (type === "dir" && !name.endsWith("/")) name += "/";
  if (!name || name.includes("\0")) fail("An entry needs a name.");
  const size = type === "file" ? Number(e.size) || 0 : 0;
  const mtime = Math.floor(Number(e.mtime) || 0);
  const uid = Number(e.uid) || 0, gid = Number(e.gid) || 0;
  const linkname = type === "symlink" || type === "hardlink" ? String(e.linkname || "") : "";
  const pax = [];
  let short = name, prefix = "";
  if (Buffer.byteLength(name) > 100) {
    const split = splitName(name);
    if (split) [prefix, short] = split;
    else { pax.push(["path", name]); short = fitBytes(name, 100); }
  }
  if (Buffer.byteLength(linkname) > 100) pax.push(["linkpath", linkname]);
  if (size > MAX_OCTAL_11) pax.push(["size", String(size)]);
  if (uid > MAX_OCTAL_7) pax.push(["uid", String(uid)]);
  if (gid > MAX_OCTAL_7) pax.push(["gid", String(gid)]);
  if (mtime < 0 || mtime > MAX_OCTAL_11) pax.push(["mtime", String(mtime)]);
  const main = block({ name: short, prefix, typeflag, size, mode: e.mode ?? (type === "dir" ? 0o755 : 0o644), uid, gid, mtime,
                       linkname: fitBytes(linkname, 100) });
  if (!pax.length) return main;
  const body = Buffer.concat(pax.map(([k, v]) => paxRecord(k, v)));
  const base = name.replace(/\/$/, "").split("/").pop() || "entry";
  const ph = block({ name: fitBytes(`PaxHeader/${base}`, 100), typeflag: "x", size: body.length, mode: 0o644, mtime: Math.max(0, Math.min(mtime, MAX_OCTAL_11)) });
  return Buffer.concat([ph, body, pad(body.length), main]);
}

// A whole entry from a buffer (the manifest, small files in tests).
export function entry(e, data = Buffer.alloc(0)) {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(String(data));
  if ((e.type || "file") !== "file") return header(e);
  return Buffer.concat([header({ ...e, size: body.length }), body, pad(body.length)]);
}

// ------------------------------------------------------------------ reading

function num(h, off, width) {
  if (h[off] & 0x80) {                       // GNU base-256: big-endian, the top bit of the first byte is the flag
    let v = h[off] & 0x3f;
    for (let i = 1; i < width; i++) v = v * 256 + h[off + i];
    return h[off] & 0x40 ? -v : v;           // 0xff..: negative (an mtime before 1970)
  }
  const s = h.toString("latin1", off, off + width).replace(/\0.*$/s, "").trim();
  if (!s) return 0;
  if (!/^[0-7]+$/.test(s)) fail("The archive is damaged (a header field isn't a number).");
  return parseInt(s, 8);
}
const cstr = (h, off, width) => {
  const b = h.subarray(off, off + width), z = b.indexOf(0);
  return (z < 0 ? b : b.subarray(0, z)).toString("utf8");
};
function checksumOk(h) {
  const want = num(h, 148, 8);
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 32 : h[i];
  return sum === want;
}
export function parsePax(buf) {
  const out = {};
  let p = 0;
  while (p < buf.length) {
    const sp = buf.indexOf(0x20, p);
    if (sp < 0) break;
    const len = parseInt(buf.toString("latin1", p, sp), 10);
    if (!len || len < 0 || p + len > buf.length) fail("The archive is damaged (a PAX record).");
    const rec = buf.toString("utf8", sp + 1, p + len - 1), eq = rec.indexOf("=");
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    p += len;
  }
  return out;
}

// Entries one by one: {name, type, mode, uid, gid, size, mtime, linkname,
// read() -> async iterable of the body, buffer() -> Promise<Buffer>}. What a
// consumer doesn't read of a body is skipped before the next entry.
export async function* readTar(source, { strict = true } = {}) {
  const bytes = source instanceof Bytes ? source : new Bytes(source);
  let pax = {}, longName = null, longLink = null;
  try {
    for (;;) {
      const h = await bytes.read(BLOCK);
      if (!h.length) { if (strict) fail("The archive ends without its end marker."); return; }
      if (h.length < BLOCK) fail("The archive ends in the middle of a header.");
      if (h.every((x) => x === 0)) return;                   // the end (the second zero block may follow; nothing else)
      if (!checksumOk(h)) fail("The archive is damaged (a header's checksum doesn't match).");
      const flag = String.fromCharCode(h[156] || 0x30);
      let size = num(h, 124, 12);
      if (["x", "g", "L", "K"].includes(flag)) {
        if (size > PAX_MAX) fail("The archive is damaged (an extended header is too big).");
        const body = await bytes.read(size);
        if (body.length < size) fail("The archive ends in the middle of a header.");
        await bytes.skip(padLen(size));
        if (flag === "x") pax = { ...pax, ...parsePax(body) };
        else if (flag === "L") longName = cstr(body, 0, body.length);
        else if (flag === "K") longLink = cstr(body, 0, body.length);
        continue;                                            // "g" (global) holds nothing we use
      }
      const magic = h.toString("latin1", 257, 263);
      const prefix = magic.startsWith("ustar") ? cstr(h, 345, 155) : "";
      let name = pax.path ?? longName ?? (prefix ? `${prefix}/${cstr(h, 0, 100)}` : cstr(h, 0, 100));
      if (pax.size !== undefined) size = Number(pax.size);
      const type = TYPE_OF[flag] || "other";
      const e = {
        name, type, size: type === "file" ? size : type === "other" ? size : 0,
        mode: num(h, 100, 8), uid: pax.uid !== undefined ? Number(pax.uid) : num(h, 108, 8), gid: pax.gid !== undefined ? Number(pax.gid) : num(h, 116, 8),
        mtime: pax.mtime !== undefined ? Math.floor(Number(pax.mtime)) : num(h, 136, 12),
        linkname: pax.linkpath ?? longLink ?? cstr(h, 157, 100),
      };
      if (type === "dir") e.name = name.replace(/\/+$/, "");
      // hard links and the rest carry no body here (a "1" may say a size; it has none)
      const bodyLen = type === "file" || type === "other" ? size : 0;
      let left = bodyLen;
      e.read = async function* () {
        for await (const b of bytes.chunks(left)) { left -= b.length; yield b; }
      };
      e.buffer = async () => { const parts = []; for await (const b of e.read()) parts.push(b); return Buffer.concat(parts); };
      pax = {}; longName = null; longLink = null;
      yield e;
      if (left > 0) await bytes.skip(left);
      await bytes.skip(padLen(bodyLen));
    }
  } finally {
    if (!(source instanceof Bytes)) await bytes.close();
  }
}

// ------------------------------------------------------------------ extracting

// A name from an archive as path segments under a folder, or a refusal.
export function safeSegments(name) {
  const s = String(name);
  if (!s || s.includes("\0") || s.startsWith("/") || /^[A-Za-z]:/.test(s) || s.includes("\\")) return null;
  const parts = s.split("/").filter((x) => x && x !== ".");
  if (parts.some((x) => x === "..")) return null;
  return parts;
}

export class Extractor {
  // dest: an empty folder of ours. map(archiveName) -> the path under dest
  // ("a/b") or null to skip it.
  constructor(dest, { map = (n) => n, onWarn = () => {} } = {}) {
    this.dest = resolve(dest);
    this.map = map;
    this.onWarn = onWarn;
    this.dirs = [];                 // [{path, mode, mtime}] set once everything is in
    this.files = 0; this.bytes = 0; this.links = 0; this.skipped = 0;
    this.made = new Set([this.dest]);
  }
  where(name) {
    const rel = this.map(name);
    if (rel == null) return null;
    if (rel === "") return [];                 // the folder itself
    const segs = safeSegments(rel);
    if (!segs) fail(`The archive has a name that would land outside its folder: ${String(name).slice(0, 200)}`);
    return segs;
  }
  // Every parent made here, as a real folder: an entry can't redirect a later one through a link.
  async parent(segs) {
    let p = this.dest;
    for (const s of segs.slice(0, -1)) {
      p = join(p, s);
      if (this.made.has(p)) continue;
      let st = null;
      try { st = await lstat(p); } catch (e) { if (e.code !== "ENOENT") throw e; }
      if (!st) await mkdir(p, { mode: 0o700 });
      else if (st.isSymbolicLink()) fail(`The archive goes through a link at ${p.slice(this.dest.length + 1)}; nothing is written through links.`);
      else if (!st.isDirectory()) fail(`${p.slice(this.dest.length + 1)} is a file and a folder in this archive.`);
      this.made.add(p);
    }
    return segs.length ? join(this.dest, ...segs) : this.dest;
  }
  async clear(p) {
    let st = null;
    try { st = await lstat(p); } catch (e) { if (e.code !== "ENOENT") throw e; }
    if (!st) return null;
    if (st.isDirectory()) return st;
    await unlink(p);                        // a later copy of the same name wins, as with tar
    return null;
  }
  async add(e) {
    const segs = this.where(e.name);
    if (!segs) { this.skipped++; return false; }
    if (!this.ready) { await mkdir(this.dest, { recursive: true, mode: 0o700 }); this.ready = true; }
    if (!segs.length) {                      // the folder itself
      if (e.type === "dir") this.dirs.push({ path: this.dest, mode: e.mode, mtime: e.mtime });
      return true;
    }
    const p = await this.parent(segs);
    const mtime = Number(e.mtime) || 0;
    if (e.type === "dir") {
      const st = await this.clear(p);
      if (!st) await mkdir(p, { mode: 0o700 });
      this.made.add(p);
      this.dirs.push({ path: p, mode: e.mode, mtime });
      return true;
    }
    if (await this.clear(p)) {
      try { await rmdir(p); } catch { fail(`${segs.join("/")} is a folder and a file in this archive.`); }
    }
    if (e.type === "symlink") {
      await symlink(e.linkname, p);
      try { await lutimes(p, mtime, mtime); } catch { /* not everywhere */ }
      this.links++;
      return true;
    }
    if (e.type === "hardlink") {
      const to = this.where(e.linkname);
      if (!to || !to.length) { this.onWarn(`${segs.join("/")}: a hard link to something outside this restore; skipped`); this.skipped++; return false; }
      try { await link(join(this.dest, ...to), p); this.links++; return true; }
      catch (err) { this.onWarn(`${segs.join("/")}: couldn't link it (${err.code || err.message})`); this.skipped++; return false; }
    }
    if (e.type !== "file") { this.skipped++; return false; }
    const fh = await open(p, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW || 0), 0o600);
    try {
      for await (const b of e.read()) { await fh.write(b); this.bytes += b.length; }
    } finally { await fh.close(); }
    await chmod(p, e.mode & 0o777);
    await utimes(p, mtime, mtime);
    this.files++;
    return true;
  }
  // Folders' own modes and times last (deepest first): a read-only folder
  // would have stopped its own files going in.
  async finish() {
    this.dirs.sort((a, b) => b.path.split(sep).length - a.path.split(sep).length);
    for (const d of this.dirs) {
      try { await chmod(d.path, d.mode & 0o1777); await utimes(d.path, d.mtime, d.mtime); }
      catch (e) { this.onWarn(`${d.path}: ${e.code || e.message}`); }
    }
    return { files: this.files, bytes: this.bytes, links: this.links, dirs: this.dirs.length, skipped: this.skipped };
  }
}
