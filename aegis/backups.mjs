// Aegis × Burrow: backups. Everything you'd need to stand this gate back up,
// and every App Store app with its data, in one encrypted file, on a disk, on
// one of your other machines, or in S3-compatible storage. On a schedule or
// when asked; restored from the dashboard (an app) or the command line (the
// gate itself).
//
// What goes in (the "sources"):
//   gate     AEGIS_HOME's config.json and secret.key, and data/ without what
//            is rebuilt by itself or belongs to something else (GATE_SKIP
//            below): the login, the domain and its certificates, tunnels,
//            addons, machines and their SSH key, themes, API keys, uptime,
//            notices, this module's own settings.
//   apps     each App Store app's folder (DATA/apps/<id>: compose.yml, .env,
//            app.json, data/). An app that runs is stopped while its folder is
//            copied (a database copied live can come back torn) and started
//            again straight after, whatever happened to the copy. A catalog
//            entry with "backup": {"stop": false} stays up, and the user can
//            say so per app. Files only root can read (a database container's
//            own user) are read through Docker (busybox tar, read-only), so
//            they come back with their owners when restored the same way.
//   folders  any folder the user adds (an absolute path; never /, a system
//            folder or Aegis's own data).
//
// The file (*.abk) is one tar stream (aegis/backups/tar.mjs) with
// manifest.json first and summary.json last, gzip-compressed, cut into 64 KiB
// chunks each sealed with AES-256-GCM under a key from the passphrase
// (scrypt, then HKDF per file; aegis/backups/crypt.mjs). It is streamed from
// the disk to the target as it is made: nothing the size of a backup is ever
// held in memory or written to this machine first. Its layout:
//
//   manifest.json             what, when, from which gate and version, sizes, the app list
//   gate/config.json  gate/secret.key  gate/data/…
//   apps/<id>/…               one folder per app
//   folders/<name>/…          the extra folders (the manifest says where each came from)
//   summary.json              what was actually written, and what was skipped
//
// Targets: a local folder (an external disk: Aegis leaves a marker file in it,
// and won't write to the bare mount point when the disk isn't there), a
// linked machine (Machines) over SSH with the fleet's own key and host checks,
// or S3 (aegis/backups/s3.mjs). Each keeps the last N backups this gate made
// (and, optionally, the newest of each of the last D days and W weeks);
// files it didn't make are never deleted.
//
// Restoring: an app is unpacked next to its folder, then stopped, swapped in
// and started. The gate's own data is never overwritten while the gate runs:
// it is unpacked to AEGIS_HOME/restores/<stamp>/ and `aegis backups restore`
// stops the gate, swaps it in (what was there goes to before-restore-<stamp>/)
// and starts it. With no gate at all (a new machine), the same command opens a
// backup file directly: `aegis backups restore --file backup.abk`.
//
// Settings live in data/backups.json (mode 600): the passphrase (and the ones
// before it, to open older backups), the targets with their S3 keys, the
// schedule. The API never returns a secret: the passphrase is "set" or not,
// keys come back masked, and a masked value sent back means "unchanged".

import { EventEmitter } from "node:events";
import { spawn } from "node:child_process";
import { constants as fsc, createReadStream, createWriteStream, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, chmodSync } from "node:fs";
import { access, lstat, mkdir, open, readdir, readlink, rename, rm, stat, unlink, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { hostname as osHostname } from "node:os";
import { createHash, randomBytes } from "node:crypto";
import { Readable, pipeline } from "node:stream";
import { pipeline as pipe } from "node:stream/promises";
import { createGzip, createGunzip, gunzipSync, constants as zc } from "node:zlib";
import { Job } from "./appstore.mjs";
import { guardedLookup } from "./uptime.mjs";
import { header as tarHeader, entry as tarEntry, pad as tarPad, END as TAR_END, readTar, Extractor, Bytes, safeSegments } from "./backups/tar.mjs";
import { encrypt, decrypt, newFile, deriveMaster, keyOpens, parseHeader, openFirst, CryptError, KDF, CHUNK, HEADER_SIZE, TAG } from "./backups/crypt.mjs";
import { S3, S3Error, MIN_PART, PART, regionOf } from "./backups/s3.mjs";

export { CryptError };
export const EXT = ".abk";
export const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.abk$/;
// what this module names its files: aegis-<host>-<UTC time>-<gate id>-<random>.abk
export const OWN_RE = /^aegis-([a-z0-9-]{1,32})-(\d{8}T\d{6}Z)-([0-9a-f]{8})-([0-9a-f]{4})\.abk$/;
export const TARGET_KINDS = ["local", "ssh", "s3"];
export const EVERY = ["manual", "daily", "weekly"];
export const LIMITS = { targets: 10, folders: 20, history: 50, last: [1, 365], daily: [0, 365], weekly: [0, 520], passphrase: [10, 1024], keys: 6 };
export const MARKER = ".aegis-backups";
// What of data/ the gate's backup leaves out (anchored at data/, * within a name):
export const GATE_SKIP = [
  "apps",               // App Store apps: each is a source of its own
  "backups",            // this module's work files
  "control.sock",       // the running gate's socket
  "runtime.json",       // the running process's own state
  "update",             // an update being unpacked
  "favicons",           // tunnels' favicons: fetched again
  "shield/feeds",       // block lists: downloaded again
  "fleet/swap", "fleet/clone-*", "fleet/move-*", "fleet/*.tgz",   // transfers between machines, made and dropped
  "cf/quick-home",      // a quick tunnel's throwaway cloudflared home
  "addons/*/versions",  // addons' rollback copies (the installed version is kept)
];
// ...and, anywhere: half-written files, rolled-over logs, sockets and pipes.
export const GATE_SKIP_NAMES = [/\.tmp(\.\d+)?$/, /\.part$/, /\.sock$/, /\.log\.\d+$/];
const RUNNING = new Set(["running", "unhealthy", "starting", "partial", "restarting"]);
const READ = 256 * 1024;
const RETRY_MS = 30 * 60e3, RETRIES = 3;      // a scheduled backup that failed: tried again after 30 min, three tries per slot
const KEEP_JOBS = 20;
const DEFAULT_KEEP = { last: 7, daily: 0, weekly: 0 };
const DEFAULT_SCHEDULE = { every: "daily", at: "03:30", day: 0 };
const SYSTEM_DIRS = new Set(["/", "/home", "/var", "/var/lib", "/opt", "/srv", "/mnt", "/media", "/run/media", "/tmp"]);
const SYSTEM_TREES = ["/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr",
                      "/var/run", "/var/lib/docker", "/snap", "/var/tmp"];
const ALLOWED_UNDER_SYSTEM = ["/run/media/"];
const PATH_RE = /^[\p{L}\p{N} ._/+@,=()~-]+$/u;
const REMOTE_PATH_RE = /^(~\/|\/)[A-Za-z0-9._/+@,=-]{0,250}$/;
const ID_RE = /^[a-z0-9][a-z0-9-]{1,39}$/;

export class BackupError extends Error {
  constructor(message, status = 400, extra = {}) { super(message); this.status = status; this.extra = extra; }
}
const fail = (m, status = 400, extra = {}) => { throw new BackupError(m, status, extra); };
const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const clean = (v, n) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, n);
const rid = (p) => `${p}-${randomBytes(4).toString("hex")}`;
const iso = (t) => (t ? new Date(t).toISOString() : null);
const lastLine = (s) => String(s || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean).pop() || "";
export const sq = (v) => `'${String(v ?? "").replace(/'/g, `'\\''`)}'`;
const sha = (s) => createHash("sha256").update(s).digest("hex");
export function bytesText(n) {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0, v = Number(n) || 0;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return `${i ? v.toFixed(v < 10 ? 1 : 0) : v} ${u[i]}`;
}
const stampOf = (t) => new Date(t).toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");
const isUnder = (p, dir) => p === dir || p.startsWith(dir.endsWith("/") ? dir : dir + "/");
const escRe = (s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
const globRe = (g) => new RegExp(`^${g.split("/").map((seg) => seg.split("*").map(escRe).join("[^/]*")).join("/")}$`);

// What a key or a secret looks like on the page: enough to tell which, not to use.
export const maskKey = (s) => (!s ? null : s.length > 8 ? `${s.slice(0, 4)}…${s.slice(-4)}` : "…");
export const maskSecret = (s) => (!s ? null : s.length >= 16 ? `…${s.slice(-4)}` : "…");

// ------------------------------------------------------------------ paths

// A folder the user typed: absolute (or ~/), real, not the system's, not Aegis's own.
export function cleanFolder(v, { home = "/nonexistent", userHome = process.env.HOME || "/nonexistent", label = "Folder" } = {}) {
  let s = String(v ?? "").trim();
  if (!s) fail(`${label}: give a folder.`);
  if (s === "~" || s.startsWith("~/")) s = userHome + s.slice(1);
  if (!s.startsWith("/")) fail(`${label}: use a full path, like /mnt/backup or ~/Backups.`);
  if (s.length > 1024 || !PATH_RE.test(s)) fail(`${label}: that path has characters Aegis won't use (quotes, $, \\, #, : or control characters).`);
  if (s.split("/").includes("..")) fail(`${label}: no .. in the path.`);
  const p = resolve(s);
  const allowed = ALLOWED_UNDER_SYSTEM.some((a) => isUnder(p, a.slice(0, -1)) && p !== a.slice(0, -1));
  if (!allowed && (SYSTEM_DIRS.has(p) || SYSTEM_TREES.some((t) => isUnder(p, t)))) fail(`${label}: ${p} is a system folder; pick one of your own.`);
  if (p === resolve(userHome)) fail(`${label}: not your whole home folder; pick a folder in it.`);
  // one that holds Aegis's home is fine: a backup walks around it
  if (isUnder(p, resolve(home))) fail(`${label}: ${p} is inside Aegis's own data (that's the "gate" source).`);
  return p;
}

// The anchored skips and the name skips as one test: (path under data/, its stat) -> skip it?
export function gateSkipper(paths = GATE_SKIP, names = GATE_SKIP_NAMES) {
  const anchored = paths.map(globRe);
  return (rel, st) => {
    if (anchored.some((re) => re.test(rel))) return true;
    const base = rel.slice(rel.lastIndexOf("/") + 1);
    if (names.some((re) => re.test(base))) return true;
    return !!st && (st.isSocket() || st.isFIFO() || st.isBlockDevice() || st.isCharacterDevice());
  };
}

// ------------------------------------------------------------------ time: schedules and retention

const fmts = new Map();
function fmt(tz) {
  if (!fmts.has(tz)) fmts.set(tz, new Intl.DateTimeFormat("en-US", { timeZone: tz, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit",
                                                                    hour: "2-digit", minute: "2-digit", weekday: "short" }));
  return fmts.get(tz);
}
const WEEKDAY = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
// The wall clock in a time zone (null: this machine's): {y, m, d, h, mi, wd}
export function zonedParts(t, tz) {
  if (!tz) { const d = new Date(t); return { y: d.getFullYear(), m: d.getMonth() + 1, d: d.getDate(), h: d.getHours(), mi: d.getMinutes(), wd: d.getDay() }; }
  const p = Object.fromEntries(fmt(tz).formatToParts(new Date(t)).map((x) => [x.type, x.value]));
  return { y: Number(p.year), m: Number(p.month), d: Number(p.day), h: Number(p.hour) % 24, mi: Number(p.minute), wd: WEEKDAY[p.weekday] };
}
// That wall-clock time in a time zone, as a moment. A time a DST change skips
// lands an hour off; one it repeats, on the first of the two.
export function zonedTime(y, m, d, h, mi, tz) {
  if (!tz) return new Date(y, m - 1, d, h, mi).getTime();
  const guess = Date.UTC(y, m - 1, d, h, mi);
  const offset = (t) => { const p = zonedParts(t, tz); return Date.UTC(p.y, p.m - 1, p.d, p.h, p.mi) - Math.floor(t / 60e3) * 60e3; };
  const o1 = offset(guess);
  let t = guess - o1;
  const o2 = offset(t);
  if (o2 !== o1) t = guess - o2;
  return t;
}
const addDays = (y, m, d, k) => { const x = new Date(Date.UTC(y, m - 1, d + k)); return [x.getUTCFullYear(), x.getUTCMonth() + 1, x.getUTCDate()]; };
const weekdayOf = (y, m, d) => new Date(Date.UTC(y, m - 1, d)).getUTCDay();
function slots(s, now, tz, dir) {
  if (!s || s.every === "manual") return null;
  const [h, mi] = String(s.at).split(":").map(Number);
  const p = zonedParts(now, tz);
  for (let k = 0; k <= 8; k++) {
    const [y, m, d] = addDays(p.y, p.m, p.d, dir * k);
    if (s.every === "weekly" && weekdayOf(y, m, d) !== s.day) continue;
    const t = zonedTime(y, m, d, h, mi, tz);
    if (dir < 0 ? t <= now : t > now) return t;
  }
  return null;
}
// The latest scheduled moment at or before now (null: manual)
export const prevSlot = (s, now, tz = null) => slots(s, now, tz, -1);
// The next one after now
export const nextSlot = (s, now, tz = null) => slots(s, now, tz, 1);

// Which backups a target keeps: the newest `last`, plus the newest of each of
// the last `daily` days and `weekly` weeks (Monday to Sunday) that have one.
// list: [{name, time}] -> Set of names
export function pickKeep(list, keep = DEFAULT_KEEP, tz = null) {
  const sorted = [...list].filter((b) => b.time).sort((a, b) => b.time - a.time || (a.name < b.name ? 1 : -1));
  const out = new Set(sorted.slice(0, Math.max(1, keep.last || 1)).map((b) => b.name));
  const newestPer = (n, keyOf) => {
    const seen = new Set();
    for (const b of sorted) {
      const k = keyOf(zonedParts(b.time, tz));
      if (seen.has(k)) continue;
      if (seen.size >= n) break;
      seen.add(k); out.add(b.name);
    }
  };
  if (keep.daily) newestPer(keep.daily, (p) => `${p.y}-${p.m}-${p.d}`);
  if (keep.weekly) newestPer(keep.weekly, (p) => Date.UTC(p.y, p.m - 1, p.d) / 864e5 - ((p.wd + 6) % 7));
  return out;
}

export function backupName({ host, gateId, t }) {
  const slug = String(host || "aegis").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+/, "").slice(0, 32).replace(/-+$/, "") || "aegis";
  const stamp = new Date(t).toISOString().slice(0, 19).replace(/[-:]/g, "") + "Z";
  return `aegis-${slug}-${stamp}-${gateId}-${randomBytes(2).toString("hex")}${EXT}`;
}
export function parseName(name) {
  const m = OWN_RE.exec(String(name));
  if (!m) return { host: null, time: null, gateId: null };
  const s = m[2];
  return { host: m[1], gateId: m[3], time: Date.UTC(+s.slice(0, 4), +s.slice(4, 6) - 1, +s.slice(6, 8), +s.slice(9, 11), +s.slice(11, 13), +s.slice(13, 15)) };
}

// ------------------------------------------------------------------ processes

// A command whose output is a stream (docker's tar, ssh's cat), and whose
// input can be one. -> {stdout, done: Promise<{code, stderr, stdinError}>, kill}
// The process never gets a shell: argv only.
export function spawnStream(argv, { stdin = null, signal, env } = {}) {
  let child;
  try { child = spawn(argv[0], argv.slice(1), { stdio: [stdin ? "pipe" : "ignore", "pipe", "pipe"], env: env || process.env }); }
  catch (e) { return { stdout: Readable.from([]), done: Promise.resolve({ code: 127, stderr: e.message }), kill: () => {} }; }
  let stderr = "", stdinError = null;
  child.stderr.on("data", (c) => { stderr = (stderr + c).slice(-65536); });
  const kill = () => { try { child.kill("SIGTERM"); } catch { /* gone */ } };
  signal?.addEventListener("abort", kill, { once: true });
  // what's fed in failing (the archive being read) is the error that counts, not the EPIPE it causes
  if (stdin) pipeline(stdin, child.stdin, (err) => { if (err && err.code !== "EPIPE" && err.code !== "ERR_STREAM_PREMATURE_CLOSE") { stdinError = err; kill(); } });
  const done = new Promise((resolveDone) => {
    child.on("error", (e) => resolveDone({ code: 127, stderr: e.code === "ENOENT" ? `${argv[0]}: not found` : e.message, stdinError }));
    child.on("close", (code, sig) => { signal?.removeEventListener("abort", kill); resolveDone({ code: code ?? 128, signal: sig, stderr, stdinError }); });
  });
  return { stdout: child.stdout, done, kill };
}
async function collect(p, max = 8 << 20) {
  const parts = []; let n = 0;
  for await (const c of p.stdout) { n += c.length; if (n <= max) parts.push(c); }
  const r = await p.done;
  return { ...r, stdout: Buffer.concat(parts) };
}
// A stream that says so when its process failed, after the last byte (and stops it when dropped early).
async function* checked(p, what) {
  let ended = false;
  try {
    for await (const c of p.stdout) yield c;
    ended = true;
  } finally { if (!ended) p.kill(); }
  const r = await p.done;
  if (r.code !== 0) fail(`${what}: ${lastLine(r.stderr) || `exit ${r.code}`}`, 502);
}

// ssh to a linked machine (aegis/fleet.mjs) with the fleet's key, known_hosts
// and options, the command as one argument after "--": the caller quotes it.
export function fleetSsh(fleet) {
  return async (machineId, command, opts = {}) => {
    fleet.need();
    const m = fleet.get(machineId);
    if (!existsSync(fleet.keyPath())) await fleet.publicKey();
    return spawnStream(["ssh", ...fleet.sshArgs(m), "--", command], opts);
  };
}

// ------------------------------------------------------------------ targets

class LocalTarget {
  constructor(t) { this.t = t; this.dir = t.path; }
  label() { return this.dir; }
  async ready() {
    let st;
    try { st = await stat(this.dir); } catch { fail(`${this.dir} isn't there. Is the disk plugged in and mounted?`, 409); }
    if (!st.isDirectory()) fail(`${this.dir} isn't a folder.`, 409);
    if (!existsSync(join(this.dir, MARKER))) {
      fail(`${this.dir} is there, but it isn't the folder Aegis set up (its ${MARKER} file is missing): is the disk mounted? Save the target again to use the folder as it is.`, 409);
    }
  }
  // On save: the folder (its parent has to be there: a disk that isn't mounted
  // shouldn't turn into a folder on the system disk) and the marker.
  async prepare() {
    let st = null;
    try { st = await stat(this.dir); } catch { /* made below */ }
    if (st && !st.isDirectory()) fail(`${this.dir} isn't a folder.`);
    if (!st) {
      const parent = resolve(this.dir, "..");
      if (!existsSync(parent)) fail(`${parent} isn't there: plug the disk in (or make the folder) first.`);
      await mkdir(this.dir, { mode: 0o700 });
    }
    if (!existsSync(join(this.dir, MARKER))) {
      await writeFile(join(this.dir, MARKER), `Aegis × Burrow keeps its backups here (target ${this.t.id}). Aegis only writes when this file is here.\n`, { mode: 0o600 });
    }
  }
  async put(name, source, { signal } = {}) {
    await this.ready();
    const final = join(this.dir, name), part = join(this.dir, `.${name}.part`);
    try {
      await pipe(source, createWriteStream(part, { mode: 0o600, flags: "wx", flush: true }), { signal });
      await rename(part, final);
    } catch (e) { await rm(part, { force: true }).catch(() => {}); throw e; }
  }
  async list() {
    await this.ready();
    const out = [];
    for (const name of await readdir(this.dir)) {
      if (!NAME_RE.test(name)) continue;
      try { const st = await stat(join(this.dir, name)); if (st.isFile()) out.push({ name, size: st.size, modified: st.mtimeMs }); } catch { /* gone */ }
    }
    // half-written ones a crash left behind, after a day
    for (const name of await readdir(this.dir)) {
      if (!/^\..+\.abk\.part$/.test(name)) continue;
      try { const st = await stat(join(this.dir, name)); if (Date.now() - st.mtimeMs > 864e5) await unlink(join(this.dir, name)); } catch { /* gone */ }
    }
    return out;
  }
  async head(name, n) {
    const fh = await open(join(this.dir, name), "r");
    try { const b = Buffer.alloc(n); const { bytesRead } = await fh.read(b, 0, n, 0); return b.subarray(0, bytesRead); }
    finally { await fh.close(); }
  }
  async get(name) {
    await this.ready();
    if (!existsSync(join(this.dir, name))) fail(`There's no ${name} in ${this.dir}.`, 404);
    return createReadStream(join(this.dir, name), { highWaterMark: READ });
  }
  async remove(name) { await unlink(join(this.dir, name)); }
  async test() {
    await this.ready();
    const probe = join(this.dir, `.aegis-probe-${randomBytes(3).toString("hex")}`);
    await writeFile(probe, "ok", { mode: 0o600 });
    await unlink(probe);
    return { ok: true, where: this.dir };
  }
}

class SshTarget {
  constructor(t, engine) { this.t = t; this.e = engine; }
  label() { return `${this.e.machineName(this.t.machine)}:${this.t.path}`; }
  // the folder as a shell word: ~/x is "$HOME"/'x', so a path with spaces is fine and nothing is expanded but $HOME
  dir() { const p = this.t.path; return p.startsWith("~/") ? `"$HOME"/${sq(p.slice(2))}` : sq(p); }
  async exec(cmd, opts = {}) {
    if (!this.e.sshRun) fail("Machines aren't available here.", 409);
    try { return await this.e.sshRun(this.t.machine, cmd, opts); }
    catch (e) { fail(`${this.e.machineName(this.t.machine)}: ${e.message}`, 502); }
  }
  async run(cmd) {
    const r = await collect(await this.exec(cmd));
    if (r.code !== 0) fail(`${this.label()}: ${lastLine(r.stderr) || `exit ${r.code}`}`, 502);
    return r;
  }
  async put(name, source, { signal } = {}) {
    const part = sq(`.${name}.part`);
    const p = await this.exec(`umask 077; d=${this.dir()}; mkdir -p "$d" && cat > "$d"/${part} && mv -f "$d"/${part} "$d"/${sq(name)}`, { stdin: source, signal });
    const r = await collect(p);
    if (r.stdinError) {
      await this.run(`d=${this.dir()}; rm -f "$d"/${part}`).catch(() => {});
      throw r.stdinError;
    }
    if (r.code !== 0) {
      await this.run(`d=${this.dir()}; rm -f "$d"/${part}`).catch(() => {});
      fail(`Writing to ${this.label()} failed: ${lastLine(r.stderr) || `exit ${r.code}`}`, 502);
    }
  }
  async list() {
    const r = await this.run(`d=${this.dir()}; [ -d "$d" ] || exit 0; cd "$d" || exit 1; for f in *.abk; do [ -f "$f" ] && printf '%s\\t%s\\n' "$f" "$(wc -c < "$f" | tr -d ' ')"; done; exit 0`);
    return r.stdout.toString("utf8").split("\n").map((l) => l.split("\t")).filter(([n, s]) => NAME_RE.test(n || "") && /^\d+$/.test(s || ""))
      .map(([name, size]) => ({ name, size: Number(size), modified: null }));
  }
  async head(name, n) { return (await this.run(`d=${this.dir()}; head -c ${Math.floor(n)} "$d"/${sq(name)}`)).stdout; }
  async get(name, { signal } = {}) { return checked(await this.exec(`d=${this.dir()}; cat "$d"/${sq(name)}`, { signal }), `Reading ${name} from ${this.label()}`); }
  async remove(name) { await this.run(`d=${this.dir()}; rm -f "$d"/${sq(name)}`); }
  async test() {
    await this.run(`umask 077; d=${this.dir()}; mkdir -p "$d" && : > "$d"/.aegis-probe && rm -f "$d"/.aegis-probe`);
    return { ok: true, where: this.label() };
  }
}

class S3Target {
  constructor(t, engine) {
    this.t = t;
    this.prefix = t.prefix || "";
    this.partSize = engine.partSize;
    this.client = new S3({ endpoint: t.endpoint, region: t.region, bucket: t.bucket, accessKeyId: t.accessKeyId, secretAccessKey: t.secretAccessKey,
                           style: t.style, lookup: engine.guard ? guardedLookup(engine.guard, Number(new URL(t.endpoint).port) || 443) : undefined,
                           retryMs: engine.s3RetryMs });
  }
  label() { return `${this.t.bucket}/${this.prefix}`; }
  async put(name, source, { signal } = {}) { await this.client.upload(this.prefix + name, source, { partSize: this.partSize, signal }); }
  async list() {
    return (await this.client.list(this.prefix)).map((o) => ({ name: o.key.slice(this.prefix.length), size: o.size, modified: o.modified }))
      .filter((o) => NAME_RE.test(o.name));
  }
  async head(name, n) {
    try { return await this.client.get(this.prefix + name, { range: [0, n - 1] }); }
    catch (e) { if (e.status === 416) return Buffer.alloc(0); throw e; }
  }
  async get(name, { signal } = {}) { return this.client.getStream(this.prefix + name, { signal }); }
  async remove(name) { await this.client.del(this.prefix + name); }
  async test() {
    const probe = `${this.prefix}.aegis-probe-${randomBytes(3).toString("hex")}`;
    await this.client.put(probe, Buffer.from("ok"));
    await this.client.del(probe);
    return { ok: true, where: `${this.t.bucket}/${this.prefix}` };
  }
}

// ------------------------------------------------------------------ the archive

// What one run writes and has written: counts, the progress bar, what it skipped.
class Run {
  constructor(job, total, progress) {
    Object.assign(this, { job, total: Math.max(1, total), progress, read: 0, out: 0, stopped: null, starting: null });
    this.stats = { files: 0, bytes: 0, dirs: 0, links: 0, special: 0, skipped: [], warnings: [] };
  }
  check() { if (this.job.abort.signal.aborted) fail("Cancelled.", 409); }
  count(n) {
    this.read += n;
    this.job.progress = Math.max(this.job.progress, this.progress(Math.min(1, this.read / this.total)));
  }
  skip(path, e) {
    const why = e?.code === "EACCES" || e?.code === "EPERM" ? "only root can read it" : e?.code || e?.message || String(e);
    if (this.stats.skipped.length < 1000) this.stats.skipped.push({ path, why });
    if (this.stats.skipped.length <= 20) this.job.log(`Skipped ${path}: ${why}`, "warn");
    else if (this.stats.skipped.length === 21) this.job.log("More files skipped; the summary in the backup lists them.", "warn");
  }
  warn(msg) { if (this.stats.warnings.length < 200) this.stats.warnings.push(msg); this.job.log(msg, "warn"); }
}

// A folder (or a single file) as tar entries under `arch`, walked without
// recursion (a deep tree costs nothing extra), in name order.
async function* walkTree(run, root, arch, skip = () => false) {
  const stack = [""];
  while (stack.length) {
    run.check();
    const rel = stack.pop(), abs = rel ? join(root, rel) : root, name = rel ? `${arch}/${rel}` : arch;
    let st;
    try { st = await lstat(abs); } catch (e) { if (e.code !== "ENOENT" || !rel) run.skip(abs, e); continue; }
    if (rel && skip(rel, st)) continue;
    const meta = { mode: st.mode, uid: st.uid, gid: st.gid, mtime: st.mtimeMs / 1000 };
    if (st.isDirectory()) {
      let names;
      try { names = await readdir(abs); } catch (e) { run.skip(abs, e); continue; }
      yield tarHeader({ name, type: "dir", ...meta });
      run.stats.dirs++;
      names.sort();
      for (let i = names.length - 1; i >= 0; i--) stack.push(rel ? `${rel}/${names[i]}` : names[i]);
    } else if (st.isSymbolicLink()) {
      let to;
      try { to = await readlink(abs); } catch (e) { run.skip(abs, e); continue; }
      yield tarHeader({ name, type: "symlink", linkname: to, ...meta });
      run.stats.links++;
    } else if (st.isFile()) {
      yield* fileEntry(run, abs, name);
    } else run.stats.special++;                // sockets, pipes, devices: nothing to keep
  }
}

// One file: opened first (a file we can't read never gets a header), its size
// fixed by the header; one that grows while it's read is cut there, one that
// shrinks is filled with zeros (and said so).
async function* fileEntry(run, abs, name) {
  let fh;
  try { fh = await open(abs, fsc.O_RDONLY | (fsc.O_NOFOLLOW || 0)); } catch (e) { if (e.code !== "ENOENT") run.skip(abs, e); return; }
  try {
    const st = await fh.stat();
    if (!st.isFile()) return;
    const size = st.size;
    yield tarHeader({ name, type: "file", size, mode: st.mode, uid: st.uid, gid: st.gid, mtime: st.mtimeMs / 1000 });
    let left = size, short = false;
    while (left > 0) {
      run.check();
      const n = Math.min(READ, left);
      let got = 0;
      const buf = Buffer.allocUnsafe(n);
      if (!short) ({ bytesRead: got } = await fh.read(buf, 0, n, null));
      if (!got) { short = true; buf.fill(0); got = n; }
      left -= got; run.count(got);
      yield got === n ? buf : buf.subarray(0, got);
    }
    if (short) run.warn(`${abs} got shorter while it was copied; the end of it is zeros in this backup.`);
    const p = tarPad(size);
    if (p.length) yield p;
    run.stats.files++; run.stats.bytes += size;
  } finally { await fh.close(); }
}

// Counts what passes (the size of the file being written).
async function* counted(source, run) { for await (const b of source) { run.out += b.length; yield b; } }

function gzipOf(source, level) {
  const z = createGzip({ level });
  pipeline(Readable.from(source, { objectMode: false }), z, () => { /* an error ends z, and whoever reads z gets it */ });
  return z;
}
function gunzipOf(source) {
  const z = createGunzip();
  pipeline(Readable.from(source, { objectMode: false }), z, () => {});
  return z;
}

// A backup's manifest, for lists: what's in it, in a few fields.
export function manifestSummary(m) {
  if (!isObj(m)) return null;
  return { created: m.created || null, host: m.gate?.host || null, version: m.gate?.version || null, gateId: m.gate?.id || null,
           apps: Array.isArray(m.apps) ? m.apps : [], files: m.files ?? null, bytes: m.bytes ?? null,
           sources: (Array.isArray(m.sources) ? m.sources : []).map((s) => ({ id: s.id, kind: s.kind, name: s.name, files: s.files, bytes: s.bytes })) };
}

// Entries under one top-level folder of the archive (gate/, folders/,
// apps/<id>/), pulled from a tar reader that's already past the manifest. They
// were written together, so the first entry past them ends the part.
function partOf(next, prefix) {
  const inside = (n) => n === prefix || n.startsWith(prefix + "/");
  let seen = false;
  return (async function* () {
    for (;;) {
      const e = await next();
      if (!e) return;
      if (inside(e.name)) { seen = true; yield e; } else if (seen) return;
    }
  })();
}
const pullFrom = (it) => async () => { const r = await it.next(); return r.done ? null : r.value; };

// A part of an archive into a folder: {files, bytes, ...}
async function extractPart(entries, dest, prefix, onWarn) {
  const ex = new Extractor(dest, { map: (n) => (n === prefix ? "" : n.startsWith(prefix + "/") ? n.slice(prefix.length + 1) : null), onWarn });
  let any = false;
  for await (const e of entries) { any = true; await ex.add(e); }
  return { any, ...(await ex.finish()) };
}

async function readManifestFrom(it) {
  const r = await it.next();
  if (r.done || r.value.name !== "manifest.json") fail("This backup doesn't start with its manifest: it isn't one Aegis made, or it's damaged.", 422);
  try { return JSON.parse((await r.value.buffer()).toString("utf8")); } catch { fail("This backup's manifest isn't readable.", 422); }
}

// A new folder of ours under parent: name, or name-2, name-3… when it's taken.
function freshDir(parent, name) {
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  for (let i = 1; ; i++) {
    const p = join(parent, i === 1 ? name : `${name}-${i}`);
    try { mkdirSync(p, { mode: 0o700 }); return p; } catch (e) { if (e.code !== "EEXIST" || i >= 100) throw e; }
  }
}

function restoreNote(stage, what, from, manifest) {
  const lines = what === "gate"
    ? [`This is the Aegis × Burrow gate from ${from}, made ${manifest?.created || "?"} by ${manifest?.gate?.host || "?"} (version ${manifest?.gate?.version || "?"}).`,
       "", "Nothing here is in use yet. To put it in place of the gate's data on this machine:", "",
       `    aegis backups restore --staged ${stage}`, "",
       "That stops the gate, moves config.json, secret.key and data/ aside (to before-restore-<time>/ in AEGIS_HOME),",
       "puts these in their place, keeps the App Store apps that are there now, and starts the gate again.",
       "The login, domain, tunnels, addons and machines are then the ones in this backup."]
    : [`These are the folders backed up in ${from} (made ${manifest?.created || "?"}).`, "", "Nothing was put back on its own: copy what you need from here.",
       "", ...(manifest?.sources || []).filter((s) => s.kind === "folder").map((s) => `    ${s.arch || "folders/?"}  was  ${s.path}`)];
  return lines.join("\n") + "\n";
}

// ------------------------------------------------------------------ the engine

export class Backups extends EventEmitter {
  // dataDir: data/ (backups.json lives there)     home: AEGIS_HOME (config.json, secret.key; restores/ goes there)
  // appstore: aegis/appstore.mjs's AppStore (records, status, stop/start, appDir, exec)
  // fleet: aegis/fleet.mjs (machine names; list)   sshRun(machineId, command, {stdin, signal}) -> spawnStream-like
  // spawn: (argv, {stdin, signal}) -> spawnStream-like, for Docker; bell: {notify, resolve}
  // now: the clock; kdf, chunkSize, partSize, s3RetryMs: for tests
  constructor({ dataDir, home, log, now, appstore = null, fleet = null, sshRun = null, spawn: spawner = spawnStream, bell = null, link = "/__gate/settings#backups",
                version = "", host = osHostname(), guard = null, kdf = KDF, chunkSize = CHUNK, partSize = PART, s3RetryMs = 500, userHome } = {}) {
    super();
    if (!dataDir || !home) throw new Error("Backups needs dataDir and home");
    Object.assign(this, { dataDir: resolve(dataDir), home: resolve(home), log: log || (() => {}), clock: now || Date.now, appstore, fleet, sshRun,
                          spawn: spawner, bell, link, version, host, guard, kdf, chunkSize, partSize: Math.max(partSize, 1), s3RetryMs,
                          userHome: userHome || process.env.HOME || "/nonexistent" });
    this.file = join(this.dataDir, "backups.json");
    this.jobs = new Map();
    this.running = null;
    this.masters = new Map();         // derived keys, by passphrase + salt + cost (a derivation costs half a second)
    this.lists = new Map();           // target id -> {at, items, error}
    this.manifests = new Map();       // "<target>/<name>" -> summary (backup files never change)
    this.timer = null;
    this.load();
  }

  // ---------------------------------------------------------------- settings
  load() {
    let j = {};
    try { j = JSON.parse(readFileSync(this.file, "utf8")); } catch (e) {
      if (e.code !== "ENOENT") this.log("backups: couldn't read backups.json:", e.message);
    }
    const s = isObj(j.sources) ? j.sources : {};
    this.cfg = {
      v: 1,
      gateId: /^[0-9a-f]{8}$/.test(j.gateId || "") ? j.gateId : randomBytes(4).toString("hex"),
      keys: (Array.isArray(j.keys) ? j.keys : []).filter((k) => isObj(k) && typeof k.passphrase === "string" && typeof k.salt === "string"),
      tz: typeof j.tz === "string" ? j.tz : null,
      compression: Number.isInteger(j.compression) && j.compression >= 0 && j.compression <= 9 ? j.compression : 6,
      notify: { success: !!j.notify?.success },
      sources: { gate: s.gate !== false, appsDefault: s.appsDefault !== false, apps: isObj(s.apps) ? s.apps : {},
                 folders: Array.isArray(s.folders) ? s.folders.filter((f) => typeof f === "string") : [] },
      targets: (Array.isArray(j.targets) ? j.targets : []).filter((t) => isObj(t) && /^t-[0-9a-f]{8}$/.test(t.id) && TARGET_KINDS.includes(t.kind)),
      history: Array.isArray(j.history) ? j.history.slice(0, LIMITS.history) : [],
      stopped: Array.isArray(j.stopped) ? j.stopped.filter((x) => isObj(x) && ID_RE.test(x.id)) : [],
    };
  }
  save() {
    mkdirSync(this.dataDir, { recursive: true });
    const tmp = `${this.file}.tmp.${process.pid}`;
    writeFileSync(tmp, JSON.stringify(this.cfg, null, 2) + "\n", { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, this.file);
  }

  target(id) {
    const t = this.cfg.targets.find((x) => x.id === id);
    if (!t) fail("No such backup target.", 404);
    return t;
  }
  adapter(t) {
    if (t.kind === "local") return new LocalTarget(t);
    if (t.kind === "ssh") return new SshTarget(t, this);
    return new S3Target(t, this);
  }
  machineName(id) {
    try { return this.fleet?.get(id)?.name || id; } catch { return id; }
  }

  // ---------------------------------------------------------------- keys
  async master(passphrase, salt, kdf) {
    const id = sha(`${passphrase}\0${salt.toString("base64")}\0${kdf.logN}.${kdf.r}.${kdf.p}`);
    if (!this.masters.has(id)) {
      if (this.masters.size > 32) this.masters.clear();
      this.masters.set(id, await deriveMaster(passphrase, salt, kdf));
    }
    return this.masters.get(id);
  }
  async currentKey() {
    const k = this.cfg.keys[0];
    if (!k) fail("Set a passphrase for backups first: every backup is encrypted with it.", 409);
    const salt = Buffer.from(k.salt, "base64"), kdf = { logN: k.logN, r: k.r, p: k.p };
    return { master: await this.master(k.passphrase, salt, kdf), salt, kdf };
  }
  // header -> the master key that opens it: one given now, then the stored
  // passphrases (the one this salt was made for first).
  keyFor(given = null) {
    return async (h) => {
      const same = (k) => k.salt === h.salt.toString("base64") && k.logN === h.logN && k.r === h.r && k.p === h.p;
      const tries = [...(given ? [given] : []), ...this.cfg.keys.filter(same).map((k) => k.passphrase),
                     ...this.cfg.keys.filter((k) => !same(k)).map((k) => k.passphrase)];
      for (const p of [...new Set(tries)]) {
        const m = await this.master(p, h.salt, h);
        if (keyOpens(m, h)) return m;
      }
      throw new CryptError(given ? "That passphrase doesn't open this backup." : "None of the passphrases set here opens this backup: give the one it was made with.", "passphrase");
    };
  }

  // ---------------------------------------------------------------- the apps
  appRecords() {
    if (!this.appstore) return [];
    try { return this.appstore.records().filter((r) => r.state !== "removed" && r.state !== "installing"); } catch { return []; }
  }
  appName(id) { return this.appstore?.entries?.get(id)?.name || id; }
  appIncluded(id) { const a = this.cfg.sources.apps[id]; return typeof a?.include === "boolean" ? a.include : this.cfg.sources.appsDefault; }
  appStops(id) {
    const a = this.cfg.sources.apps[id];
    if (typeof a?.stop === "boolean") return a.stop;
    const hint = this.appstore?.entries?.get(id)?.backup?.stop;
    return typeof hint === "boolean" ? hint : true;
  }
  async appOp(id, op) {
    const j = await this.appstore[op](id);
    const r = j?.done ? await j.done : j;
    if (r && r.state && r.state !== "done") throw new Error(r.error || `${op} didn't finish`);
  }
  async appRunning(id) {
    try { return RUNNING.has((await this.appstore.status(id)).state); } catch { return false; }
  }
  // Apps a backup stopped are written down until they're started again: if the
  // gate goes down mid-copy, its next start brings them back (recover()).
  markStopped(id, on) {
    this.cfg.stopped = this.cfg.stopped.filter((x) => x.id !== id);
    if (on) this.cfg.stopped.push({ id, at: this.clock() });
    this.save();
  }
  // One that won't start stays written down and is tried again every half
  // minute (Docker may still be coming up after a reboot), ten times in all.
  async startAgain(id, run) {
    const name = this.appName(id);
    try {
      await this.appOp(id, "start");
      run?.job.log(`${name} is running again.`);
      this.markStopped(id, false);
      this.bellResolve(`backups-app-${id}`);
      return true;
    } catch (e) {
      const s = this.cfg.stopped.find((x) => x.id === id);
      const tries = (s?.tries || 0) + 1;
      run?.warn(`${name} didn't start again: ${e.message}`);
      if (tries === 1) this.bellNotify({ level: "critical", key: `backups-app-${id}`, title: `${name} didn't start again after its backup`, body: `${e.message} Aegis keeps trying for a few minutes; or start it from Apps.` });
      if (!s || tries >= 10) this.markStopped(id, false);
      else { Object.assign(s, { tries, error: String(e.message).slice(0, 300) }); this.save(); }
      return false;
    } finally {
      if (run && run.stopped === id) run.stopped = null;
    }
  }
  async recover() {
    for (const s of [...this.cfg.stopped]) {
      this.log(`backups: ${s.id} was stopped by a backup and isn't running again yet; starting it`);
      await this.startAgain(s.id, null);
    }
  }

  // ---------------------------------------------------------------- the bell
  bellNotify(n) { try { this.bell?.notify({ ...n, link: this.link }); } catch (e) { this.log("backups: bell:", e.message); } }
  bellResolve(key) { try { this.bell?.resolve?.(key); } catch { /* */ } }

  // ---------------------------------------------------------------- views
  targetView(t, now = this.clock()) {
    const cached = this.lists.get(t.id);
    const base = { id: t.id, name: t.name, kind: t.kind, enabled: t.enabled !== false, schedule: t.schedule, keep: t.keep, created: t.created,
                   last: t.last || null, next: t.enabled !== false ? nextSlot(t.schedule, now, this.cfg.tz) : null,
                   backups: cached ? cached.items : null, listedAt: cached?.at || null, listError: cached?.error || null };
    if (t.kind === "local") return { ...base, path: t.path };
    if (t.kind === "ssh") return { ...base, machine: t.machine, machineName: this.machineName(t.machine), path: t.path };
    return { ...base, endpoint: t.endpoint, region: t.region, bucket: t.bucket, prefix: t.prefix, style: t.style,
             accessKeyId: maskKey(t.accessKeyId), secretAccessKey: maskSecret(t.secretAccessKey), hasSecret: !!t.secretAccessKey };
  }
  sourcesView() {
    return {
      gate: this.cfg.sources.gate, appsDefault: this.cfg.sources.appsDefault, folders: this.cfg.sources.folders,
      apps: this.appRecords().map((r) => ({ id: r.id, name: this.appName(r.id), include: this.appIncluded(r.id), stop: this.appStops(r.id),
                                            hint: this.appstore?.entries?.get(r.id)?.backup ?? null })),
      excludes: { data: GATE_SKIP, names: GATE_SKIP_NAMES.map((re) => re.source) },
    };
  }
  async overview({ fresh = false } = {}) {
    if (fresh) await Promise.all(this.cfg.targets.map((t) => this.listTarget(t.id).catch(() => {})));
    else {
      // a disk is cheap to look at: always fresh
      await Promise.all(this.cfg.targets.filter((t) => t.kind === "local").map((t) => this.listTarget(t.id, { manifests: false }).catch(() => {})));
    }
    let machines = [];
    try { if (this.fleet?.enabled?.()) machines = this.fleet.list().map((m) => ({ id: m.id, name: m.name })); } catch { /* */ }
    return {
      passphrase: { set: !!this.cfg.keys[0], since: this.cfg.keys[0]?.created ?? null, older: Math.max(0, this.cfg.keys.length - 1) },
      tz: this.cfg.tz, compression: this.cfg.compression, notify: this.cfg.notify,
      sources: this.sourcesView(), targets: this.cfg.targets.map((t) => this.targetView(t)), machines,
      running: this.running ? this.running.view(1e9) : null, stopped: this.cfg.stopped,
      history: this.cfg.history.slice(0, 20), kinds: TARGET_KINDS, every: EVERY, gateId: this.cfg.gateId,
    };
  }

  // ---------------------------------------------------------------- PUT /
  async setConfig(b) {
    if (!isObj(b)) fail("Send the backup settings as a JSON object.");
    const viewOnly = new Set(["machines", "running", "stopped", "history", "kinds", "every", "gateId"]);
    for (const k of Object.keys(b)) if (!["passphrase", "tz", "compression", "notify", "sources", "targets"].includes(k) && !viewOnly.has(k)) fail(`"${clean(k, 40)}" isn't a backup setting.`);
    const next = { ...this.cfg, sources: { ...this.cfg.sources, apps: { ...this.cfg.sources.apps } } };
    // the passphrase: a string sets it; what GET gave ({set: true}) changes nothing
    if (typeof b.passphrase === "string") {
      const p = b.passphrase;
      if (p.length < LIMITS.passphrase[0] || p.length > LIMITS.passphrase[1]) fail(`The passphrase: ${LIMITS.passphrase[0]} characters at least. Keep it somewhere safe: without it no backup can be opened.`);
      if (!next.keys[0] || next.keys[0].passphrase !== p) {
        const k = { salt: randomBytes(16).toString("base64"), logN: this.kdf.logN, r: this.kdf.r, p: this.kdf.p, passphrase: p, created: this.clock() };
        // the ones before stay (a few), so older backups still open from here
        next.keys = [k, ...next.keys.filter((x) => x.passphrase !== p)].slice(0, LIMITS.keys);
      }
    } else if (b.passphrase !== undefined && !isObj(b.passphrase) && b.passphrase !== null) fail("The passphrase is a string.");
    if ("tz" in b) {
      if (b.tz === null || b.tz === "") next.tz = null;
      else {
        if (typeof b.tz !== "string" || b.tz.length > 64) fail("The time zone is a name like Europe/Berlin.");
        try { new Intl.DateTimeFormat("en", { timeZone: b.tz }); } catch { fail(`"${clean(b.tz, 64)}" isn't a time zone (like Europe/Berlin, or UTC).`); }
        next.tz = b.tz;
      }
    }
    if ("compression" in b) {
      const c = Number(b.compression);
      if (!Number.isInteger(c) || c < 0 || c > 9) fail("compression is 0 (none, fastest) to 9 (smallest); 6 is the usual, 1 suits photos and video.");
      next.compression = c;
    }
    if ("notify" in b) {
      if (!isObj(b.notify) || (b.notify.success !== undefined && typeof b.notify.success !== "boolean")) fail('notify is {"success": true|false} (failures always ring the bell).');
      next.notify = { success: b.notify.success ?? next.notify.success };
    }
    if ("sources" in b) next.sources = this.cleanSources(b.sources, next.sources);
    if ("targets" in b) {
      if (!Array.isArray(b.targets)) fail("targets is a list.");
      if (b.targets.length > LIMITS.targets) fail(`${LIMITS.targets} targets at most.`);
      const ids = new Set();
      next.targets = b.targets.map((t) => {
        const old = isObj(t) && t.id ? this.cfg.targets.find((x) => x.id === t.id) || null : null;
        const out = this.cleanTarget(t, old);
        if (ids.has(out.id)) fail("The same target is in the list twice.");
        ids.add(out.id);
        return out;
      });
    }
    if (next.targets.length && !next.keys[0]) fail("Set a passphrase first: backups are always encrypted, and the passphrase is what opens them.");
    // local folders are made (and marked) now: a typo shows up here, not at 3:30 at night
    for (const t of next.targets) if (t.kind === "local") await new LocalTarget(t).prepare();
    // what a job wrote while this was checked (a run's result, an app it stopped) isn't lost
    for (const t of next.targets) { const live = this.cfg.targets.find((x) => x.id === t.id); if (live) t.last = live.last; }
    Object.assign(next, { history: this.cfg.history, stopped: this.cfg.stopped });
    const before = new Set(this.cfg.targets.map((t) => t.id));
    this.cfg = next;
    for (const id of before) if (!next.targets.some((t) => t.id === id)) { this.lists.delete(id); this.bellResolve(`backups-${id}`); }
    this.save();
    return this.overview();
  }

  cleanSources(s, cur) {
    if (!isObj(s)) fail("sources is an object: {gate, appsDefault, apps, folders}.");
    for (const k of Object.keys(s)) if (!["gate", "appsDefault", "apps", "folders", "excludes"].includes(k)) fail(`"${clean(k, 40)}" isn't a source setting.`);
    const out = { ...cur, apps: { ...cur.apps } };
    for (const k of ["gate", "appsDefault"]) {
      if (s[k] === undefined) continue;
      if (typeof s[k] !== "boolean") fail(`${k} is true or false.`);
      out[k] = s[k];
    }
    if (s.apps !== undefined) {
      // a list (what GET gave) or {id: {include, stop}}
      const entries = Array.isArray(s.apps) ? s.apps.map((a) => [a?.id, a]) : isObj(s.apps) ? Object.entries(s.apps) : fail("apps is {id: {include, stop}}.");
      for (const [id, a] of entries) {
        if (!ID_RE.test(String(id || ""))) fail(`"${clean(id, 40)}" isn't an app id.`);
        if (!isObj(a)) fail(`apps.${id} is {include, stop}.`);
        const v = { ...(out.apps[id] || {}) };
        for (const k of ["include", "stop"]) {
          if (a[k] === undefined || a[k] === null) continue;
          if (typeof a[k] !== "boolean") fail(`apps.${id}.${k} is true or false.`);
          v[k] = a[k];
        }
        out.apps[id] = v;
      }
    }
    if (s.folders !== undefined) {
      if (!Array.isArray(s.folders)) fail("folders is a list of full paths.");
      if (s.folders.length > LIMITS.folders) fail(`${LIMITS.folders} folders at most.`);
      const seen = new Set();
      out.folders = s.folders.map((f) => cleanFolder(f, { home: this.home, userHome: this.userHome, label: "Folder" })).filter((f) => !seen.has(f) && seen.add(f));
    }
    return out;
  }

  cleanTarget(t, old) {
    if (!isObj(t)) fail("Each target is a JSON object.");
    const kind = t.kind ?? old?.kind;
    if (!TARGET_KINDS.includes(kind)) fail(`A target's kind is one of: ${TARGET_KINDS.join(", ")}.`);
    if (old && old.kind !== kind) old = null;                 // another kind is another target
    const known = new Set(["id", "name", "kind", "enabled", "schedule", "keep", "path", "machine", "endpoint", "region", "bucket", "prefix", "style",
                           "accessKeyId", "secretAccessKey", "created", "last", "next", "backups", "listedAt", "listError", "machineName", "hasSecret"]);
    for (const k of Object.keys(t)) if (!known.has(k)) fail(`"${clean(k, 40)}" isn't a target setting.`);
    const label = { local: "Disk", ssh: "Machine", s3: "S3" }[kind];
    const out = { id: old?.id || rid("t"), name: clean(t.name, 60) || old?.name || label, kind, enabled: old ? old.enabled !== false : true,
                  schedule: old?.schedule || { ...DEFAULT_SCHEDULE }, keep: old?.keep || { ...DEFAULT_KEEP }, created: old?.created || this.clock(), last: old?.last || null };
    if (t.enabled !== undefined) { if (typeof t.enabled !== "boolean") fail("enabled is true or false."); out.enabled = t.enabled; }
    if (t.schedule !== undefined) out.schedule = cleanSchedule(t.schedule, out.schedule);
    if (t.keep !== undefined) out.keep = cleanKeep(t.keep, out.keep);
    if (kind === "local") {
      out.path = cleanFolder(t.path ?? old?.path, { home: this.home, userHome: this.userHome, label: "The backup folder" });
      for (const f of this.cfg.sources.folders) if (isUnder(out.path, f)) fail(`The backup folder is inside ${f}, which is backed up: a backup would hold the backups.`);
    } else if (kind === "ssh") {
      const m = String(t.machine ?? old?.machine ?? "");
      if (!/^m-[0-9a-f]{10}$/.test(m)) fail("Pick the machine (its id, from Machines).");
      if (!this.fleet) fail("Machines aren't available here.", 409);
      try { this.fleet.need?.(); this.fleet.get(m); } catch (e) { fail(e.message, 409); }
      out.machine = m;
      const p = String(t.path ?? old?.path ?? "~/aegis-backups").trim().replace(/\/+$/, "");
      if (!REMOTE_PATH_RE.test(p) || p.split("/").includes("..") || p === "~" || p === "/") fail("The folder there: ~/something or a full path (letters, digits, . _ - / + @ , =).");
      out.path = p;
    } else {
      let u;
      const endpoint = String(t.endpoint ?? old?.endpoint ?? "").trim().replace(/\/+$/, "");
      try { u = new URL(endpoint); } catch { fail("The endpoint is the storage's address, like https://s3.us-west-004.backblazeb2.com."); }
      if (!["https:", "http:"].includes(u.protocol) || u.username || u.password || (u.pathname && u.pathname !== "/") || u.search || u.hash) {
        fail("The endpoint is just https://host (or host:port): no path, no user, no query.");
      }
      const why = this.guard?.(u.hostname, Number(u.port) || (u.protocol === "https:" ? 443 : 80));
      if (why) fail(why);
      out.endpoint = `${u.protocol}//${u.host}`;
      const bucket = String(t.bucket ?? old?.bucket ?? "");
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{1,61}[A-Za-z0-9]$/.test(bucket)) fail("The bucket's name: 3-63 letters, digits, dots and dashes.");
      out.bucket = bucket;
      let prefix = String(t.prefix ?? old?.prefix ?? "aegis/").trim().replace(/^\/+/, "");
      if (prefix && !prefix.endsWith("/")) prefix += "/";
      if (prefix.length > 200 || !/^[A-Za-z0-9!_.*'()/-]*$/.test(prefix) || prefix.split("/").includes("..") || prefix.includes("//")) fail("The prefix (a folder in the bucket): letters, digits and ! _ . * ' ( ) - /.");
      out.prefix = prefix;
      const region = String(t.region ?? old?.region ?? "").trim() || regionOf(u.hostname) || "us-east-1";
      if (!/^[a-z0-9-]{2,40}$/.test(region)) fail("The region looks like us-east-1 (or auto).");
      out.region = region;
      const style = t.style ?? old?.style ?? (/\.amazonaws\.com$/i.test(u.hostname) ? "virtual" : "path");
      if (!["path", "virtual"].includes(style)) fail('style is "path" (endpoint/bucket/key) or "virtual" (bucket.endpoint/key).');
      out.style = style;
      const keep = (v, mask, prev) => v === undefined || v === null || (prev && v === mask(prev));
      out.accessKeyId = keep(t.accessKeyId, maskKey, old?.accessKeyId) ? old?.accessKeyId : String(t.accessKeyId).trim();
      out.secretAccessKey = keep(t.secretAccessKey, maskSecret, old?.secretAccessKey) ? old?.secretAccessKey : String(t.secretAccessKey).trim();
      if (!out.accessKeyId || !/^[\x21-\x7e]{1,128}$/.test(out.accessKeyId)) fail("The access key id: 1-128 printable characters, no spaces.");
      if (!out.secretAccessKey || !/^[\x21-\x7e]{1,256}$/.test(out.secretAccessKey)) fail("The secret key: 1-256 printable characters, no spaces.");
    }
    return out;
  }

  // ---------------------------------------------------------------- jobs
  job(id) { const j = this.jobs.get(id); if (!j) fail("No such job.", 404); return j; }
  startJob(kind, label, fn) {
    if (this.running) fail(`${this.running.label} is running; wait for it to finish (or cancel it).`, 409, { job: this.running.id });
    const job = new Job("backups", kind, label);
    this.jobs.set(job.id, job);
    this.running = job;
    job.done = (async () => {
      try {
        job.result = await fn(job);
        job.state = "done"; job.progress = 1; job.phase = "Done";
      } catch (e) {
        job.state = job.cancelled ? "cancelled" : "error";
        job.error = job.cancelled ? "Cancelled." : e.message;
        job.log(job.error, "err");
        if (!(e instanceof BackupError) && !(e instanceof CryptError) && !(e instanceof S3Error) && !job.cancelled) this.log(`backups: ${kind}:`, e.stack || e.message);
      } finally {
        job.finished = this.clock();
        this.running = null;
        for (const [k, j] of this.jobs) if (this.jobs.size > KEEP_JOBS && j.state !== "running") this.jobs.delete(k);
        this.log(`backups: ${label}: ${job.state}${job.error ? ` (${job.error})` : ""}`);
        this.emit("job", job.view(1e9));
      }
      return job;
    })();
    return job;
  }
  history(e) {
    this.cfg.history.unshift(e);
    this.cfg.history.length = Math.min(this.cfg.history.length, LIMITS.history);
  }
  // The target as it is now (the settings may have been saved while the job ran)
  record(id, last) {
    const t = this.cfg.targets.find((x) => x.id === id);
    if (t) t.last = last;
  }

  // ---------------------------------------------------------------- backing up
  // {target}: one target, now; none: every target that's switched on.
  async run({ target = null, ids = null, reason = "asked" } = {}) {
    if (!this.cfg.keys[0]) fail("Set a passphrase first: backups are always encrypted, and the passphrase is what opens them.", 409);
    const list = target ? [this.target(target)] : ids ? this.cfg.targets.filter((t) => ids.includes(t.id)) : this.cfg.targets.filter((t) => t.enabled !== false);
    if (!list.length) fail(target ? "No such target." : "No backup target is switched on yet.", 409);
    if (!this.cfg.sources.gate && !this.cfg.sources.folders.length && !this.appRecords().some((r) => this.appIncluded(r.id))) fail("Nothing is picked to back up.", 409);
    const label = list.length === 1 ? `Backing up to ${list[0].name}` : `Backing up to ${list.length} places`;
    return this.startJob("backup", label, async (job) => {
      const results = [];
      for (let i = 0; i < list.length; i++) {
        try { results.push(await this.runOne(job, list[i], [i / list.length, (i + 1) / list.length], reason)); }
        catch (e) {
          if (job.cancelled) throw e;
          results.push({ target: list[i].id, name: list[i].name, ok: false, error: e.message });
          if (list.length > 1) job.log(`${list[i].name}: ${e.message}`, "err");
        }
      }
      const bad = results.filter((r) => !r.ok);
      if (bad.length === results.length) fail(bad.length === 1 ? bad[0].error : `No backup was made: ${bad.map((r) => `${r.name}: ${r.error}`).join("; ")}`, 500, { results });
      return { results };
    });
  }

  async runOne(job, t, [from, to], reason) {
    const started = this.clock(), slot = prevSlot(t.schedule, started, this.cfg.tz);
    const at = (p) => from + (to - from) * p;
    const name = backupName({ host: this.host, gateId: this.cfg.gateId, t: started });
    const adapter = this.adapter(t);
    let run = null;
    try {
      job.step(`${t.name}: getting ready`, at(0.01));
      if (adapter.ready) await adapter.ready();
      const key = await this.currentKey();
      job.plan ||= await this.makePlan(job);
      const plan = job.plan;
      const manifest = this.manifestFor(plan, name, started);
      run = new Run(job, plan.total, (p) => at(0.04 + 0.86 * p));
      job.step(`${t.name}: writing ${name} (${bytesText(plan.total)} to read)`, at(0.04));
      const file = newFile({ ...key, chunkSize: this.chunkSize });
      const sealed = counted(encrypt(gzipOf(this.archive(run, plan, manifest), this.cfg.compression), file), run);
      await adapter.put(name, sealed, { signal: job.abort.signal });
      if (run.stopped || run.starting) await this.restartStopped(run);
      job.log(`Wrote ${name}: ${bytesText(run.out)} (${run.stats.files} files, ${bytesText(run.stats.bytes)} before compression).`);
      job.step(`${t.name}: tidying up`, at(0.93));
      let removed = [];
      try { removed = await this.prune(t, adapter, name, job); } catch (e) { job.log(`Couldn't tidy older backups up: ${e.message}`, "warn"); }
      const last = { at: started, ok: true, name, size: run.out, files: run.stats.files, bytes: run.stats.bytes, ms: this.clock() - started,
                     skipped: run.stats.skipped.length, warnings: run.stats.warnings.length, removed: removed.length, slot, reason };
      this.record(t.id, last);
      this.history({ t: started, kind: "backup", target: t.id, targetName: t.name, ok: true, name, size: run.out, ms: last.ms, reason });
      this.save();
      this.bellResolve(`backups-${t.id}`);
      if (this.cfg.notify.success) {
        this.bellNotify({ level: "info", key: `backups-${t.id}-ok`, title: `Backed up to ${t.name}`,
                          body: `${name}: ${bytesText(run.out)}${run.stats.skipped.length ? `, ${run.stats.skipped.length} files skipped` : ""}.` });
      }
      return { target: t.id, name: t.name, ok: true, file: name, size: run.out, files: run.stats.files, bytes: run.stats.bytes,
               skipped: run.stats.skipped.length, warnings: run.stats.warnings, removed };
    } catch (e) {
      const error = job.cancelled ? "Cancelled." : e.message;
      const prev = this.cfg.targets.find((x) => x.id === t.id)?.last;
      this.record(t.id, { at: started, ok: false, error, slot, reason, tries: prev && !prev.ok && prev.slot === slot && slot ? (prev.tries || 1) + 1 : 1 });
      this.history({ t: started, kind: "backup", target: t.id, targetName: t.name, ok: false, error, reason });
      this.save();
      if (!job.cancelled) this.bellNotify({ level: "warn", key: `backups-${t.id}`, title: `The backup to ${t.name} failed`, body: error.slice(0, 600) });
      throw e;
    } finally {
      if (run) await this.restartStopped(run);
    }
  }

  async restartStopped(run) {
    if (run.starting) { try { await run.starting; } catch { /* said already */ } }
    if (run.stopped) await this.startAgain(run.stopped, run);
  }

  // What this run reads: the gate, the apps (running or not, read how), the folders.
  async makePlan(job) {
    const sources = [];
    if (this.cfg.sources.gate) {
      const skip = gateSkipper();
      const roots = [];
      let files = 0, bytes = 0;
      for (const f of ["config.json", "secret.key"]) {
        try { const st = await stat(join(this.home, f)); roots.push({ abs: join(this.home, f), arch: `gate/${f}` }); files++; bytes += st.size; } catch { /* not there */ }
      }
      roots.push({ abs: this.dataDir, arch: "gate/data", skip });
      const s = await scanTree(this.dataDir, skip);
      sources.push({ id: "gate", kind: "gate", name: "This gate", path: this.home, roots, files: files + s.files, bytes: bytes + s.bytes });
    }
    for (const rec of this.appRecords()) {
      if (!this.appIncluded(rec.id)) continue;
      const name = this.appName(rec.id);
      if (this.appstore.busy?.has(rec.id)) { job.log(`${name} is busy (an install or update), so it's left out this time.`, "warn"); continue; }
      const dir = this.appstore.appDir(rec.id);
      const s = await scanTree(dir, () => false, { readable: true });
      if (s.missing) { job.log(`${name}'s folder isn't there; left out.`, "warn"); continue; }
      let via = "files";
      if (s.unreadable) {
        let docker = null;
        try { docker = await this.appstore.detect?.(); } catch { /* */ }
        if (docker?.ok) { via = "docker"; job.log(`${name}: ${s.unreadable} of its files only root can read; they're read through Docker.`); }
        else job.log(`${name}: ${s.unreadable} of its files only root can read, and Docker isn't there to read them; they're left out.`, "warn");
      }
      sources.push({ id: `app:${rec.id}`, kind: "app", app: rec.id, name, path: dir, files: s.files, bytes: s.bytes,
                     running: await this.appRunning(rec.id), stop: this.appStops(rec.id), via });
    }
    const used = new Set();
    const avoid = [this.home, ...this.cfg.targets.filter((t) => t.kind === "local").map((t) => t.path)];
    for (const path of this.cfg.sources.folders) {
      let base = path.split("/").filter(Boolean).join("-").replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 80) || "root", arch = `folders/${base}`;
      for (let i = 2; used.has(arch); i++) arch = `folders/${base}-${i}`;
      used.add(arch);
      // never the backups themselves, nor Aegis's own data, when they're inside it
      const skip = (rel) => avoid.some((a) => isUnder(join(path, rel), a));
      const s = await scanTree(path, skip);
      if (s.missing) { job.log(`${path} isn't there; left out.`, "warn"); continue; }
      sources.push({ id: `folder:${path}`, kind: "folder", name: path, path, arch, skip, files: s.files, bytes: s.bytes });
    }
    return { sources, total: sources.reduce((a, s) => a + s.bytes, 0) };
  }

  manifestFor(plan, name, t) {
    return {
      format: "aegis-backup", v: 1, name, created: iso(t),
      gate: { id: this.cfg.gateId, host: this.host, version: this.version },
      sources: plan.sources.map((s) => ({ id: s.id, kind: s.kind, name: s.name, path: s.path, files: s.files, bytes: s.bytes,
                                          ...(s.kind === "app" ? { app: s.app, stopped: !!(s.stop && s.running), via: s.via } : {}),
                                          ...(s.arch ? { arch: s.arch } : {}) })),
      apps: plan.sources.filter((s) => s.kind === "app").map((s) => s.app),
      files: plan.sources.reduce((a, s) => a + s.files, 0), bytes: plan.total,
      excludes: { data: GATE_SKIP, names: GATE_SKIP_NAMES.map((re) => re.source) },
    };
  }

  async *archive(run, plan, manifest) {
    const mtime = Math.floor(this.clock() / 1000);
    yield tarEntry({ name: "manifest.json", mode: 0o600, mtime }, JSON.stringify(manifest, null, 2) + "\n");
    for (const s of plan.sources) {
      run.job.log(`${s.name}: ${s.files} files, ${bytesText(s.bytes)}`);
      if (s.kind === "gate") { for (const r of s.roots) yield* walkTree(run, r.abs, r.arch, r.skip); }
      else if (s.kind === "folder") yield* walkTree(run, s.path, s.arch, s.skip);
      else yield* this.appEntries(run, s);
    }
    const summary = { files: run.stats.files, bytes: run.stats.bytes, dirs: run.stats.dirs, links: run.stats.links,
                      skipped: run.stats.skipped, warnings: run.stats.warnings, finished: iso(this.clock()) };
    yield tarEntry({ name: "summary.json", mode: 0o600, mtime }, JSON.stringify(summary, null, 2) + "\n");
    yield TAR_END;
  }

  // An app: stopped first when it runs and should be, read, started again at once.
  async *appEntries(run, s) {
    if (s.stop && s.running) {
      run.job.log(`Stopping ${s.name} while it's copied.`);
      this.markStopped(s.app, true);
      run.stopped = s.app;
      try { await this.appOp(s.app, "stop"); } catch (e) { run.warn(`${s.name} didn't stop (${e.message}); it's copied as it runs.`); }
    }
    if (s.via === "docker") yield* this.dockerEntries(run, s);
    else yield* walkTree(run, s.path, `apps/${s.app}`);
    if (run.stopped === s.app) {
      run.job.log(`Starting ${s.name} again.`);
      run.starting = this.startAgain(s.app, run);
      await run.starting;
      run.starting = null;
    }
  }

  // An app's folder read by root inside a throwaway container (read-only,
  // no network): busybox's tar, re-labelled under apps/<id>/.
  async *dockerEntries(run, s) {
    const docker = this.appstore.docker || "docker";
    const p = this.spawn([docker, "run", "--rm", "--network", "none", "-v", `${s.path}:/src:ro`, "busybox:stable", "tar", "-C", "/src", "-cf", "-", "."],
                         { signal: run.job.abort.signal });
    const base = `apps/${s.app}`;
    let ok = false;
    try {
      for await (const e of readTar(p.stdout)) {
        run.check();
        const segs = safeSegments(e.name);
        if (!segs) { run.warn(`${s.name}: Docker's tar gave a name that isn't safe (${String(e.name).slice(0, 100)}); skipped.`); continue; }
        if (!["file", "dir", "symlink", "hardlink"].includes(e.type)) { run.stats.special++; continue; }
        let linkname = e.linkname;
        if (e.type === "hardlink") {
          const l = safeSegments(e.linkname);
          if (!l || !l.length) { run.stats.special++; continue; }
          linkname = `${base}/${l.join("/")}`;
        }
        yield tarHeader({ name: segs.length ? `${base}/${segs.join("/")}` : base, type: e.type, size: e.size, mode: e.mode, uid: e.uid, gid: e.gid, mtime: e.mtime, linkname });
        if (e.type === "file") {
          for await (const b of e.read()) { run.count(b.length); yield b; }
          const pd = tarPad(e.size);
          if (pd.length) yield pd;
          run.stats.files++; run.stats.bytes += e.size;
        } else if (e.type === "dir") run.stats.dirs++;
        else run.stats.links++;
      }
      ok = true;
    } finally { if (!ok) p.kill(); }
    const r = await p.done;
    if (r.code !== 0) fail(`Reading ${s.name} through Docker failed: ${lastLine(r.stderr) || `exit ${r.code}`}`, 500);
  }

  async prune(t, adapter, made, job) {
    const items = await adapter.list();
    const own = items.map((i) => ({ ...i, ...parseName(i.name) })).filter((i) => i.gateId === this.cfg.gateId && i.time);
    const keep = pickKeep(own, t.keep || DEFAULT_KEEP, this.cfg.tz);
    keep.add(made);
    const removed = [];
    for (const i of own) {
      if (keep.has(i.name)) continue;
      try { await adapter.remove(i.name); removed.push(i.name); job.log(`Removed ${i.name}: older than what ${t.name} keeps.`); }
      catch (e) { job.log(`Couldn't remove ${i.name}: ${e.message}`, "warn"); }
    }
    this.cacheList(t.id, items.filter((i) => !removed.includes(i.name)));
    return removed;
  }

  // ---------------------------------------------------------------- what's on a target
  cacheList(id, items, error = null) {
    const view = items.map((i) => {
      const p = parseName(i.name);
      return { name: i.name, size: i.size, time: p.time || i.modified || null, host: p.host, own: p.gateId === this.cfg.gateId,
               manifest: this.manifests.get(`${id}/${i.name}`) || null };
    }).sort((a, b) => (b.time || 0) - (a.time || 0));
    this.lists.set(id, { at: this.clock(), items: view, error });
    return view;
  }
  async listTarget(id, { manifests = true, passphrase = null } = {}) {
    const t = this.target(id), a = this.adapter(t);
    let items;
    try { items = await a.list(); } catch (e) { this.lists.set(id, { at: this.clock(), items: this.lists.get(id)?.items || [], error: e.message }); throw e; }
    if (manifests) {
      for (const i of items) {
        const k = `${id}/${i.name}`;
        if (this.manifests.has(k) && !this.manifests.get(k).error) continue;
        try { this.manifests.set(k, manifestSummary(await this.readManifest(a, i.name, passphrase))); }
        catch (e) { this.manifests.set(k, { error: e.message, code: e.code || null }); }
      }
    }
    return this.cacheList(id, items);
  }
  // The manifest from the first chunk alone: a few dozen KB read, not the backup.
  async readManifest(adapter, name, passphrase = null) {
    const ask = HEADER_SIZE + this.chunkSize + TAG + 1;
    let head = await adapter.head(name, ask);
    const h = parseHeader(head);
    const want = HEADER_SIZE + h.chunkSize + TAG + 1;
    if (want > ask && head.length === ask) head = await adapter.head(name, want);
    const whole = head.length < want;
    const master = await this.keyFor(passphrase)(h);
    const first = openFirst(whole ? head : head.subarray(0, want - 1), master, whole);
    const tar = gunzipSync(first, { finishFlush: zc.Z_SYNC_FLUSH });
    for await (const e of readTar([tar], { strict: false })) {
      if (e.name !== "manifest.json") break;
      try { return JSON.parse((await e.buffer()).toString("utf8")); } catch { break; }
    }
    fail("The manifest isn't in this backup's first chunk.", 422);
  }
  async removeBackup(id, name) {
    const t = this.target(id);
    if (!NAME_RE.test(String(name || ""))) fail("That isn't a backup's name.");
    if (this.running) fail("A backup job is running; remove it when it's done.", 409);
    await this.adapter(t).remove(name);
    this.manifests.delete(`${id}/${name}`);
    const c = this.lists.get(id);
    if (c) c.items = c.items.filter((i) => i.name !== name);
    this.history({ t: this.clock(), kind: "remove", target: id, targetName: t.name, ok: true, name });
    this.save();
    return { removed: name };
  }
  async testTarget(id) {
    const t = this.target(id);
    try { return await this.adapter(t).test(); } catch (e) { return { ok: false, error: e.message }; }
  }

  // ---------------------------------------------------------------- reading a backup back
  // -> {it: the tar's entries, bytes: what's under them (drain it to check the
  // very end: the last chunk's seal and gzip's own CRC), close()}
  async open(t, name, job, passphrase, stats) {
    const src = await this.adapter(t).get(name, { signal: job.abort.signal });
    const bytes = new Bytes(gunzipOf(decrypt(src, { keyFor: this.keyFor(passphrase), stats })));
    const it = readTar(bytes)[Symbol.asyncIterator]();
    return { it, bytes, close: async () => { try { await it.return?.(); } catch { /* */ } await bytes.close(); } };
  }

  // Every chunk opened and checked, the archive read to its end, the counts compared with the summary.
  async verify({ target, name, passphrase = null } = {}) {
    const t = this.target(target);
    if (!NAME_RE.test(String(name || ""))) fail("That isn't a backup's name.");
    return this.startJob("verify", `Checking ${name}`, async (job) => {
      const items = await this.adapter(t).list();
      const item = items.find((i) => i.name === name);
      if (!item) fail(`There's no ${name} on ${t.name}.`, 404);
      job.step(`Reading ${name} (${bytesText(item.size)})`, 0.02);
      const stats = { chunks: 0, bytes: 0 };
      const { it, bytes: rest, close } = await this.open(t, name, job, passphrase, stats);
      let manifest, summary = null, files = 0, bytes = 0, entries = 0, n = 0;
      try {
        manifest = await readManifestFrom(it);
        for (let r = await it.next(); !r.done; r = await it.next()) {
          const e = r.value;
          if (e.name === "summary.json") { summary = JSON.parse((await e.buffer()).toString("utf8")); continue; }
          entries++;
          if (e.type === "file") { files++; for await (const b of e.read()) bytes += b.length; }
          if (++n % 64 === 0) { job.progress = Math.max(job.progress, 0.02 + 0.96 * Math.min(1, stats.bytes / Math.max(1, item.size))); if (job.abort.signal.aborted) fail("Cancelled.", 409); }
        }
        // past the tar's end marker: the rest of the stream, so the last chunk and gzip's CRC are checked too
        while (await rest.fill(1)) rest.take(rest.len);
      } finally { await close(); }
      if (!summary) fail("The backup ends without its summary: it was cut short when it was made.", 422);
      if (summary.files !== files || summary.bytes !== bytes) fail(`The backup holds ${files} files (${bytes} bytes); its summary says ${summary.files} (${summary.bytes}).`, 422);
      job.log(`All ${stats.chunks} chunks check out: ${files} files, ${bytesText(bytes)}.`);
      this.history({ t: this.clock(), kind: "verify", target: t.id, targetName: t.name, ok: true, name });
      this.save();
      return { ok: true, name, chunks: stats.chunks, files, bytes, entries, size: stats.bytes, skipped: summary.skipped?.length || 0, manifest: manifestSummary(manifest) };
    });
  }

  // what: "gate" (staged: see restoreNote), "folders" (staged), "app:<id>" (put back in place)
  async restore({ target, name, what, passphrase = null } = {}) {
    const t = this.target(target);
    if (!NAME_RE.test(String(name || ""))) fail("That isn't a backup's name.");
    const m = /^(gate|folders|app:([a-z0-9][a-z0-9-]{1,39}))$/.exec(String(what || ""));
    if (!m) fail('what is "gate", "folders" or "app:<id>".');
    const app = m[2] || null;
    if (app) {
      if (!this.appstore) fail("The App Store isn't available here.", 409);
      if (this.appstore.busy?.has(app)) fail(`${this.appName(app)} is busy; wait for it to finish.`, 409);
    }
    const label = app ? `Restoring ${this.appName(app)} from ${name}` : what === "gate" ? `Unpacking the gate from ${name}` : `Unpacking the folders from ${name}`;
    return this.startJob("restore", label, async (job) => {
      job.step(`Opening ${name}`, 0.03);
      const { it, close } = await this.open(t, name, job, passphrase, null);
      try {
        const manifest = await readManifestFrom(it);
        const next = pullFrom(it);
        const result = app ? await this.restoreApp(job, next, manifest, app) : await this.stage(job, next, manifest, what, `${t.name}/${name}`);
        this.history({ t: this.clock(), kind: "restore", target: t.id, targetName: t.name, ok: true, name, what });
        this.save();
        return result;
      } finally { await close(); }      // what's after the part isn't needed: the download stops here
    });
  }

  async stage(job, next, manifest, what, from) {
    const stage = freshDir(join(this.home, "restores"), `${stampOf(this.clock())}-${what}`);
    job.step(`Unpacking into ${stage}`, 0.1);
    const prefix = what === "gate" ? "gate" : "folders";
    const r = await extractPart(partOf(next, prefix), join(stage, prefix), prefix, (w) => job.log(w, "warn"));
    if (!r.any) { await rm(stage, { recursive: true, force: true }); fail(what === "gate" ? "This backup has no gate in it." : "This backup has no folders in it.", 404); }
    writeFileSync(join(stage, "restore.json"), JSON.stringify({ from, what, staged: iso(this.clock()), manifest }, null, 2) + "\n", { mode: 0o600 });
    writeFileSync(join(stage, "README.txt"), restoreNote(stage, what, from, manifest), { mode: 0o600 });
    job.log(`${r.files} files (${bytesText(r.bytes)}) are in ${stage}.`);
    if (what === "gate") job.log(`To put them in place: aegis backups restore --staged ${stage}`);
    return { staged: stage, files: r.files, bytes: r.bytes, ...(what === "gate" ? { command: `aegis backups restore --staged ${stage}` } : {}) };
  }

  // An app: unpacked beside its folder while it keeps running, then stopped,
  // swapped in and started; its old folder is deleted last.
  async restoreApp(job, next, manifest, id) {
    const store = this.appstore, name = this.appName(id);
    const src = (manifest.sources || []).find((s) => s.kind === "app" && s.app === id);
    if (!src) fail(`This backup has no ${name} in it.`, 404);
    const tmp = join(store.appsDir, `.restore-${id}-${randomBytes(3).toString("hex")}`);
    const prefix = `apps/${id}`;
    mkdirSync(store.appsDir, { recursive: true, mode: 0o700 });
    let docker = false;
    if (src.via === "docker") {
      try { docker = !!(await store.detect?.())?.ok; } catch { /* */ }
      if (!docker) job.log(`${name} was read through Docker (some files were root's); Docker isn't there now, so they come back as this user's.`, "warn");
    }
    job.step(`Unpacking ${name}`, 0.1);
    try {
      if (docker) {
        // root inside a throwaway container unpacks it, so the owners come back too
        await mkdir(tmp, { mode: 0o700 });
        const entries = partOf(next, prefix);
        let any = false;
        const stream = async function* () {
          for await (const e of entries) {
            any = true;
            if (!["file", "dir", "symlink", "hardlink"].includes(e.type)) continue;
            // names re-checked here too: only the app's own folder goes to Docker's tar
            const rest = e.name === prefix ? "" : e.name.slice(prefix.length + 1);
            const segs = rest ? safeSegments(rest) : [];
            if (!segs || (!segs.length && e.type !== "dir")) continue;
            const rel = segs.length ? segs.join("/") : ".";
            let linkname = e.linkname;
            if (e.type === "hardlink") {
              const l = e.linkname.startsWith(prefix + "/") ? safeSegments(e.linkname.slice(prefix.length + 1)) : null;
              if (!l || !l.length) continue;
              linkname = l.join("/");
            }
            yield tarHeader({ name: rel === "." ? "./" : rel, type: e.type, size: e.size, mode: e.mode, uid: e.uid, gid: e.gid, mtime: e.mtime, linkname });
            if (e.type === "file") { for await (const b of e.read()) yield b; const pd = tarPad(e.size); if (pd.length) yield pd; }
          }
          yield TAR_END;
        };
        const p = this.spawn([store.docker || "docker", "run", "-i", "--rm", "--network", "none", "-v", `${tmp}:/dst`, "busybox:stable", "tar", "-xpf", "-", "-C", "/dst"],
                             { stdin: stream(), signal: job.abort.signal });
        const r = await collect(p);
        if (r.stdinError) throw r.stdinError;
        if (r.code !== 0) fail(`Unpacking ${name} through Docker failed: ${lastLine(r.stderr) || `exit ${r.code}`}`, 500);
        if (!any) fail(`This backup has no ${name} in it.`, 404);
      } else {
        const r = await extractPart(partOf(next, prefix), tmp, prefix, (w) => job.log(w, "warn"));
        if (!r.any) fail(`This backup has no ${name} in it.`, 404);
        job.log(`${r.files} files (${bytesText(r.bytes)}) unpacked.`);
      }
    } catch (e) {
      await this.removeTree(tmp);
      throw e;
    }
    const live = store.appDir(id), old = join(store.appsDir, `.before-restore-${id}-${stampOf(this.clock())}`);
    job.step(`Stopping ${name}`, 0.8);
    if (await this.appRunning(id)) {
      try { await this.appOp(id, "stop"); } catch (e) { await this.removeTree(tmp); fail(`${name} didn't stop, so nothing was changed: ${e.message}`, 500); }
    }
    job.step(`Putting ${name} back`, 0.85);
    const had = existsSync(live);
    if (had) await rename(live, old);
    try { await rename(tmp, live); } catch (e) { if (had) await rename(old, live); await this.removeTree(tmp); throw e; }
    job.step(`Starting ${name}`, 0.9);
    let started = true;
    try { await this.appOp(id, "start"); } catch (e) { started = false; job.log(`${name} is back but didn't start: ${e.message}. Start it from Apps.`, "warn"); }
    job.step("Removing the copy it replaced", 0.95);
    const left = had ? await this.removeTree(old) : null;
    if (left) job.log(`The folder it replaced couldn't be deleted: ${left}`, "warn");
    return { app: id, restored: live, started, ...(left ? { left } : {}) };
  }

  // A folder gone, root's files in it too (made inside a container: Docker deletes them).
  async removeTree(dir) {
    try { await rm(dir, { recursive: true, force: true }); return null; } catch (e) {
      if (!["EACCES", "EPERM", "ENOTEMPTY"].includes(e.code) || !this.appstore?.exec) return dir;
    }
    await this.appstore.exec([this.appstore.docker || "docker", "run", "--rm", "--volume", `${dir}:/wipe`, "busybox:stable", "find", "/wipe", "-mindepth", "1", "-delete"], { timeout: 600e3 });
    try { await rm(dir, { recursive: true, force: true }); return null; } catch { return dir; }
  }

  // ---------------------------------------------------------------- the schedule
  isDue(t, now) {
    if (t.enabled === false || !t.schedule || t.schedule.every === "manual") return false;
    const slot = prevSlot(t.schedule, now, this.cfg.tz);
    if (slot == null) return false;
    const last = t.last;
    if (slot > Math.max(last?.at || 0, t.created || 0)) return true;
    // this slot's try failed: again after half an hour, three tries in all
    return !!last && !last.ok && last.slot === slot && (last.tries || 1) < RETRIES && now - last.at >= RETRY_MS;
  }
  async tick() {
    if (this.running) return null;
    if (this.cfg.stopped.length) await this.recover();
    if (this.running || !this.cfg.keys[0]) return null;
    const now = this.clock();
    const due = this.cfg.targets.filter((t) => this.isDue(t, now));
    if (!due.length) return null;
    return this.run({ ids: due.map((t) => t.id), reason: "schedule" });
  }
  start() {
    if (this.timer) return;
    const tick = () => { this.tick().catch((e) => this.log("backups:", e.message)); };
    this.timer = setInterval(tick, 30e3);
    this.timer.unref?.();
    // apps a backup stopped when the gate went down mid-copy come back soon after it does
    setTimeout(tick, 10e3).unref?.();
  }
  stop() { clearInterval(this.timer); this.timer = null; }
}

// How much a tree holds, without reading it: {files, bytes, unreadable, missing}.
// readable: also count what this user can't read (an app's root-owned files).
async function scanTree(root, skip, { readable = false } = {}) {
  const out = { files: 0, bytes: 0, dirs: 0, unreadable: 0, missing: false };
  const stack = [""];
  while (stack.length) {
    const rel = stack.pop(), abs = rel ? join(root, rel) : root;
    let st;
    try { st = await lstat(abs); } catch { if (!rel) { out.missing = true; return out; } continue; }
    if (rel && skip(rel, st)) continue;
    if (st.isDirectory()) {
      out.dirs++;
      let names;
      try { names = await readdir(abs); } catch { out.unreadable++; continue; }
      for (const n of names) stack.push(rel ? `${rel}/${n}` : n);
    } else if (st.isFile()) {
      out.files++; out.bytes += st.size;
      if (readable) { try { await access(abs, fsc.R_OK); } catch { out.unreadable++; } }
    }
  }
  return out;
}

const HM_RE = /^([01]\d|2[0-3]):[0-5]\d$/;
function cleanSchedule(s, cur = DEFAULT_SCHEDULE) {
  if (!isObj(s)) fail('schedule is {"every": "daily"|"weekly"|"manual", "at": "03:30", "day": 0-6 (0 is Sunday)}.');
  for (const k of Object.keys(s)) if (!["every", "at", "day"].includes(k)) fail(`"${clean(k, 40)}" isn't a schedule setting.`);
  const out = { ...cur, ...s };
  if (!EVERY.includes(out.every)) fail(`every is one of: ${EVERY.join(", ")}.`);
  if (typeof out.at !== "string" || !HM_RE.test(out.at)) fail("at is a time like 03:30 (24-hour).");
  out.day = Number(out.day ?? 0);
  if (!Number.isInteger(out.day) || out.day < 0 || out.day > 6) fail("day is 0 (Sunday) to 6 (Saturday).");
  return { every: out.every, at: out.at, day: out.day };
}
function cleanKeep(k, cur = DEFAULT_KEEP) {
  if (!isObj(k)) fail('keep is {"last": 7, "daily": 0, "weekly": 0}.');
  const out = { ...cur };
  for (const key of ["last", "daily", "weekly"]) {
    if (k[key] === undefined) continue;
    const n = Number(k[key]), [lo, hi] = LIMITS[key];
    if (!Number.isInteger(n) || n < lo || n > hi) fail(`keep.${key} is ${lo} to ${hi}.`);
    out[key] = n;
  }
  for (const key of Object.keys(k)) if (!["last", "daily", "weekly"].includes(key)) fail(`"${clean(key, 40)}" isn't a keep setting.`);
  return out;
}

// ------------------------------------------------------------------ the command line (the gate stopped)

// A staged gate (Backups.stage, or stageFromFile) in place of AEGIS_HOME's
// config.json, secret.key and data/. The gate must not be running: the
// command line stops it first. What was there goes to before-restore-<time>/,
// except the App Store's apps (not in the gate's backup), which stay.
export function swapGate({ home, staged, now = Date.now() }) {
  home = resolve(home);
  const src = existsSync(join(staged, "gate", "data")) ? join(staged, "gate") : staged;
  if (!existsSync(join(src, "data"))) fail(`${staged} doesn't hold a staged gate (there's no data/ in it).`);
  const keep = join(home, `before-restore-${stampOf(now)}`);
  mkdirSync(keep, { mode: 0o700 });
  const names = ["config.json", "secret.key", "data"], asideDone = [], placed = [];
  try {
    for (const f of names) if (existsSync(join(home, f))) { renameSync(join(home, f), join(keep, f)); asideDone.push(f); }
    for (const f of names) if (existsSync(join(src, f))) { renameSync(join(src, f), join(home, f)); placed.push(f); }
    const apps = join(keep, "data", "apps");
    if (existsSync(apps) && !existsSync(join(home, "data", "apps"))) renameSync(apps, join(home, "data", "apps"));
    chmodSync(join(home, "data"), 0o700);
    if (existsSync(join(home, "secret.key"))) chmodSync(join(home, "secret.key"), 0o600);
  } catch (e) {
    // back as it was: the restored ones to the staging folder, the old ones home
    for (const f of placed) { try { renameSync(join(home, f), join(src, f)); } catch { /* */ } }
    try { if (existsSync(join(src, "data", "apps")) && !existsSync(join(keep, "data", "apps"))) renameSync(join(src, "data", "apps"), join(keep, "data", "apps")); } catch { /* */ }
    for (const f of asideDone) { try { renameSync(join(keep, f), join(home, f)); } catch { /* */ } }
    fail(`Putting the backup in place failed, and what was there is back: ${e.message}`, 500);
  }
  return { kept: keep, placed };
}

// A backup file on this machine, opened without a running gate (a new
// machine, a gate that won't start): its gate part staged for swapGate.
export async function stageFromFile({ file, home, passphrase, what = "gate", now = Date.now() }) {
  const keyFor = async (h) => deriveMaster(passphrase, h.salt, h);
  const it = readTar(gunzipOf(decrypt(createReadStream(file, { highWaterMark: READ }), { keyFor })))[Symbol.asyncIterator]();
  try {
    const manifest = await readManifestFrom(it);
    const stage = freshDir(join(resolve(home), "restores"), `${stampOf(now)}-${what}`);
    const prefix = what === "gate" ? "gate" : "folders";
    const r = await extractPart(partOf(pullFrom(it), prefix), join(stage, prefix), prefix, () => {});
    if (!r.any) { await rm(stage, { recursive: true, force: true }); fail(`This backup has no ${prefix} in it.`, 404); }
    writeFileSync(join(stage, "restore.json"), JSON.stringify({ from: file, what, staged: iso(now), manifest }, null, 2) + "\n", { mode: 0o600 });
    writeFileSync(join(stage, "README.txt"), restoreNote(stage, what, file, manifest), { mode: 0o600 });
    return { staged: stage, files: r.files, bytes: r.bytes, manifest: manifestSummary(manifest) };
  } finally { await it.return?.(); }
}

// ------------------------------------------------------------------ the routes

// /__gate/api/backups… (signed in, or a key: GETs need "read", the rest
// "system") and /backups… on the control socket. path is what follows
// /backups ("/" for the module itself) -> {status, json}.
//
//   GET    /                          settings, sources, targets (with their last run, next run, backups), history  (?fresh=1 lists every target again)
//   PUT    /                          settings: {passphrase, tz, compression, notify, sources, targets}
//   POST   /run {target?}             -> {job}       GET /jobs/:id?since=N   POST /jobs/:id/cancel
//   POST   /verify {target, name, passphrase?}                -> {job}
//   POST   /restore {target, name, what, passphrase?}         -> {job}   what: gate | folders | app:<id>
//   GET    /targets/:id/backups       what's there, with each backup's manifest
//   POST   /targets/:id/test          can it be written to?
//   DELETE /targets/:id/backups/:name one backup gone
export async function backupsRoute(engine, { method = "GET", path = "/", query = new URLSearchParams(), readJson = async () => ({}), audit = () => {} } = {}) {
  const ok = (json) => ({ status: 200, json });
  const body = async () => {
    let b;
    try { b = (await readJson()) || {}; } catch (e) { fail(/large/.test(e.message) ? "The body is too large." : "The body isn't JSON."); }
    if (!isObj(b)) fail("The body has to be a JSON object.");
    return b;
  };
  try {
    if (path === "/" || path === "") {
      if (method === "GET") return ok(await engine.overview({ fresh: query.get("fresh") === "1" }));
      if (method === "PUT") {
        const b = await body();
        const r = await engine.setConfig(b);
        audit("backups: settings changed", { changed: Object.keys(b).filter((k) => k !== "passphrase" || typeof b.passphrase === "string").join(",") });
        return ok(r);
      }
      return { status: 405, json: { error: "GET or PUT" } };
    }
    const j = /^\/jobs\/([0-9a-f]{12})(\/cancel)?$/.exec(path);
    if (j) {
      const job = engine.job(j[1]);
      if (j[2]) {
        if (method !== "POST") return { status: 405, json: { error: "POST" } };
        job.cancel();
        audit("backups: job cancelled", { job: job.id });
      } else if (method !== "GET") return { status: 405, json: { error: "GET" } };
      return ok(job.view(Number(query.get("since")) || 0));
    }
    if (["/run", "/verify", "/restore"].includes(path)) {
      if (method !== "POST") return { status: 405, json: { error: "POST" } };
      const b = await body();
      const passphrase = typeof b.passphrase === "string" && b.passphrase ? b.passphrase : null;
      let job;
      if (path === "/run") job = await engine.run({ target: b.target || null });
      else if (path === "/verify") job = await engine.verify({ target: b.target, name: b.name, passphrase });
      else job = await engine.restore({ target: b.target, name: b.name, what: b.what, passphrase });
      audit(`backups: ${path.slice(1)}`, { job: job.id, ...(b.target ? { target: String(b.target) } : {}), ...(b.name ? { name: String(b.name) } : {}), ...(b.what ? { what: String(b.what) } : {}) });
      return ok({ job: job.view() });
    }
    const m = /^\/targets\/(t-[0-9a-f]{8})\/(backups|test)(?:\/([^/]+))?$/.exec(path);
    if (m) {
      const [, id, op, name] = m;
      if (op === "test" && !name) {
        if (method !== "POST") return { status: 405, json: { error: "POST" } };
        return ok(await engine.testTarget(id));
      }
      if (op === "backups" && !name && method === "GET") {
        const backups = await engine.listTarget(id, { passphrase: null });
        return ok({ target: engine.targetView(engine.target(id)), backups });
      }
      if (op === "backups" && name && method === "DELETE") {
        const r = await engine.removeBackup(id, decodeURIComponent(name));
        audit("backups: backup removed", { target: id, name: r.removed });
        return ok(r);
      }
      return { status: 405, json: { error: "Not with that method." } };
    }
    return { status: 404, json: { error: "No such backups call." } };
  } catch (e) {
    if (e instanceof BackupError) return { status: e.status, json: { error: e.message, ...e.extra } };
    if (e instanceof CryptError) return { status: 400, json: { error: e.message, code: e.code } };
    if (e instanceof S3Error) return { status: 502, json: { error: e.message } };
    engine.log("backups:", e.stack || e.message);
    return { status: 500, json: { error: e.message } };
  }
}
