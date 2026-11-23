// Aegis × Burrow: the app store. Homelab apps (Jellyfin, Immich, Nextcloud,
// Home Assistant, Vaultwarden…) installed as Docker Compose projects, the way
// CasaOS, Umbrel and Runtipi do it, except that every app also gets an
// address of its own behind the Aegis login: a Burrow tunnel with access
// "login", made right after the install.
//
// The catalog is aegis/appstore/catalog.json: curated entries, each with a
// Compose template whose ${VARS} are filled in at install:
//
//   ${APP_DATA}   the app's own data, DATA/apps/<id>/data
//   ${PORT}       the host port its web page gets (20000-29999, a free one)
//   ${BIND}       127.0.0.1, or 0.0.0.0 when asked to be on the LAN too
//   ${TZ} ${PUID} ${PGID}   this machine's time zone, and Aegis's own user
//   ${APP_HOST} ${APP_URL}  the address the tunnel will have, for apps that must know it
//   ${MEDIA_DIR} …          the install options the entry offers (folders, tokens)
//   ${SECRET_X}             a random secret, generated once and kept in .env
//
// An entry may say "backup": {"stop": false} when it keeps no database a live
// copy could tear (aegis/backups.mjs stops every other app while it copies it).
//
// Secrets are never written into compose.yml: Compose reads them from the
// app's .env (mode 600) itself, so a plan shown in the browser, a log or a
// backup of compose.yml never holds one.
//
// On disk, per app (DATA/apps/<id>/):
//   compose.yml   the rendered template          .env       the secrets (600)
//   app.json      what was asked and what it got  data/      the app's volumes
//
// Docker runs through an injectable runner, always with argv arrays: what a
// user typed (a folder, a claim token) only ever goes into those files, never
// onto a command line. The Compose project of an app is "aegis-<id>".
//
// The dashboard's routes are appstoreRoute() at the bottom; aegis/gate.mjs
// mounts it at /__gate/api/appstore.

import { spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { arch as osArch, homedir, totalmem, userInfo } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, randomBytes, randomInt } from "node:crypto";
import { parseYaml, toYaml, YamlError } from "./appstore/yaml.mjs";

export { parseYaml, toYaml, YamlError };

export const CATALOG_FILE = join(dirname(fileURLToPath(import.meta.url)), "appstore", "catalog.json");
export const CATEGORIES = ["Media", "Photos", "Files", "Home", "Security", "Network", "Productivity", "Developer",
                           "Monitoring", "Downloads", "Books & Audio", "Food"];
export const ARCHES = ["amd64", "arm64"];
export const PORT_RANGE = [20000, 29999];
export const BUILTIN_VARS = ["APP_ID", "APP_DATA", "PORT", "BIND", "TZ", "PUID", "PGID", "APP_HOST", "APP_URL"];
const ID_RE = /^[a-z0-9][a-z0-9-]{1,39}$/;
// an app's pictures: a logo and up to this many screenshots, kept here once fetched
const MEDIA_SHOTS = 6, MEDIA_MAX = 15 << 20, MEDIA_TIMEOUT = 25e3, MEDIA_RETRY = 10 * 60e3;
const MEDIA_TYPES = { "image/png": "png", "image/jpeg": "jpg", "image/webp": "webp", "image/gif": "gif", "image/avif": "avif", "image/svg+xml": "svg" };
const mediaTag = (url) => createHash("sha256").update(String(url)).digest("hex").slice(0, 10);
const RESERVED = new Set(["jobs", "usage", "catalog", "installed", "import"]);    // route names under /appstore/
const VAR_RE = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
const SECRET_RE = /^SECRET_[A-Z0-9_]{1,32}$/;
const KEY_RE = /^[A-Z][A-Z0-9_]{1,31}$/;
const SERVICE_RE = /^[a-z0-9][a-z0-9_.-]{0,62}$/;
const SUB_RE = /^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/;
const TZ_RE = /^[A-Za-z0-9_+\-/]{1,64}$/;
const TEXT_RE = /^[A-Za-z0-9 ._@:/+=,-]*$/;                       // nothing YAML or Compose would read twice
const PATH_RE = /^[\p{L}\p{N} ._/+@,=()-]+$/u;                     // no : (Compose splits on it), no $ " ' \ #
const OPTION_TYPES = ["path", "text", "select", "bool"];
const SECRET_LEN = 32;
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const KEEP_JOBS = 40;
const PALETTE = ["#5b8def", "#e5734a", "#3fae7a", "#a463d8", "#d6a419", "#d4507a", "#2aa5b8", "#7a8a2e"];
// Folders an app never gets as one of its own: the system's, whole or in part.
const SYSTEM_DIRS = new Set(["/", "/home", "/var", "/var/lib", "/opt", "/srv"]);
const SYSTEM_TREES = ["/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys",
                      "/usr", "/var/run", "/var/lib/docker", "/snap"];
const ALLOWED_UNDER_SYSTEM = ["/run/media/"];                      // where some desktops mount USB drives

export const project = (id) => `aegis-${id}`;
export class AppStoreError extends Error {
  constructor(message, status = 400, extra = {}) { super(message); this.status = status; this.extra = extra; }
}
const fail = (msg, status = 400, extra = {}) => { throw new AppStoreError(msg, status, extra); };
const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const stripAnsi = (s) => String(s).replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "").replace(/\x1b\][^\x07]*\x07/g, "");
const lastLine = (s) => stripAnsi(s).split(/\r?\n|\r/).map((l) => l.trim()).filter(Boolean).pop() || "";
const now = () => Date.now();

export function machineArch(a = osArch()) { return { x64: "amd64", arm64: "arm64", arm: "arm", ia32: "386" }[a] || a; }

function localTz() {
  try { const z = Intl.DateTimeFormat().resolvedOptions().timeZone; if (z && TZ_RE.test(z)) return z; } catch { /* */ }
  try { const z = readFileSync("/etc/timezone", "utf8").trim(); if (TZ_RE.test(z)) return z; } catch { /* */ }
  return "UTC";
}

// ------------------------------------------------------------------ templates

// Every ${NAME} a template uses.
export function templateVars(text) {
  const out = new Set();
  for (const m of String(text).matchAll(VAR_RE)) out.add(m[1]);
  return out;
}

// Fills in our variables. ${SECRET_*} stay as they are: Compose reads them
// from .env. A variable nothing fills in is a broken entry, not a blank.
export function render(text, vars) {
  return String(text).replace(VAR_RE, (all, name) => {
    if (SECRET_RE.test(name)) return all;
    if (!Object.prototype.hasOwnProperty.call(vars, name)) fail(`The template uses \${${name}}, which nothing fills in.`, 500);
    return String(vars[name]);
  });
}

export const secretNames = (text) => [...templateVars(text)].filter((v) => SECRET_RE.test(v)).sort();

// 32 letters and digits: fine in a URL, a .env file and every database's password rules.
export function makeSecret(n = SECRET_LEN) {
  let s = "";
  while (s.length < n) s += ALNUM[randomInt(ALNUM.length)];
  return s;
}

export function readEnv(file) {
  const out = {};
  let text = "";
  try { text = readFileSync(file, "utf8"); } catch { return out; }
  for (const line of text.split("\n")) {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line.trim());
    if (m) out[m[1]] = m[2];
  }
  return out;
}

function writePrivate(file, text) {
  const tmp = `${file}.tmp.${process.pid}`;
  writeFileSync(tmp, text, { mode: 0o600 });
  chmodSync(tmp, 0o600);                     // whatever the umask said
  renameSync(tmp, file);
}

// The host folders a Compose file mounts: [{service, source, target}] (named volumes left out).
export function bindSources(doc) {
  const out = [];
  for (const [service, s] of Object.entries(isObj(doc?.services) ? doc.services : {})) {
    for (const v of Array.isArray(s?.volumes) ? s.volumes : []) {
      if (typeof v === "string") {
        const [source, target] = v.split(":");
        if (/^[/.~]/.test(source)) out.push({ service, source, target });
      } else if (isObj(v) && (v.type === "bind" || (!v.type && typeof v.source === "string" && v.source.startsWith("/")))) {
        out.push({ service, source: String(v.source), target: String(v.target || "") });
      }
    }
  }
  return out;
}

// ------------------------------------------------------------------ the catalog

const COMMON_OPTIONS = {
  MEDIA_DIR: { key: "MEDIA_DIR", label: "Media folder", type: "path", default: "~/Media", help: "Where your media is. Created if it isn't there." },
  DOWNLOADS_DIR: { key: "DOWNLOADS_DIR", label: "Downloads folder", type: "path", default: "~/Downloads", help: "Where downloads land. Created if it isn't there." },
  PHOTOS_DIR: { key: "PHOTOS_DIR", label: "Photos folder", type: "path", default: "~/Pictures", help: "Your photos. Created if it isn't there." },
  FILES_DIR: { key: "FILES_DIR", label: "Files folder", type: "path", default: "~/Files", help: "The folder the app works on. Created if it isn't there." },
};

// The shape every entry has once read: defaults filled in, compose as text.
export function normalizeEntry(raw) {
  const e = { ...raw };
  e.compose = Array.isArray(e.compose) ? e.compose.join("\n") + "\n" : String(e.compose || "");
  e.web = { path: "/", scheme: "http", ...(isObj(e.web) ? e.web : {}) };
  e.options = Array.isArray(e.options) ? e.options : [];
  e.fixedPorts = Array.isArray(e.fixedPorts) ? e.fixedPorts : [];
  e.network = e.network === "host" ? "host" : "bridge";
  e.arch = Array.isArray(e.arch) ? e.arch : [];
  e.files = isObj(e.files) ? e.files : {};
  e.login = isObj(e.login) ? e.login : null;
  e.minRam = Number(e.minRam) || 0;
  return e;
}

// What's wrong with an entry, in words ([] when nothing). The loader skips
// broken entries; the tests hold every built-in one to this.
export function checkEntry(raw) {
  const e = normalizeEntry(raw), p = [];
  if (!ID_RE.test(String(e.id || "")) || RESERVED.has(e.id)) p.push(`id "${e.id}" has to be 2-40 lowercase letters, digits and dashes`);
  if (!e.name || typeof e.name !== "string" || e.name.length > 60) p.push("a name of 1-60 characters");
  if (typeof e.tagline !== "string" || !e.tagline || e.tagline.length > 100) p.push("a tagline of 1-100 characters");
  if (typeof e.description !== "string" || !e.description || e.description.length > 400) p.push("a description of 1-400 characters");
  if (!CATEGORIES.includes(e.category)) p.push(`category "${e.category}" isn't one of ${CATEGORIES.join(", ")}`);
  const ic = e.icon;
  if (!(isObj(ic) && typeof ic.letter === "string" && /^.{1,2}$/u.test(ic.letter) && /^#[0-9a-fA-F]{6}$/.test(ic.color || ""))
      && !(typeof ic === "string" && /^<svg[\s>]/.test(ic) && ic.length <= 4096 && !/<script|href|on[a-z]+=/i.test(ic))) {
    p.push("an icon: {letter, color: #rrggbb} (or a small inline SVG; never a link, the dashboard's CSP allows no remote images)");
  }
  if (e.homepage != null && !/^https:\/\/[^\s"<>]+$/.test(String(e.homepage))) p.push("homepage has to be an https:// link");
  // its logo and screenshots, from the app's own site, docs or repo: the gate fetches them (appMedia), the dashboard never does
  if (e.media != null) {
    const m = e.media, https = (u) => typeof u === "string" && u.length <= 600 && /^https:\/\/[^\s"<>]+$/.test(u);
    if (!isObj(m)) p.push("media is {logo, shots}");
    else {
      if (m.logo != null && !https(m.logo)) p.push("media.logo has to be an https:// link to an image");
      if (m.shots != null && (!Array.isArray(m.shots) || m.shots.length > MEDIA_SHOTS
          || m.shots.some((s) => !isObj(s) || !https(s.url) || (s.caption != null && (typeof s.caption !== "string" || s.caption.length > 80))
            || (s.w != null && !Number.isInteger(s.w)) || (s.h != null && !Number.isInteger(s.h)) || (s.source != null && !https(s.source))))) {
        p.push(`media.shots: up to ${MEDIA_SHOTS} of {url, caption, w, h, source}, each an https:// link`);
      }
    }
  }
  if (!SERVICE_RE.test(String(e.web.service || ""))) p.push("web.service names the Compose service with the web page");
  if (!Number.isInteger(e.web.port) || e.web.port < 1 || e.web.port > 65535) p.push("web.port is the web page's port inside the container");
  if (typeof e.web.path !== "string" || !e.web.path.startsWith("/")) p.push("web.path starts with /");
  if (!e.arch.length || e.arch.some((a) => !ARCHES.includes(a))) p.push(`arch lists the CPUs it has images for: ${ARCHES.join(", ")}`);
  if (!Number.isInteger(e.minRam) || e.minRam < 32) p.push("minRam in MB");
  // aegis/backups.mjs stops an app while its folder is copied, unless it says it holds nothing a live copy would tear
  if (e.backup != null && !(isObj(e.backup) && (e.backup.stop === undefined || typeof e.backup.stop === "boolean"))) p.push("backup is {stop: true|false}");
  const keys = new Set();
  for (const o of e.options) {
    if (!isObj(o) || !KEY_RE.test(String(o.key || "")) || BUILTIN_VARS.includes(o.key) || SECRET_RE.test(o.key)) { p.push(`option key "${o?.key}"`); continue; }
    if (keys.has(o.key)) p.push(`option ${o.key} twice`);
    keys.add(o.key);
    if (!OPTION_TYPES.includes(o.type)) p.push(`option ${o.key}: type is one of ${OPTION_TYPES.join(", ")}`);
    if (!o.label) p.push(`option ${o.key} needs a label`);
    if (o.type === "select" && !(Array.isArray(o.choices) && o.choices.length && o.choices.every((c) => TEXT_RE.test(String(c))))) p.push(`option ${o.key} needs choices`);
    if (o.pattern) { try { new RegExp(o.pattern); } catch { p.push(`option ${o.key}: pattern isn't a regular expression`); } }
  }
  for (const f of e.fixedPorts) {
    if (!isObj(f) || !Number.isInteger(f.port) || f.port < 1 || f.port > 65535 || !["tcp", "udp"].includes(f.proto)) p.push("fixedPorts: [{port, proto: tcp|udp, why}]");
  }
  for (const [rel, body] of Object.entries(e.files)) {
    if (!/^[a-z0-9][a-z0-9._/-]{0,120}$/i.test(rel) || rel.split("/").includes("..") || typeof body !== "string") p.push(`files: "${rel}"`);
  }
  // the template: only variables we fill in, no stray $, valid YAML, the web port where we expect it
  const used = templateVars(e.compose);
  for (const v of used) if (!BUILTIN_VARS.includes(v) && !keys.has(v) && !SECRET_RE.test(v)) p.push(`compose uses \${${v}}, which nothing fills in`);
  if (e.compose.replace(VAR_RE, "").replace(/\$\$/g, "").includes("$")) p.push("compose has a $ that isn't ${VAR} or $$ (Compose would read it as a variable)");
  if (e.login?.secret && (!SECRET_RE.test(e.login.secret) || !used.has(e.login.secret))) p.push("login.secret names a ${SECRET_…} the compose uses");
  const sample = { APP_ID: e.id, APP_DATA: "/srv/aegis/apps/x/data", PORT: "20000", BIND: "127.0.0.1", TZ: "UTC", PUID: "1000", PGID: "1000",
                   APP_HOST: "x.example.com", APP_URL: "https://x.example.com" };
  for (const o of e.options) sample[o.key] = o.type === "path" ? `/srv/${String(o.key).toLowerCase()}` : o.type === "select" ? String(o.choices?.[0] ?? "") : o.type === "bool" ? "true" : String(o.default ?? "");
  let doc = null;
  try { doc = parseYaml(render(e.compose, sample)); } catch (err) { p.push(`compose isn't valid: ${err.message}`); }
  if (doc) {
    if (!isObj(doc.services) || !Object.keys(doc.services).length) p.push("compose has no services");
    for (const [name, s] of Object.entries(isObj(doc.services) ? doc.services : {})) {
      if (!SERVICE_RE.test(name)) p.push(`service name "${name}"`);
      if (!isObj(s) || typeof s.image !== "string" || !s.image) p.push(`service ${name} has no image`);
      else if (s.container_name) p.push(`service ${name}: no container_name (the project name keeps apps apart; a fixed name clashes)`);
      if (isObj(s) && s.build) p.push(`service ${name} builds an image; the app store only pulls`);
    }
    const web = isObj(doc.services) ? doc.services[e.web.service] : null;
    if (!isObj(web)) p.push(`the web service "${e.web.service}" isn't in compose`);
    else if (e.network === "host") { if (web.network_mode !== "host") p.push("network host needs network_mode: host on the web service"); }
    else if (!(Array.isArray(web.ports) && web.ports.map(String).includes(`127.0.0.1:20000:${e.web.port}`))) p.push(`the web service has to publish "\${BIND}:\${PORT}:${e.web.port}"`);
  }
  return p;
}

export function loadCatalog(file = CATALOG_FILE, { log = () => {} } = {}) {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  const out = new Map();
  for (const a of Array.isArray(raw.apps) ? raw.apps : []) {
    const problems = checkEntry(a);
    if (problems.length) { log(`appstore: skipping catalog entry ${a?.id}: ${problems.join("; ")}`); continue; }
    if (out.has(a.id)) { log(`appstore: catalog entry ${a.id} twice; the first one counts`); continue; }
    out.set(a.id, normalizeEntry(a));
  }
  return out;
}

// ------------------------------------------------------------------ what Docker says

// /proc/net/{tcp,udp}[6]: the ports something listens on (TCP) or is bound to (UDP).
export function parseProcNet(text, proto = "tcp") {
  const out = new Set();
  for (const line of String(text).split("\n").slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 4) continue;
    const port = parseInt(String(f[1]).split(":").pop(), 16);
    if (port && f[3] === (proto === "tcp" ? "0A" : "07")) out.add(port);
  }
  return out;
}

export function listeningPorts(root = "/proc/net") {
  const tcp = new Set(), udp = new Set();
  for (const [f, set, proto] of [["tcp", tcp, "tcp"], ["tcp6", tcp, "tcp"], ["udp", udp, "udp"], ["udp6", udp, "udp"]]) {
    try { for (const p of parseProcNet(readFileSync(join(root, f), "utf8"), proto)) set.add(p); } catch { /* not Linux, or no IPv6 */ }
  }
  return { tcp, udp };
}

// JSON lines (Compose 2.21 and later) or one JSON array (before): either way, a list.
function jsonRows(text) {
  const t = String(text || "").trim();
  if (!t) return [];
  if (t.startsWith("[")) { const v = JSON.parse(t); return Array.isArray(v) ? v : []; }
  const out = [];
  for (const line of t.split("\n")) {
    const l = line.trim();
    if (!l.startsWith("{")) continue;              // a warning Compose printed among them
    try { out.push(JSON.parse(l)); } catch { /* half a line */ }
  }
  return out;
}

const lower = (v) => String(v ?? "").toLowerCase();
const healthOf = (status) => (/\(healthy\)/i.test(status) ? "healthy" : /\(unhealthy\)/i.test(status) ? "unhealthy" : /health: starting/i.test(status) ? "starting" : "");

// `docker compose ps --all --format json`
export function parseComposePs(text) {
  return jsonRows(text).map((r) => ({
    name: String(r.Name || ""), service: String(r.Service || ""), state: lower(r.State), health: lower(r.Health) || healthOf(r.Status),
    status: String(r.Status || ""), exitCode: Number.isInteger(r.ExitCode) ? r.ExitCode : null, image: String(r.Image || ""),
    ports: (Array.isArray(r.Publishers) ? r.Publishers : []).filter((x) => x && x.PublishedPort)
      .map((x) => ({ host: String(x.URL || ""), port: x.PublishedPort, target: x.TargetPort, proto: String(x.Protocol || "tcp") })),
  }));
}

// Docker's "Labels" column: k=v,k=v; a value may hold commas of its own (depends_on).
export function parseLabels(s) {
  const out = {};
  let last = null;
  for (const part of String(s || "").split(",")) {
    const m = /^([A-Za-z0-9._/-]+)=(.*)$/.exec(part);
    if (m) { last = m[1]; out[last] = m[2]; } else if (last) out[last] += "," + part;
  }
  return out;
}

// `docker ps --all --format '{{json .}}'`, every Compose container -> Map(project -> rows)
export function parseDockerPs(text) {
  const out = new Map();
  for (const r of jsonRows(text)) {
    const labels = isObj(r.Labels) ? r.Labels : parseLabels(r.Labels);
    const proj = labels["com.docker.compose.project"];
    if (!proj) continue;
    if (!out.has(proj)) out.set(proj, []);
    out.get(proj).push({ id: String(r.ID || ""), name: String(r.Names || ""), service: labels["com.docker.compose.service"] || "",
                         state: lower(r.State), health: healthOf(r.Status), status: String(r.Status || ""), exitCode: null,
                         image: String(r.Image || ""), ports: String(r.Ports || "") });
  }
  return out;
}

// One word for an app from its containers.
export function summarize(rows) {
  const services = rows.map((r) => ({ service: r.service, name: r.name, state: r.state, health: r.health || null, status: r.status }));
  if (!rows.length) return { state: "missing", running: 0, total: 0, services };
  const running = rows.filter((r) => r.state === "running").length;
  let state;
  if (running === rows.length) state = rows.some((r) => r.health === "unhealthy") ? "unhealthy" : rows.some((r) => r.health === "starting") ? "starting" : "running";
  else if (rows.some((r) => r.state === "restarting")) state = "restarting";
  else state = running ? "partial" : "stopped";
  return { state, running, total: rows.length, services };
}

const UNITS = { b: 1, kb: 1e3, mb: 1e6, gb: 1e9, tb: 1e12, kib: 1024, mib: 1024 ** 2, gib: 1024 ** 3, tib: 1024 ** 4 };
export function parseSize(s) {
  const m = /^\s*([\d.]+)\s*([a-z]*)\s*$/i.exec(String(s || ""));
  if (!m) return 0;
  const unit = UNITS[m[2].toLowerCase() || "b"];
  return unit ? Math.round(Number(m[1]) * unit) : 0;
}
const pair = (s) => String(s || "").split("/").map((x) => parseSize(x));

// `docker stats --no-stream --format '{{json .}}'`
export function parseStats(text) {
  return jsonRows(text).map((r) => {
    const [mem, memLimit] = pair(r.MemUsage), [netIn, netOut] = pair(r.NetIO);
    return { id: String(r.ID || r.Container || ""), name: String(r.Name || ""), cpu: parseFloat(r.CPUPerc) || 0,
             mem, memLimit, netIn, netOut, pids: Number(r.PIDs) || 0 };
  });
}

// Stats rows -> {appId: {cpu, mem, memLimit, netIn, netOut, containers}}. A row
// is matched by its container ID to the project Docker labelled it with, or
// failing that by its name (aegis-<id>-<service>-1), longest id first.
export function mapUsage(rows, ids, containers = new Map()) {
  const byId = new Map();
  for (const [proj, list] of containers) for (const c of list) if (c.id) byId.set(c.id.slice(0, 12), proj);
  const want = new Set(ids), sorted = [...ids].sort((a, b) => b.length - a.length);
  const out = {};
  for (const r of rows) {
    const proj = byId.get(r.id.slice(0, 12));
    let id = proj && proj.startsWith("aegis-") && want.has(proj.slice(6)) ? proj.slice(6) : null;
    if (!id && !proj) id = sorted.find((i) => r.name.startsWith(`aegis-${i}-`) || r.name.startsWith(`aegis-${i}_`)) || null;
    if (!id) continue;
    const u = (out[id] ||= { cpu: 0, mem: 0, memLimit: 0, netIn: 0, netOut: 0, containers: 0 });
    u.cpu += r.cpu; u.mem += r.mem; u.memLimit = Math.max(u.memLimit, r.memLimit); u.netIn += r.netIn; u.netOut += r.netOut; u.containers++;
  }
  for (const u of Object.values(out)) u.cpu = Math.round(u.cpu * 100) / 100;
  return out;
}

// ------------------------------------------------------------------ running things

// The real runner: no shell, its own process group (so a cancel stops what it
// started), stdout and stderr split into lines as they come.
// -> {code, signal, stdout, stderr, timedOut}; rejects only when it can't start (ENOENT).
export function defaultRunner(argv, { cwd, env, timeout = 600e3, onLine, signal, maxBytes = 4 << 20 } = {}) {
  return new Promise((done, reject) => {
    let child;
    try { child = spawn(argv[0], argv.slice(1), { cwd, env: env || process.env, stdio: ["ignore", "pipe", "pipe"], detached: true }); }
    catch (e) { reject(e); return; }
    const buf = { stdout: "", stderr: "" }, part = { stdout: "", stderr: "" };
    let settled = false, timedOut = false;
    const feed = (which) => (chunk) => {
      const s = chunk.toString("utf8");
      if (buf[which].length < maxBytes) buf[which] += s.slice(0, maxBytes - buf[which].length);
      if (!onLine) return;
      const lines = (part[which] + s).split(/\r?\n|\r/);
      part[which] = lines.pop();
      for (const l of lines) if (l.trim()) onLine(l, which);
    };
    child.stdout.on("data", feed("stdout"));
    child.stderr.on("data", feed("stderr"));
    const kill = () => {
      try { process.kill(-child.pid, "SIGTERM"); } catch { try { child.kill("SIGTERM"); } catch { /* gone */ } }
      setTimeout(() => { try { process.kill(-child.pid, "SIGKILL"); } catch { /* gone */ } }, 5000).unref();
    };
    const timer = timeout ? setTimeout(() => { timedOut = true; kill(); }, timeout) : null;
    timer?.unref?.();
    signal?.addEventListener("abort", kill, { once: true });
    child.on("error", (e) => { if (settled) return; settled = true; clearTimeout(timer); reject(e); });
    child.on("close", (code, sig) => {
      if (settled) return;
      settled = true; clearTimeout(timer);
      signal?.removeEventListener("abort", kill);
      if (onLine) for (const w of ["stdout", "stderr"]) if (part[w].trim()) onLine(part[w], w);
      done({ code: code ?? 128, signal: sig, stdout: buf.stdout, stderr: buf.stderr, timedOut });
    });
  });
}

// A long operation: install, update, uninstall… The dashboard polls view(since);
// code in this process can listen ("line", "done") or await job.done.
export class Job extends EventEmitter {
  constructor(app, kind, label) {
    super();
    Object.assign(this, { id: randomBytes(6).toString("hex"), app, kind, label, state: "running", phase: label, progress: 0.02,
                          lines: [], base: 0, started: now(), finished: null, result: null, error: null, cancelled: false });
    this.abort = new AbortController();
  }
  log(line, cls = "") {
    for (const l of stripAnsi(line).split(/\r?\n|\r/)) {
      if (!l.trim()) continue;
      const e = { t: now(), line: l.trimEnd().slice(0, 2000), cls };
      this.lines.push(e);
      this.emit("line", e);
    }
    if (this.lines.length > 1500) { this.lines.splice(0, 500); this.base += 500; }
  }
  step(phase, progress) { this.phase = phase; if (progress != null) this.progress = Math.max(this.progress, progress); this.log(`== ${phase}`, "phase"); }
  view(since = 0) {
    const from = Math.max(0, since - this.base);
    return { id: this.id, app: this.app, kind: this.kind, label: this.label, state: this.state, phase: this.phase, progress: this.progress,
             started: this.started, finished: this.finished, result: this.result, error: this.error,
             next: this.base + this.lines.length, lines: this.lines.slice(from) };
  }
  cancel() {
    if (this.state !== "running") return;
    this.cancelled = true;
    this.abort.abort();
  }
}

// ------------------------------------------------------------------ the store

export class AppStore extends EventEmitter {
  // dataDir:  where apps live (DATA): DATA/apps/<id>/
  // docker:   the docker binary
  // run:      (argv, {timeout, onLine, signal, env}) -> {code, stdout, stderr}; tests pass a fake
  // ports:    () => ports already spoken for (Aegis, the edge, tunnels' targets…)
  // tunnels:  {list(), create(spec), remove(port)}: Burrow's tunnels, for the app's address
  // appHost:  (sub) => the host name a tunnel called sub will have, or null
  constructor({ dataDir, docker = "docker", run = defaultRunner, log = () => {}, ports = () => [], listening = listeningPorts,
                tunnels = null, appHost = null, catalogFile = CATALOG_FILE, arch = machineArch(), memory = totalmem(),
                uid = process.getuid?.() ?? 1000, gid = process.getgid?.() ?? 1000, tz = localTz(), home = homedir(), range = PORT_RANGE, fetchImpl = null } = {}) {
    super();
    if (!dataDir) throw new Error("AppStore needs a dataDir");
    this.dataDir = resolve(dataDir);
    Object.assign(this, { docker, run, log, ports, listening, tunnels, appHost, arch, memory, uid, gid, tz, home, range, fetchImpl });
    this.appsDir = join(this.dataDir, "apps");
    // Nothing here may stop the gate from starting: a store that can't work says why when asked.
    this.broken = /[:$"'\\#\n]/.test(this.dataDir) ? `The app store can't use ${this.dataDir}: Compose can't take a : $ " ' \\ or # in a volume path.` : null;
    try { this.entries = loadCatalog(catalogFile, { log }); } catch (e) {
      log("appstore: the catalog didn't load:", e.message);
      this.entries = new Map();
    }
    this.jobs = new Map();
    this.busy = new Map();          // app id -> the job running on it
    this.detected = null;           // {at, value}
  }

  // ---------------- the catalog
  entry(id) {
    if (!ID_RE.test(String(id || ""))) fail("That isn't an app id.", 400);
    const e = this.entries.get(id);
    if (!e) fail(`There's no app called ${id} in the catalog.`, 404);
    return e;
  }
  catalog() { return [...this.entries.values()].map((e) => structuredClone(e)); }
  catalogView(e) {
    const rec = this.record(e.id);
    const media = (key, url) => `/__gate/api/appstore/media/${e.id}/${key}?v=${mediaTag(url)}`;
    const shots = (e.media?.shots || []).map((s, i) => ({ src: media(i, s.url), caption: s.caption || "", w: s.w || null, h: s.h || null,
                                                          from: (() => { try { return new URL(s.source || s.url).hostname.replace(/^www\./, ""); } catch { return ""; } })() }));
    return { id: e.id, name: e.name, tagline: e.tagline, description: e.description, category: e.category, icon: e.icon, homepage: e.homepage || null,
             logo: e.media?.logo ? media("logo", e.media.logo) : null, shots,
             arch: e.arch, supported: e.arch.includes(this.arch), minRam: e.minRam, network: e.network, web: e.web,
             options: e.options, fixedPorts: e.fixedPorts, notes: e.notes || null, login: e.login ? { user: e.login.user || null, note: e.login.note || null, generated: !!e.login.secret } : null,
             installed: rec ? rec.state : null };
  }
  // An app's logo ("logo") or one of its screenshots ("0".."5"): fetched from where the catalog
  // says (its own site, docs or repo) the first time it's asked for, then kept under
  // DATA/media/<id>/. Only catalog links are ever fetched, never one a request names. -> {buf, type}
  async appMedia(id, key) {
    const e = this.entry(id);
    const url = key === "logo" ? e.media?.logo : /^[0-9]$/.test(String(key)) ? e.media?.shots?.[Number(key)]?.url : null;
    if (!url) fail("No such picture.", 404);
    const dir = join(this.dataDir, "media", id), base = `${key}-${mediaTag(url)}`;
    for (const [type, ext] of Object.entries(MEDIA_TYPES)) {
      const f = join(dir, `${base}.${ext}`);
      if (existsSync(f)) return { buf: readFileSync(f), type };
    }
    this.mediaFails ||= new Map(); this.mediaWait ||= new Map();
    const failedAt = this.mediaFails.get(url);
    if (failedAt && Date.now() - failedAt < MEDIA_RETRY) fail("That picture couldn't be fetched just now.", 502);
    if (!this.mediaWait.has(url)) {
      this.mediaWait.set(url, (async () => {
        try {
          const r = await (this.fetchImpl || fetch)(url, { redirect: "follow", signal: AbortSignal.timeout(MEDIA_TIMEOUT), headers: { accept: "image/*" } });
          if (!r.ok) throw new Error(`HTTP ${r.status}`);
          if (Number(r.headers.get("content-length")) > MEDIA_MAX) throw new Error("too big");
          const buf = Buffer.from(await r.arrayBuffer());
          if (buf.length > MEDIA_MAX || !buf.length) throw new Error("too big or empty");
          let type = String(r.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
          const head = buf.subarray(0, 512).toString("latin1");
          // what it really is, whatever the server called it (a raw.githubusercontent SVG comes as text/plain)
          if (/^\s*(<\?xml[^>]*>\s*)?(<!--[\s\S]*?-->\s*)*<svg[\s>]/i.test(head)) type = "image/svg+xml";
          else if (buf[0] === 0x89 && head.startsWith("\x89PNG")) type = "image/png";
          else if (buf[0] === 0xff && buf[1] === 0xd8) type = "image/jpeg";
          else if (head.startsWith("RIFF") && head.slice(8, 12) === "WEBP") type = "image/webp";
          else if (head.startsWith("GIF8")) type = "image/gif";
          if (!MEDIA_TYPES[type]) throw new Error(`not a picture (${type || "no type"})`);
          mkdirSync(dir, { recursive: true });
          const f = join(dir, `${base}.${MEDIA_TYPES[type]}`);
          writeFileSync(f + ".part", buf); renameSync(f + ".part", f);
          return { buf, type };
        } catch (err) {
          this.mediaFails.set(url, Date.now());
          this.log(`appstore: ${id}'s ${key === "logo" ? "logo" : `screenshot ${key}`} didn't come: ${err.message}`);
          throw err;
        } finally { this.mediaWait.delete(url); }
      })());
    }
    try { return await this.mediaWait.get(url); } catch { fail("That picture couldn't be fetched.", 502); }
  }

  // Another catalog's app (CasaOS, …) as an entry of this one, for this run.
  addEntry(raw) {
    const problems = checkEntry(raw);
    if (problems.length) fail(`That app can't be added: ${problems.join("; ")}`, 400, { problems });
    if (this.entries.has(raw.id)) fail(`The catalog has an app called ${raw.id} already.`, 409);
    const e = normalizeEntry(raw);
    this.entries.set(e.id, e);
    return e;
  }

  // ---------------- what's installed (DATA/apps/<id>/app.json)
  appDir(id) { return join(this.appsDir, id); }
  record(id) {
    let r;
    try { r = JSON.parse(readFileSync(join(this.appDir(id), "app.json"), "utf8")); } catch { return null; }
    if (!r || r.id !== id) return null;
    // an install that was running when Aegis stopped never finished: it failed, and may be tried again
    if (r.state === "installing" && !this.busy.has(id)) Object.assign(r, { state: "failed", error: r.error || "The install stopped before it finished (Aegis restarted?)." });
    return r;
  }
  records() {
    let names = [];
    try { names = readdirSync(this.appsDir); } catch { return []; }
    return names.filter((n) => ID_RE.test(n)).map((n) => this.record(n)).filter(Boolean);
  }
  saveRecord(rec) {
    mkdirSync(this.appDir(rec.id), { recursive: true, mode: 0o700 });
    writePrivate(join(this.appDir(rec.id), "app.json"), JSON.stringify(rec, null, 2) + "\n");
  }
  installedRecord(id) {
    this.entry(id);
    const rec = this.record(id);
    if (!rec || rec.state === "removed") fail(`${this.entries.get(id).name} isn't installed.`, 404);
    return rec;
  }
  installed() { return this.records().filter((r) => r.state !== "removed").map((r) => this.view(r)); }
  // The app's tunnel as Burrow has it now: a quick tunnel's URL comes later, and
  // a tunnel removed by hand on the Tunnels page is gone here too.
  tunnelOf(rec) {
    if (!rec.tunnel) return null;
    if (!this.tunnels) return { ...rec.tunnel };
    let live;
    try { live = this.tunnels.list().find((t) => t.port === rec.tunnel.port); } catch { return { ...rec.tunnel }; }
    if (!live) return null;
    return { ...rec.tunnel, url: live.url || rec.tunnel.url || null, host: live.host || rec.tunnel.host || null };
  }
  view(rec, status = undefined) {
    const e = this.entries.get(rec.id), path = e?.web.path || "/";
    const busy = this.busy.get(rec.id), tunnel = this.tunnelOf(rec);
    return { id: rec.id, name: e?.name || rec.name, category: e?.category || null, icon: e?.icon || null, state: rec.state,
             port: rec.port, local: `http://127.0.0.1:${rec.port}${path}`, lan: !!rec.lan,
             address: tunnel?.url ? tunnel.url.replace(/\/$/, "") + path : null, tunnel,
             publish: rec.publish !== false, sub: rec.sub || null, options: rec.options || {}, tz: rec.tz || null,
             installed: rec.installed || null, updated: rec.updated || null, error: rec.error || null, keptData: !!rec.keptData,
             job: busy ? busy.id : null, login: !!e?.login && !!(e.login.secret || e.login.password || e.login.user),
             ...(status !== undefined ? { status } : {}) };
  }

  // ---------------- Docker itself
  // Is Docker (and Compose) here and usable by this user? -> {ok: true, docker, compose}
  // or {ok: false, code, why, fix}. Kept 30 s when fine, 5 s when not.
  async detect(fresh = false) {
    const d = this.detected;
    if (!fresh && d && now() - d.at < (d.value.ok ? 30e3 : 5e3)) return d.value;
    const value = await this.probe();
    this.detected = { at: now(), value };
    if (value.ok) this.composeCmd = value.compose.cmd;
    return value;
  }
  async probe() {
    let user = "this user";
    try { user = userInfo().username; } catch { /* */ }
    const v = await this.exec([this.docker, "version", "--format", "{{.Server.Version}}"], { timeout: 20e3 });
    if (v.missing) return { ok: false, code: "missing", why: "Docker isn't installed on this machine.",
                            fix: `Install Docker Engine (https://docs.docker.com/engine/install/, or: curl -fsSL https://get.docker.com | sudo sh), then let Aegis use it: sudo usermod -aG docker ${user}, and restart Aegis.` };
    if (v.code !== 0) {
      const text = `${v.stderr}\n${v.stdout}`;
      if (/permission denied/i.test(text)) return { ok: false, code: "permission", why: `Docker is installed, but ${user} (the user Aegis runs as) isn't allowed to use it.`,
                                                    fix: `Add ${user} to the docker group: sudo usermod -aG docker ${user}, then restart Aegis so it picks the group up.` };
      if (/cannot connect to the docker daemon|is the docker daemon running|docker daemon is not running|no such file or directory/i.test(text)) {
        return { ok: false, code: "daemon", why: "Docker is installed, but its service isn't running.", fix: "Start it: sudo systemctl enable --now docker" };
      }
      return { ok: false, code: "error", why: `Docker answered with an error: ${lastLine(text) || `exit ${v.code}`}`, fix: "Run `docker version` in a terminal on this machine to see what's wrong." };
    }
    const version = lastLine(v.stdout);
    const plugin = await this.exec([this.docker, "compose", "version", "--short"], { timeout: 20e3 });
    if (plugin.code === 0) return { ok: true, docker: version, compose: { kind: "plugin", version: lastLine(plugin.stdout).replace(/^v/, ""), cmd: [this.docker, "compose"] }, arch: this.arch };
    const legacy = await this.exec(["docker-compose", "version", "--short"], { timeout: 20e3 });
    if (legacy.code === 0) return { ok: true, docker: version, compose: { kind: "legacy", version: lastLine(legacy.stdout).replace(/^v/, ""), cmd: ["docker-compose"] }, arch: this.arch };
    return { ok: false, code: "compose-missing", why: "Docker is here, but Docker Compose isn't.",
             fix: "Install the Compose plugin: sudo apt install docker-compose-plugin (or see https://docs.docker.com/compose/install/linux/)." };
  }
  async ready() {
    if (this.broken) fail(this.broken, 409, { ok: false, why: this.broken, fix: "Run Aegis with AEGIS_HOME on a plainer path." });
    let d = await this.detect();
    if (!d.ok) d = await this.detect(true);
    if (!d.ok) fail(`${d.why} ${d.fix}`, 409, { ok: false, why: d.why, fix: d.fix, docker: d });
    return d;
  }

  // One command. Never throws for a failed command, only reports it.
  async exec(argv, { job = null, timeout = 120e3 } = {}) {
    try {
      return await this.run(argv, { timeout, signal: job?.abort.signal, onLine: job ? (l) => job.log(l) : undefined, env: process.env });
    } catch (e) {
      return { code: 127, stdout: "", stderr: e.code === "ENOENT" ? `${argv[0]}: not found` : String(e.message || e), missing: e.code === "ENOENT" };
    }
  }
  // docker compose, for one app: its own project name, folder, file and .env
  composeArgs(id, args) {
    const dir = this.appDir(id);
    return [...(this.composeCmd || [this.docker, "compose"]), "--project-name", project(id), "--project-directory", dir,
            "--file", join(dir, "compose.yml"), "--env-file", join(dir, ".env"), ...args];
  }
  async compose(job, id, args, { timeout = 600e3 } = {}) {
    const r = await this.exec(this.composeArgs(id, args), { job, timeout });
    if (job?.cancelled) fail("Cancelled.", 409);
    if (r.timedOut) fail(`docker compose ${args[0]} took too long and was stopped.`, 504);
    if (r.code !== 0) fail(`docker compose ${args[0]} failed: ${lastLine(r.stderr) || lastLine(r.stdout) || `exit ${r.code}`}`, 500);
    return r;
  }

  // ---------------- ports
  usedPorts(exceptId = null) {
    const tcp = new Set(), udp = new Set();
    try { for (const p of this.ports() || []) if (Number.isInteger(Number(p))) tcp.add(Number(p)); } catch (e) { this.log("appstore: ports():", e.message); }
    let l = {};
    try { l = this.listening() || {}; } catch (e) { this.log("appstore: listening:", e.message); }
    if (l[Symbol.iterator]) l = { tcp: l };
    for (const p of l.tcp || []) tcp.add(Number(p));
    for (const p of l.udp || []) udp.add(Number(p));
    for (const r of this.records()) if (r.id !== exceptId && r.state !== "removed" && r.port) tcp.add(r.port);    // stopped apps keep theirs
    return { tcp, udp };
  }
  pickPort(prefer = null, exceptId = null) {
    const { tcp } = this.usedPorts(exceptId);
    const [lo, hi] = this.range;
    if (prefer && prefer >= lo && prefer <= hi && !tcp.has(prefer)) return prefer;
    for (let p = lo; p <= hi; p++) if (!tcp.has(p)) return p;
    fail(`No free port left between ${lo} and ${hi}.`, 409);
  }

  // ---------------- options
  // What an install may be told, checked strictly. Values only ever go into
  // compose.yml and .env, inside quotes, so the rules keep out what YAML or
  // Compose would read a second time ($ " \ # :).
  cleanOptions(entry, input = {}, rec = null) {
    if (input == null) input = {};
    if (!isObj(input)) fail("Options have to be an object.");
    const known = new Set(["port", "publish", "sub", "lan", "force", "tz", ...entry.options.map((o) => o.key)]);
    for (const k of Object.keys(input)) if (!known.has(k)) fail(`${entry.name} has no option called ${String(k).slice(0, 40)}.`);
    const bool = (k, v, d) => {
      if (v === undefined || v === null || v === "") return d;
      if (v === true || v === 1 || v === "1" || v === "true" || v === "on") return true;
      if (v === false || v === 0 || v === "0" || v === "false" || v === "off") return false;
      fail(`${k} is true or false.`);
    };
    const values = {}, warnings = [];
    for (const o of entry.options) {
      const v = input[o.key] ?? rec?.options?.[o.key] ?? o.default;
      if (o.type === "path") {
        values[o.key] = this.cleanPath(v, o.label);
        const p = values[o.key];
        if (this.dataDir.startsWith(p.endsWith("/") ? p : p + "/")) warnings.push(`${o.label}: ${p} holds Aegis's own data, so the app could read its secrets. A narrower folder is safer.`);
      } else if (o.type === "bool") values[o.key] = String(bool(o.key, v, false));
      else if (o.type === "select") {
        const s = String(v ?? "");
        if (!o.choices.map(String).includes(s)) fail(`${o.label}: pick one of ${o.choices.join(", ")}.`);
        values[o.key] = s;
      } else {
        const s = String(v ?? "").trim();
        if (s.length > 200 || !TEXT_RE.test(s)) fail(`${o.label}: letters, digits and . _ @ : / + = , - only (200 at most).`);
        if (o.pattern && !new RegExp(o.pattern).test(s)) fail(`${o.label} doesn't look right.`);
        if (o.required && !s) fail(`${o.label} is needed.`);
        values[o.key] = s;
      }
    }
    let sub = String(input.sub ?? rec?.sub ?? entry.id).trim().toLowerCase();
    if (!SUB_RE.test(sub) || /^\d+$/.test(sub) || /^tunnel-\d+-/.test(sub)) fail("The address name is 1-40 letters, digits and dashes (not at the ends, not only digits), like jellyfin.");
    let port = null;
    if (input.port !== undefined && input.port !== null && input.port !== "") {
      port = Number(input.port);
      if (!Number.isInteger(port) || port < 1024 || port > 65535) fail("The port is a number from 1024 to 65535.");
    }
    const tz = String(input.tz ?? rec?.tz ?? this.tz);
    if (!TZ_RE.test(tz)) fail("That time zone doesn't look right (like Europe/Berlin).");
    return { values, warnings, sub, port, tz, publish: bool("publish", input.publish, rec ? rec.publish !== false : true),
             lan: bool("lan", input.lan, rec ? !!rec.lan : false), force: bool("force", input.force, false) };
  }

  cleanPath(v, label = "Folder") {
    let s = String(v ?? "").trim();
    if (!s) fail(`${label}: pick a folder.`);
    if (s === "~" || s.startsWith("~/")) s = this.home + s.slice(1);
    if (!s.startsWith("/")) fail(`${label}: use a full path, like /mnt/media or ~/Media.`);
    if (s.length > 255 || !PATH_RE.test(s)) fail(`${label}: a folder name can't have : $ " ' \\ # or control characters here.`);
    if (s.split("/").includes("..")) fail(`${label}: no .. in the path.`);
    const p = resolve(s);
    const ok = ALLOWED_UNDER_SYSTEM.some((a) => p.startsWith(a));
    if (!ok && (SYSTEM_DIRS.has(p) || SYSTEM_TREES.some((t) => p === t || p.startsWith(t + "/")))) fail(`${label}: ${p} is a system folder; pick one of your own.`);
    if (p === this.dataDir || p.startsWith(this.dataDir + "/")) fail(`${label}: that's inside Aegis's own data.`);
    return p;
  }

  addressFor(sub) {
    try { const h = this.appHost?.(sub); return h && /^[a-z0-9.-]{1,253}$/i.test(h) ? h.toLowerCase() : null; } catch { return null; }
  }

  // ---------------- the plan: what an install would do, without doing it
  async plan(id, input = {}, { keepPort = false } = {}) {
    const entry = this.entry(id), rec = this.record(id);
    if (this.broken) fail(this.broken, 409);
    const o = this.cleanOptions(entry, input, rec);
    const used = this.usedPorts(id);
    let port;
    if (entry.network === "host") port = entry.web.port;
    else if (keepPort && rec?.port) port = rec.port;
    else if (o.port) {
      if (used.tcp.has(o.port)) fail(`Port ${o.port} is taken on this machine.`, 409);
      port = o.port;
    } else port = this.pickPort(rec?.port || null, id);
    const data = join(this.appDir(id), "data");
    const host = o.publish ? this.addressFor(o.sub) : null;
    const vars = { APP_ID: id, APP_DATA: data, PORT: String(port), BIND: o.lan ? "0.0.0.0" : "127.0.0.1", TZ: o.tz,
                   PUID: String(this.uid), PGID: String(this.gid), APP_HOST: host || "localhost",
                   APP_URL: host ? `https://${host}` : `http://localhost:${port}`, ...o.values };
    const compose = render(entry.compose, vars);
    let doc;
    try { doc = parseYaml(compose); } catch (e) { fail(`The template for ${entry.name} doesn't make valid YAML: ${e.message}`, 500); }

    const warnings = [...o.warnings], blockers = [];
    const supported = entry.arch.includes(this.arch);
    if (!supported) blockers.push(`${entry.name} has no image for this machine's CPU (${this.arch}); it only runs on ${entry.arch.join(" and ")}.`);
    const mb = Math.round(this.memory / 1048576);
    if (entry.minRam && mb && mb < entry.minRam) warnings.push(`${entry.name} wants about ${entry.minRam} MB of memory; this machine has ${mb} MB in all.`);
    if (entry.network === "host" && used.tcp.has(port) && !(keepPort && rec)) blockers.push(`${entry.name} needs port ${port}, and something here listens on it already.`);
    for (const f of entry.fixedPorts) {
      if ((f.proto === "udp" ? used.udp : used.tcp).has(f.port) && !(keepPort && rec)) blockers.push(`Port ${f.port}/${f.proto} (${f.why || "needed"}) is in use on this machine.`);
      for (const r of this.records()) {
        if (r.id === id || r.state === "removed") continue;
        const other = this.entries.get(r.id);
        if (other?.fixedPorts.some((x) => x.port === f.port && x.proto === f.proto)) blockers.push(`${other.name} uses port ${f.port}/${f.proto} too; only one of them can run.`);
      }
    }
    const services = Object.values(isObj(doc.services) ? doc.services : {});
    const binds = bindSources(doc);
    if (binds.some((b) => /^\/(var\/)?run\/docker\.sock$/.test(b.source))) warnings.push(`${entry.name} gets Docker's socket: full control of Docker, which means root on this machine.`);
    if (services.some((s) => s?.privileged)) warnings.push(`${entry.name} runs privileged (it can reach this machine's devices).`);
    if (entry.network === "host") warnings.push(`${entry.name} uses the host's network: port ${port} is open to your LAN without the Aegis login.`);
    else if (o.lan) warnings.push(`On your LAN, port ${port} opens ${entry.name} without the Aegis login.`);
    const path = entry.web.path;
    return {
      id, name: entry.name, port, bind: vars.BIND, lan: o.lan, publish: o.publish, sub: o.sub, force: o.force, tz: o.tz,
      local: `http://127.0.0.1:${port}${path}`, address: host ? `https://${host}${path}` : null,
      dataDir: data, compose, secrets: secretNames(entry.compose), options: o.values,
      binds: binds.map((b) => ({ service: b.service, source: b.source, target: b.target })),
      fixedPorts: entry.fixedPorts, supported, arch: this.arch, warnings: [...new Set(warnings)], blockers: [...new Set(blockers)],
    };
  }

  // compose.yml, .env (old secrets kept, new ones made), the folders, the seed files
  writeApp(entry, plan, job = null) {
    const dir = this.appDir(entry.id), data = plan.dataDir;
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    mkdirSync(data, { recursive: true, mode: 0o755 });
    const envFile = join(dir, ".env"), old = readEnv(envFile), env = {};
    for (const name of plan.secrets) env[name] = /^[A-Za-z0-9]{16,128}$/.test(old[name] || "") ? old[name] : makeSecret();
    for (const [k, v] of Object.entries(old)) if (!(k in env)) env[k] = v;           // one a newer template stopped using: kept, the data may need it
    writePrivate(envFile, `# ${entry.name}: secrets for compose.yml, made by the Aegis app store. Keep this file private.\n`
                 + Object.entries(env).map(([k, v]) => `${k}=${v}`).join("\n") + "\n");
    writePrivate(join(dir, "compose.yml"), `# ${entry.name}, installed by the Aegis app store (aegis/appstore.mjs).\n`
                 + `# Changes here are replaced on the next update; the secrets are in .env.\n` + plan.compose);
    // the app's own folders, made now as this user, before Docker makes them as root
    for (const b of plan.binds) {
      const src = resolve(b.source);
      if ((src === data || src.startsWith(data + "/")) && !/\.(ya?ml|json|conf|toml|ini|xml|db|sqlite3?|env|txt)$/i.test(src)) mkdirSync(src, { recursive: true, mode: 0o755 });
    }
    // the folders the user picked: made when they aren't there
    for (const o of entry.options) {
      if (o.type !== "path" || existsSync(plan.options[o.key])) continue;
      try { mkdirSync(plan.options[o.key], { recursive: true, mode: 0o755 }); job?.log(`Made ${plan.options[o.key]}.`); }
      catch (e) { job?.log(`Couldn't make ${plan.options[o.key]} (${e.code || e.message}); Docker will, owned by root.`, "warn"); }
    }
    for (const [rel, body] of Object.entries(entry.files)) {
      const f = resolve(data, rel);
      if (!f.startsWith(data + "/") || existsSync(f)) continue;           // written once: after that, the file is the user's
      mkdirSync(dirname(f), { recursive: true, mode: 0o755 });
      writeFileSync(f, render(body, { APP_ID: entry.id, APP_DATA: data, PORT: String(plan.port), TZ: plan.tz }), { mode: 0o644 });
    }
  }

  // ---------------- jobs
  job(jid) { const j = this.jobs.get(jid); if (!j) fail("No such job.", 404); return j; }
  jobsRunning() { return [...this.busy.values()].map((j) => j.view(1e9)); }
  startJob(id, kind, label, fn) {
    const running = this.busy.get(id);
    if (running) fail(`${this.entries.get(id)?.name || id} is busy (${running.label}); wait for it to finish.`, 409, { job: running.id });
    const job = new Job(id, kind, label);
    this.jobs.set(job.id, job);
    this.busy.set(id, job);
    job.on("line", (e) => this.emit("line", { job: job.id, app: id, ...e }));
    job.done = (async () => {
      try {
        job.result = await fn(job);
        job.state = "done"; job.progress = 1; job.phase = "Done";
      } catch (e) {
        job.state = job.cancelled ? "cancelled" : "error";
        job.error = e.message;
        job.log(e.message, "err");
        if (!(e instanceof AppStoreError)) this.log(`appstore: ${kind} ${id}:`, e.stack || e.message);
      } finally {
        job.finished = now();
        this.busy.delete(id);
        for (const [k, j] of this.jobs) if (this.jobs.size > KEEP_JOBS && j.state !== "running") this.jobs.delete(k);
        this.log(`appstore: ${kind} ${id}: ${job.state}${job.error ? ` (${job.error})` : ""}`);
        job.emit("done", job.view(1e9));
        this.emit("job", job.view(1e9));
      }
      return job;
    })();
    return job;
  }
  // a pull streams a line per layer; progress creeps up with them
  creep(job, from, to) {
    let n = 0;
    const on = () => { n++; job.progress = Math.max(job.progress, from + (to - from) * (1 - 1 / (1 + n / 40))); };
    job.on("line", on);
    return () => job.off("line", on);
  }

  // ---------------- install, and the rest of an app's life
  async install(id, input = {}) {
    const entry = this.entry(id), rec = this.record(id);
    if (rec && rec.state !== "removed" && rec.state !== "failed") fail(`${entry.name} is installed already.`, 409);
    this.cleanOptions(entry, input, rec);                                 // a bad option fails here, not in a job
    await this.ready();
    return this.startJob(id, "install", `Installing ${entry.name}`, async (job) => {
      job.step("Planning", 0.04);
      const plan = await this.plan(id, input);
      if (plan.blockers.length && !plan.force) fail(plan.blockers.join(" "), 409, { blockers: plan.blockers });
      for (const w of [...plan.warnings, ...(plan.force ? plan.blockers : [])]) job.log(w, "warn");
      job.step("Writing files", 0.08);
      this.writeApp(entry, plan, job);
      const record = { id, name: entry.name, state: "installing", port: plan.port, lan: plan.lan, publish: plan.publish, sub: plan.sub, tz: plan.tz,
                       options: plan.options, installed: rec?.state === "failed" ? rec.installed : now(), updated: now(), template: hash(entry.compose),
                       tunnel: null, keptData: false };
      this.saveRecord(record);
      try {
        job.step("Downloading images", 0.12);
        const stop = this.creep(job, 0.12, 0.8);
        try { await this.compose(job, id, ["pull"], { timeout: 3600e3 }); } finally { stop(); }
        job.step("Starting", 0.85);
        await this.compose(job, id, ["up", "-d", "--remove-orphans"], { timeout: 900e3 });
      } catch (e) {
        Object.assign(record, { state: "failed", error: e.message });
        this.saveRecord(record);
        throw e;
      }
      record.state = "installed";
      delete record.error;
      let published = null;
      if (plan.publish) {
        job.step("Giving it an address", 0.95);
        published = await this.publishApp(record, entry);
        if (published.ok) job.log(`Its address: ${published.url}`);
        else job.log(`No address of its own yet: ${published.why}`, "warn");
      }
      this.saveRecord(record);
      job.log(`${entry.name} is installed. On this machine: ${plan.local}`);
      return { app: this.view(record), publish: published, warnings: plan.warnings };
    });
  }

  async start(id) { return this.simple(id, "start", "Starting", ["up", "-d", "--remove-orphans"]); }
  async stop(id) { return this.simple(id, "stop", "Stopping", ["stop"]); }
  async restart(id) { return this.simple(id, "restart", "Restarting", ["restart"]); }
  async simple(id, kind, verb, args) {
    const rec = this.installedRecord(id), entry = this.entry(id);
    if (rec.state === "installing") fail(`${entry.name} is still being installed.`, 409);
    await this.ready();
    return this.startJob(id, kind, `${verb} ${entry.name}`, async (job) => {
      job.step(verb, 0.1);
      await this.compose(job, id, args, { timeout: 600e3 });
      return { app: this.view(this.record(id)) };
    });
  }

  // New images, and the template again with the same answers (a fixed entry,
  // a new address): the secrets in .env stay as they are.
  async update(id) {
    const rec = this.installedRecord(id), entry = this.entry(id);
    if (rec.state === "installing") fail(`${entry.name} is still being installed.`, 409);
    await this.ready();
    return this.startJob(id, "update", `Updating ${entry.name}`, async (job) => {
      job.step("Planning", 0.04);
      const plan = await this.plan(id, {}, { keepPort: true });
      this.writeApp(entry, plan, job);
      job.step("Downloading images", 0.1);
      const stop = this.creep(job, 0.1, 0.8);
      try { await this.compose(job, id, ["pull"], { timeout: 3600e3 }); } finally { stop(); }
      job.step("Starting the new version", 0.85);
      await this.compose(job, id, ["up", "-d", "--remove-orphans"], { timeout: 900e3 });
      const r = this.record(id);
      Object.assign(r, { state: "installed", updated: now(), template: hash(entry.compose) });
      delete r.error;
      this.saveRecord(r);
      return { app: this.view(r) };
    });
  }

  // keepData: the containers go, data/ and .env stay (a later install picks them up again).
  async uninstall(id, { keepData = false } = {}) {
    const entry = this.entry(id), rec = this.record(id);
    if (!rec) fail(`${entry.name} isn't installed.`, 404);
    const composeFile = join(this.appDir(id), "compose.yml");
    if (existsSync(composeFile)) await this.ready();
    return this.startJob(id, "uninstall", `Removing ${entry.name}`, async (job) => {
      if (existsSync(composeFile)) {
        job.step("Stopping and removing its containers", 0.2);
        await this.compose(job, id, ["down", "--remove-orphans", ...(keepData ? [] : ["--volumes"])], { timeout: 600e3 });
      }
      if (rec.tunnel?.mine) {
        job.step("Removing its address", 0.6);
        const r = await this.unpublishApp(rec);
        if (!r.ok) job.log(`Its tunnel stays: ${r.why}`, "warn");
      }
      if (keepData) {
        rmSync(composeFile, { force: true });
        Object.assign(rec, { state: "removed", keptData: true, tunnel: null, removed: now() });
        delete rec.error;
        this.saveRecord(rec);
        job.log(`Its data stays in ${join(this.appDir(id), "data")}; installing it again picks it up.`);
        return { removed: true, kept: join(this.appDir(id), "data") };
      }
      job.step("Deleting its data", 0.8);
      const left = await this.wipe(job, id);
      if (left) job.log(`Some files couldn't be deleted: ${left}`, "warn");
      return { removed: true, kept: null, left };
    });
  }

  // Delete DATA/apps/<id>. A container may have left files only root can
  // delete (a database's own user); Docker can, so it does.
  async wipe(job, id) {
    const dir = this.appDir(id);
    if (!ID_RE.test(id) || dirname(dir) !== this.appsDir) fail("That isn't an app folder.", 500);
    try { rmSync(dir, { recursive: true, force: true }); return null; } catch (e) {
      if (!["EACCES", "EPERM", "ENOTEMPTY"].includes(e.code)) throw e;
    }
    job?.log("Some files belong to root (made inside the app's containers); deleting them through Docker.");
    await this.exec([this.docker, "run", "--rm", "--volume", `${dir}:/wipe`, "busybox:stable", "find", "/wipe", "-mindepth", "1", "-delete"], { job, timeout: 600e3 });
    try { rmSync(dir, { recursive: true, force: true }); return null; } catch { return dir; }
  }

  async logs(id, lines = 200) {
    this.installedRecord(id);
    const n = Math.max(1, Math.min(5000, Math.floor(Number(lines)) || 200));
    await this.ready();
    const r = await this.exec(this.composeArgs(id, ["logs", "--no-color", "--timestamps", "--tail", String(n)]), { timeout: 30e3 });
    if (r.code !== 0) fail(`docker compose logs failed: ${lastLine(r.stderr) || `exit ${r.code}`}`, 500);
    return stripAnsi(r.stdout || r.stderr).slice(-(1 << 20));
  }

  async status(id) {
    const rec = this.installedRecord(id);
    const d = await this.detect();
    if (!d.ok) return { id, state: "unknown", why: d.why, fix: d.fix, running: 0, total: 0, services: [] };
    if (d.compose.kind === "plugin" && existsSync(join(this.appDir(id), "compose.yml"))) {
      const r = await this.exec(this.composeArgs(id, ["ps", "--all", "--format", "json"]), { timeout: 30e3 });
      if (r.code === 0) return { id, ...summarize(parseComposePs(r.stdout)), app: rec.state };
    }
    // the legacy docker-compose has no JSON: ask Docker by the project's label
    return { id, ...summarize((await this.containers()).get(project(id)) || []), app: rec.state };
  }

  // Every installed app's state from one `docker ps`.
  async statusAll() {
    const recs = this.records().filter((r) => r.state !== "removed");
    const d = await this.detect();
    if (!d.ok) return Object.fromEntries(recs.map((r) => [r.id, { state: "unknown", why: d.why, running: 0, total: 0, services: [] }]));
    const all = await this.containers();
    return Object.fromEntries(recs.map((r) => [r.id, summarize(all.get(project(r.id)) || [])]));
  }
  async containers() {
    const r = await this.exec([this.docker, "ps", "--all", "--filter", "label=com.docker.compose.project", "--format", "{{json .}}"], { timeout: 30e3 });
    if (r.code !== 0) fail(`docker ps failed: ${lastLine(r.stderr) || `exit ${r.code}`}`, 500);
    return parseDockerPs(r.stdout);
  }

  // CPU and memory per app, from one `docker stats`.
  async usage() {
    await this.ready();
    const ids = this.records().filter((r) => r.state !== "removed").map((r) => r.id);
    if (!ids.length) return {};
    const [s, c] = await Promise.all([
      this.exec([this.docker, "stats", "--no-stream", "--format", "{{json .}}"], { timeout: 60e3 }),
      this.containers().catch(() => new Map()),
    ]);
    if (s.code !== 0) fail(`docker stats failed: ${lastLine(s.stderr) || `exit ${s.code}`}`, 500);
    return mapUsage(parseStats(s.stdout), ids, c);
  }

  // The first sign-in, when the entry knows it (a generated password comes from .env).
  credentials(id) {
    const entry = this.entry(id);
    this.installedRecord(id);
    const L = entry.login || {};
    const env = L.secret ? readEnv(join(this.appDir(id), ".env")) : {};
    return { id, user: L.user || null, password: L.secret ? env[L.secret] || null : L.password || null, generated: !!L.secret, note: L.note || null };
  }

  // ---------------- its address: a Burrow tunnel with access "login"
  async publishApp(rec, entry) {
    if (!this.tunnels) return { ok: false, why: "Burrow's tunnels aren't available here." };
    try {
      const have = this.tunnels.list().find((t) => t.targetPort === rec.port && ["127.0.0.1", "localhost"].includes(t.targetHost) && t.parent == null);
      const t = have || await this.tunnels.create({ port: rec.port, targetPort: rec.port, targetHost: "127.0.0.1", scheme: entry.web.scheme,
                                                     name: entry.name, access: "login", sub: rec.sub || undefined, app: "appstore", meta: { appId: rec.id } });
      // a tunnel made for this app before (a re-publish) stays this app's to remove
      const mine = !have || (have.app === "appstore" && have.meta?.appId === rec.id);
      rec.tunnel = { port: t.port, url: t.url || null, host: t.host || null, mine };
      return { ok: true, port: t.port, url: t.url || null, adopted: !!have };
    } catch (e) {
      rec.tunnel = null;
      return { ok: false, why: e.message };
    }
  }
  async unpublishApp(rec) {
    if (!this.tunnels || !rec.tunnel) return { ok: true };
    try {
      const t = this.tunnels.list().find((x) => x.port === rec.tunnel.port);
      if (t && (t.app === "appstore" && t.meta?.appId === rec.id)) await this.tunnels.remove(t.port);
      rec.tunnel = null;
      return { ok: true };
    } catch (e) { return { ok: false, why: e.message }; }
  }
  // On or off by hand (and a new name), after the install.
  async publish(id, { on = true, sub } = {}) {
    const rec = this.installedRecord(id), entry = this.entry(id);
    if (this.busy.has(id)) fail(`${entry.name} is busy; wait for it to finish.`, 409);
    const oldHost = this.addressFor(rec.sub);
    if (sub !== undefined && sub !== null && sub !== "") rec.sub = this.cleanOptions(entry, { sub }, rec).sub;
    let result = { ok: true };
    if (rec.tunnel?.mine && (!on || this.addressFor(rec.sub) !== oldHost)) result = await this.unpublishApp(rec);
    rec.publish = !!on;
    if (on && result.ok) result = await this.publishApp(rec, entry);
    this.saveRecord(rec);
    // apps told their own address at install (APP_URL) learn the new one on an update
    const stale = on && this.addressFor(rec.sub) !== oldHost && templateVars(entry.compose).has("APP_URL");
    return { app: this.view(rec), publish: result, ...(stale ? { note: `Update ${entry.name} so it knows its new address.` } : {}) };
  }

  async overview() {
    const docker = await this.detect();
    let status = {};
    if (docker.ok) { try { status = await this.statusAll(); } catch (e) { this.log("appstore: status:", e.message); } }
    return { docker: docker.ok ? { ok: true, docker: docker.docker, compose: docker.compose && { kind: docker.compose.kind, version: docker.compose.version } } : docker,
             arch: this.arch, memory: Math.round(this.memory / 1048576), categories: CATEGORIES,
             apps: [...this.entries.values()].map((e) => this.catalogView(e)),
             installed: this.records().filter((r) => r.state !== "removed").map((r) => this.view(r, status[r.id] || null)),
             jobs: this.jobsRunning() };
  }
  detail(id) {
    const e = this.entry(id), rec = this.record(id);
    return { ...this.catalogView(e), compose: e.compose, app: rec ? this.view(rec) : null };
  }
}

const hash = (s) => createHash("sha256").update(String(s)).digest("hex").slice(0, 16);

// ------------------------------------------------------------------ CasaOS

// CasaOS's categories -> ours
const CASA_CATEGORIES = {
  media: "Media", video: "Media", games: "Media", gaming: "Media", entertainment: "Media",
  gallery: "Photos", photos: "Photos", photography: "Photos",
  cloud: "Files", backup: "Files", file: "Files", files: "Files", storage: "Files", "file sync": "Files",
  "home automation": "Home", "smart home": "Home", home: "Home", "iot": "Home",
  security: "Security", password: "Security", "password manager": "Security",
  network: "Network", "network tools": "Network", networking: "Network", vpn: "Network", dns: "Network",
  downloader: "Downloads", download: "Downloads", downloads: "Downloads",
  developer: "Developer", "developer tools": "Developer", development: "Developer", database: "Developer", "dev tools": "Developer",
  analytics: "Monitoring", monitoring: "Monitoring", "monitor": "Monitoring",
  books: "Books & Audio", ebooks: "Books & Audio", music: "Books & Audio", audio: "Books & Audio", podcast: "Books & Audio", podcasts: "Books & Audio",
  food: "Food", recipes: "Food", cooking: "Food",
};
const CASA_DIRS = [["/DATA/Media", "MEDIA_DIR"], ["/DATA/Downloads", "DOWNLOADS_DIR"], ["/DATA/Gallery", "PHOTOS_DIR"], ["/DATA/Documents", "FILES_DIR"]];
const CASA_VARS = { PUID: "${PUID}", PGID: "${PGID}", TZ: "${TZ}", WEBUI_PORT: "${PORT}" };

const lang = (v) => (typeof v === "string" ? v : isObj(v) ? String(v.en_us ?? v.en_US ?? v.en ?? Object.values(v)[0] ?? "") : v == null ? "" : String(v));
function sentences(text, n = 2, max = 400) {
  const t = String(text || "").replace(/!\[[^\]]*\]\([^)]*\)/g, "").replace(/\[([^\]]+)\]\([^)]*\)/g, "$1").replace(/[*_`#>]+/g, "").replace(/\s+/g, " ").trim();
  const out = (t.match(/[^.!?]+[.!?]+(\s|$)/g) || [t]).slice(0, n).join("").trim();
  return out.length > max ? out.slice(0, max - 1).replace(/\s+\S*$/, "") + "…" : out;
}
function memMb(v) {
  const m = /^\s*(\d+(?:\.\d+)?)\s*([kmgt]?)i?b?\s*$/i.exec(String(v ?? ""));
  if (!m) return 0;
  return Math.round(Number(m[1]) * ({ "": 1 / 1048576, k: 1 / 1024, m: 1, g: 1024, t: 1024 * 1024 }[m[2].toLowerCase()]));
}
// a published port, short ("8097:8096/tcp", "127.0.0.1:8097:8096") or long ({target, published, protocol})
function portOf(p) {
  if (isObj(p)) return { target: Number(p.target), published: p.published == null ? null : String(p.published), proto: String(p.protocol || "tcp") };
  const [spec, proto = "tcp"] = String(p).split("/");
  // ${WEBUI_PORT:-8080} has a colon of its own: keep variables whole while splitting
  const vars = [];
  const masked = spec.replace(/\$\{[^}]*\}/g, (m) => `\u0000${vars.push(m) - 1}\u0000`);
  const parts = masked.split(":").map((x) => x.replace(/\u0000(\d+)\u0000/g, (_, i) => vars[i]));
  const target = Number(parts.pop()), published = parts.length ? parts.pop() : null;
  return { target, published, proto };
}

// A CasaOS AppStore app (its docker-compose.yml with the x-casaos extension)
// as an entry of our catalog: /DATA/AppData/$AppID becomes ${APP_DATA}, the
// shared /DATA folders become install options, the main service's web port
// becomes ${BIND}:${PORT}, and its other published ports stay fixed.
export function fromCasaOS(appYaml, { id: wantId } = {}) {
  let doc;
  try { doc = parseYaml(appYaml); } catch (e) { fail(`Can't read that CasaOS app: ${e.message}`); }
  if (!isObj(doc) || !isObj(doc.services) || !Object.keys(doc.services).length) fail("That isn't a CasaOS app: it has no services.");
  const x = isObj(doc["x-casaos"]) ? doc["x-casaos"] : {};
  const names = Object.keys(doc.services);
  const main = x.main && doc.services[x.main] ? String(x.main) : names[0];
  const id = String(wantId || x.store_app_id || doc.name || main).toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
  if (!ID_RE.test(id)) fail("That CasaOS app has no usable id.");
  const used = new Set();
  const fill = (s) => {
    s = String(s);
    for (const [from, key] of CASA_DIRS) {
      if (s === from || s.startsWith(from + "/") || s.startsWith(from + ":")) { used.add(key); s = "${" + key + "}" + s.slice(from.length); break; }
    }
    s = s.replace(/^\/DATA\/AppData\/(?:\$AppID|\$\{AppID\}|[^/:]+)(?=[/:]|$)/, "${APP_DATA}").replace(/^\/DATA\//, "${APP_DATA}/");
    return s.replace(/\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-[^}]*)?\}|\$([A-Za-z_][A-Za-z0-9_]*)|\$/g, (all, a, b) => {
      if (all === "$$") return all;
      if (all === "$") return "$$";                                      // a lone $ stays a $ for Compose
      const name = a || b;
      if (name === "AppID") return id;
      if (CASA_VARS[name]) return CASA_VARS[name];
      if (a && (name === "APP_DATA" || used.has(name))) return all;      // ours, put there just above
      fail(`It uses $${name}, which the app store can't fill in.`);
    });
  };
  const walk = (v) => (typeof v === "string" ? fill(v) : Array.isArray(v) ? v.map(walk) : isObj(v) ? Object.fromEntries(Object.entries(v).map(([k, w]) => [k, walk(w)])) : v);

  const webHost = Number((/(\d{1,5})/.exec(String(x.port_map ?? "")) || [])[1]) || null;
  const services = {}, fixedPorts = [];
  let webPort = null, minRam = 0, network = "bridge";
  for (const name of names) {
    const s0 = doc.services[name];
    if (!isObj(s0) || typeof s0.image !== "string") fail(`Its service ${name} has no image.`);
    minRam += memMb(s0.deploy?.resources?.reservations?.memory) || memMb(s0.deploy?.resources?.limits?.memory);
    const { ports, ...rest } = s0;
    for (const k of ["x-casaos", "container_name", "deploy"]) delete rest[k];
    if (rest.network_mode === "bridge") delete rest.network_mode;
    const s = walk(rest);
    if (name === main && s.network_mode === "host") { network = "host"; webPort = webHost; }
    if (Array.isArray(ports)) {
      s.ports = [];
      for (const p of ports) {
        const { target, published, proto } = portOf(p);
        if (!Number.isInteger(target) || target < 1 || target > 65535) fail(`Its service ${name} publishes a port that doesn't look right.`);
        const isWeb = name === main && webPort === null && proto === "tcp"
          && (/WEBUI_PORT/.test(String(published)) || (webHost ? Number(published) === webHost : true));
        if (isWeb) { webPort = target; s.ports.push("${BIND}:${PORT}:" + target); continue; }
        if (published == null || published === "") { s.ports.push(`${target}/${proto}`); continue; }
        const hp = Number(published);
        if (!Number.isInteger(hp) || hp < 1 || hp > 65535) fail(`Its service ${name} publishes port ${published}, which the app store can't place.`);
        fixedPorts.push({ port: hp, proto, why: `${name} ${target}/${proto}` });
        s.ports.push(`${hp}:${target}/${proto}`);
      }
    }
    services[name] = s;
  }
  if (!webPort) fail("It doesn't say which port its web page is on.");
  const composeObj = { services };
  for (const k of ["volumes", "networks"]) if (isObj(doc[k])) composeObj[k] = walk(doc[k]);

  const name = (lang(x.title) || String(doc.name || id)).trim().slice(0, 60);
  const cat = String(lang(x.category) || "").toLowerCase().trim();
  const archs = (Array.isArray(x.architectures) ? x.architectures : []).map(String).filter((a) => ARCHES.includes(a));
  const tips = sentences(lang(x.tips?.before_install), 3, 300);
  const index = typeof x.index === "string" && x.index.startsWith("/") ? x.index : "/";
  const entry = {
    id, name, tagline: (lang(x.tagline).trim() || name).slice(0, 100),
    description: sentences(lang(x.description)) || `${name}, from the CasaOS app store.`,
    category: CASA_CATEGORIES[cat] || "Productivity",
    icon: { letter: (name.match(/[\p{L}\p{N}]/u) || ["?"])[0].toUpperCase(), color: PALETTE[parseInt(hash(id).slice(0, 8), 16) % PALETTE.length] },
    homepage: /^https:\/\//.test(String(x.project_url || "")) ? String(x.project_url) : null,
    web: { service: main, port: webPort, path: index, scheme: x.scheme === "https" ? "https" : "http" },
    network, arch: archs.length ? archs : ["amd64"], minRam: Math.max(64, minRam || 256),
    options: [...used].map((k) => COMMON_OPTIONS[k]), fixedPorts,
    login: tips ? { note: tips } : { note: "See the app's own documentation for its first sign-in." },
    source: "casaos",
    compose: toYaml(composeObj),
  };
  const problems = checkEntry(entry);
  if (problems.length) fail(`That CasaOS app can't be used here: ${problems.join("; ")}`, 400, { problems });
  return normalizeEntry(entry);
}

// ------------------------------------------------------------------ the dashboard's routes

// /__gate/api/appstore… (signed in; aegis/gate.mjs mounts it). path is what
// follows /__gate/api/appstore ("/" for the store itself) -> {status, json}.
//
//   GET  /                         the catalog, what's installed (with its state), Docker's readiness
//   GET  /usage                    CPU and memory per installed app
//   GET  /jobs/:job?since=N        a job's progress and new lines;  POST /jobs/:job/cancel
//   GET  /:id                      one app: its entry, its compose template, its install
//   GET  /:id/plan?opt=…           what an install would do (port, compose.yml, warnings)
//   POST /:id/install {options}    -> {job}
//   POST /:id/start|stop|restart|update            -> {job}
//   POST /:id/uninstall {keepData}                 -> {job}
//   POST /:id/publish {on, sub}    its tunnel, on or off, or a new name
//   GET  /:id/status  /:id/logs?lines=N  /:id/credentials
export async function appstoreRoute(store, { method = "GET", path = "/", query = new URLSearchParams(), readJson = async () => ({}), audit = () => {} } = {}) {
  const ok = (json) => ({ status: 200, json });
  const post = method === "POST";
  try {
    if (path === "/" || path === "") return method === "GET" ? ok(await store.overview()) : { status: 405, json: { error: "GET only" } };
    if (path === "/usage" && method === "GET") return ok({ usage: await store.usage() });
    const j = /^\/jobs\/([0-9a-f]{12})(\/cancel)?$/.exec(path);
    if (j) {
      const job = store.job(j[1]);
      if (j[2]) {
        if (!post) return { status: 405, json: { error: "POST" } };
        job.cancel();
        audit("app store: job cancelled", { app: job.app, job: job.id });
      }
      return ok(job.view(Number(query.get("since")) || 0));
    }
    const m = /^\/([a-z0-9][a-z0-9-]{1,39})(?:\/(plan|install|start|stop|restart|update|uninstall|publish|status|logs|credentials))?$/.exec(path);
    if (!m) return { status: 404, json: { error: "not found" } };
    const [, id, op] = m;
    if (!op) return method === "GET" ? ok(store.detail(id)) : { status: 405, json: { error: "GET only" } };
    if (op === "plan" && method === "GET") {
      const input = {};
      for (const [k, v] of query) input[k] = v;
      return ok(await store.plan(id, input));
    }
    if (op === "status" && method === "GET") return ok(await store.status(id));
    if (op === "logs" && method === "GET") return ok({ id, logs: await store.logs(id, query.get("lines") || 200) });
    if (op === "credentials" && method === "GET") return ok(store.credentials(id));
    if (["plan", "status", "logs", "credentials"].includes(op)) return { status: 405, json: { error: "GET only" } };
    if (!post) return { status: 405, json: { error: "POST" } };
    const b = (await readJson()) || {};
    if (!isObj(b)) fail("The body has to be a JSON object.");
    let job;
    if (op === "install") job = await store.install(id, isObj(b.options) ? b.options : b);
    else if (op === "uninstall") job = await store.uninstall(id, { keepData: b.keepData === true });
    else if (op === "publish") {
      const r = await store.publish(id, { on: b.on !== false, sub: b.sub });
      audit(`app store: address ${b.on === false ? "off" : "on"}`, { app: id, ...(r.publish?.url ? { url: r.publish.url } : {}) });
      return ok(r);
    } else job = await store[op](id);
    audit(`app store: ${op}`, { app: id, job: job.id, ...(op === "uninstall" ? { keepData: b.keepData === true } : {}) });
    return ok({ job: job.view() });
  } catch (e) {
    if (e instanceof AppStoreError) return { status: e.status, json: { error: e.message, ...e.extra } };
    if (e instanceof SyntaxError) return { status: 400, json: { error: "The body isn't JSON." } };
    return { status: 500, json: { error: e.message } };
  }
}
