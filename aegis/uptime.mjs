// Uptime: checks and alerts, built in. What other products sell as "uptime
// monitoring" (a check a minute, an alert when something goes down) comes with
// the gate, free.
//
// What gets watched (monitors):
//   tunnel  every Burrow tunnel, by itself. It reads the health Burrow already
//           probes every 15 s (burrow/tunnels.mjs healthOne), so nothing is
//           probed twice. The user can switch one off, and it stays off.
//   http    any web address (http:// or https://): the answer's status has to
//           be one expected (200-399 unless told otherwise), with a keyword on
//           the page if one is set. An HTTPS certificate's expiry is read on
//           the way: a warning 14 days before, "down" once it has run out.
//   tcp     any host:port that should take a connection (a database, SSH…).
// There's no "ping": ICMP needs raw sockets (root, or a setuid helper), and
// Aegis runs as a plain user. A tcp check of a port the machine has open does
// the same job.
//
// Each monitor is checked every `interval` seconds (30 s to 1 h, 60 s unless
// set), with a little jitter so checks don't bunch up, and never more than
// `concurrency` (8) at once. A failure only counts once `confirm` (2) checks in
// a row failed: one lost packet isn't an outage. "degraded" is up, but slower
// than `slowMs` for `confirm` checks in a row.
//
// What is kept per monitor, in data/uptime.json (mode 600, written atomically:
// tmp + rename, at most every 10 minutes, and at once for settings): the last 24 h of checks (1440 at most),
// hourly rollups for 90 days (the 24 h / 7 d / 30 d / 90 d uptime comes from
// them) and the incidents: when it went down, why, for how long.
//
// Alerts: an incident (down, slow, a certificate about to run out) goes to the
// dashboard's bell at once, and to the channels the user set: a webhook (JSON),
// ntfy (a push to a phone), Discord or Slack (or anything that takes their
// format: Mattermost, Rocket.Chat…). A channel hears about an incident once,
// and once more when it's over; a reminder can repeat while it lasts (off
// unless set). Quiet hours hold the channels back (never the bell): what is
// still true when they end is sent then, what came and went isn't.
//
// The network and the clock come from outside (fetchImpl, connectImpl, now,
// random), so the tests run with neither.

import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect as netConnect, isIP } from "node:net";
import { lookup as dnsLookup } from "node:dns";
import { readFileSync, writeFileSync, renameSync, mkdirSync, copyFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes, createHmac } from "node:crypto";
import { performance } from "node:perf_hooks";

export const LIMITS = {
  monitors: 200,              // the user's own; every tunnel gets one beside them
  channels: 20,
  interval: [30, 3600],       // seconds
  timeout: [1, 60],           // seconds
  history: 1440,              // checks kept at full resolution (and 24 h at most)
  hours: 90 * 24,             // hourly rollups: 90 days
  incidents: 100,             // closed incidents kept per monitor (and 90 days at most)
  spark: 60,                  // response times in a monitor's sparkline
  body: 1024 * 1024,          // the most of a page read, to look for the keyword
};
export const DEFAULTS = { interval: 60, timeout: 10, status: ["200-399"], slowMs: 5000, confirm: 2, certWarnDays: 14, concurrency: 8 };
export const CHANNEL_KINDS = ["webhook", "ntfy", "discord", "slack"];
export const EVENTS = ["down", "up", "degraded", "cert"];
const DEFAULT_EVENTS = ["down", "up", "cert"];
const KIND_LABEL = { webhook: "Webhook", ntfy: "ntfy", discord: "Discord", slack: "Slack" };
const SEC = 1000, MIN = 60e3, HOUR = 3600e3, DAY = 864e5;
const TUNNEL_STALE = 90e3;                          // Burrow probes every 15 s: older than this, it isn't looking
const TUNNEL_GRACE = DAY;                           // a tunnel gone this long takes its monitor's history with it
const STALE_CLOSE = DAY;                            // "it's back up" isn't worth sending a day late
const RETRY = [1, 2, 4, 8, 16].map((m) => m * MIN); // a channel that failed is tried again after…
const STATES = ["down", "up", "degraded"];          // a check's code in the history: 0, 1, 2

export class UptimeError extends Error { constructor(msg, status = 400) { super(msg); this.status = status; } }

// ------------------------------------------------------------------ small helpers
const clean = (v, n) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, n);
const rid = (prefix) => `${prefix}-${randomBytes(4).toString("hex")}`;
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const iso = (t) => (t ? new Date(t).toISOString() : null);
const secs = (ms) => `${(ms / 1000).toFixed(1).replace(/\.0$/, "")} s`;
const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);
const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);

// 45 s, 4 min, 2 h 5 min, 3 d 2 h
export function duration(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60), mm = m % 60;
  if (h < 24) return mm ? `${h} h ${mm} min` : `${h} h`;
  const d = Math.floor(h / 24), hh = h % 24;
  return hh ? `${d} d ${hh} h` : `${d} d`;
}

// Why a check failed, the way a person says it.
export function causeOf(e, timeoutS) {
  const code = String(e?.code || "");
  if (code === "ETIMEDOUT" || code === "ESOCKETTIMEDOUT") return `timeout after ${timeoutS} s`;
  if (code === "ECONNREFUSED") return "connection refused";
  if (code === "ECONNRESET" || code === "EPIPE") return "connection reset";
  if (code === "ENOTFOUND" || code === "EAI_AGAIN" || code === "EAI_NONAME" || code === "EAI_NODATA") return "address not found (DNS)";
  if (code === "EHOSTUNREACH" || code === "ENETUNREACH" || code === "EHOSTDOWN" || code === "ENETDOWN") return "host unreachable";
  if (code === "CERT_HAS_EXPIRED") return "certificate expired";
  if (/SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER/.test(code)) return "certificate not trusted (self-signed, or an incomplete chain)";
  if (code === "ERR_TLS_CERT_ALTNAME_INVALID") return "certificate is for another name";
  if (code === "EPROTO" || /^ERR_SSL/.test(code)) return "TLS handshake failed";
  if (/^HPE_/.test(code)) return "not an HTTP answer";
  if (code === "EFORBIDDEN") return String(e.message);
  return clean(e?.message || e || "failed", 140) || "failed";
}

// Which statuses count as up: [200, "300-399"] or "200-299, 418" -> ["200", "300-399"].
// A number is one code, a string may be a range.
export function parseStatus(v) {
  const parts = Array.isArray(v) ? v : String(v ?? "").split(/[\s,]+/);
  const out = [];
  for (const p of parts) {
    const s = String(p ?? "").trim();
    if (!s) continue;
    const m = /^(\d{3})(?:\s*(?:-|\.\.)\s*(\d{3}))?$/.exec(s);
    if (!m) throw new UptimeError(`"${clean(s, 20)}" isn't a status code or a range like 200-399.`);
    const lo = Number(m[1]), hi = m[2] ? Number(m[2]) : lo;
    if (lo < 100 || hi > 599 || lo > hi) throw new UptimeError(`"${s}": status codes run from 100 to 599, low to high.`);
    out.push(lo === hi ? String(lo) : `${lo}-${hi}`);
  }
  if (!out.length) throw new UptimeError("Expect at least one status code (200-399 is the usual).");
  if (out.length > 20) throw new UptimeError("Twenty status codes or ranges at most.");
  return out;
}
export const statusOk = (list, code) => list.some((r) => { const [lo, hi = lo] = r.split("-").map(Number); return code >= lo && code <= hi; });

const validHostname = (h) => h.length <= 253 && h.split(".").every((l) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(l));

// An address an http check (or a channel) may use: http(s) only, a host, nothing
// that isn't a plain web address. -> {url, host, port}
export function parseHttpTarget(s, { userinfo = false } = {}) {
  const raw = clean(s, 2049);
  if (!raw) throw new UptimeError("Give the address to check (like https://example.com/health).");
  if (raw.length > 2048) throw new UptimeError("That address is too long (2048 characters at most).");
  let u;
  try { u = new URL(raw); } catch { throw new UptimeError(`"${raw.slice(0, 80)}" isn't a web address (like https://example.com/health).`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new UptimeError("Only http:// and https:// addresses.");
  if (!userinfo && (u.username || u.password)) throw new UptimeError("Leave names and passwords out of the address.");
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host || (!isIP(host) && !validHostname(host))) throw new UptimeError(`"${u.hostname}" isn't a host name.`);
  u.hash = "";
  return { url: u.href, host, port: Number(u.port) || (u.protocol === "https:" ? 443 : 80) };
}

// host:port, [v6]:port -> {host, port, target}
export function parseHostPort(s) {
  const raw = clean(s, 300).replace(/^tcp:\/\//i, "");
  const v6 = /^\[([0-9a-f:.]+)\]:(\d{1,5})$/i.exec(raw);
  const m = v6 || /^([^\s:/[\]@]+):(\d{1,5})$/.exec(raw);
  if (!m) throw new UptimeError(`"${raw.slice(0, 80)}": write it as host:port (like db.lan:5432, or [::1]:22).`);
  const host = m[1].toLowerCase(), port = Number(m[2]);
  if (!(port >= 1 && port <= 65535)) throw new UptimeError("The port has to be 1-65535.");
  if (v6 ? isIP(host) !== 6 : !isIP(host) && !validHostname(host)) throw new UptimeError(`"${m[1]}" isn't a host name or an address.`);
  return { host, port, target: v6 ? `[${host}]:${port}` : `${host}:${port}` };
}

// The share of checks that were up in the last `hours` hours (this one counts
// as the last), from the hourly rollups. Floored, so any downtime shows: never
// a rounded-up 100. null: no checks in that window.
export function uptimeOf(rollups, now, hours) {
  const h = Math.floor(now / HOUR), from = h - hours + 1;
  let n = 0, up = 0;
  for (let i = rollups.length - 1; i >= 0 && rollups[i][0] >= from; i--) {
    if (rollups[i][0] > h) continue;
    n += rollups[i][1]; up += rollups[i][2];
  }
  return n ? Math.floor((up / n) * 1e5) / 1e3 : null;
}
function avgMsOf(rollups, now, hours) {
  const h = Math.floor(now / HOUR), from = h - hours + 1;
  let sum = 0, n = 0;
  for (let i = rollups.length - 1; i >= 0 && rollups[i][0] >= from; i--) { if (rollups[i][0] <= h) { sum += rollups[i][3]; n += rollups[i][4]; } }
  return n ? Math.round(sum / n) : null;
}
// per UTC day, the last `days` of them: [{day: "2026-11-19", checks, uptime}]
function daysOf(rollups, now, days) {
  const today = Math.floor(now / DAY), by = new Map();
  for (const [h, n, up] of rollups) {
    const d = Math.floor((h * HOUR) / DAY);
    if (d <= today - days) continue;
    const b = by.get(d) || [0, 0]; b[0] += n; b[1] += up; by.set(d, b);
  }
  const out = [];
  for (let d = today - days + 1; d <= today; d++) {
    const b = by.get(d);
    out.push({ day: new Date(d * DAY).toISOString().slice(0, 10), checks: b ? b[0] : 0, uptime: b && b[0] ? Math.floor((b[1] / b[0]) * 1e5) / 1e3 : null });
  }
  return out;
}

// The current minute of the day, in a time zone (or this machine's).
function minuteOfDay(t, tz) {
  if (!tz) { const d = new Date(t); return d.getHours() * 60 + d.getMinutes(); }
  const p = new Intl.DateTimeFormat("en-GB", { timeZone: tz, hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(new Date(t));
  return Number(p.find((x) => x.type === "hour").value) * 60 + Number(p.find((x) => x.type === "minute").value);
}
const hm = (s) => { const [h, m] = s.split(":").map(Number); return h * 60 + m; };

// What a channel's address looks like on the page: enough to tell which it is,
// not enough to use it (a Discord webhook or an ntfy topic is its own password).
export function maskUrl(url) {
  try {
    const u = new URL(url), rest = u.pathname + u.search;
    return `${u.protocol}//${u.host}/${rest.length > 1 ? "…" + (rest.length > 12 ? rest.slice(-4) : "") : ""}`;
  } catch { return "…"; }
}

// ------------------------------------------------------------------ the network (the default one)

// A DNS lookup that refuses what guard() refuses (the gate's own ports on this
// machine), whatever name led there: any name can point at 127.0.0.1.
export function guardedLookup(guard, port) {
  if (!guard) return undefined;
  return (host, opts, cb) => {
    if (typeof opts === "function") { cb = opts; opts = {}; }
    dnsLookup(host, opts, (err, addr, family) => {
      if (err) return cb(err);
      for (const a of Array.isArray(addr) ? addr : [{ address: addr }]) {
        const why = guard(a.address, port);
        if (why) return cb(Object.assign(new Error(why), { code: "EFORBIDDEN" }));
      }
      cb(null, addr, family);
    });
  };
}

// One HTTP(S) request: a check, or an alert. Never follows a redirect (a 3xx is
// an answer, and following one could lead anywhere), never reuses a connection
// (so every check sees the certificate). readBody: how much of the body to read
// (0: none; the time is then to the headers). -> {status, ms, body, cert}
export function nodeFetch(url, { method = "GET", headers = {}, body = null, timeoutMs = 10000, insecure = false, readBody = 0, lookup } = {}) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(url); } catch (e) { reject(e); return; }
    const mod = u.protocol === "https:" ? httpsRequest : httpRequest;
    const t0 = performance.now();
    let done = false, timer = null;
    const finish = (fn, v) => { if (done) return; done = true; clearTimeout(timer); fn(v); };
    const req = mod(u, {
      method, agent: false, rejectUnauthorized: !insecure, ...(lookup ? { lookup } : {}),
      headers: { "user-agent": "aegis-burrow-uptime", accept: "*/*", connection: "close", ...headers,
                 ...(body != null ? { "content-length": Buffer.byteLength(body) } : {}) },
    }, (res) => {
      res.on("error", (e) => finish(reject, e));
      let cert = null;
      try {
        const c = res.socket?.getPeerCertificate?.();
        if (c && c.valid_to) cert = { validTo: Date.parse(c.valid_to), issuer: c.issuer?.O || c.issuer?.CN || null, subject: c.subject?.CN || null };
      } catch { /* not TLS */ }
      if (!readBody) {
        finish(resolve, { status: res.statusCode, ms: Math.round(performance.now() - t0), cert, body: "" });
        req.destroy();
        return;
      }
      const chunks = [];
      let size = 0;
      const end = () => finish(resolve, { status: res.statusCode, ms: Math.round(performance.now() - t0), cert,
                                         body: Buffer.concat(chunks).toString("utf8").slice(0, readBody) });
      res.on("data", (c) => { chunks.push(c); size += c.length; if (size >= readBody) { end(); req.destroy(); } });
      res.on("end", end);
    });
    timer = setTimeout(() => { const e = Object.assign(new Error("timed out"), { code: "ETIMEDOUT" }); finish(reject, e); req.destroy(e); }, timeoutMs);
    req.on("error", (e) => finish(reject, e));
    req.end(body ?? undefined);
  });
}

// One TCP connection, closed as soon as it's made. -> {ms}
export function nodeConnect({ host, port, timeoutMs = 10000, lookup } = {}) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const s = netConnect({ host, port, ...(lookup ? { lookup } : {}) });
    const timer = setTimeout(() => { s.destroy(); reject(Object.assign(new Error("timed out"), { code: "ETIMEDOUT" })); }, timeoutMs);
    s.once("connect", () => { clearTimeout(timer); const ms = Math.round(performance.now() - t0); s.destroy(); resolve({ ms }); });
    s.once("error", (e) => { clearTimeout(timer); s.destroy(); reject(e); });
  });
}

// ------------------------------------------------------------------ alert payloads

const COLORS = { down: 0xe5484d, reminder: 0xe5484d, up: 0x3ddc97, "cert-ok": 0x3ddc97, degraded: 0xf5a524, cert: 0xf5a524, test: 0x5aa6ff };
const NTFY = { down: [5, "rotating_light"], reminder: [4, "hourglass"], up: [3, "white_check_mark"], degraded: [4, "turtle"],
               cert: [4, "lock"], "cert-ok": [3, "white_check_mark"], test: [3, "bell"] };
const trunc = (s, n) => { s = String(s ?? ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
// a header value must be Latin-1: anything else goes RFC 2047-encoded (ntfy reads that)
const headerText = (s) => (/^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${Buffer.from(s).toString("base64")}?=`);
// Slack reads <!channel> and <url|text> in text: a monitor's name must never do that
const slackEsc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

// What a channel is sent for an alert event (from Uptime.eventFor). -> {headers, body}
export function formatAlert(channel, ev) {
  const color = COLORS[ev.event] ?? 0x8a8f97;
  const fields = [];
  if (ev.monitor) fields.push(["Target", ev.monitor.target]);
  if (ev.incident?.lastCause && ev.event !== "cert-ok") fields.push(["Cause", ev.incident.lastCause]);
  if (ev.incident && ev.event !== "cert" && ev.event !== "cert-ok") fields.push(["Duration", duration(ev.incident.duration * 1000)]);
  if (channel.kind === "ntfy") {
    const [priority, tags] = NTFY[ev.event] || [3, "bell"];
    return {
      headers: { "content-type": "text/plain; charset=utf-8", title: headerText(trunc(ev.title, 250)), priority: String(priority), tags,
                 ...(ev.link ? { click: ev.link } : {}), ...(channel.token ? { authorization: `Bearer ${channel.token}` } : {}) },
      body: trunc(ev.message, 4000),
    };
  }
  if (channel.kind === "discord") {
    return {
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        username: "Aegis uptime",
        allowed_mentions: { parse: [] },          // a name with @everyone in it pings no one
        embeds: [{ title: trunc(ev.title, 256), description: trunc(ev.message, 4000), color, timestamp: ev.at, ...(ev.link ? { url: ev.link } : {}),
                   fields: fields.map(([name, value]) => ({ name, value: trunc(value, 1024), inline: true })), footer: { text: "Aegis × Burrow uptime" } }],
      }),
    };
  }
  if (channel.kind === "slack") {
    return {
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        text: `${slackEsc(ev.title)}: ${slackEsc(ev.message)}`,
        attachments: [{ color: "#" + color.toString(16).padStart(6, "0"), fallback: slackEsc(ev.title), title: slackEsc(ev.title), ...(ev.link ? { title_link: ev.link } : {}),
                        text: slackEsc(ev.message), fields: fields.map(([title, value]) => ({ title, value: slackEsc(trunc(value, 1000)), short: true })),
                        footer: "Aegis × Burrow uptime", ts: Math.floor(Date.parse(ev.at) / 1000) }],
      }),
    };
  }
  // a plain webhook: the event as JSON, signed when the channel has a secret
  const body = JSON.stringify(ev);
  return {
    headers: { "content-type": "application/json", ...(channel.secret ? { "x-aegis-signature": "sha256=" + createHmac("sha256", channel.secret).update(body).digest("hex") } : {}) },
    body,
  };
}

// ------------------------------------------------------------------ the engine

const MONITOR_KEYS = new Set(["name", "kind", "target", "interval", "timeout", "expect", "method", "insecure", "slowMs", "confirm", "certWarnDays", "enabled"]);
const TUNNEL_KEYS = new Set(["name", "enabled", "interval", "confirm", "slowMs"]);
const HTTP_ONLY = new Set(["expect", "method", "insecure", "certWarnDays"]);
// what a page reads (GET) and may send straight back (PUT): ignored, never stored
const VIEW_ONLY = new Set(["id", "auto", "state", "since", "ms", "status", "cause", "failing", "lastCheck", "nextCheck", "uptime", "avgMs", "spark", "cert", "incident", "tunnel", "created"]);
const CHANNEL_KEYS = new Set(["id", "name", "kind", "url", "enabled", "events", "token", "secret"]);
const CHANNEL_VIEW_ONLY = new Set(["hasToken", "hasSecret", "last"]);

const blank = () => ({ state: "pending", since: null, last: null, fails: 0, failStart: null, failCause: null, slows: 0, slowStart: null,
                       history: [], hours: [], incidents: [], cert: null, gone: null });

export class Uptime {
  // dataDir:      where uptime.json lives
  // fetchImpl:    (url, {method, headers, body, timeoutMs, insecure, readBody, lookup}) -> {status, ms, body, cert}
  // connectImpl:  ({host, port, timeoutMs, lookup}) -> {ms}
  // now, random:  the clock and the jitter
  // tunnels:      () -> [{port, name, target, url, enabled, health: {up, ms, checked}}] (or {list()})
  // guard:        (host, port) -> why not | null: addresses no check or alert may reach
  // bell:         {notify({level, key, title, body, link}), resolve(key)}: the dashboard's notices
  // link:         the dashboard page the bell's notices open; dashboardUrl(): its https://host, for alerts
  constructor({ dataDir, log, fetchImpl, connectImpl, now, random, tunnels, guard, bell, link, dashboardUrl, concurrency, saveDelay } = {}) {
    if (!dataDir) throw new Error("uptime: dataDir is needed");
    this.dataDir = dataDir;
    this.file = join(dataDir, "uptime.json");
    this.log = log || (() => {});
    this.fetchImpl = fetchImpl || nodeFetch;
    this.connectImpl = connectImpl || nodeConnect;
    this.now = now || Date.now;
    this.random = random || Math.random;
    this.tunnelSource = typeof tunnels === "function" ? tunnels : tunnels?.list ? () => tunnels.list() : () => [];
    this.guard = guard || (() => null);
    this.bell = bell || null;
    this.link = link || null;
    this.dashboardUrl = dashboardUrl || (() => null);
    this.concurrency = Math.max(1, Math.floor(Number(concurrency)) || DEFAULTS.concurrency);
    this.saveDelay = saveDelay ?? 10 * 60e3;          // check results: every 10 minutes (each save rewrites the whole history)
    this.custom = [];              // the user's monitors, in the order they were made
    this.tunnelPrefs = {};         // port -> {enabled, name, interval, confirm, slowMs}: what the user changed on a tunnel's monitor
    this.tunnelList = new Map();   // port -> what Burrow said about it last
    this.data = new Map();         // monitor id -> its state, history, rollups and incidents
    this.alerts = { channels: [], quiet: { on: false, from: "22:00", to: "07:00", tz: null }, remindMinutes: 0 };
    this.deliveries = [];          // newest first: what was sent where
    this.next = new Map();         // monitor id -> when it's checked next
    this.queue = [];
    this.busy = new Set();         // queued or running
    this.running = 0;
    this.waiters = [];             // idle()
    this.checkWaiters = new Map(); // monitor id -> [resolve]: checkNow()
    this.timer = null; this.saveTimer = null; this.isDirty = false; this.delivering = null;
    this.changed = false; this.deliveredAt = 0; this.prunedAt = 0; this.testTimes = [];
    this.load();
    this.syncTunnels();
  }

  // ---------------------------------------------------------------- storage
  load() {
    let j;
    try { j = JSON.parse(readFileSync(this.file, "utf8")); }
    catch (e) {
      if (e.code !== "ENOENT") {
        // a broken file is kept aside, not overwritten blind: someone may want it
        this.log("uptime: couldn't read uptime.json, starting fresh:", e.message);
        try { copyFileSync(this.file, this.file + ".bad"); } catch { /* nothing to keep */ }
      }
      return;
    }
    if (!isObj(j)) return;
    this.custom = (Array.isArray(j.monitors) ? j.monitors : []).filter((m) => isObj(m) && /^m-[0-9a-f]{8}$/.test(m.id) && ["http", "tcp"].includes(m.kind)).slice(0, LIMITS.monitors);
    this.tunnelPrefs = isObj(j.tunnels) ? j.tunnels : {};
    const ids = new Set(this.custom.map((m) => m.id));
    for (const [id, d] of Object.entries(isObj(j.data) ? j.data : {})) {
      if (isObj(d) && (ids.has(id) || /^tunnel-\d{1,6}$/.test(id))) this.data.set(id, { ...blank(), ...d });
    }
    if (isObj(j.alerts)) {
      this.alerts = { ...this.alerts, ...j.alerts, quiet: { ...this.alerts.quiet, ...(isObj(j.alerts.quiet) ? j.alerts.quiet : {}) },
                      channels: Array.isArray(j.alerts.channels) ? j.alerts.channels.filter(isObj) : [] };
    }
    this.deliveries = Array.isArray(j.log) ? j.log.slice(0, 100) : [];
  }
  // written at most every saveDelay (checks change it all the time), and at once
  // for what the user changed
  dirty(now = false) {
    this.isDirty = true;
    if (now) { this.flush(); return; }
    if (!this.saveTimer) { this.saveTimer = setTimeout(() => this.flush(), this.saveDelay); this.saveTimer.unref?.(); }
  }
  flush() {
    clearTimeout(this.saveTimer); this.saveTimer = null;
    if (!this.isDirty) return;
    this.isDirty = false;
    const out = { v: 1, monitors: this.custom, tunnels: this.tunnelPrefs, data: Object.fromEntries(this.data), alerts: this.alerts, log: this.deliveries.slice(0, 100) };
    try {
      mkdirSync(this.dataDir, { recursive: true });
      const tmp = `${this.file}.tmp`;
      writeFileSync(tmp, JSON.stringify(out), { mode: 0o600 });
      renameSync(tmp, this.file);
    } catch (e) { this.isDirty = true; this.log("uptime: couldn't save", e.message); }
  }

  // ---------------------------------------------------------------- running
  start() {
    if (this.timer) return;
    // the first round spread over half a minute, not all at once
    const t = this.now();
    for (const m of this.monitors()) if (!this.next.has(m.id)) this.next.set(m.id, t + Math.floor(this.random() * Math.min(m.interval, 30) * SEC));
    this.timer = setInterval(() => this.loop(), SEC);
    this.timer.unref?.();
    this.log(`uptime: watching ${plural(this.monitors().filter((m) => m.enabled).length, "monitor")}`);
  }
  stop() {
    clearInterval(this.timer); this.timer = null;
    this.flush();
  }
  loop() {
    try { this.schedule(); } catch (e) { this.log("uptime:", e.message); }
    const t = this.now();
    // alerts: right after something changed, and every 10 s (retries, reminders, quiet hours ending)
    if (this.changed || t - this.deliveredAt >= 10e3) { this.changed = false; this.deliveredAt = t; this.deliver(); }
    if (t - this.prunedAt >= HOUR) { this.prunedAt = t; for (const d of this.data.values()) this.prune(d, t); }
  }
  // For tests (and anyone who wants to wait): start what's due, wait for it, send what's due.
  async tick() {
    this.schedule();
    await this.idle();
    await this.deliver();
  }
  schedule() {
    this.syncTunnels();
    const t = this.now();
    for (const m of this.monitors()) {
      if (!m.enabled || this.busy.has(m.id)) continue;
      if ((this.next.get(m.id) ?? 0) <= t) { this.busy.add(m.id); this.queue.push(m.id); }
    }
    this.pump();
  }
  pump() {
    while (this.running < this.concurrency && this.queue.length) {
      const id = this.queue.shift(), m = this.get(id);
      if (!m) { this.busy.delete(id); this.wake(id); continue; }
      this.running++;
      this.checkOne(m).catch((e) => this.log(`uptime: ${m.name}:`, e.message)).finally(() => {
        this.running--; this.busy.delete(id); this.wake(id); this.pump();
      });
    }
    if (!this.running && !this.queue.length) { const w = this.waiters; this.waiters = []; for (const f of w) f(); }
  }
  idle() { return !this.running && !this.queue.length ? Promise.resolve() : new Promise((r) => this.waiters.push(r)); }
  wake(id) { const w = this.checkWaiters.get(id); if (w) { this.checkWaiters.delete(id); for (const f of w) f(); } }

  // ---------------------------------------------------------------- monitors
  // Every tunnel Burrow has gets a monitor by itself; one gone for a day takes its history along.
  syncTunnels() {
    let list;
    try { list = this.tunnelSource() || []; } catch (e) { this.log("uptime: tunnels:", e.message); return; }
    const seen = new Map();
    for (const t of list) { const port = Number(t?.port); if (Number.isInteger(port) && port > 0) seen.set(port, t); }
    this.tunnelList = seen;
    const t = this.now();
    for (const [id, d] of this.data) {
      const m = /^tunnel-(\d+)$/.exec(id);
      if (!m) continue;
      const port = Number(m[1]);
      if (seen.has(port)) {
        if (d.gone) { d.gone = null; this.reset(d); this.dirty(); }
        if (seen.get(port).enabled === false && d.incidents?.some((i) => !i.end)) { this.closeAll({ id, name: `port ${port}` }, d, t, "paused"); this.dirty(); }     // switched off in Burrow: what was open ends quietly
        continue;
      }
      if (!d.gone) { d.gone = t; this.closeAll({ id, name: `port ${port}` }, d, t, "gone"); this.dirty(); }
      else if (t - d.gone > TUNNEL_GRACE) { this.data.delete(id); this.next.delete(id); delete this.tunnelPrefs[port]; this.dirty(); }
    }
  }
  tunnelMonitor(port, tn) {
    const p = this.tunnelPrefs[port] || {};
    return { id: `tunnel-${port}`, kind: "tunnel", port, target: String(port),
             name: p.name || clean(tn.name, 80) || `port ${port}`, interval: p.interval || DEFAULTS.interval, confirm: p.confirm || DEFAULTS.confirm,
             // a tunnel switched off in Burrow isn't down: its monitor rests until the tunnel is back on
             slowMs: p.slowMs ?? DEFAULTS.slowMs, enabled: p.enabled !== false && tn.enabled !== false,
             tunnel: { port, target: tn.target || null, url: tn.url || null, enabled: tn.enabled !== false } };
  }
  monitors() {
    return [...this.custom, ...[...this.tunnelList.entries()].sort((a, b) => a[0] - b[0]).map(([port, tn]) => this.tunnelMonitor(port, tn))];
  }
  get(id) {
    const tm = /^tunnel-(\d{1,6})$/.exec(String(id));
    if (tm) { const tn = this.tunnelList.get(Number(tm[1])); return tn ? this.tunnelMonitor(Number(tm[1]), tn) : null; }
    return this.custom.find((m) => m.id === id) || null;
  }
  must(id) { const m = this.get(id); if (!m) throw new UptimeError("No such monitor.", 404); return m; }
  dataOf(id) { let d = this.data.get(id); if (!d) { d = blank(); this.data.set(id, d); } return d; }
  reset(d) { Object.assign(d, { state: "pending", since: null, fails: 0, failStart: null, failCause: null, slows: 0, slowStart: null }); }

  // A monitor as the user sent it, checked strictly: anything unknown or out of
  // range is refused with the reason, nothing is guessed. old: the monitor a PATCH changes.
  cleanMonitor(b, old = null) {
    if (!isObj(b)) throw new UptimeError("Send the monitor as a JSON object.");
    const tunnel = old?.kind === "tunnel";
    for (const k of Object.keys(b)) {
      if (VIEW_ONLY.has(k)) continue;
      if (tunnel && (k === "kind" || k === "target") && String(b[k]) === String(old[k])) continue;     // its own view sent back
      if (!(tunnel ? TUNNEL_KEYS : MONITOR_KEYS).has(k)) {
        throw new UptimeError(tunnel && MONITOR_KEYS.has(k) ? `A tunnel's monitor reads the tunnel's own health: only its name, enabled, interval, confirm and slowMs change (not "${k}").`
                                                            : `"${clean(k, 40)}" isn't a monitor setting.`);
      }
    }
    const out = {};
    let kind = old?.kind;
    if (!old) {
      kind = b.kind ?? (/^https?:\/\//i.test(String(b.target ?? "")) ? "http" : "tcp");
      if (kind === "tunnel") throw new UptimeError("Tunnels are watched by themselves: each has its monitor already (switch it on or off with PATCH).");
      if (kind === "ping") throw new UptimeError("Ping needs raw sockets (root), which Aegis doesn't have: a tcp check of a port the machine has open does the same.");
      if (kind !== "http" && kind !== "tcp") throw new UptimeError('A monitor\'s kind is "http" or "tcp".');
      out.kind = kind;
    } else if ("kind" in b && b.kind !== old.kind) throw new UptimeError("A monitor's kind can't change: make a new one.");
    if (kind === "tcp") for (const k of Object.keys(b)) if (HTTP_ONLY.has(k)) throw new UptimeError(`"${k}" is for http checks: a tcp check only connects.`);
    if (!tunnel && (!old || "target" in b)) {
      const p = kind === "http" ? parseHttpTarget(b.target) : parseHostPort(b.target);
      const why = this.guard(p.host, p.port);
      if (why) throw new UptimeError(why);
      out.target = kind === "http" ? p.url : p.target;
    }
    if (!old || "name" in b) {
      const n = clean(b.name, 80);
      out.name = n || (tunnel ? null : defaultName(kind, out.target ?? old.target));
    }
    const int = (key, lo, hi, def, msg) => {
      if (old && !(key in b)) return;
      const v = b[key];
      if (v === undefined || v === null || v === "") { out[key] = tunnel ? null : def; return; }
      const n = Number(v);
      if (!Number.isInteger(n) || n < lo || n > hi) throw new UptimeError(msg);
      out[key] = n;
    };
    int("interval", ...LIMITS.interval, DEFAULTS.interval, `Check every ${LIMITS.interval[0]} to ${LIMITS.interval[1]} seconds.`);
    int("confirm", 1, 10, DEFAULTS.confirm, "confirm: how many failed checks in a row make it down, 1 to 10.");
    int("slowMs", 0, 120000, DEFAULTS.slowMs, "slowMs: 0 (never slow) or 100 to 120000 ms.");
    if (out.slowMs > 0 && out.slowMs < 100) throw new UptimeError("slowMs: 0 (never slow) or 100 to 120000 ms.");
    if (!tunnel) int("timeout", ...LIMITS.timeout, DEFAULTS.timeout, `The timeout is ${LIMITS.timeout[0]} to ${LIMITS.timeout[1]} seconds.`);
    if (kind === "http") {
      int("certWarnDays", 0, 90, DEFAULTS.certWarnDays, "certWarnDays: warn 1 to 90 days before a certificate runs out (0: never).");
      if (!old || "method" in b) {
        const v = b.method === undefined || b.method === null ? "GET" : String(b.method).toUpperCase();
        if (v !== "GET" && v !== "HEAD") throw new UptimeError('method is "GET" or "HEAD".');
        out.method = v;
      }
      if (!old || "insecure" in b) {
        if (b.insecure !== undefined && typeof b.insecure !== "boolean") throw new UptimeError("insecure is true or false.");
        out.insecure = b.insecure === true;
      }
      if (!old || "expect" in b) {
        const e = b.expect ?? {};
        if (!isObj(e)) throw new UptimeError('expect is an object: {"status": ["200-399"], "keyword": "…"}.');
        for (const k of Object.keys(e)) if (k !== "status" && k !== "keyword") throw new UptimeError(`"${clean(k, 40)}" isn't something a check can expect (status, keyword).`);
        if (e.keyword !== undefined && e.keyword !== null && typeof e.keyword !== "string") throw new UptimeError("The keyword is text.");
        const prev = old?.expect || {};
        out.expect = {
          status: e.status === undefined ? prev.status || DEFAULTS.status : e.status === null ? DEFAULTS.status : parseStatus(e.status),
          keyword: e.keyword === undefined ? prev.keyword ?? null : e.keyword === null ? null : clean(e.keyword, 200) || null,
        };
      }
    }
    if (!old || "enabled" in b) {
      if (b.enabled !== undefined && typeof b.enabled !== "boolean") throw new UptimeError("enabled is true or false.");
      out.enabled = b.enabled !== false;
    }
    // what only makes sense together
    const m = { ...(old || {}), ...out };
    if (!tunnel && m.timeout > (m.interval ?? DEFAULTS.interval)) throw new UptimeError("The timeout can't be longer than the time between checks.");
    if (kind === "http" && m.method === "HEAD" && m.expect?.keyword) throw new UptimeError("A keyword needs the page: use GET, not HEAD.");
    return out;
  }

  create(b) {
    if (this.custom.length >= LIMITS.monitors) throw new UptimeError(`${LIMITS.monitors} monitors is the most one gate keeps: remove one first.`, 409);
    const c = this.cleanMonitor(b);
    const m = { id: rid("m"), ...c, created: this.now() };
    this.custom.push(m);
    this.next.set(m.id, this.now());          // the first check now
    this.dirty(true);
    this.log(`uptime: watching ${m.name} (${m.target})`);
    return this.viewOf(m);
  }
  update(id, b) {
    const m = this.must(id), c = this.cleanMonitor(b, m);
    const t = this.now(), d = this.dataOf(id), wasOn = m.enabled;
    const retarget = "target" in c && c.target !== m.target;
    if (m.kind === "tunnel") {
      const p = { ...(this.tunnelPrefs[m.port] || {}) };
      for (const [k, v] of Object.entries(c)) { if (v === null) delete p[k]; else p[k] = v; }
      this.tunnelPrefs[m.port] = p;
    } else Object.assign(m, c);
    const now = this.get(id);
    if (wasOn && !now.enabled) this.closeAll(now, d, t, "paused");                   // switched off: what was open ends quietly
    else if (retarget) { this.closeAll(now, d, t, "changed"); d.cert = null; }        // another address: its own story from here
    else if (!wasOn && now.enabled) this.reset(d);
    if ("enabled" in c || "interval" in c || retarget) this.next.set(id, t);
    this.dirty(true);
    return this.viewOf(now);
  }
  // A tunnel's monitor can't be removed (it would come straight back): it is switched off.
  remove(id) {
    const m = this.must(id);
    if (m.kind === "tunnel") return { off: true, monitor: this.update(id, { enabled: false }) };
    const d = this.data.get(id);
    if (d) this.closeAll(m, d, this.now(), "removed");
    this.custom = this.custom.filter((x) => x.id !== id);
    this.data.delete(id); this.next.delete(id);
    this.dirty(true);
    this.log(`uptime: no longer watching ${m.name}`);
    return { removed: id };
  }
  // Check one now (the user pressed the button): ahead of the queue, still within the limit.
  async checkNow(id) {
    const m = this.must(id);
    if (!m.enabled) throw new UptimeError("This monitor is switched off: switch it on first.", 409);
    await new Promise((resolve) => {
      if (!this.checkWaiters.has(id)) this.checkWaiters.set(id, []);
      this.checkWaiters.get(id).push(resolve);
      if (!this.busy.has(id)) { this.busy.add(id); this.queue.unshift(id); this.pump(); }
    });
    if (this.timer && this.changed) { this.changed = false; this.deliver(); }
    return this.viewOf(this.get(id) || m);
  }

  // ---------------------------------------------------------------- checks
  async checkOne(m) {
    const t = this.now();
    this.next.set(m.id, t + m.interval * SEC + Math.floor(this.random() * Math.min(m.interval * 50, 3000)));
    let r;
    try { r = await this.probe(m, t); }
    catch (e) { r = { ok: false, ms: null, cause: causeOf(e, m.timeout ?? DEFAULTS.timeout) }; }
    if (!r) return;                                   // nothing to go on (Burrow hasn't probed that tunnel lately)
    const cur = this.get(m.id);
    if (!cur || !cur.enabled) return;                 // removed or switched off meanwhile
    this.record(cur, r, t);
  }
  async probe(m, t) {
    if (m.kind === "tunnel") {
      const tn = this.tunnelList.get(m.port), h = tn?.health;
      if (!h || typeof h.up !== "boolean" || !h.checked || t - h.checked > TUNNEL_STALE) return null;
      return h.up ? { ok: true, ms: Number.isFinite(h.ms) ? h.ms : null }
                  : { ok: false, ms: null, cause: `nothing answers at ${tn.target || `port ${m.port}`}` };
    }
    const forbid = (host, port) => { const why = this.guard(host, port); if (why) throw Object.assign(new Error(why), { code: "EFORBIDDEN" }); };
    if (m.kind === "tcp") {
      const { host, port } = parseHostPort(m.target);
      forbid(host, port);
      const r = await this.connectImpl({ host, port, timeoutMs: m.timeout * SEC, lookup: guardedLookup(this.guard, port) });
      return { ok: true, ms: Number.isFinite(r?.ms) ? r.ms : null };
    }
    const { url, host, port } = parseHttpTarget(m.target);
    forbid(host, port);
    const kw = m.expect?.keyword;
    const r = await this.fetchImpl(url, { method: m.method || "GET", timeoutMs: m.timeout * SEC, insecure: !!m.insecure,
                                         readBody: kw ? LIMITS.body : 0, lookup: guardedLookup(this.guard, port) });
    const out = { ok: statusOk(m.expect?.status || DEFAULTS.status, r.status), ms: Number.isFinite(r.ms) ? r.ms : null, status: r.status };
    if (!out.ok) out.cause = `HTTP ${r.status}`;
    else if (kw && !String(r.body || "").toLowerCase().includes(kw.toLowerCase())) { out.ok = false; out.cause = `"${kw}" isn't on the page`; }
    if (r.cert?.validTo) {
      out.cert = { validTo: r.cert.validTo, issuer: r.cert.issuer || null, daysLeft: Math.floor((r.cert.validTo - t) / DAY) };
      if (r.cert.validTo <= t) { out.ok = false; out.cause = "certificate expired"; }
    }
    return out;
  }

  // One check's result: into the history and the hour's rollup, then the state machine.
  record(m, r, t) {
    const d = this.dataOf(m.id);
    const slow = r.ok && m.slowMs > 0 && r.ms != null && r.ms > m.slowMs;
    const code = !r.ok ? 0 : slow ? 2 : 1;
    const cause = !r.ok ? r.cause || "failed" : slow ? `slow: answered in ${secs(r.ms)} (over ${secs(m.slowMs)})` : null;
    // the last 24 h at full resolution: [seconds, 0 down | 1 up | 2 slow, ms, cause]
    d.history.push(code === 0 ? [Math.round(t / SEC), 0, null, cause] : [Math.round(t / SEC), code, r.ms ?? null]);
    const keepFrom = Math.round((t - DAY) / SEC);
    let cut = Math.max(0, d.history.length - LIMITS.history);
    while (cut < d.history.length && d.history[cut][0] <= keepFrom) cut++;
    if (cut) d.history.splice(0, cut);
    // the hour's rollup: [hour, checks, up, ms sum, ms count] (slow is up)
    const h = Math.floor(t / HOUR);
    let b = d.hours.findLast((x) => x[0] <= h);
    if (!b || b[0] !== h) { b = [h, 0, 0, 0, 0]; d.hours.push(b); d.hours.sort((x, y) => x[0] - y[0]); }
    b[1]++;
    if (code) { b[2]++; if (r.ms != null) { b[3] += r.ms; b[4]++; } }
    if (d.hours[0][0] <= h - LIMITS.hours) d.hours = d.hours.filter((x) => x[0] > h - LIMITS.hours);
    d.last = { t, code, ms: r.ms ?? null, status: r.status ?? null, cause };
    if (r.cert) this.certSeen(m, d, r.cert, t);

    // up, down, degraded: only a streak of `confirm` changes it
    const prev = d.state;
    if (!r.ok) {
      d.slows = 0; d.slowStart = null;
      d.fails++;
      if (d.fails === 1) { d.failStart = t; d.failCause = cause; }
      if (prev === "down") { const inc = d.incidents.find((i) => !i.end && i.kind === "down"); if (inc) inc.lastCause = cause; }
      else if (d.fails >= m.confirm) this.transition(m, d, "down", d.failStart, d.failCause, t);
    } else {
      d.fails = 0; d.failStart = null; d.failCause = null;
      if (slow) { d.slows++; if (d.slows === 1) d.slowStart = t; } else { d.slows = 0; d.slowStart = null; }
      const want = slow && (prev === "degraded" || d.slows >= m.confirm) ? "degraded" : "up";
      if (want !== prev) this.transition(m, d, want, want === "degraded" ? d.slowStart : t, cause, t);
      else if (want === "degraded") { const inc = d.incidents.find((i) => !i.end && i.kind === "degraded"); if (inc) inc.lastCause = cause; }
    }
    this.dirty();
  }
  transition(m, d, to, start, cause, t) {
    const from = d.state;
    const open = d.incidents.find((i) => !i.end && i.kind !== "cert");
    if (open) {
      open.end = t;
      if (to === "down" && open.kind === "degraded") open.silent = "down";      // slow, then down: one alert, the down one
      this.bellClose(m, open);
    }
    d.state = to; d.since = start;
    if (to === "down" || to === "degraded") {
      const inc = { id: rid("i"), kind: to, start, end: null, cause, lastCause: cause, sent: {} };
      d.incidents.unshift(inc);
      this.bellOpen(m, inc);
    }
    this.prune(d, t);
    if (from !== "pending" || to !== "up") this.log(`uptime: ${m.name}: ${from} -> ${to}${cause ? ` (${cause})` : ""}`);
    this.changed = true;
  }
  // The certificate an https check saw: a warning incident while it runs out soon.
  certSeen(m, d, cert, t) {
    d.cert = { validTo: cert.validTo, issuer: cert.issuer || null, checked: t };
    const days = Math.floor((cert.validTo - t) / DAY);
    const warn = m.certWarnDays > 0 && days <= m.certWarnDays;
    const cause = cert.validTo <= t ? "certificate expired" : days < 1 ? "certificate expires in less than a day" : `certificate expires in ${plural(days, "day")}`;
    const open = d.incidents.find((i) => !i.end && i.kind === "cert");
    if (warn && !open) {
      const inc = { id: rid("i"), kind: "cert", start: t, end: null, cause, lastCause: cause, validTo: cert.validTo, sent: {} };
      d.incidents.unshift(inc);
      this.bellOpen(m, inc);
      this.log(`uptime: ${m.name}: ${cause}`);
      this.changed = true;
    } else if (warn && open) {
      open.lastCause = cause; open.validTo = cert.validTo;
    } else if (!warn && open) {
      open.end = t; open.renewed = cert.validTo;
      this.bellClose(m, open);
      this.changed = true;
    }
  }
  // Switched off, removed, or its tunnel gone: what was open ends, without a word to the channels.
  closeAll(m, d, t, why) {
    for (const i of d.incidents) if (!i.end) { i.end = t; i.silent = why; this.bellClose(m, i); }
    this.reset(d);
  }
  prune(d, t) {
    let closed = 0;
    d.incidents = d.incidents.filter((i) => !i.end || (t - i.end < LIMITS.hours * HOUR && ++closed <= LIMITS.incidents));
    const h = Math.floor(t / HOUR);
    if (d.hours.length && d.hours[0][0] <= h - LIMITS.hours) d.hours = d.hours.filter((x) => x[0] > h - LIMITS.hours);
    const keepFrom = Math.round((t - DAY) / SEC);
    if (d.history.length && d.history[0][0] <= keepFrom) d.history = d.history.filter((x) => x[0] > keepFrom);
  }

  // ---------------------------------------------------------------- the bell
  bellKey(m, inc) { return `uptime-${inc.kind === "cert" ? "cert-" : ""}${m.id}`; }
  bellOpen(m, inc) {
    if (!this.bell) return;
    const ev = this.eventFor("open", m, inc);
    try { this.bell.notify({ level: inc.kind === "down" ? "critical" : "warn", key: this.bellKey(m, inc), title: ev.title, body: ev.message, ...(this.link ? { link: this.link } : {}) }); }
    catch (e) { this.log("uptime: bell:", e.message); }
  }
  bellClose(m, inc) {
    if (!this.bell) return;
    try {
      this.bell.resolve?.(this.bellKey(m, inc));
      if (inc.silent) return;
      const ev = this.eventFor("close", m, inc);
      this.bell.notify({ level: "info", key: `${this.bellKey(m, inc)}-ok`, title: ev.title, body: ev.message, ...(this.link ? { link: this.link } : {}) });
    } catch (e) { this.log("uptime: bell:", e.message); }
  }

  // ---------------------------------------------------------------- alerts
  // One alert, as every channel gets it (formatAlert shapes it per channel).
  // stage: open | close | remind | test
  eventFor(stage, m, inc, t = this.now(), channel = null) {
    const ev = stage === "test" ? "test" : stage === "remind" ? "reminder" : stage === "open" ? inc.kind : inc.kind === "cert" ? "cert-ok" : "up";
    const name = m?.name, dur = inc ? duration((inc.end || t) - inc.start) : "";
    const where = m ? (m.kind === "tunnel" ? `tunnel ${m.tunnel?.url || `on port ${m.port}`}` : m.target) : "";
    const day = (v) => new Date(v).toISOString().slice(0, 10);
    let title, message;
    switch (ev) {
      case "down": title = `${name} is down`; message = `${cap(inc.cause)} (${where}).`; break;
      case "reminder": title = `${name} is still down`; message = `Down for ${dur}: ${inc.lastCause} (${where}).`; break;
      case "up":
        title = inc.kind === "degraded" ? `${name} is fast again` : `${name} is back up`;
        message = inc.kind === "degraded" ? `It was slow for ${dur}.` : `It was down for ${dur} (${inc.cause}).`;
        break;
      case "degraded": title = `${name} is slow`; message = `${cap(inc.cause)} (${where}).`; break;
      case "cert": title = `${name}: ${inc.lastCause}`; message = `The HTTPS certificate of ${where} runs out on ${day(inc.validTo)}. Renew it before then, or visitors get a warning.`; break;
      case "cert-ok": title = `${name}: certificate renewed`; message = `The new one runs until ${day(inc.renewed || t)}.`; break;
      default: title = "A test from Aegis × Burrow uptime"; message = `If you can read this, the "${channel?.name || "channel"}" channel works.`;
    }
    const base = this.dashboardUrl?.();
    return {
      app: "aegis-burrow", event: ev, title, message, at: iso(t),
      link: base && this.link ? base.replace(/\/$/, "") + this.link : null,
      monitor: m ? { id: m.id, name: m.name, kind: m.kind, target: m.target } : null,
      incident: inc ? { id: inc.id, kind: inc.kind, start: iso(inc.start), end: iso(inc.end), duration: Math.round(((inc.end || t) - inc.start) / SEC),
                        cause: inc.cause, lastCause: inc.lastCause } : null,
    };
  }
  inQuiet(t) {
    const q = this.alerts.quiet;
    if (!q?.on) return false;
    let mins;
    try { mins = minuteOfDay(t, q.tz); } catch { mins = minuteOfDay(t, null); }
    const from = hm(q.from), to = hm(q.to);
    if (from === to) return false;
    return from < to ? mins >= from && mins < to : mins >= from || mins < to;
  }
  // The channels, brought up to date: every open incident told once, every one
  // that ended told once more, reminders while one lasts. What a channel was
  // sent is kept on the incident (inc.sent[channel]), so a restart or a second
  // run sends nothing twice.
  deliver() {
    if (this.delivering) return this.delivering;
    this.delivering = (async () => {
      const chans = this.alerts.channels.filter((c) => c.enabled !== false);
      if (!chans.length) return;
      const t = this.now(), quiet = this.inQuiet(t), remind = (this.alerts.remindMinutes || 0) * MIN;
      if (quiet) return;
      for (const m of this.monitors()) {
        const d = this.data.get(m.id);
        if (!d) continue;
        for (const inc of d.incidents) {
          if (inc.end && t - inc.end > STALE_CLOSE) continue;
          for (const c of chans) {
            const events = c.events || DEFAULT_EVENTS;
            if (!events.includes(inc.kind)) continue;
            const s = inc.sent?.[c.id] || {};
            let stage = null;
            if (!s.open) stage = inc.end ? null : "open";             // over before anyone was told: nothing to say now
            else if (inc.end) stage = !s.close && !s.failed && !inc.silent && (inc.kind === "cert" || events.includes("up")) ? "close" : null;
            else if (remind && inc.kind === "down" && t - (s.last || s.open) >= remind) stage = "remind";
            if (!stage || (s.next && s.next > t)) continue;
            await this.sendStage(c, m, inc, stage, s, t);
          }
        }
      }
    })().catch((e) => this.log("uptime: alerts:", e.message)).finally(() => { this.delivering = null; });
    return this.delivering;
  }
  async sendStage(c, m, inc, stage, s, t) {
    inc.sent ||= {};
    inc.sent[c.id] = s;
    const ev = this.eventFor(stage, m, inc, t, c);
    try {
      const r = await this.post(c, ev);
      if (stage === "remind") s.reminders = (s.reminders || 0) + 1; else s[stage] = t;
      Object.assign(s, { last: t, tries: 0, next: 0 }); delete s.error;
      this.logDelivery(c, ev, true, r.status);
    } catch (e) {
      s.tries = (s.tries || 0) + 1; s.error = clean(e.message, 200);
      if (s.tries > RETRY.length) {
        // given up: that stage counts as done, so the channel isn't hammered for ever
        if (stage !== "remind") s[stage] = t;
        if (stage === "open") s.failed = true;
        Object.assign(s, { last: t, tries: 0, next: 0 });
      } else s.next = t + RETRY[s.tries - 1];
      this.logDelivery(c, ev, false, null, e.message);
    }
    this.dirty();
  }
  async post(c, ev) {
    const { headers, body } = formatAlert(c, ev);
    const { host, port } = parseHttpTarget(c.url, { userinfo: true });
    const why = this.guard(host, port);
    if (why) throw Object.assign(new Error(why), { code: "EFORBIDDEN" });
    let r;
    try { r = await this.fetchImpl(c.url, { method: "POST", headers, body, timeoutMs: 10e3, readBody: 2048, lookup: guardedLookup(this.guard, port) }); }
    catch (e) { throw new Error(causeOf(e, 10)); }
    if (!(r.status >= 200 && r.status < 300)) {
      const said = clean(String(r.body || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " "), 120);
      throw new Error(`the channel answered HTTP ${r.status}${said ? `: ${said}` : ""}`);
    }
    return r;
  }
  logDelivery(c, ev, ok, status, error) {
    const t = this.now();
    this.deliveries.unshift({ t, channel: c.id, name: c.name, kind: c.kind, event: ev.event, monitor: ev.monitor?.name || null, ok, status: status ?? null,
                              ...(error ? { error: clean(error, 200) } : {}) });
    this.deliveries.length = Math.min(this.deliveries.length, 100);
    if (this.alerts.channels.includes(c)) c.last = { t, ok, ...(error ? { error: clean(error, 200) } : {}) };
    if (!ok) this.log(`uptime: ${c.name}: couldn't send "${ev.title}": ${error}`);
  }

  cleanChannel(c, old = null) {
    if (!isObj(c)) throw new UptimeError("Each channel is a JSON object.");
    for (const k of Object.keys(c)) if (!CHANNEL_KEYS.has(k) && !CHANNEL_VIEW_ONLY.has(k)) throw new UptimeError(`"${clean(k, 40)}" isn't a channel setting.`);
    const kind = c.kind ?? old?.kind;
    if (!CHANNEL_KINDS.includes(kind)) throw new UptimeError(`A channel is one of: ${CHANNEL_KINDS.join(", ")}.`);
    if (old && kind !== old.kind && (c.url === undefined || c.url === maskUrl(old.url))) throw new UptimeError("Another kind of channel needs its own address.");
    let url;
    if (c.url === undefined || (old && c.url === maskUrl(old.url))) {
      if (!old) throw new UptimeError("The channel needs its address (url).");
      url = old.url;                                    // the page sent the masked one back: unchanged
    } else {
      const p = parseHttpTarget(c.url, { userinfo: true });
      const why = this.guard(p.host, p.port);
      if (why) throw new UptimeError(why);
      url = p.url;
    }
    let events = old?.events || DEFAULT_EVENTS;
    if (c.events !== undefined) {
      if (!Array.isArray(c.events) || !c.events.length || c.events.some((e) => !EVENTS.includes(e))) throw new UptimeError(`events: one or more of ${EVENTS.join(", ")}.`);
      events = [...new Set(c.events)];
    }
    if (c.enabled !== undefined && typeof c.enabled !== "boolean") throw new UptimeError("enabled is true or false.");
    const secretOf = (key, only) => {
      if (c[key] === undefined) return kind === only ? old?.[key] ?? null : null;
      if (c[key] === null || c[key] === "") return null;
      if (kind !== only) throw new UptimeError(`A ${key} is for ${only} channels.`);
      if (typeof c[key] !== "string" || !/^[\x21-\x7e]{1,200}$/.test(c[key])) throw new UptimeError(`The ${key}: 1-200 printable characters, no spaces.`);
      return c[key];
    };
    const token = secretOf("token", "ntfy"), secret = secretOf("secret", "webhook");
    return { id: old?.id || rid("c"), name: clean(c.name, 60) || old?.name || KIND_LABEL[kind], kind, url, enabled: c.enabled ?? old?.enabled ?? true, events,
             ...(token ? { token } : {}), ...(secret ? { secret } : {}), ...(old?.last ? { last: old.last } : {}) };
  }
  channelView(c) {
    return { id: c.id, name: c.name, kind: c.kind, url: maskUrl(c.url), enabled: c.enabled !== false, events: c.events || DEFAULT_EVENTS,
             hasToken: !!c.token, hasSecret: !!c.secret, last: c.last || null };
  }
  alertsView() {
    return { bell: true, channels: this.alerts.channels.map((c) => this.channelView(c)), quiet: this.alerts.quiet, quietNow: this.inQuiet(this.now()),
             remindMinutes: this.alerts.remindMinutes || 0, kinds: CHANNEL_KINDS, events: EVENTS, log: this.deliveries.slice(0, 50) };
  }
  // PUT: the channels as a whole (each with its id keeps what it doesn't send:
  // the address shown masked, the token, the secret), quiet hours, reminders.
  setAlerts(b) {
    if (!isObj(b)) throw new UptimeError("Send the alert settings as a JSON object.");
    for (const k of Object.keys(b)) if (!["channels", "quiet", "remindMinutes", "bell", "quietNow", "kinds", "events", "log"].includes(k)) throw new UptimeError(`"${clean(k, 40)}" isn't an alert setting.`);
    const next = { ...this.alerts };
    if ("channels" in b) {
      if (!Array.isArray(b.channels)) throw new UptimeError("channels is a list.");
      if (b.channels.length > LIMITS.channels) throw new UptimeError(`${LIMITS.channels} channels at most.`);
      const ids = new Set();
      next.channels = b.channels.map((c) => {
        const old = isObj(c) && c.id ? this.alerts.channels.find((x) => x.id === c.id) || null : null;
        const out = this.cleanChannel(c, old);
        if (ids.has(out.id)) throw new UptimeError("The same channel is in the list twice.");
        ids.add(out.id);
        return out;
      });
    }
    if ("quiet" in b) next.quiet = cleanQuiet(b.quiet);
    if ("remindMinutes" in b) {
      const n = b.remindMinutes === null || b.remindMinutes === "" ? 0 : Number(b.remindMinutes);
      if (!Number.isInteger(n) || !(n === 0 || (n >= 5 && n <= 1440))) throw new UptimeError("Reminders: 0 (off), or every 5 to 1440 minutes.");
      next.remindMinutes = n;
    }
    this.alerts = next;
    this.dirty(true);
    return this.alertsView();
  }
  // "Send a test": {id} for a saved channel, or {channel: {...}} for one not saved yet.
  async testAlert(b) {
    if (!isObj(b)) throw new UptimeError("Say which channel: {id} or {channel: {kind, url}}.");
    const t = this.now();
    this.testTimes = this.testTimes.filter((x) => t - x < MIN);
    if (this.testTimes.length >= 10) throw new UptimeError("Ten tests a minute is plenty: wait a moment.", 429);
    let c;
    if (isObj(b.channel)) {
      const old = b.channel.id ? this.alerts.channels.find((x) => x.id === b.channel.id) || null : null;
      c = this.cleanChannel(b.channel, old);
    } else {
      c = this.alerts.channels.find((x) => x.id === b.id);
      if (!c) throw new UptimeError("No such channel.", 404);
    }
    this.testTimes.push(t);
    const ev = this.eventFor("test", null, null, t, c);
    try {
      const r = await this.post(c, ev);
      this.logDelivery(c, ev, true, r.status);
      this.dirty();
      return { ok: true, status: r.status, channel: c.name };
    } catch (e) {
      this.logDelivery(c, ev, false, null, e.message);
      this.dirty();
      return { ok: false, error: e.message, channel: c.name };
    }
  }

  // ---------------------------------------------------------------- views
  viewOf(m) {
    const d = this.data.get(m.id) || blank(), t = this.now();
    const open = d.incidents.find((i) => !i.end && i.kind !== "cert");
    const certOpen = d.incidents.find((i) => !i.end && i.kind === "cert");
    const state = !m.enabled ? "paused" : d.state;
    return {
      id: m.id, name: m.name, kind: m.kind, target: m.target, auto: m.kind === "tunnel", enabled: m.enabled,
      interval: m.interval, confirm: m.confirm, slowMs: m.slowMs,
      ...(m.kind !== "tunnel" ? { timeout: m.timeout } : { tunnel: m.tunnel }),
      ...(m.kind === "http" ? { method: m.method, insecure: !!m.insecure, expect: m.expect, certWarnDays: m.certWarnDays } : {}),
      state, since: d.since,
      ms: d.last?.ms ?? null, status: d.last?.status ?? null,
      cause: state === "down" || state === "degraded" ? open?.lastCause ?? d.last?.cause ?? null : null,
      failing: d.fails,                     // failed checks in a row (down once it reaches confirm)
      lastCheck: d.last?.t ?? null, nextCheck: m.enabled ? this.next.get(m.id) ?? null : null,
      uptime: { "24h": uptimeOf(d.hours, t, 24), "7d": uptimeOf(d.hours, t, 7 * 24), "30d": uptimeOf(d.hours, t, 30 * 24), "90d": uptimeOf(d.hours, t, 90 * 24) },
      avgMs: avgMsOf(d.hours, t, 24),
      spark: d.history.slice(-LIMITS.spark).map((p) => (p[1] ? p[2] : null)),
      cert: d.cert ? { validTo: d.cert.validTo, daysLeft: Math.floor((d.cert.validTo - t) / DAY), issuer: d.cert.issuer, checked: d.cert.checked, warn: !!certOpen } : null,
      incident: open ? this.incidentView(open, t) : null,
      created: m.created || null,
    };
  }
  incidentView(i, t) {
    const notified = Object.entries(i.sent || {}).filter(([, s]) => s.open && !s.failed)
      .map(([id]) => this.alerts.channels.find((c) => c.id === id)?.name).filter(Boolean);
    return { id: i.id, kind: i.kind, open: !i.end, start: i.start, end: i.end || null, duration: (i.end || t) - i.start, cause: i.cause, lastCause: i.lastCause,
             ...(i.validTo ? { validTo: i.validTo } : {}), ...(i.silent ? { ended: i.silent } : {}), notified };
  }
  list() {
    this.syncTunnels();
    const t = this.now(), monitors = this.monitors().map((m) => this.viewOf(m));
    const n = (s) => monitors.filter((x) => x.state === s).length;
    return {
      now: t, monitors,
      summary: { total: monitors.length, up: n("up"), down: n("down"), degraded: n("degraded"), paused: n("paused"), pending: n("pending") },
      limits: { monitors: LIMITS.monitors, used: this.custom.length, interval: LIMITS.interval, timeout: LIMITS.timeout },
      alerts: { channels: this.alerts.channels.filter((c) => c.enabled !== false).length, quietNow: this.inQuiet(t) },
    };
  }
  detail(id) {
    const m = this.must(id), d = this.data.get(id) || blank(), t = this.now();
    return {
      monitor: this.viewOf(m),
      history: d.history.map(([s, code, ms, cause]) => ({ t: s * SEC, state: STATES[code], ms: ms ?? null, ...(cause ? { cause } : {}) })),
      hours: d.hours.map(([h, n, up, sum, cnt]) => ({ t: h * HOUR, checks: n, up, ms: cnt ? Math.round(sum / cnt) : null })),
      days: daysOf(d.hours, t, 90),
      incidents: d.incidents.map((i) => this.incidentView(i, t)),
    };
  }

  // ---------------------------------------------------------------- the API
  // Paths relative to /__gate/api (or /__gate/v1). -> {status, json} | null (not ours)
  async route(method, path, readJson) {
    if (path !== "/uptime" && !path.startsWith("/uptime/")) return null;
    const ok = (json) => ({ status: 200, json });
    const body = async () => {
      try { return await readJson(); } catch (e) { throw new UptimeError(/large/.test(e.message) ? "The body is too large." : "The body isn't JSON."); }
    };
    try {
      if (path === "/uptime" && method === "GET") return ok(this.list());
      if (path === "/uptime" && method === "POST") return ok({ monitor: this.create(await body()) });
      if (path === "/uptime/alerts" && method === "GET") return ok(this.alertsView());
      if (path === "/uptime/alerts" && method === "PUT") return ok(this.setAlerts(await body()));
      if (path === "/uptime/alerts/test" && method === "POST") return ok(await this.testAlert(await body()));
      const m = /^\/uptime\/(m-[0-9a-f]{8}|tunnel-\d{1,6})(\/check)?$/.exec(path);
      if (m && !m[2] && method === "GET") { this.syncTunnels(); return ok(this.detail(m[1])); }
      if (m && !m[2] && method === "PATCH") { this.syncTunnels(); return ok({ monitor: this.update(m[1], await body()) }); }
      if (m && !m[2] && method === "DELETE") { this.syncTunnels(); return ok(this.remove(m[1])); }
      if (m && m[2] && method === "POST") { this.syncTunnels(); return ok({ monitor: await this.checkNow(m[1]) }); }
      return { status: m || /^\/uptime(\/alerts(\/test)?)?$/.test(path) ? 405 : 404, json: { error: m ? "Not with that method." : "No such uptime call." } };
    } catch (e) {
      if (!(e instanceof UptimeError)) this.log("uptime:", e.stack || e.message);
      return { status: e.status || 400, json: { error: e.message } };
    }
  }
}

function defaultName(kind, target) {
  if (kind !== "http") return target;
  try { const u = new URL(target); return (u.host + (u.pathname === "/" ? "" : u.pathname)).slice(0, 80); } catch { return String(target).slice(0, 80); }
}
function cleanQuiet(q) {
  if (q === null || q === false) return { on: false, from: "22:00", to: "07:00", tz: null };
  if (!isObj(q)) throw new UptimeError('quiet is {"on": true, "from": "22:00", "to": "07:00", "tz": "Europe/Berlin"}.');
  for (const k of Object.keys(q)) if (!["on", "from", "to", "tz"].includes(k)) throw new UptimeError(`"${clean(k, 40)}" isn't a quiet-hours setting.`);
  const time = (v, def) => {
    if (v === undefined) return def;
    if (typeof v !== "string" || !/^([01]\d|2[0-3]):[0-5]\d$/.test(v)) throw new UptimeError("Quiet hours run from and to a time like 22:00 (24-hour, HH:MM).");
    return v;
  };
  if (q.on !== undefined && typeof q.on !== "boolean") throw new UptimeError("quiet.on is true or false.");
  let tz = null;
  if (q.tz !== undefined && q.tz !== null && q.tz !== "") {
    if (typeof q.tz !== "string" || q.tz.length > 64) throw new UptimeError("The time zone is a name like Europe/Berlin.");
    try { new Intl.DateTimeFormat("en", { timeZone: q.tz }); } catch { throw new UptimeError(`"${clean(q.tz, 64)}" isn't a time zone (like Europe/Berlin, or UTC).`); }
    tz = q.tz;
  }
  return { on: q.on === true, from: time(q.from, "22:00"), to: time(q.to, "07:00"), tz };
}
