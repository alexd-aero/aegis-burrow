// Burrow, the engine: the tunnel manager.
//
// A tunnel publishes one local (or LAN) port on its own HTTPS address. Burrow
// has no login of its own: Aegis, in front of it, decides who gets through
// (the Aegis login by default, a password of its own, or no lock: public).
//
// With a linked domain (cloudflare.mjs) the address is
//   https://tunnel-<PORT>-<label>.<zone>        e.g. tunnel-3000-aegis.example.com
// through the same named Cloudflare tunnel as the dashboard, or a name of the
// user's own choosing (t.sub):
//   https://<sub>.<zone>                        e.g. grafana.example.com
// Both are one level under the zone, so Cloudflare's free certificate covers
// them. (The dotted form tunnel-<PORT>.<label>.<zone> is accepted too, for
// zones whose certificate covers two levels.) Each of those names is a DNS
// record of its own, made when the tunnel is.
//
// Or, with naming {mode: "wildcard", prefix} (Settings → Domain), one wildcard
// record serves every tunnel and nothing is added per tunnel:
//   https://<name>.<prefix>.<zone>              e.g. radio.tunnel.example.com
// where <name> is t.sub, or the port when it has none (3000.tunnel.example.com).
// The prefix is the user's ("tunnel" by default); empty means *.<zone> itself.
// A two-level name needs an edge certificate for *.<prefix>.<zone>, which
// Cloudflare's free one isn't (Advanced Certificate Manager is), so the switch
// checks the certificate first (certCovers). naming.certs says who holds the
// certificate for those names:
//   "self"        this machine: a free Let's Encrypt wildcard (edge.mjs), served
//                 by Aegis itself. naming.route says where visitors arrive:
//                 "vps"   your VPS (naming.relay, with Aegis Relay's agent, which
//                         gets a copy of the certificate): the wildcard is a
//                         plain A record to it, always; nothing opens at home
//                 "home"  this machine (the router forwards 443 here, which the
//                         user agreed to do: naming.accept), or naming.relay, the
//                         backup, while it isn't reachable on port 443
//   "relay"       naming.relay alone (Caddy with on-demand TLS, on a server of
//                 yours) fetches a certificate per name, asking
//                 /__gate/relay-ask first, and passes the requests on to this
//                 gate (over a reverse SSH tunnel, say)
//   "worker"      Cloudflare, free and with nothing open at home: every name is a
//                 Custom Domain of one small Worker, which comes with a
//                 certificate for exactly that name (workerfront.mjs); the
//                 Worker hands requests here through the dashboard's tunnel
//   "cloudflare"  Cloudflare's edge (a proxied CNAME), which needs a certificate
//                 that covers two levels (Advanced Certificate Manager) unless
//                 the prefix is empty
//
// More domains (domains.mjs) add names beside those: https://<sub|PORT>.<zone>
// on each other domain whose `tunnels` is "all", or "picked" and listed in
// t.domains. One wildcard record per domain, so nothing is made per tunnel.
// A domain's subdomains add more: a wildcard one (*.apps.<zone>) puts the same
// tunnels at <sub|PORT>.apps.<zone>; a single one (blog.<zone>) is one tunnel's.
// A tunnel can live on one of them (t.home = its zone, or a wildcard subdomain of it
// like apps.<zone>): its address is then <sub|PORT>.<home>, and its name on the main
// domain still answers, listed with the rest.
// Noxia's own names for its tunnels (nx-<name>.<zone>, nx-<name>.<wildcard sub>) answer
// too, whatever is picked: Noxia used to serve them itself, before Aegis held the zone.
//
// Without a domain every tunnel gets its own random *.trycloudflare.com
// address instead (QuickTunnels): no account, but a new name after a restart.
//
// Who may open a tunnel (t.access) is for Aegis to enforce: "login" (the Aegis
// login, the default), "password" (a password of the tunnel's own, t.lock: a
// scrypt hash kept here, never the password), or "public".
//
// A site (t.kind "site", experimental: "secure reverse tunneling") is a
// GitHub or GitLab Pages site served on a subdomain of the user's own, behind
// that password: https://docs.example.com -> https://you.github.io/project/.
// It has no port, so its key is a number above 65535 (70001…), and it is never
// public (a public copy would be the Pages site itself).
//
// A clone (t.kind "clone") is another Aegis × Burrow link served on a name of
// ours (clone.mjs): public, or with a password of its own (a clone key stands
// in for it), never one behind its owner's login. Its key is above 65535 too.
//
// Everything a tunnel does is counted here: requests, bytes, status codes,
// latency, WebSockets, and every client that used it.
//
// Raw TCP and UDP tunnels (kind "tcp" / "udp", burrow/l4.mjs) are kept apart,
// in this.l4, keyed like sites (70001…): they have no name to route by, no page,
// no login and nothing HTTP, so nothing above ever sees them (list() is HTTP
// tunnels only; listL4() is theirs). They always go through your VPS, which
// answers on their public port (<vps>:<publicPort>), and their counters are live
// ones: open connections or sessions, bytes each way, the last activity, and
// what the VPS turned away. tunnels.json keeps them under "l4", which an older
// Aegis ignores rather than mistaking them for websites.

import { request as httpRequest, Agent as HttpAgent } from "node:http";
import { request as httpsRequest, Agent as HttpsAgent } from "node:https";
import { connect as netConnect } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { execFile } from "node:child_process";
import { scryptSync, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, existsSync, renameSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { networkInterfaces } from "node:os";
import { isIP } from "node:net";
import { Edge } from "./edge.mjs";
import { WorkerFront } from "./workerfront.mjs";
import { inspectClone, cloneKey, whyUnreachable, CLONE_HEADER } from "./clone.mjs";
import { cleanL4, L4_NO_VPS, L4_NO_LOGIN, L4_LIMITS } from "./l4.mjs";
import { appTrouble } from "./trouble.mjs";

const MINUTES = 120;            // per-minute history kept
const SECONDS = 90;             // per-second history for the live chart
const RECENT = 150;             // recent requests kept
const LAT_SAMPLES = 600;        // latency samples for percentiles
const MAX_CLIENTS = 500;        // per tunnel
const HEALTH_EVERY_MS = 15000;
const FAVICON_EVERY_MS = 6 * 3600 * 1000;
// Never HTTP: not worth offering as a tunnel (ssh, smtp, dns, samba, ipp-less extras).
const SUB_RE = /^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/;
// {mode: "record" | "wildcard", prefix, certs, relay}: how tunnels on a linked domain are named.
// `saved`: naming from an older version, which had no `certs`. A wildcard
// that needed a relay or a paid certificate then is served by this machine
// now (the relay stays, as the backup); "auto" asks Cloudflare once whether
// its certificate covers the names after all.
const CERTS = new Set(["worker", "self", "relay", "cloudflare"]);
export function cleanNaming(n, { saved = false } = {}) {
  const mode = n?.mode === "wildcard" ? "wildcard" : "record";
  let prefix = n && "prefix" in n ? String(n.prefix ?? "").trim().toLowerCase().replace(/^\*?\.?|\.$/g, "") : "tunnel";
  if (prefix && !prefix.split(".").every((p) => SUB_RE.test(p))) throw new Error("The prefix is letters, digits and dashes, like tunnel (dots for more levels).");
  if (prefix.length > 60) throw new Error("That prefix is too long.");
  const relay = String(n?.relay || "").trim();
  if (relay && !isIP(relay)) throw new Error("The relay is the server's IP address, like 203.0.113.7.");
  let certs = CERTS.has(n?.certs) ? n.certs : null;
  if (!certs) {
    if (saved) certs = mode !== "wildcard" ? "cloudflare" : relay ? "self" : prefix ? "auto" : "cloudflare";
    else certs = relay ? "relay" : "cloudflare";
  }
  if (certs === "relay" && !relay) throw new Error("Name the relay server (its IP), or let this machine hold the certificate.");
  // where visitors arrive while this machine holds the certificate (older saves: home, the relay as the backup)
  const route = certs !== "self" ? null : n?.route === "vps" || n?.route === "home" ? n.route : saved ? "home" : relay ? "vps" : "home";
  if (route === "vps" && !relay) throw new Error("Link your VPS first (its IP address), then the tunnels can move there.");
  return { mode, prefix, certs, relay: relay || null, route };
}
// Cloudflare's free plan: 100,000 Worker requests a day per account (all its
// Workers together), reset at 00:00 UTC. Past it the Worker answers with an error.
export const WORKER_DAILY_LIMIT = 100000;
const NOT_HTTP = new Set([22, 25, 53, 111, 139, 445, 465, 587, 993, 995, 1194, 3306, 5432, 6379, 27017]);

const httpAgent = new HttpAgent({ keepAlive: true, maxSockets: 256 });
const httpsAgent = new HttpsAgent({ keepAlive: true, maxSockets: 256, rejectUnauthorized: false });
// a site out on the internet: its certificate is checked
const siteAgent = new HttpsAgent({ keepAlive: true, maxSockets: 64 });

const SITE_BASE = 70000;        // site keys: 70001…99999 (the API takes 1-5 digits)
const SITE_HOST = /^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?\.(github|gitlab)\.io$/;
const SITE_PATH = /^\/(?:[A-Za-z0-9._~%-]+\/)*$/;
export const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
export const accessOf = (v) => (v === "public" || v === "password" ? v : "login");
// A name family an addon's tunnel may answer for (t.claim): every one-label name
// that starts with the prefix and no tunnel has, like x-<label>.<wildcard> for
// an addon that gives each site it serves an origin of its own. Wildcard names
// only; a real tunnel's name wins.
const CLAIM_RE = /^[a-z][a-z0-9]{0,7}-$/;
const CLAIMED_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
// A tunnel an addon made carries its id (t.app) and a few words about itself
// (t.meta: {repo, branch, mode…}), so the dashboard can show it on that addon's card.
const APP_RE = /^[a-z0-9][a-z0-9-]{1,39}$/;
function cleanMeta(app, meta) {
  if (!app || !APP_RE.test(String(app))) return { app: null, meta: null };
  const out = {};
  for (const [k, v] of Object.entries(meta && typeof meta === "object" ? meta : {}).slice(0, 12)) {
    if (/^[a-zA-Z][a-zA-Z0-9]{0,23}$/.test(k) && ["string", "number", "boolean"].includes(typeof v)) out[k] = typeof v === "string" ? v.slice(0, 200) : v;
  }
  return { app: String(app), meta: out };
}

// Where a GitHub or GitLab Pages site really is, from what people paste:
//   github.com/you/project      -> https://you.github.io/project/
//   github.com/you/you.github.io -> https://you.github.io/
//   gitlab.com/group/sub/project -> https://group.gitlab.io/sub/project/
//   you.github.io/project, group.gitlab.io/… as they are
export function parseSite(input) {
  let s = String(input || "").trim();
  if (!s) throw new Error("Enter the address of a GitHub or GitLab Pages site.");
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  let u;
  try { u = new URL(s); } catch { throw new Error("That doesn't look like an address."); }
  const host = u.hostname.toLowerCase().replace(/^www\./, "");
  const parts = u.pathname.split("/").filter(Boolean);
  const site = (provider, h, path) => {
    const base = path.length ? `/${path.join("/")}/` : "/";
    if (!SITE_HOST.test(h)) throw new Error(`${h} isn't a Pages address Burrow knows.`);
    if (!SITE_PATH.test(base)) throw new Error("That path has characters a Pages site can't have.");
    return { provider, host: h, base, url: `https://${h}${base}` };
  };
  if (host === "github.com" || host === "gitlab.com") {
    const provider = host.split(".")[0];
    // a repository's own path ends where GitHub's /tree/… or GitLab's /-/… starts
    const end = provider === "github" ? Math.min(parts.length, 2) : (parts.indexOf("-") >= 0 ? parts.indexOf("-") : parts.length);
    const [owner, ...rest] = parts.slice(0, end).map((p) => p.replace(/\.git$/i, ""));
    if (!owner) throw new Error(`Add the ${provider === "github" ? "repository" : "project"}, like ${host}/you/project.`);
    const h = `${owner.toLowerCase()}.${provider}.io`;
    return site(provider, h, rest.length === 1 && rest[0].toLowerCase() === h ? [] : rest);
  }
  const m = SITE_HOST.exec(host);
  if (m) return site(m[1], host, parts);
  throw new Error("GitHub and GitLab Pages sites only, for now: you.github.io/project, github.com/you/project, or the GitLab ones.");
}

// A tunnel's own password: Burrow keeps a scrypt hash, Aegis checks it.
export function makeLock(password) {
  const pw = String(password ?? "");
  if (!pw) throw new Error("Set a password for this tunnel.");
  if (pw.length > 256) throw new Error("That password is too long.");
  const salt = randomBytes(16);
  return { salt: salt.toString("base64url"), hash: scryptSync(pw, salt, 32, SCRYPT).toString("base64url"),
           epoch: randomBytes(6).toString("base64url"), set: Date.now() };
}
export function checkLock(lock, password) {
  if (!lock || typeof password !== "string" || !password || password.length > 256) return false;
  const want = Buffer.from(lock.hash, "base64url");
  return timingSafeEqual(scryptSync(password, Buffer.from(lock.salt, "base64url"), 32, SCRYPT), want);
}

const now = () => Date.now();

// ---- where a tunnel points
const bare = (host) => String(host ?? "").trim().replace(/^\[([^\]]*)\]$/, "$1");               // [::1] -> ::1, as connections want it
const hostPort = (host, port) => `${isIP(bare(host)) === 6 ? `[${bare(host)}]` : host}:${port}`;     // and back, as addresses are written
// is that this machine? (its own names and loopback, or an address one of its cards has)
const isHere = (host) => /^(localhost|0\.0\.0\.0|::1?|127(\.\d{1,3}){3})$/i.test(bare(host))
  || Object.values(networkInterfaces()).some((l) => (l || []).some((i) => i.address === bare(host)));
function cleanHost(v) {
  const host = bare(v) || "127.0.0.1";
  if (isIP(host)) return host;
  if (/^[a-z]+:\/\//i.test(host)) throw new Error("The target is a machine and a port, like 192.168.1.20 and 8096, without http://.");
  if (/:\d+$/.test(host)) throw new Error("The target's port goes in its own field.");
  if (!/^[a-zA-Z0-9_](?:[a-zA-Z0-9._-]{0,252})$/.test(host)) throw new Error("That target host does not look right.");
  return host;
}
function cleanPort(v) {
  const p = Number(v);
  if (!Number.isInteger(p) || p < 1 || p > 65535) throw new Error("Target port must be 1-65535.");
  return p;
}
const schemeOf = (v) => (v === "http" || v === "https" ? v : null);

// a page title as people wrote it: "Tom &amp; Jerry" -> "Tom & Jerry"
const NAMED = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", copy: "\u00a9", reg: "\u00ae", trade: "\u2122", hellip: "\u2026", mdash: "\u2014", ndash: "\u2013",
  laquo: "\u00ab", raquo: "\u00bb", lsquo: "\u2018", rsquo: "\u2019", ldquo: "\u201c", rdquo: "\u201d", bull: "\u2022", middot: "\u00b7", times: "\u00d7", deg: "\u00b0",
  eacute: "\u00e9", egrave: "\u00e8", agrave: "\u00e0", ccedil: "\u00e7", ntilde: "\u00f1", ouml: "\u00f6", uuml: "\u00fc", auml: "\u00e4", szlig: "\u00df" };
export function entities(text) {
  return String(text ?? "").replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|([a-z]{2,8}));/gi, (all, dec, hex, name) => {
    if (name) return NAMED[name.toLowerCase()] ?? all;
    const c = dec ? Number(dec) : parseInt(hex, 16);
    return c >= 32 && c <= 0x10ffff && !(c >= 0xd800 && c <= 0xdfff) ? String.fromCodePoint(c) : all;
  });
}
const rtTitle = (tm, t) => tm.live.get(t.port)?.title || "";
// headers about one connection, not about the answer: each side has its own
const HOP = ["connection", "keep-alive", "proxy-connection"];
const DNS_COMMENT = "aegis (burrow tunnels)";
// Do Cloudflare's and Google's public resolvers both answer for name?
async function publicDnsAnswers(name) {
  const ask = (url) => fetch(url, { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(5000) })
    .then((r) => r.json()).then((j) => j.Status === 0 && (j.Answer || []).length > 0).catch(() => false);
  const q = `?name=${encodeURIComponent(name)}&type=A`;
  const [a, b] = await Promise.all([ask("https://cloudflare-dns.com/dns-query" + q), ask("https://dns.google/resolve" + q)]);
  return a && b;
}
const minuteOf = (t) => Math.floor(t / 60000);
const secondOf = (t) => Math.floor(t / 1000);

function percentile(arr, p) {
  if (!arr.length) return null;
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))];
}

export function parseUA(ua = "") {
  const b = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox"
    : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : /curl\//i.test(ua) ? "curl"
    : /wget/i.test(ua) ? "wget" : /bot|crawl|spider|preview/i.test(ua) ? "Bot"
    : /python|node|go-http|axios|okhttp|java/i.test(ua) ? "Script" : ua ? "Other" : "Unknown";
  const o = /Windows/.test(ua) ? "Windows" : /iPhone|iPad|iOS/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android"
    : /Mac OS X|Macintosh/.test(ua) ? "macOS" : /CrOS/.test(ua) ? "ChromeOS" : /Linux/.test(ua) ? "Linux" : "";
  return o ? `${b} · ${o}` : b;
}

function newStats() {
  return {
    requests: 0, bytesIn: 0, bytesOut: 0, errors: 0, ws: 0,
    status: { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0 },
    minutes: [],    // [{m, req, inB, outB, err, latSum, latN}]
    first: null, last: null,
  };
}

function bucket(list, key, value, max) {
  let b = list.length && list[list.length - 1];
  if (!b || b.k !== value) {
    b = { k: value, req: 0, inB: 0, outB: 0, err: 0, latSum: 0, latN: 0 };
    list.push(b);
    while (list.length > max) list.shift();
  }
  return b;
}

// browsers won't open these ("unsafe ports"); below 1024 is the system's
const UNSAFE_PORTS = new Set([1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080]);

const METRICS_EVERY = 10 * 60e3;    // traffic numbers to disk (they live in memory meanwhile)

export class TunnelManager {
  constructor({ dataDir, domain, quick, forbiddenPorts, log, naming, edge, onNaming }) {
    this.dataDir = dataDir;
    this.retired = new Map();               // port -> {lock, at}: passwords of tunnels removed lately, for a hand-over
    this.cloneApi = { inspect: inspectClone, key: cloneKey };   // clone.mjs (tests fake it)
    try { this.naming = cleanNaming(naming, { saved: true }); } catch { this.naming = cleanNaming(null, { saved: true }); }
    this.onNaming = onNaming || null;       // (naming) => keep it (state.json)
    this.edge = new Edge({ dataDir, log: log || console.log, cfApi: (...a) => this.cfApi(...a), ...(edge || {}) });
    this.edge.onChange = () => this.repointWildcard();
    this.front = new WorkerFront({ file: join(dataDir, "cf", "front.json"), log: log || console.log });
    // requests the Worker handed here today (UTC), against the free plan's daily limit
    this.frontDayFile = join(dataDir, "cf", "worker-today.json");
    this.frontDay = { day: null, n: 0 };
    try { this.frontDay = { ...this.frontDay, ...JSON.parse(readFileSync(this.frontDayFile, "utf8")) }; } catch { /* none yet */ }
    this.quick = quick;                       // QuickTunnels, used while no domain is linked
    this.forbidden = new Set(forbiddenPorts || []);
    this.log = log || console.log;
    this.answerWithin = 120000;   // how long an app may take to start answering
    this.queue = Promise.resolve();         // see turn()
    this.tunnels = new Map();     // port -> config
    this.live = new Map();        // port -> runtime (stats, clients, recent, sockets, health)
    // raw TCP and UDP (burrow/l4.mjs): kept apart from the HTTP tunnels; Aegis wires the hooks
    this.l4 = new Map();          // key -> {port: key, kind, publicPort, targetHost, targetPort, access, allow, limits, name, sub, enabled, created}
    this.l4live = new Map();      // key -> {open, total, bytesIn, bytesOut, failed, dropped, last, peers}
    this.l4Agent = { at: null, listeners: {}, home: null, error: null };   // what the VPS's agent said last
    this.l4Env = () => ({ host: null, sshPort: 22, reserved: [] });       // the VPS: its address, SSH port, the agent's own ports
    this.beforeL4 = null;         // ({kind, publicPort, low, key}) => throws when that port can't be had on the VPS
    this.onL4 = null;             // () => the table changed
    this.l4Kick = null;           // (key, ip) => connections dropped
    this.l4LinkView = null;       // () => the stream home: {state, since, error, …}
    mkdirSync(join(dataDir, "favicons"), { recursive: true });
    this.extras = [];             // other domains: [{zone, label, picked, root, wilds, fixed}] (domains.mjs)
    this.taken = () => new Set(); // names on a zone with a record of their own
    this.load();
    this.useDomain(domain);
    if (this.naming.certs === "auto") setTimeout(() => this.resolveAuto(), 5000).unref?.();
    this.saveTimer = setInterval(() => { this.save(); this.saveFrontDay(); }, 30000);
    this.healthTimer = setInterval(() => this.healthAll(), HEALTH_EVERY_MS);
    setTimeout(() => this.healthAll(), 1500);
    // records still on their way to public DNS when we last stopped; leftovers
    this.dnsAnswers = publicDnsAnswers;
    this.bootTimer = setTimeout(() => {
      for (const t of this.tunnels.values()) if (t.dns?.ok && t.dns.ready === false) this.watchDns(t.port);
      // a Worker Custom Domain's certificate: checked again (it may have been mistaken for an older record's)
      for (const t of this.tunnels.values()) if (t.dns?.front) { t.dns.ready = false; this.watchFront(t.port); }
      this.sweepDns().catch((e) => this.log("tunnels: DNS sweep failed:", e.message));
    }, 20000).unref?.();
  }

  // ------------------------------------------------------------- naming
  // domain = { mainHost, tunnelId, cert } or null (quick tunnels)
  useDomain(domain) {
    this.domain = domain && domain.mainHost ? domain : null;
    this._cf = null;
    if (this.domain) {
      const main = this.domain.mainHost.toLowerCase();
      const dot = main.indexOf(".");
      this.label = main.slice(0, dot);          // aegis
      this.parent = main.slice(dot + 1);        // example.com
      this.hostRe = new RegExp(`^tunnel-(\\d{1,5})(?:-|\\.)${this.label.replace(/[-.]/g, "\\$&")}\\.${this.parent.replace(/[-.]/g, "\\$&")}$`);
      this.quick?.stopAll();
    } else {
      this.label = this.parent = this.hostRe = null;
      for (const port of this.tunnels.keys()) this.quick?.start(port);
    }
    this._wild = null;
    this.syncEdge();
  }
  // The other domains (domains.mjs): which answer for tunnels, and how.
  //   root: tunnels under *.<zone>; wilds: subdomains with a wildcard of their own (the same
  //   tunnels under *.<name>.<zone>); fixed: {name: port}, subdomains that are one tunnel's
  useExtras(list, taken) {
    this.extras = (list || []).map((d) => {
      const subs = Array.isArray(d.subs) ? d.subs : [], root = d.tunnels !== "none";
      return { zone: d.zone.name, label: d.label || "", picked: d.tunnels === "picked", root,
               wilds: root ? subs.filter((x) => x.wildcard).map((x) => x.name) : [], fixed: Object.fromEntries(subs.filter((x) => !x.wildcard).map((x) => [x.name, x.port])) };
    }).filter((d) => d.root || Object.keys(d.fixed).length);
    if (taken) this.taken = taken;
  }
  extraZones() { return this.extras.filter((d) => d.root).map((d) => d.zone); }
  // the domains a tunnel can live on: the main one first, then each other domain that carries tunnels
  domainChoices() {
    if (!this.domain) return [];
    return [{ zone: this.wildcard ? this.wbase : this.parent, main: true },
            ...this.extras.filter((d) => d.root).flatMap((d) => [{ zone: d.zone, picked: d.picked },
              ...d.wilds.map((w) => ({ zone: `${w}.${d.zone}`, picked: d.picked, of: d.zone }))])];
  }
  // the other domain a home is on: apps.other.net -> other.net
  zoneOfHome(home) { return this.domainChoices().find((d) => d.zone === home)?.of || home; }
  // "" or the main domain -> null; another domain that carries tunnels -> its zone; else throws
  homeOf(zone) {
    const z = String(zone || "").trim().toLowerCase().replace(/^\*?\./, "");
    const all = this.domainChoices();
    if (!z || all[0]?.zone === z) return null;
    if (!this.domain) throw new Error("Link a domain first (Settings → Domain).");
    if (!all.some((d) => d.zone === z)) throw new Error(`${z} doesn't carry tunnels here. Add it, or let it carry tunnels, under Settings → Domain → Other domains.`);
    return z;
  }
  // a new tunnel's fields for living on `zone` ({} on the main domain)
  homeFields(zone) { const z = this.homeOf(zone); return z ? { home: z, domains: [this.zoneOfHome(z)] } : {}; }
  // move it: on a domain whose tunnels are picked, the tunnel is picked there too (and unpicked from the one it leaves)
  setHome(t, zone) {
    const z = this.homeOf(zone), was = t.home || null;
    if (z === was) return false;
    const picks = new Set(t.domains || []);
    if (was) picks.delete(this.zoneOfHome(was));
    if (z) { t.home = z; picks.add(this.zoneOfHome(z)); } else delete t.home;
    if (picks.size) t.domains = [...picks]; else delete t.domains;
    return true;
  }
  // its address on the domain it lives on, while that name answers for it; null = the main name
  homeHost(t) {
    if (!t?.home || t.parent != null || !this.domain) return null;
    const want = `${t.sub || t.port}.${t.home}`;
    return this.alsoFor(t).some((a) => a.host === want && !a.hidden) ? want : null;
  }
  onExtra(t, d) { return d.root && (!d.picked || (t.domains || []).includes(d.zone)); }
  // a tunnel's names on the other domains: [{zone, host, url, hidden?}]
  alsoFor(t) {
    if (!this.domain || t.parent != null) return [];
    const out = [];
    for (const d of this.extras) {
      for (const [name, port] of Object.entries(d.fixed)) if (port === t.port) { const host = `${name}.${d.zone}`; out.push({ zone: d.zone, host, url: `https://${host}`, sub: name }); }
      if (!this.onExtra(t, d)) continue;
      const left = t.sub || String(t.port), taken = this.taken(d.zone);
      for (const base of [d.zone, ...d.wilds.map((w) => `${w}.${d.zone}`)]) {
        const host = `${left}.${base}`, root = base === d.zone;
        if (root && d.fixed[left] === t.port) continue;                                          // already there, as its subdomain
        const hidden = root && left === d.label ? "the dashboard's name there" : root && left in d.fixed ? "a subdomain that's another tunnel's"
          : taken.has(host) ? "a DNS record of its own on Cloudflare" : null;
        out.push({ zone: d.zone, host, url: `https://${host}`, ...(root ? {} : { wild: base }), ...(hidden ? { hidden } : {}) });
      }
    }
    return out;
  }
  matchExtra(name) {
    for (const d of this.extras) {
      const suffix = "." + d.zone;
      if (!name.endsWith(suffix)) continue;
      let left = name.slice(0, -suffix.length);
      if (!left || left === d.label) return null;
      if (!left.includes(".")) {
        if (left in d.fixed) return this.tunnels.has(d.fixed[left]) ? d.fixed[left] : null;      // a subdomain that is one tunnel's
      } else {
        const dot = left.indexOf("."), wild = left.slice(dot + 1);                              // NAME.<wildcard subdomain>
        if (!d.wilds.includes(wild)) return null;
        left = left.slice(0, dot);
      }
      let t = null;
      for (const x of this.tunnels.values()) if (x.sub && x.sub === left) t = x;
      if (!t && /^\d{1,5}$/.test(left)) { const x = this.tunnels.get(Number(left)); if (x && !x.sub) t = x; }
      // Noxia's own name for one of its tunnels: answers whatever is picked (see the top)
      if (!t && left.startsWith("nx-") && d.root) for (const x of this.tunnels.values()) if (x.app === "noxia" && x.sub === left.slice(3)) return x.port;
      if (!t) t = this.claimFor(left);
      return t && this.onExtra(t, d) ? t.port : null;
    }
    return null;
  }
  // the addon tunnel whose name family `left` belongs to (see CLAIM_RE)
  claimFor(left) {
    if (!left || !CLAIMED_RE.test(left)) return null;
    for (const x of this.tunnels.values()) if (x.claim && x.app && left.length > x.claim.length && left.startsWith(x.claim)) return x;
    return null;
  }
  checkClaim(key, claim) {
    if (claim == null || claim === "") return null;
    claim = String(claim).toLowerCase();
    if (!CLAIM_RE.test(claim)) throw new Error("A name family is a short prefix ending in a dash, like x-.");
    for (const t of this.tunnels.values()) {
      if (t.port === key) continue;
      if (t.claim === claim) throw new Error(`tunnel-${t.port} already answers for ${claim}* names.`);
      if (t.sub && t.sub.startsWith(claim)) throw new Error(`tunnel-${t.port} is named ${t.sub}, inside ${claim}*. Rename it first.`);
    }
    return claim;
  }
  get selfCerts() { return this.wildcard && this.naming.certs === "self"; }
  // The edge serves *.<wbase> while this machine holds the certificate.
  syncEdge() {
    this.edge.use(this.selfCerts ? this.wbase : null, this.naming.relay, this.checkName(), this.naming.route);
    // an outside-check record left from when this machine held the certificate (it points at this address): gone
    if (!this.selfCerts && this.domain && !this._checkSwept) { this._checkSwept = true; this.edge.dropCheckRecord({ name: this.checkName() }); }
  }
  // the edge's outside check (edge.mjs): one level under the zone, named after the dashboard
  checkName() { return this.domain ? `edge-check-${this.label}.${this.parent}` : null; }
  get mode() { return this.domain ? "domain" : "quick"; }
  get wildcard() { return !!this.domain && this.naming.mode === "wildcard"; }
  // what the wildcard covers: tunnel.example.com (or example.com with no prefix)
  get wbase() { return this.naming.prefix ? `${this.naming.prefix}.${this.parent}` : this.parent; }
  wildcardName() { return `*.${this.wbase}`; }
  hostFor(port) {
    const me = this.tunnels.get(Number(port));
    // a port of another tunnel's address: name:8080 (its parent's name, whatever that becomes)
    if (me?.parent != null) { const h = this.tunnels.has(me.parent) ? this.hostFor(me.parent) : null; return h ? `${h}:${me.publicPort}` : null; }
    const sub = me?.sub;
    if (this.wildcard) return `${sub || Number(port)}.${this.wbase}`;
    if (this.domain) return sub ? `${sub}.${this.parent}` : `tunnel-${port}-${this.label}.${this.parent}`;
    return this.quick?.host(port) || null;
  }
  urlFor(port) { const h = this.hostFor(port); return h ? `https://${h}` : null; }
  pattern() {
    if (this.wildcard) return `NAME.${this.wbase}`;
    return this.domain ? `tunnel-PORT-${this.label}.${this.parent}` : "a random name on trycloudflare.com";
  }
  // Which tunnel a name is. A tunnel on a port of another's address has no name
  // of its own: it's found from its parent, by the port (portChild).
  matchHost(host) {
    const p = this.matchName(host);
    return p != null && this.tunnels.get(p)?.parent != null ? null : p;
  }
  portChild(parent, publicPort) {
    for (const t of this.tunnels.values()) if (t.parent === parent && t.publicPort === publicPort) return t.port;
    return null;
  }
  // Another port on a tunnel's address (name:8080) takes a listener of its own, with
  // the wildcard certificate: here, or on the relay. A certificate at Cloudflare
  // (the Worker, cloudflared) only ever answers on Cloudflare's ports.
  portsSupport() {
    if (!this.selfCerts) return { ok: false, why: "Ports on an address need your tunnels on your own wildcard certificate (Settings → Domain). Through Cloudflare only its own ports answer." };
    return { ok: true, via: this.naming.route === "vps" && this.naming.relay ? "relay" : "direct" };
  }
  // the public ports that should answer: any enabled tunnel on one
  publicPorts() {
    const out = new Set();
    for (const t of this.tunnels.values()) if (t.parent != null && t.enabled && this.tunnels.has(t.parent)) out.add(t.publicPort);
    return [...out].sort((a, b) => a - b);
  }
  checkPublicPort(parent, publicPort, { self = null, app = null } = {}) {
    const p = this.tunnels.get(Number(parent));
    if (!p) throw new Error("That address isn't a tunnel here (any more).");
    if (p.parent != null) throw new Error("A port goes on an address, not on another port.");
    if ((p.app || null) !== (app || null)) throw new Error("That address belongs to something else.");
    const sup = this.portsSupport();
    if (!sup.ok) throw new Error(sup.why);
    const n = Number(publicPort);
    if (!Number.isInteger(n) || n < 1024 || n > 65535) throw new Error("Pick a port from 1024 to 65535.");
    if (UNSAFE_PORTS.has(n)) throw new Error(`Browsers refuse to open port ${n}. Pick another, like 8080.`);
    if (this.forbidden.has(n)) throw new Error(`Port ${n} is Aegis's own.`);
    const taken = this.portChild(p.port, n);
    if (taken != null && taken !== self) throw new Error(`${this.hostFor(p.port)} already has port ${n}.`);
    for (const x of this.l4.values()) if (x.kind === "tcp" && x.publicPort === n) throw new Error(`Port ${n} is a TCP tunnel's (${x.name || x.port}) on your VPS.`);
    return { parent: p.port, publicPort: n };
  }
  matchName(host) {
    const name = String(host || "").toLowerCase().split(":")[0];
    if (this.domain && this.extras.length) { const p = this.matchExtra(name); if (p != null) return p; }
    if (this.wildcard) {
      const suffix = "." + this.wbase;
      if (!name.endsWith(suffix)) return null;
      const left = name.slice(0, -suffix.length);
      if (left.includes(".")) return null;
      for (const t of this.tunnels.values()) if (t.sub && left === t.sub) return t.port;
      if (/^\d{1,5}$/.test(left) && this.tunnels.has(Number(left)) && !this.tunnels.get(Number(left)).sub) return Number(left);
      return this.claimFor(left)?.port ?? null;
    }
    if (this.hostRe) {
      for (const t of this.tunnels.values()) if (t.sub && name === `${t.sub}.${this.parent}`) return t.port;
      const m = this.hostRe.exec(name);
      return m && !this.tunnels.get(Number(m[1]))?.sub ? Number(m[1]) : null;
    }
    const port = this.quick?.portOf(name);
    return port == null ? null : port;
  }

  // ------------------------------------------------------------- persistence
  file(name) { return join(this.dataDir, name); }
  load() {
    try {
      const cfg = JSON.parse(readFileSync(this.file("tunnels.json"), "utf8"));
      for (const t of cfg.tunnels || []) {
        delete t.blockTypes;                                                                 // 2.32's file-type blocking is gone
        if (t.autoScheme === undefined && !t.kind && !t.app) t.autoScheme = true;            // before 3.1 nobody noted that it was found out
        if (t.targetHost) t.targetHost = bare(t.targetHost);
        this.tunnels.set(t.port, t);
      }
      for (const t of cfg.l4 || []) if ((t?.kind === "tcp" || t?.kind === "udp") && Number.isInteger(t.port)) this.l4.set(t.port, t);
    } catch { /* first run */ }
    let saved = {};
    try { saved = JSON.parse(readFileSync(this.file("metrics.json"), "utf8")); } catch { /* none */ }
    for (const port of this.tunnels.keys()) this.runtime(port, saved[port]);
  }
  // tunnels.json: only when it changed. metrics.json (traffic, visitors, latency) is big and
  // changes all the time, so it goes to disk every METRICS_EVERY, and on stop.
  save({ metrics = false } = {}) {
    const write = (name, text) => {
      const tmp = this.file(name + ".tmp");
      writeFileSync(tmp, text);
      renameSync(tmp, this.file(name));
    };
    try {
      const cfg = JSON.stringify({ tunnels: [...this.tunnels.values()], l4: [...this.l4.values()] });
      if (cfg !== this.savedCfg) { write("tunnels.json", cfg); this.savedCfg = cfg; }
      if (!metrics && Date.now() - (this.metricsAt || 0) < METRICS_EVERY) return;
      const m = {};
      for (const [port, rt] of this.live) {
        m[port] = { stats: rt.stats, clients: [...rt.clients.values()].map(({ sockets, ...c }) => ({ ...c, active: 0 })),
                    recent: rt.recent, lat: rt.lat.slice(-200), favicon: rt.favicon, title: rt.title };
      }
      write("metrics.json", JSON.stringify(m));
      this.metricsAt = Date.now();
    } catch (e) { this.log("tunnels: save failed", e.message); }
  }
  runtime(port, saved) {
    if (!this.live.has(port)) {
      const rt = {
        stats: saved?.stats || newStats(), seconds: [], lat: saved?.lat || [],
        clients: new Map((saved?.clients || []).map((c) => [c.ip, { ...c, active: 0, sockets: new Set() }])),
        recent: saved?.recent || [], inflight: 0, wsActive: 0,
        health: { up: null, ms: null, checked: null, history: [], since: null },
        favicon: saved?.favicon || null, title: saved?.title || null, faviconAt: 0,
      };
      this.live.set(port, rt);
    }
    return this.live.get(port);
  }

  // ------------------------------------------------------------- CRUD
  list() { return [...this.tunnels.values()].sort((a, b) => a.port - b.port).map((t) => this.summary(t)); }
  get(port) { return this.tunnels.get(Number(port)); }

  // A name of the user's own for a tunnel: "grafana" -> grafana.<zone>.
  // "" or null goes back to tunnel-PORT-<label>.
  // A Workers Custom Domain's own DNS record (AAAA 100::, read-only): Cloudflare
  // makes and removes it with the Custom Domain.
  static isFrontRecord(r) { return r.type === "AAAA" && r.content === "100::" && !!r.meta?.read_only; }
  // What was typed (or pasted whole: https://grafana.example.com/) -> "grafana", or null
  tidySub(sub) {
    let v = String(sub ?? "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[/?#].*$/, "").replace(/\.$/, "");
    for (const zone of this.domain ? [this.wbase, this.parent, ...this.domainChoices().map((d) => d.zone)].sort((a, b) => b.length - a.length) : []) {
      if (v.endsWith("." + zone)) { v = v.slice(0, -zone.length - 1); break; }
    }
    return v || null;
  }
  async checkSub(port, sub, { ignoreFront = false } = {}) {
    sub = this.tidySub(sub);
    if (!sub) return null;
    if (!SUB_RE.test(sub)) throw new Error("A name is 1-40 letters, digits and dashes (not at the ends), like grafana.");
    if (/^tunnel-\d+-/.test(sub)) throw new Error("Names that start with tunnel-PORT- are Burrow's own; pick another.");
    if (/^\d+$/.test(sub)) throw new Error("A name of only digits is how tunnels without a name are reached; add a letter.");
    if (this.domain && sub === this.label && (!this.wildcard || this.wbase === this.parent)) throw new Error("That is the dashboard's own name.");
    for (const t of this.tunnels.values()) if (t.port !== port && t.sub === sub) throw new Error(`${t.name || rtTitle(this, t) || `Port ${t.targetPort}`} already uses ${sub}.`);
    for (const t of this.tunnels.values()) if (t.port !== port && t.claim && sub.startsWith(t.claim)) throw new Error(`Names that start with ${t.claim} are ${t.app}'s (tunnel-${t.port}); pick another.`);
    if (this.wildcard) {
      // a record of its own would win over the wildcard, so the name would never reach us
      const name = `${sub}.${this.wbase}`;
      const recs = (await this.cfApi("GET", `/dns_records?name=${encodeURIComponent(name)}`)).filter((r) => !(ignoreFront && TunnelManager.isFrontRecord(r)));
      if (recs.length) throw new Error(`${name} already has a ${recs[0].type} record on Cloudflare, which wins over the wildcard. Pick another name, or delete that record first.`);
    } else if (this.domain) {
      // never take over a record that isn't ours (mail, www, a website…)
      const name = `${sub}.${this.parent}`;
      const recs = await this.cfApi("GET", `/dns_records?name=${encodeURIComponent(name)}`);
      const other = recs.find((r) => !(r.type === "CNAME" && r.content === `${this.domain.tunnelId}.cfargotunnel.com`));
      if (other) throw new Error(`${name} already has a ${other.type} record on Cloudflare. Pick another name, or delete that record first.`);
    }
    return sub;
  }

  // Is a Pages site really there? (a typo, or Pages switched off, shows up now and not as a 404 later)
  async checkSite(site) {
    let r;
    try { r = await fetch(site.url, { method: "GET", redirect: "manual", signal: AbortSignal.timeout(10000), headers: { "user-agent": "burrow/1 (site check)" } }); }
    catch (e) { throw new Error(whyUnreachable(site.host, e)); }
    if (r.status === 404) throw new Error(`Nothing at ${site.url} (404). Is ${site.provider === "github" ? "GitHub" : "GitLab"} Pages switched on for it?`);
  }

  // One at a time: a name or a key found free is still free when it's taken, however many ask at once.
  turn(fn) { const p = this.queue.then(() => fn()); this.queue = p.catch(() => {}); return p; }

  async create(spec) { return this.turn(() => this.createNow(spec || {})); }
  async createNow(spec) {
    if (spec.kind === "tcp" || spec.kind === "udp") return this.createL4(spec);
    if (spec.site) return this.createSite(spec);
    if (spec.clone) return this.createClone(spec);
    const port = Number(spec.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Pick a port from 1 to 65535.");
    // Another machine's 443 is fine, only this one's is Aegis's: it takes a key of its own, as a second tunnel does.
    const ours = this.forbidden.has(port);
    if (ours && (spec.parent != null || !spec.targetHost || isHere(cleanHost(spec.targetHost)))) throw new Error("That is Aegis itself.");
    if (ours && this.domain && !String(spec.sub || "").trim()) throw new Error("Give this one an address of its own, like nas.");
    // A port that already has a tunnel gets a second one beside it: its own address,
    // name and access, the same target. Its key is a free one above 65535, like a site's.
    const mirror = this.tunnels.has(port);
    if (mirror && spec.parent != null) throw new Error(`tunnel-${port} already exists.`);
    if (mirror && !String(spec.sub || "").trim()) throw new Error(`Port ${port} already has a tunnel. Give this one its own address to make a second tunnel for it.`);
    const key = mirror || ours ? this.freeKey() : port;
    const { access, lock } = this.checkAccess(null, spec);
    const twin = mirror ? this.tunnels.get(port) : null;                                      // a mirror forwards where its twin does
    const targetHost = cleanHost(spec.targetHost || twin?.targetHost), targetPort = cleanPort(spec.targetPort || twin?.targetPort || port);
    this.checkNotUs(targetHost, targetPort);
    const on = spec.parent != null ? this.checkPublicPort(spec.parent, spec.publicPort, { app: spec.app }) : null;
    const sub = on ? null : await this.checkSub(key, spec.sub);
    const home = on ? {} : this.homeFields(spec.domain);
    const t = {
      sub, ...(on || {}), ...home,
      port: key, targetHost, targetPort,
      scheme: schemeOf(spec.scheme) || await this.detectScheme(targetHost, targetPort) || "http", autoScheme: !schemeOf(spec.scheme),
      name: String(spec.name || "").slice(0, 60),
      access, lock,
      preserveHost: !!spec.preserveHost,
      enabled: true, created: now(), blocked: [], dns: null,
      ...cleanMeta(spec.app, spec.meta),
    };
    if (spec.claim && t.app) t.claim = this.checkClaim(key, spec.claim);
    return this.add(t);
  }

  // ---- asked while someone types (the dashboard's edit window): nothing changes
  // Would that address do for this tunnel (or for a new one)? {ok, sub, host, same, why}
  async nameCheck({ port = null, sub, domain, targetPort, kind } = {}) {
    const self = port != null ? this.get(port) : null, what = self ? self.kind : kind;
    const v = this.tidySub(sub), key = self ? self.port : Number(targetPort) || null;
    const no = (why) => ({ ok: false, sub: v, host: null, why });
    let home;
    try { home = domain == null ? self?.home || null : this.homeOf(domain); } catch (e) { return no(e.message); }
    if (!v && this.domain && (what === "site" || what === "clone")) return no(`A ${what} needs an address of its own.`);
    if (!v && !self && key && this.tunnels.has(key)) return no("This port is online already, so a second address needs a name.");
    if (!v && !self && this.forbidden.has(key)) return no("Give this one an address of its own, like nas.");
    const zone = home || (this.wildcard ? this.wbase : this.parent);
    const host = !this.domain ? null : v || home || this.wildcard ? `${v || key || "PORT"}.${zone}` : `tunnel-${key || "PORT"}-${this.label}.${this.parent}`;
    const same = !!self && v === (self.sub || null) && (home || null) === (self.home || null);
    if (same) return { ok: true, sub: v, host, same };
    if (home) {
      const d = this.extras.find((x) => x.zone === this.zoneOfHome(home));
      if (d && home === d.zone && (v === d.label || (v && v in d.fixed && d.fixed[v] !== key))) return no(`${host} is in use there already.`);
      if (this.taken(this.zoneOfHome(home)).has(host)) return no(`${host} has a DNS record of its own on Cloudflare.`);
    }
    if (v && !(self && v === (self.sub || null))) { try { await this.checkSub(key ?? -1, v); } catch (e) { return no(e.message); } }
    return { ok: true, sub: v, host, same: false };
  }
  // What answers there? {ok, here, up, ms, scheme, title, tunnel, why}
  async targetCheck({ host, port } = {}) {
    let h, p;
    try { h = cleanHost(host); p = cleanPort(port); this.checkNotUs(h, p); } catch (e) { return { ok: false, why: e.message }; }
    const here = isHere(h), t = here ? this.localTarget(p) : null;
    const r = { ok: true, host: h, port: p, here, tunnel: t ? { port: t.port, host: this.hostFor(t.port), name: t.name || "" } : null, up: false, ms: null, scheme: null, title: null };
    const got = await this.probe(h, p);
    if (!got.up) return r;
    Object.assign(r, got, { scheme: await this.detectScheme(h, p) || "http" });
    const page = await this.fetchTarget({ port: p, targetHost: h, targetPort: p, scheme: r.scheme }, "/", 2);
    const title = page && /html/i.test(page.type) ? /<title[^>]*>([^<]{1,600})<\/title>/i.exec(page.body.toString("utf8", 0, 200000)) : null;
    r.answers = !!page;                                  // it connects, but is it a website?
    r.title = title ? entities(title[1]).replace(/\s+/g, " ").trim().slice(0, 80) || null : null;
    return r;
  }

  // a tunnel to Aegis's own ports would lead back into itself
  checkNotUs(host, port) { if (this.forbidden.has(port) && isHere(host)) throw new Error("That is Aegis itself."); }
  // the tunnel that already puts a port of this machine online, whatever its own number is
  localTarget(port) {
    const l = [...this.tunnels.values()].filter((t) => !t.kind && t.targetPort === Number(port) && isHere(t.targetHost));
    return l.find((t) => t.parent == null) || l[0] || null;
  }

  // a site's, a clone's or a mirror's key: the first free one above 65535
  freeKey() {
    let port = SITE_BASE + 1;
    while (this.tunnels.has(port) || this.l4.has(port)) port++;
    if (port > 99999) throw new Error("That's a lot of sites and clones. Remove one first.");
    return port;
  }

  // Secure reverse tunneling: a Pages site on a subdomain of ours, behind a password.
  async createSite(spec) {
    const site = parseSite(spec.site);
    const port = this.freeKey();
    if (this.domain && !spec.sub) throw new Error("Give the site an address of its own, like docs.");
    const sub = await this.checkSub(port, spec.sub);
    const home = this.homeFields(spec.domain);
    const { access, lock } = this.checkAccess({ kind: "site" }, spec);
    await this.checkSite(site);
    return this.add({
      sub, ...home, port, kind: "site", site, targetHost: site.host, targetPort: 443, scheme: "https",
      name: String(spec.name || "").slice(0, 60) || `${site.host}${site.base.slice(0, -1)}`,
      access, lock, preserveHost: false, enabled: true, created: now(), blocked: [], dns: null,
      ...cleanMeta(spec.app, spec.meta),
    });
  }

  // Who may open another Aegis × Burrow link, and so whether it can be cloned.
  async inspectLink(url) {
    const info = await this.cloneApi.inspect(url);
    if (this.matchHost(info.host) !== null) throw new Error("That link is one of your own tunnels already.");
    return info;
  }

  // Another Aegis × Burrow link on a name of ours. It opens to the same people as
  // the original unless asked otherwise: public stays public, a password link
  // gets the same password (or the login), never public.
  async createClone(spec) {
    const info = await this.inspectLink(spec.clone);
    if (info.access === "login") throw new Error(`${info.host} is behind its owner's Aegis login, so it can't be cloned. A public link, or one with a password of its own, can.`);
    if (info.access === "password" && !spec.sourcePassword) throw new Error(`${info.host} has a password of its own: type it to clone the link.`);
    if (this.domain && !spec.sub) throw new Error("Give the clone an address of its own, like radio.");
    const port = this.freeKey();
    const sub = await this.checkSub(port, spec.sub);
    const home = this.homeFields(spec.domain);
    const want = spec.access ? accessOf(spec.access) : info.access;
    const own = { ...spec, access: want };
    if (want === "password" && !spec.password && !spec.lockFrom && spec.sourcePassword) own.password = spec.sourcePassword;
    const { access, lock } = this.checkAccess({ kind: "clone", clone: { access: info.access } }, own);
    let key = null;
    if (info.access === "password") key = await this.cloneApi.key(info.host, spec.sourcePassword);
    return this.add({
      sub, ...home, port, kind: "clone", targetHost: info.host, targetPort: 443, scheme: "https",
      clone: { host: info.host, url: info.url, access: info.access, key, name: info.name, aegis: info.aegis, at: now(), lost: null },
      name: String(spec.name || "").slice(0, 60) || info.name || info.host,
      access, lock, preserveHost: false, enabled: true, created: now(), blocked: [], dns: null,
      ...cleanMeta(spec.app, spec.meta),
    });
  }

  async add(t) {
    const port = t.port;
    this.tunnels.set(port, t);
    this.runtime(port);
    this.save();
    await this.publish(port);
    this.save();
    if (t.parent != null) this.onPorts?.();
    this.refreshFavicon(port, true);
    this.healthOne(port);
    this.log("tunnels: created", port, "->", t.site ? t.site.url : t.clone ? `clone of ${t.clone.url}` : `${t.scheme}://${hostPort(t.targetHost, t.targetPort)}`, t.access);
    return this.summary(t);
  }

  // Who may open it, after this change: {access, lock}. Throws before anything changes.
  checkAccess(t, patch) {
    const access = "access" in patch ? accessOf(patch.access) : (t?.access || "login");
    const lock = patch.password ? makeLock(patch.password)
      : patch.lockFrom != null && patch.lockFrom !== "" ? this.handOver(patch.lockFrom) : t?.lock || null;
    if (t?.kind === "site" && access === "public") throw new Error("A site behind Burrow is behind a password: the login, or one of its own.");
    if (t?.kind === "clone" && t.clone.access === "password" && access === "public") throw new Error("The original has a password, so its clone can't be public: your login, or a password.");
    if (access === "password" && !lock) throw new Error("Set a password for this tunnel.");
    return { access, lock };
  }

  // An edit is all or nothing: everything is checked on a copy first, so one that's
  // refused has changed nothing. What needs no looking up (a block, the switch) never waits.
  async update(port, patch) {
    patch = patch || {};
    const waits = ["sub", "domain", "domains", "site", "sourcePassword", "targetHost", "targetPort", "scheme", "publicPort", "claim"].some((k) => k in patch);
    return waits ? this.turn(() => this.updateNow(port, patch)) : this.updateNow(port, patch);
  }
  async updateNow(port, patch) {
    if (this.l4.has(Number(port))) return this.updateL4(this.l4.get(Number(port)), patch);
    const t = this.get(port);
    if (!t) throw new Error("No such tunnel.");
    port = t.port;
    const was = structuredClone(t), d = structuredClone(t);
    let fresh = false;                      // it shows something else now: its icon, title and health are looked up again
    let shut = null;                        // connections to end: true = all of them, or one address

    if ("name" in patch) d.name = String(patch.name || "").trim().slice(0, 60);
    if ("enabled" in patch) { d.enabled = !!patch.enabled; if (!d.enabled) shut = true; }
    if ("ipChecks" in patch) d.ipChecks = patch.ipChecks !== false;
    if ("meta" in patch && t.app) d.meta = cleanMeta(t.app, patch.meta).meta;
    if ("claim" in patch && t.app) { const c = this.checkClaim(port, patch.claim); if (c) d.claim = c; else delete d.claim; }
    if ("publicPort" in patch && t.parent != null) d.publicPort = this.checkPublicPort(t.parent, patch.publicPort, { self: port, app: t.app }).publicPort;

    const newLock = !!patch.password || (patch.lockFrom != null && patch.lockFrom !== "");
    if ("access" in patch || newLock) {
      Object.assign(d, this.checkAccess(d, patch));
      // the door closed, or its lock changed: whoever is inside comes in again (who may, does so by itself)
      if ((was.access === "public" && d.access !== "public") || (was.access === "password" && (d.access === "login" || newLock))) shut = true;
    }

    if (t.kind === "site") {
      if ("site" in patch) {
        const site = parseSite(patch.site);
        if (site.url !== t.site.url) { await this.checkSite(site); d.site = site; d.targetHost = site.host; fresh = true; }
      }
    } else if (t.kind === "clone") {
      // the original's password again (it changed, and the old clone key with it)
      if (patch.sourcePassword) { d.clone.key = await this.cloneApi.key(t.clone.host, patch.sourcePassword); d.clone.lost = null; fresh = true; }
    } else {
      if ("preserveHost" in patch) d.preserveHost = !!patch.preserveHost;
      if (patch.targetHost) d.targetHost = cleanHost(patch.targetHost);
      if (patch.targetPort != null && patch.targetPort !== "") d.targetPort = cleanPort(patch.targetPort);
      const moved = d.targetHost !== t.targetHost || d.targetPort !== t.targetPort, picked = schemeOf(patch.scheme);
      if (moved) this.checkNotUs(d.targetHost, d.targetPort);
      if (picked) { d.scheme = picked; d.autoScheme = false; }
      else if (patch.scheme === "auto" || (moved && d.autoScheme !== false)) {
        d.scheme = await this.detectScheme(d.targetHost, d.targetPort) || d.scheme;       // off right now: what it was
        if (patch.scheme === "auto") d.autoScheme = true;
      }
      if (moved || d.scheme !== t.scheme) fresh = true;
    }

    if (patch.block) {
      const ip = String(patch.block).trim();
      if (!isIP(ip)) throw new Error("Only an IP address can be blocked.");
      if (!d.blocked.includes(ip)) d.blocked.push(ip);
      if (shut !== true) shut = ip;
    }
    if (patch.unblock) d.blocked = d.blocked.filter((ip) => ip !== patch.unblock);

    if ("domains" in patch) {
      const known = new Set(this.extraZones());
      d.domains = [...new Set((Array.isArray(patch.domains) ? patch.domains : []).map((z) => String(z).toLowerCase()))].filter((z) => known.has(z));
      if (!d.domains.length) delete d.domains;
      const hz = d.home && this.zoneOfHome(d.home);
      if (hz && !(d.domains || []).includes(hz) && this.extras.find((x) => x.zone === hz)?.picked) delete d.home;   // unpicked where it lived: back to the main domain
    }
    const rehomed = "domain" in patch && t.parent == null && this.setHome(d, patch.domain);

    // its name: only looked up when it's another one
    let renamed = false;
    if ("sub" in patch) {
      const sub = this.tidySub(patch.sub);
      if ((t.kind === "site" || t.kind === "clone") && this.domain && !sub) throw new Error(`A ${t.kind} needs an address of its own.`);
      if (sub !== (t.sub || null)) { d.sub = await this.checkSub(port, sub); renamed = true; }
    }

    // ---- everything holds: now it happens
    if (renamed && this.domain) await this.unpublish(port);                  // the old name's record goes
    if (this.get(port) !== t) throw new Error("No such tunnel.");            // removed meanwhile
    for (const k of new Set([...Object.keys(was), ...Object.keys(d)])) {     // only what this edit changed: another one may have gone by
      if (JSON.stringify(d[k]) === JSON.stringify(was[k])) continue;
      if (k in d) t[k] = d[k]; else delete t[k];
    }
    if (newLock) this.log("tunnels:", port, "has a new password; whoever had the old one is out");
    if (rehomed) this.log("tunnels:", port, "now lives on", t.home || "the main domain");
    if (renamed) { t.dns = null; this.log("tunnels:", port, "is now at", this.hostFor(port) || `${t.sub || "its default name"} (once a domain is linked)`); }
    const rt = this.runtime(port);
    if (t.publicPort !== was.publicPort) t.dns = null;
    if (t.parent != null && ("enabled" in patch || "publicPort" in patch)) this.onPorts?.();
    if (patch.resetStats) this.resetStats(rt);
    if (shut) this.kick(port, shut === true ? null : shut);
    if (fresh) { rt.title = rt.favicon = null; rt.health.up = null; this.refreshFavicon(port, true); }
    if (fresh || (t.enabled && !was.enabled)) this.healthOne(port);
    if (this.domain && (!t.dns || t.dns.error)) await this.publish(port);
    this.save();
    return this.summary(t);
  }
  // the numbers start over; whoever is connected right now still is
  resetStats(rt) {
    rt.stats = newStats(); rt.recent = []; rt.lat = []; rt.seconds = [];
    for (const [ip, c] of rt.clients) {
      if (c.active > 0) Object.assign(c, { first: now(), requests: 0, bytesIn: 0, bytesOut: 0, ws: 0 });
      else rt.clients.delete(ip);
    }
  }

  // A tunnel's password, handed to another one ({lockFrom: PORT} on create or update):
  // the scrypt hash moves, never the password. From a tunnel that exists, or one
  // removed in the last 15 minutes (a tunnel moved somewhere else is removed first,
  // so its address is free for the new one). Whoever had it unlocked types it once more.
  handOver(from) {
    const n = Number(from), t = this.get(n);
    if (t?.lock) return { ...t.lock };
    const r = this.retired.get(n);
    if (r && Date.now() - r.at < 15 * 60e3) return { ...r.lock };
    throw new Error(`Tunnel ${from} has no password to hand over.`);
  }

  async remove(port) { return this.turn(() => this.removeNow(port)); }
  async removeNow(port) {
    if (this.l4.has(Number(port))) return this.removeL4(this.l4.get(Number(port)));
    const t = this.get(port);
    if (!t) throw new Error("No such tunnel.");
    // the ports on its address go with it
    for (const c of [...this.tunnels.values()]) if (c.parent === t.port) await this.removeNow(c.port);
    if (t.lock) {
      for (const [k, v] of this.retired) if (Date.now() - v.at > 15 * 60e3) this.retired.delete(k);
      this.retired.set(t.port, { lock: t.lock, at: Date.now() });
    }
    this.kick(port, null);
    const host = this.hostFor(t.port);         // its name, while the tunnel (and its sub) still exists
    this.tunnels.delete(t.port);
    this.live.delete(t.port);
    try { if (existsSync(this.file(`favicons/${t.port}`))) unlinkSync(this.file(`favicons/${t.port}`)); } catch { /* ignore */ }
    this.save();
    const dns = t.parent != null ? "none" : await this.unpublish(t.port, host);
    if (t.parent != null) this.onPorts?.();
    this.log("tunnels: removed", t.port, host || "", "dns", dns);
    return { removed: t.port, dns };
  }

  // Give a tunnel its public name: a DNS record on the linked domain, or a
  // quick tunnel of its own.
  async publish(port) {
    const t = this.get(port);
    if (!t) return;
    if (t.parent != null) { t.dns = { name: this.hostFor(port), ok: true, port: true }; return; }          // its parent's name: nothing to publish
    if (!this.domain) { t.dns = null; this.quick?.start(port); return; }
    try {
      if (this.frontMode) {
        // a Custom Domain of the Worker, with its own certificate
        const host = this.hostFor(port), { script } = await this.ensureFront();
        await this.front.addDomain(host, script);
        t.dns = { name: host, front: true, ok: true, ready: false };
        this.watchFront(port);
        return;
      }
      if (this.wildcard) {
        // nothing per tunnel: the one wildcard record (made once) answers for it
        const w = await this.ensureWildcard();
        t.dns = { id: w.id, name: this.hostFor(port), wildcard: w.name, ok: true, ...(w.ready ? {} : { ready: false }) };
        if (!w.ready) this.watchDns(port);
        return;
      }
      t.dns = await this.dnsCreate(this.hostFor(port));
      if (t.dns.created) { t.dns.ready = false; delete t.dns.created; this.watchDns(port); }
    } catch (e) {
      t.dns = { error: e.message };
      this.log("tunnels: DNS create failed for", port, e.message);
    }
  }
  async unpublish(port, host) {
    if (!this.domain) { this.quick?.stop(port); return "none"; }
    if (this.frontMode) {
      try { const { account, zone } = this.cf(); this.front.accountId = account; this.front.zoneId = zone; } catch { /* the call below says why */ }
      try { return (await this.front.removeDomain(host || this.hostFor(port))) ? "deleted" : "none"; }
      catch (e) { this.log("tunnels: couldn't remove", host || this.hostFor(port), "from the Worker:", e.message); return "error: " + e.message; }
    }
    if (this.wildcard) return "none";          // the wildcard stays for the others
    try { return await this.dnsDelete(host || this.hostFor(port)); } catch (e) { return "error: " + e.message; }
  }
  get frontMode() { return this.wildcard && this.naming.certs === "worker"; }
  // The Worker, deployed once per run (and again when the dashboard's name changes).
  async ensureFront() {
    const { account, zone } = this.cf();
    this.front.accountId = account; this.front.zoneId = zone;
    if (!this.front.linked) throw new Error("Connect Cloudflare Workers first (Settings → Domain).");
    return this.front.deploy(this.label, this.domain.mainHost);
  }
  // A new Custom Domain's certificate takes a minute or a few: "on its way" till then.
  watchFront(port) {
    const t0 = now();
    const tick = async () => {
      const t = this.get(port);
      if (!t?.dns?.front || t.dns.ready !== false) return;
      if (await this.front.certReady(t.dns.name)) {
        t.dns.ready = true; t.dns.readyAt = now(); this.save();
        this.log("tunnels:", t.dns.name, "has its certificate after", Math.round((now() - t0) / 1000) + "s");
        return;
      }
      if (now() - t0 > 30 * 60e3) { t.dns.ready = true; this.save(); return; }
      setTimeout(tick, 15000).unref?.();
    };
    setTimeout(tick, 5000).unref?.();
  }
  // A new name exists at Cloudflare within seconds, but a browser that asks for
  // it too early is told "no such name" and believes it for up to 30 minutes.
  // So the tunnel says "DNS on its way" until public resolvers answer for it.
  watchDns(port) {
    const t0 = now();
    const tick = async () => {
      const t = this.get(port);
      if (!t?.dns?.ok || t.dns.ready !== false) return;
      const name = t.dns.name;
      if (await this.dnsAnswers(name)) {
        t.dns.ready = true; t.dns.readyAt = now(); this.save();
        if (this._wild && t.dns.wildcard === this._wild.name) this._wild.ready = true;     // the next tunnel needn't wait
        this.log("tunnels:", name, "answers on public DNS after", Math.round((now() - t0) / 1000) + "s");
        return;
      }
      if (now() - t0 > 15 * 60e3) { t.dns.ready = true; this.save(); return; }      // stop asking; it is surely there
      setTimeout(tick, now() - t0 < 60e3 ? 3000 : 15000).unref?.();
    };
    setTimeout(tick, 1500).unref?.();
  }
  // Records Burrow made whose tunnel is gone (removed by an older version that
  // looked for the wrong name): take them down.
  async sweepDns() {
    if (!this.domain) return;
    const content = `${this.domain.tunnelId}.cfargotunnel.com`;
    const mine = this.frontMode ? new Set() : this.wildcard ? new Set([this.wildcardName()]) : new Set([...this.tunnels.keys()].map((p) => this.hostFor(p)));
    const recs = [...await this.cfApi("GET", "/dns_records?type=CNAME&per_page=1000"),
                  ...(await this.cfApi("GET", "/dns_records?type=A&per_page=1000")).filter((r) => r.type === "A" && r.comment === DNS_COMMENT),
                  ...(await this.cfApi("GET", "/dns_records?type=AAAA&per_page=1000")).filter((r) => r.type === "AAAA" && r.comment === DNS_COMMENT)];
    for (const r of recs) {
      const relayRec = r.type === "A" || r.type === "AAAA";
      if ((!relayRec && r.content !== content) || r.comment !== DNS_COMMENT || mine.has(r.name) || r.name === this.domain.mainHost) continue;
      await this.cfApi("DELETE", `/dns_records/${r.id}`);
      this.log("tunnels: removed a leftover DNS record:", r.name);
    }
  }

  // ------------------------------------------------------------- one wildcard record
  // The one wildcard record for every tunnel. {id, name, content, ready}
  wildTarget() {
    const ip = (a) => ({ type: isIP(a) === 6 ? "AAAA" : "A", content: a, proxied: false });
    if (this.naming.certs === "self") {
      const t = this.edge.target();
      if (!t) throw new Error("Waiting for this machine's public address.");
      return ip(t.ip);
    }
    if (this.naming.certs === "relay") return ip(this.naming.relay);
    return { type: "CNAME", content: `${this.domain.tunnelId}.cfargotunnel.com`, proxied: true };
  }
  async ensureWildcard() {
    const name = this.wildcardName(), want = this.wildTarget();
    if (this._wild?.name === name && this._wild.content === want.content) return this._wild;
    const rec = await this.dnsUpsert(name, want);
    this._wild = { id: rec.id, name, content: want.content, ready: !rec.created };
    if (rec.created) this.log("tunnels: one wildcard record now serves every tunnel:", name);
    return this._wild;
  }
  // The edge says the record should point elsewhere (this machine <-> the backup relay).
  async repointWildcard() {
    if (!this.selfCerts || !this.domain) return;
    try {
      const before = this._wild?.content;
      const w = await this.ensureWildcard();
      if (before !== w.content) this.log(`tunnels: ${w.name} points at ${w.content}`);
      for (const t of this.tunnels.values()) if (t.dns?.wildcard) t.dns = { id: w.id, name: t.dns.name, wildcard: w.name, ok: true };
    } catch (e) { this.log("tunnels: couldn't move the wildcard record:", e.message); }
  }
  // An older install's two-level wildcard: does Cloudflare's certificate cover
  // it (Advanced Certificate Manager)? Then it stays there; if not, this
  // machine takes over.
  async resolveAuto() {
    if (this.naming.certs !== "auto") return;
    const covered = this.domain && this.wildcard ? await this.certCovers(`burrow-check.${this.wbase}`).catch(() => false) : true;
    this.naming = { ...this.naming, certs: covered ? "cloudflare" : "self" };
    if (this.wildcard) this.log("tunnels:", covered ? "Cloudflare's certificate covers" : "this machine holds the certificate for", this.wildcardName());
    this.onNaming?.(this.naming);
    this.syncEdge();
    if (!covered) this.edge.ensureCert().then(() => this.repointWildcard()).catch(() => { /* edge.error says why */ });
  }
  // Does Cloudflare's edge hold a certificate for `host`? Asks the edge itself
  // (through the dashboard's own name, which is surely proxied there).
  certCovers(host) {
    return new Promise((resolve) => {
      const sock = tlsConnect({ host: this.domain.mainHost, port: 443, servername: host, rejectUnauthorized: false, timeout: 8000 }, () => {
        const sans = String(sock.getPeerCertificate()?.subjectaltname || "").split(/,\s*/).map((s) => s.replace(/^DNS:/, "").toLowerCase());
        sock.destroy();
        resolve(sans.some((n) => n === host || (n.startsWith("*.") && host.endsWith(n.slice(1)) && !host.slice(0, -n.length + 1).includes("."))));
      });
      sock.on("error", () => resolve(false));
      sock.on("timeout", () => { sock.destroy(); resolve(false); });
    });
  }
  // One request through the Worker (aegis/server.mjs counts them as they arrive).
  countFront() {
    const d = new Date().toISOString().slice(0, 10);
    if (this.frontDay.day !== d) this.frontDay = { day: d, n: 0 };
    this.frontDay.n++;
    this.frontDayDirty = true;
  }
  frontToday() {
    const d = new Date().toISOString().slice(0, 10);
    const n = this.frontDay.day === d ? this.frontDay.n : 0;
    const reset = Date.UTC(new Date().getUTCFullYear(), new Date().getUTCMonth(), new Date().getUTCDate() + 1);
    return { day: d, n, limit: WORKER_DAILY_LIMIT, reset };
  }
  saveFrontDay() {
    if (!this.frontDayDirty) return;
    this.frontDayDirty = false;
    try { mkdirSync(join(this.dataDir, "cf"), { recursive: true }); writeFileSync(this.frontDayFile, JSON.stringify(this.frontDay)); } catch { /* next time */ }
  }
  namingInfo() {
    return { ...this.naming, active: this.wildcard, zone: this.parent, label: this.label,
             example: this.domain ? (this.naming.mode === "wildcard" ? `radio.${this.wbase}` : `tunnel-3000-${this.label}.${this.parent}`) : null,
             record: this.wildcard ? this.wildcardName() : null, relay: this.naming.relay,
             edge: this.selfCerts ? this.edge.state() : null,
             front: { linked: this.front.linked, script: this.front.deployed?.script || null, error: this.front.error,
                      today: this.frontMode ? this.frontToday() : null } };
  }
  // The relay's question before it fetches a certificate: is this one of ours?
  // (The backup relay asks too: it serves the names while this machine can't.)
  relayAsk(host) {
    if (!this.wildcard || !this.naming.relay || this.naming.certs === "cloudflare" || this.naming.certs === "worker") return false;
    const port = this.matchHost(host);
    return port !== null && !!this.get(port)?.enabled;
  }
  // Switch between a record per tunnel and one wildcard (or change the prefix).
  // Every tunnel moves to its new name; the records of the old way go.
  async setNaming(next, { force = false } = {}) {
    const naming = cleanNaming(next);
    if (!this.domain) throw new Error("Link a domain first: without one, tunnels get trycloudflare.com names.");
    if (naming.mode === "wildcard") {
      const base = naming.prefix ? `${naming.prefix}.${this.parent}` : this.parent;
      if (naming.certs === "cloudflare" && !force && !(await this.certCovers(`burrow-check.${base}`))) {
        const e = new Error(`Cloudflare's certificate for ${this.parent} doesn't cover *.${base}, so browsers would refuse those addresses. ` +
          `Let this machine hold the certificate instead (free, from Let's Encrypt), order one from Cloudflare (Advanced Certificate Manager, paid), or leave the prefix empty to use *.${this.parent}, which the free certificate covers.`);
        e.code = "cert";
        throw e;
      }
      if (naming.certs === "self") {
        // this machine takes the visitors only once the user has agreed to forward port 443 to it
        const wasHome = this.wildcard && this.naming.certs === "self" && this.naming.route === "home";
        if (naming.route === "home" && !wasHome && next?.accept !== true) {
          const e = new Error("This machine only works with TCP port 443 forwarded to it on your router, which Aegis won't do for you. Confirm that you'll set it up (and what it means), or use your VPS.");
          e.code = "accept";
          throw e;
        }
        // the certificate first: nothing moves unless it came
        this.edge.use(base, naming.relay, this.checkName(), naming.route);
        try {
          await this.edge.ensureCert({ force: true });
          if (naming.route === "home") {
            await this.edge.refreshIp();
            await this.edge.check();
            if (!this.edge.target()) throw new Error("Couldn't find this machine's public address.");
          }
        } catch (e) {
          this.syncEdge();
          const err = new Error(`No certificate for *.${base}: ${e.message}`);
          err.code = "acme";
          throw err;
        }
        // the VPS gets linked, checked and handed the certificate before the record moves there
        if (naming.route === "vps" && this.beforeVps) {
          try { await this.beforeVps(naming); }
          catch (e) { this.syncEdge(); const err = new Error(e.message); err.code = "relay"; throw err; }
        }
      }
    }
    if (naming.mode === "wildcard" && naming.certs === "worker") {
      try {
        const { account, zone } = this.cf();
        this.front.accountId = account; this.front.zoneId = zone;
        if (!this.front.linked) throw new Error("connect Cloudflare Workers first.");
        await this.front.deploy(this.label, this.domain.mainHost);
      } catch (e) { const err = new Error(`The Worker isn't ready: ${e.message}`); err.code = "front"; throw err; }
    }
    const before = { ...this.naming };
    const leavingFront = this.frontMode && !(naming.mode === "wildcard" && naming.certs === "worker");
    // check every name against the new way first: nothing changes unless all of them can move
    // (the Worker's own records don't count: they go with its Custom Domains, below)
    this.naming = naming;
    try {
      if (this.wildcard) for (const t of this.tunnels.values()) {
        if (!t.sub) continue;
        try { await this.checkSub(t.port, t.sub, { ignoreFront: leavingFront }); } catch (e) { throw new Error(`${t.sub} (tunnel-${t.port}): ${e.message}`); }
      }
    } catch (e) { this.naming = before; this.syncEdge(); throw e; }
    this.naming = before;
    if (leavingFront) {
      // the Worker's Custom Domains go, every one (old names too): their records would shadow the new way
      let gone;
      try {
        // which account and zone: only set when the Worker was deployed in this run (accounts/null otherwise)
        const { account, zone } = this.cf();
        this.front.accountId = account; this.front.zoneId = zone;
        gone = await this.front.removeAll();
      }
      catch (e) {
        this.syncEdge();
        for (const port of this.tunnels.keys()) await this.publish(port);          // put back what did go
        throw new Error(`Couldn't remove the Worker's names from Cloudflare (${e.message}); nothing was moved.`);
      }
      if (gone.length) this.log("tunnels: removed the Worker's names:", gone.join(", "));
      // Cloudflare drops their records a moment later: wait for that, so the wildcard isn't shadowed
      for (let i = 0; i < 45; i++) {
        const left = (await this.cfApi("GET", "/dns_records?type=AAAA&per_page=1000")).filter((r) => TunnelManager.isFrontRecord(r) && gone.includes(r.name));
        if (!left.length) break;
        await new Promise((r) => setTimeout(r, 2000));
      }
    }
    this.naming = naming;
    this._wild = null;
    this.syncEdge();
    for (const port of this.tunnels.keys()) { const t = this.get(port); t.dns = null; await this.publish(port); }
    this.save();
    this.onNaming?.(this.naming);
    await this.sweepDns().catch((e) => this.log("tunnels: DNS sweep failed:", e.message));
    this.log("tunnels: addresses are now", this.pattern());
    return this.namingInfo();
  }
  // A domain was just linked: every tunnel gets its record.
  async publishAll() {
    for (const port of this.tunnels.keys()) await this.publish(port);
    this.save();
  }
  // The domain is about to be unlinked: take every record down first.
  async unpublishAll() {
    for (const port of this.tunnels.keys()) {
      await this.unpublish(port);
      const t = this.get(port);
      if (t) t.dns = null;
    }
    this.save();
  }

  kick(port, ip) {
    if (this.l4.has(Number(port))) return this.l4Kick?.(Number(port), ip || null) || 0;
    const rt = this.live.get(Number(port));
    if (!rt) return 0;
    let n = 0;
    for (const c of rt.clients.values()) {
      if (ip && c.ip !== ip) continue;
      for (const s of c.sockets) { try { s.destroy(); n++; } catch { /* gone */ } }
      c.sockets.clear();
    }
    return n;
  }

  // ------------------------------------------------------------- raw TCP and UDP (burrow/l4.mjs)
  //   create  {kind: "tcp"|"udp", publicPort, targetHost?, targetPort?, access?: "public"|"allowlist", allow?: [cidr], limits?, name?, sub?}
  //   update  any of those but kind, and {enabled, resetStats}
  async createL4(spec) {
    const env = this.l4Env();
    if (!env.host) throw new Error(L4_NO_VPS);
    if (this.l4.size >= 64) throw new Error("That's 64 TCP and UDP tunnels already, as many as your VPS's agent carries. Remove one first.");
    const c = cleanL4(spec, null, { env, taken: (kind, p) => this.l4Taken(kind, p, null) });
    const sub = this.l4Sub(spec.sub);
    await this.checkL4Port(c, null);
    const { low, ...fields } = c;
    const t = { port: this.freeKey(), ...fields, sub, enabled: true, created: now() };
    this.l4.set(t.port, t);
    this.l4Live(t.port);
    this.save();
    this.log("tunnels: created", t.port, "->", `${t.kind}://${t.targetHost}:${t.targetPort}`, "on the VPS's port", t.publicPort, t.access === "public" ? "public" : `for ${t.allow.length} address range(s)`);
    this.onL4?.();
    return this.l4Summary(t);
  }
  async updateL4(t, patch) {
    if (["kind", "publicPort", "targetHost", "targetPort", "access", "allow", "limits"].some((k) => k in patch)) {
      const c = cleanL4(patch, t, { env: this.l4Env(), taken: (kind, p) => this.l4Taken(kind, p, t.port) });
      await this.checkL4Port(c, t);
      const { low, name, ...fields } = c;
      Object.assign(t, fields);
    }
    if ("name" in patch) t.name = String(patch.name || "").slice(0, 60);
    if ("sub" in patch) t.sub = this.l4Sub(patch.sub);
    if ("enabled" in patch) { t.enabled = !!patch.enabled; if (!t.enabled) this.l4Kick?.(t.port, null); }
    if (patch.resetStats) this.l4live.delete(t.port);
    this.save();
    this.onL4?.();
    return this.l4Summary(t);
  }
  async removeL4(t) {
    this.l4.delete(t.port);
    this.l4live.delete(t.port);
    this.save();
    this.l4Kick?.(t.port, null);
    this.onL4?.();
    this.log("tunnels: removed", t.port, `(${t.kind}, the VPS's port ${t.publicPort})`);
    return { removed: t.port, dns: "none" };
  }
  // why that port can't be this tunnel's (another's has it), or null
  l4Taken(kind, port, self) {
    for (const x of this.l4.values()) if (x.port !== self && x.kind === kind && x.publicPort === port) return `Port ${port}/${kind} on your VPS is already ${x.name ? `"${x.name}"` : `tunnel ${x.port}`}'s.`;
    if (kind === "tcp" && this.portsSupport().via === "relay" && this.publicPorts().includes(port)) return `Port ${port} is a website tunnel's (name:${port}) on your VPS.`;
    return null;
  }
  // A port below 1024 is only taken once the VPS says it's free there; any other is
  // asked about when the VPS can be (else its listener says how it went, later).
  async checkL4Port(c, was) {
    if (was && was.publicPort === c.publicPort) return;
    if (this.beforeL4) return this.beforeL4({ kind: c.kind, publicPort: c.publicPort, low: c.low, key: was?.port ?? null });
    if (c.low) throw new Error("Ports below 1024 are only taken once your VPS says the port is free there, and it can't be asked right now. Pick a port from 1024 to 65535, or try again once it's connected.");
  }
  // a name for the address (<sub>.<zone>:<port>): nothing routes by it, so it only has to look right
  l4Sub(sub) {
    if (sub == null || sub === "") return null;
    let s = String(sub).trim().toLowerCase().replace(/\.$/, "");
    if (this.domain && s.endsWith("." + this.wbase)) s = s.slice(0, -this.wbase.length - 1);
    if (!SUB_RE.test(s)) throw new Error("A name is 1-40 letters, digits and dashes (not at the ends), like mc.");
    return s;
  }
  // <sub>.<zone>:<port>, while the wildcard points at the VPS (any name under it reaches it, on any port)
  l4Named(t) {
    const n = this.naming, env = this.l4Env();
    if (!t.sub || !this.wildcard || !n.relay || n.relay !== env.host) return null;
    if (n.certs !== "relay" && !(n.certs === "self" && n.route === "vps")) return null;
    return `${t.sub}.${this.wbase}:${t.publicPort}`;
  }
  l4Live(key) {
    if (!this.l4live.has(key)) this.l4live.set(key, { open: 0, total: 0, bytesIn: 0, bytesOut: 0, failed: 0, dropped: 0, last: null, peers: new Map() });
    return this.l4live.get(key);
  }
  // for the stream home: the tunnel a connection is for, while it's on
  l4Target(key) { const t = this.l4.get(Number(key)); return t && t.enabled ? t : null; }
  l4Wanted() { for (const t of this.l4.values()) if (t.enabled) return true; return false; }
  // what the agent is told (POST /l4): every tunnel that's on, and the SSH port it must leave alone
  l4Table() {
    const env = this.l4Env();
    return { tunnels: [...this.l4.values()].filter((t) => t.enabled).sort((a, b) => a.port - b.port)
               .map((t) => ({ key: t.port, kind: t.kind, port: t.publicPort, allow: t.access === "public" ? null : t.allow, limits: t.limits })),
             reserved: [Number(env.sshPort) || 22] };
  }
  // the agent's answer ({home, listeners}), or {error}
  setL4Agent(r) {
    this.l4Agent = r && r.listeners ? { at: now(), listeners: r.listeners, home: r.home || null, error: null }
      : { at: now(), listeners: {}, home: null, error: r?.error || "no answer from your VPS" };
  }
  listL4() { return [...this.l4.values()].sort((a, b) => a.port - b.port).map((t) => this.l4Summary(t)); }
  l4Status() {
    const env = this.l4Env();
    return { vps: env.host || null, agent: { at: this.l4Agent.at, error: this.l4Agent.error, home: this.l4Agent.home }, link: this.l4LinkView?.() || null,
             defaults: L4_LIMITS, note: L4_NO_LOGIN };
  }
  l4Summary(t) {
    const env = this.l4Env(), rt = this.l4Live(t.port), A = this.l4Agent, l = A.listeners?.[t.port];
    const host = env.host ? (isIP(env.host) === 6 ? `[${env.host}]` : env.host) : null;
    const address = host ? `${host}:${t.publicPort}` : null, named = this.l4Named(t);
    const listener = !t.enabled ? { state: "off", error: null }
      : l ? { state: l.state, error: l.error || null, open: l.open, conns: l.conns, refused: l.refused, limited: l.limited, offline: l.offline,
              dropped: l.dropped, bytesIn: l.bytesIn, bytesOut: l.bytesOut, last: l.last, at: A.at }
      : { state: A.error ? "error" : "pending", error: A.error || null, at: A.at };
    const th = isIP(t.targetHost) === 6 ? `[${t.targetHost}]` : t.targetHost;
    return {
      port: t.port, kind: t.kind, name: t.name, sub: t.sub || null, enabled: t.enabled, created: t.created, via: "relay",
      publicPort: t.publicPort, targetHost: t.targetHost, targetPort: t.targetPort, target: `${t.kind}://${th}:${t.targetPort}`,
      url: null, host: address, address, named, addresses: [address, named].filter(Boolean),
      access: t.access, allow: t.allow, limits: t.limits,
      listener,
      live: { open: rt.open, total: rt.total, bytesIn: rt.bytesIn, bytesOut: rt.bytesOut, failed: rt.failed, dropped: rt.dropped, last: rt.last, peers: rt.peers.size },
    };
  }
  l4Details(t) {
    const rt = this.l4Live(t.port);
    return { ...this.l4Summary(t), note: L4_NO_LOGIN,
             clientList: [...rt.peers.values()].map((p) => ({ ...p })).sort((a, b) => (b.open - a.open) || (b.last - a.last)).slice(0, 200) };
  }

  // ------------------------------------------------------------- views
  summary(t) {
    const rt = this.runtime(t.port);
    const m = minuteOf(now());
    const recentMin = rt.stats.minutes.filter((b) => b.k > m - 5);
    const reqPerMin = recentMin.length ? recentMin.reduce((a, b) => a + b.req, 0) / Math.min(5, Math.max(1, m - recentMin[0].k + 1)) : 0;
    const spark = [];
    const byMin = new Map(rt.stats.minutes.map((b) => [b.k, b]));
    for (let i = 59; i >= 0; i--) spark.push(byMin.get(m - i)?.req || 0);
    const online = [...rt.clients.values()].filter((c) => c.active > 0 || now() - c.last < 120000).length;
    const quick = this.domain ? null : this.quick?.status(t.port);
    // where it lives: its name there is its address, and the main domain's name joins the others
    const home = this.homeHost(t), main = this.hostFor(t.port);
    const also = home ? [{ zone: this.domainChoices()[0].zone, host: main, url: `https://${main}`, main: true }, ...this.alsoFor(t).filter((a) => a.host !== home)] : this.alsoFor(t);
    return {
      port: t.port, url: home ? `https://${home}` : this.urlFor(t.port), host: home || main, mode: this.mode,
      home: t.home || null, mainHost: main,
      quick: quick ? { state: quick.state, error: quick.error } : null,
      kind: t.kind || "port", site: t.site ? { provider: t.site.provider, url: t.site.url } : null,
      clone: t.clone ? { url: t.clone.url, host: t.clone.host, access: t.clone.access, name: t.clone.name, lost: t.clone.lost || null } : null,
      target: t.site ? t.site.url : t.clone ? t.clone.url : `${t.scheme}://${hostPort(t.targetHost, t.targetPort)}`, targetHost: t.targetHost, targetPort: t.targetPort,
      parent: t.parent ?? null, publicPort: t.publicPort ?? null,
      scheme: t.scheme, autoScheme: t.autoScheme === true, name: t.name, sub: t.sub || null, title: rt.title, access: t.access, preserveHost: t.preserveHost, ipChecks: t.ipChecks !== false,
      locked: !!t.lock, lockSet: t.lock?.set || null, app: t.app || null, meta: t.meta || null, claim: t.claim || null,
      // if this machine is down (burrow/standby.mjs): never the fallback's own password hash
      fallback: t.fallback ? { kind: t.fallback.kind, dir: t.fallback.dir || "", title: t.fallback.title || "", message: t.fallback.message || "",
                               hasPassword: !!t.fallback.lock, status: t.fallback.status || null } : null,
      enabled: t.enabled, created: t.created, blocked: t.blocked, dns: t.dns,
      also, domains: t.domains || [], pickable: this.domain ? this.extras.filter((d) => d.picked).map((d) => d.zone) : [],
      favicon: rt.favicon ? `/__gate/api/tunnels/${t.port}/favicon?v=${rt.favicon.at}` : null,
      health: { up: rt.health.up, ms: rt.health.ms, checked: rt.health.checked },
      totals: { requests: rt.stats.requests, bytesIn: rt.stats.bytesIn, bytesOut: rt.stats.bytesOut,
                errors: rt.stats.errors, ws: rt.stats.ws, last: rt.stats.last },
      active: rt.inflight + rt.wsActive, wsActive: rt.wsActive, reqPerMin: Math.round(reqPerMin * 10) / 10,
      clients: rt.clients.size, online, spark,
    };
  }

  details(port) {
    if (this.l4.has(Number(port))) return this.l4Details(this.l4.get(Number(port)));
    const t = this.get(port);
    if (!t) return null;
    const rt = this.runtime(t.port);
    const m = minuteOf(now()), s = secondOf(now());
    const byMin = new Map(rt.stats.minutes.map((b) => [b.k, b]));
    const minutes = [];
    for (let i = MINUTES - 1; i >= 0; i--) {
      const b = byMin.get(m - i);
      minutes.push({ t: (m - i) * 60000, req: b?.req || 0, inB: b?.inB || 0, outB: b?.outB || 0, err: b?.err || 0,
                     lat: b && b.latN ? Math.round(b.latSum / b.latN) : null });
    }
    const bySec = new Map(rt.seconds.map((b) => [b.k, b]));
    const seconds = [];
    for (let i = 59; i >= 0; i--) { const b = bySec.get(s - i); seconds.push({ t: (s - i) * 1000, req: b?.req || 0, outB: b?.outB || 0 }); }
    const clients = [...rt.clients.values()].map(({ sockets, ...c }) => c)
      .sort((a, b) => (b.active - a.active) || (b.last - a.last)).slice(0, 200);
    return {
      ...this.summary(t),
      status: rt.stats.status, first: rt.stats.first,
      latency: { p50: percentile(rt.lat, 50), p95: percentile(rt.lat, 95), p99: percentile(rt.lat, 99) },
      minutes, seconds, clientList: clients, recent: rt.recent.slice(-100).reverse(),
      healthHistory: rt.health.history.slice(-40), healthSince: rt.health.since,
      homes: t.parent == null ? this.domainChoices() : [],
    };
  }

  // ------------------------------------------------------------- traffic
  client(rt, req) {
    const ip = String(req.headers["cf-connecting-ip"] || req.socket.remoteAddress || "?");
    let c = rt.clients.get(ip);
    if (!c) {
      if (rt.clients.size >= MAX_CLIENTS) {
        const oldest = [...rt.clients.values()].filter((x) => !x.active).sort((a, b) => a.last - b.last)[0];
        if (oldest) rt.clients.delete(oldest.ip);
      }
      c = { ip, country: "", agent: "", first: now(), last: now(), requests: 0, bytesIn: 0, bytesOut: 0, ws: 0, active: 0, sockets: new Set() };
      rt.clients.set(ip, c);
    }
    c.country = String(req.headers["cf-ipcountry"] || c.country || "");
    if (req.headers["user-agent"]) c.agent = parseUA(req.headers["user-agent"]);
    c.last = now();
    return c;
  }

  record(rt, c, { method, path, status, ms, inB, outB, error }) {
    const st = rt.stats, t = now();
    st.requests++; st.bytesIn += inB; st.bytesOut += outB;
    if (!st.first) st.first = t;
    st.last = t;
    const cls = status ? `${Math.floor(status / 100)}xx` : null;
    if (cls && st.status[cls] !== undefined) st.status[cls]++;
    if (error || status >= 500) st.errors++;
    const mb = bucket(st.minutes, null, minuteOf(t), MINUTES);
    mb.req++; mb.inB += inB; mb.outB += outB; if (error || status >= 500) mb.err++;
    if (ms != null) { mb.latSum += ms; mb.latN++; rt.lat.push(ms); if (rt.lat.length > LAT_SAMPLES) rt.lat.shift(); }
    const sb = bucket(rt.seconds, null, secondOf(t), SECONDS);
    sb.req++; sb.outB += outB;
    c.requests++; c.bytesIn += inB; c.bytesOut += outB;
    rt.recent.push({ t, ip: c.ip, country: c.country, method, path: String(path).slice(0, 160), status: status || 0, ms, bytes: outB, error: error || undefined });
    if (rt.recent.length > RECENT) rt.recent.shift();
  }

  // A site's path: its pages live under base (/project/), ours start at /.
  // Absolute links the site makes itself (/project/x) are kept as they are.
  sitePath(t, p) {
    const base = t.site.base;
    if (base === "/" || p === base.slice(0, -1) || p.startsWith(base) || p.startsWith(base.slice(0, -1) + "?")) return p;
    return base + p.replace(/^\//, "");
  }
  // ...and the way back, for a redirect: https://you.github.io/project/x -> /x
  siteLocation(t, loc) {
    try {
      const u = new URL(loc, `https://${t.site.host}/`);
      if (u.hostname !== t.site.host) return loc;
      let p = u.pathname;
      if (t.site.base !== "/" && (p + "/").startsWith(t.site.base)) p = "/" + p.slice(t.site.base.length);
      return p + u.search + u.hash;
    } catch { return loc; }
  }
  siteHeaders(t, req) {
    const h = {};
    // nothing about the visitor or Cloudflare goes on to GitHub or GitLab
    for (const [k, v] of Object.entries(req.headers)) if (!/^(cf-|x-forwarded-|x-real-ip$|true-client-ip$|cdn-loop$)/i.test(k)) h[k] = v;
    h.host = t.site.host;
    const pub = `https://${String(req.headers.host || "").toLowerCase()}`, up = `https://${t.site.host}`;
    if (h.origin && h.origin.toLowerCase() === pub) h.origin = up;
    if (h.referer && (h.referer.toLowerCase() + "/").startsWith(pub + "/")) h.referer = up + this.sitePath(t, h.referer.slice(pub.length) || "/");
    return h;
  }

  // a clone: the original's own name, its clone key, and nothing about the visitor
  cloneHeaders(t, req) {
    const h = {};
    for (const [k, v] of Object.entries(req.headers)) if (!/^(cf-|x-forwarded-|x-real-ip$|true-client-ip$|cdn-loop$|x-burrow-clone$)/i.test(k)) h[k] = v;
    h.host = t.clone.host;
    const pub = `https://${String(req.headers.host || "").toLowerCase()}`, up = `https://${t.clone.host}`;
    if (h.origin && h.origin.toLowerCase() === pub) h.origin = up;
    if (h.referer && (h.referer.toLowerCase() + "/").startsWith(pub + "/")) h.referer = up + h.referer.slice(pub.length);
    if (t.clone.key) h[CLONE_HEADER] = t.clone.key;
    return h;
  }
  // the original's absolute redirects and cookies, made ours
  cloneLocation(t, loc) {
    try {
      const u = new URL(loc, `https://${t.clone.host}/`);
      return u.hostname === t.clone.host && (u.port === "" || u.port === "443") ? u.pathname + u.search + u.hash : loc;
    } catch { return loc; }
  }
  cloneCookies(t, list) {
    const host = t.clone.host;
    return [].concat(list).map((c) => String(c).replace(/;\s*domain=\.?([^;]*)/ig, (all, d) => (host === d.toLowerCase() || host.endsWith("." + d.toLowerCase()) ? "" : all)));
  }
  // The original's gate turned the clone away: its password changed (the key with
  // it), or it went behind its owner's login. Noted on the tunnel for the dashboard.
  cloneLost(t, why) {
    if (t.clone.lost?.why === why) return;
    t.clone.lost = { why, at: now() };
    this.log("tunnels:", t.port, "the original", t.clone.host, "turned its clone away:", why);
    this.save();
  }
  cloneBack(t) { if (t.clone.lost) { t.clone.lost = null; this.save(); } }
  // what the gate shows for it (trouble, in proxy())
  lostTrouble(t) {
    const why = t.clone.lost?.why === "login" ? "is behind its owner's Aegis login now, so it can't be cloned any more"
      : "has a new password. Whoever runs this clone can type it under Burrow to bring it back";
    return { code: "CLONE-CUT-OFF", title: "This clone is cut off", sub: "The original turned it away", text: `The link it copies ${why}.`,
             owner: { text: `The original is <code>${t.clone.host.replace(/[<>&"]/g, "")}</code>.`, todo: [t.clone.lost?.why === "login" ? "Ask its owner to give it a password instead, or remove this clone." : "Type the new password on this tunnel under Burrow."] } };
  }

  upstreamHeaders(t, req, extra) {
    if (t.kind === "site") return this.siteHeaders(t, req);
    if (t.kind === "clone") return this.cloneHeaders(t, req);
    const h = { ...req.headers, ...extra };
    delete h[CLONE_HEADER];
    if (!t.preserveHost) {
      h.host = hostPort(t.targetHost, t.targetPort);
      // Apps compare Origin/Referer with Host (CSRF and WebSocket checks), so
      // rewrite our public origin to the upstream one, as Host was.
      const pub = `https://${String(req.headers.host || "").toLowerCase()}`;
      const upOrigin = `${t.scheme}://${h.host}`;
      if (h.origin && h.origin.toLowerCase() === pub) h.origin = upOrigin;
      if (h.referer && (h.referer.toLowerCase() + "/").startsWith(pub + "/")) h.referer = upOrigin + h.referer.slice(pub.length);
    }
    h["x-forwarded-for"] = String(req.headers["cf-connecting-ip"] || req.socket.remoteAddress || "");
    h["x-forwarded-proto"] = "https";
    h["x-forwarded-host"] = req.headers.host || "";
    return h;
  }

  // HTTP request to a tunnel host that is allowed through (auth done by caller)
  // trouble(status, what): the gate's page (or JSON) for something that went wrong, as burrow/trouble.mjs puts it
  proxy(port, req, res, { stripCookie, trouble }) {
    trouble ||= (st, o) => { res.writeHead(st, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }); res.end(`${o.title}. ${o.text}\n`); };
    const t = this.get(port), rt = this.runtime(port);
    const c = this.client(rt, req);
    if (t.blocked.includes(c.ip)) return trouble(403, { code: "BLOCKED", stop: "gate", title: "Access blocked", sub: "Turned you away", text: "The owner of this site blocked your address. If that's a mistake, send them the details below.", ip: c.ip, again: false, why: "blocked on this tunnel" });
    const started = now();
    let inB = 0, outB = 0, done = false, status = 0;
    rt.inflight++; c.active++;
    c.sockets.add(req.socket);
    const finish = (error) => {
      if (done) return; done = true;
      rt.inflight--; c.active = Math.max(0, c.active - 1);
      c.sockets.delete(req.socket);
      this.record(rt, c, { method: req.method, path: req.url, status, ms: now() - started, inB, outB, error });
    };
    const headers = this.upstreamHeaders(t, req, {});
    const cookie = stripCookie(headers.cookie);
    if (cookie) headers.cookie = cookie; else delete headers.cookie;
    const site = t.kind === "site", clone = t.kind === "clone";
    const mod = t.scheme === "https" ? httpsRequest : httpRequest;
    const answered = (upRes) => {
      status = upRes.statusCode;
      upRes.socket?.setTimeout(0);           // it's answering: a quiet stream may be as quiet as it likes
      upRes.on("error", () => { finish("upstream reset"); res.destroy(); });      // the rest won't come: say so, don't leave the visitor waiting
      if (clone) {
        const locked = upRes.headers["x-burrow-gate"];
        if (locked === "password" || locked === "login") {
          this.cloneLost(t, locked);
          upRes.resume(); status = 502;
          trouble(502, { ...this.lostTrouble(t), stop: "app", why: "the original turned the clone away" });
          return finish("original turned the clone away");
        }
        this.cloneBack(t);
      }
      const out = { ...upRes.headers };
      for (const k of HOP) delete out[k];
      if (site && out.location) out.location = this.siteLocation(t, out.location);
      if (clone) {
        if (out.location) out.location = this.cloneLocation(t, out.location);
        if (out["set-cookie"]) out["set-cookie"] = this.cloneCookies(t, out["set-cookie"]);
        delete out["strict-transport-security"];    // ours to say, not the original's
      }
      try { res.writeHead(upRes.statusCode, out); }
      catch (e) { upRes.destroy(); return failed(Object.assign(new Error(e.message), { code: "HPE_INVALID_HEADER_TOKEN" })); }
      upRes.on("data", (d) => { outB += d.length; });
      upRes.on("end", () => finish());
      upRes.pipe(res);
    };
    const failed = (e) => {
      if (done) return;
      if (!res.headersSent) {
        const o = appTrouble(e, { scheme: t.scheme, host: t.targetHost, port: t.targetPort });
        status = o.code === "APP-SLOW" ? 504 : 502;
        // down since: when the health check first missed it (it looks every few seconds)
        const since = rt.health.up === false ? rt.health.since : 0;
        trouble(status, { ...o, stop: "app", since, auto: o.code === "APP-MISMATCH" || o.code === "APP-CERTIFICATE" ? 0 : 6, why: `${hostPort(t.targetHost, t.targetPort)}: ${e.code || e.message}` });
      } else res.destroy();
      finish(e.code || e.message);
    };
    // Nothing to send along and nothing changed by asking: such a request may go twice. An app that
    // closes a kept connection just as we use it looks like a crash; a new connection tells.
    const light = /^(GET|HEAD|OPTIONS)$/.test(req.method) && !req.headers["transfer-encoding"] && !(Number(req.headers["content-length"]) > 0);
    let up = null;
    const send = (again) => {
      let mine;
      try {
        mine = up = mod({ host: t.targetHost, port: t.targetPort, method: req.method, path: site ? this.sitePath(t, req.url) : req.url, headers, timeout: this.answerWithin,
                          ...(again ? { agent: false, rejectUnauthorized: site || clone } : { agent: site || clone ? siteAgent : t.scheme === "https" ? httpsAgent : httpAgent }) }, answered);
      } catch (e) { return failed(e); }
      mine.on("timeout", () => mine.destroy(new Error("timeout")));
      mine.on("error", (e) => {
        if (!done && !again && light && !status && mine.reusedSocket && /^(ECONNRESET|EPIPE)$/.test(e.code || "")) return send(true);
        failed(e);
      });
      if (light) mine.end(); else req.pipe(mine);
    };
    req.on("data", (d) => { inB += d.length; });
    // the visitor is done, or left: the app hears about it either way
    res.on("close", () => {
      finish(status ? undefined : "client closed");
      if (!res.writableFinished) up?.destroy();
    });
    send(false);
  }

  proxyUpgrade(port, req, socket, head, { stripCookie }) {
    const t = this.get(port), rt = this.runtime(port);
    const c = this.client(rt, req);
    if (t.blocked.includes(c.ip)) { socket.end("HTTP/1.1 403 Forbidden\r\n\r\n"); return; }
    if (t.kind === "site") { socket.end("HTTP/1.1 404 Not Found\r\n\r\n"); return; }   // Pages sites have no WebSockets
    const headers = this.upstreamHeaders(t, req, {});
    const cookie = stripCookie(headers.cookie);
    if (cookie) headers.cookie = cookie; else delete headers.cookie;
    const mod = t.scheme === "https" ? httpsRequest : httpRequest;
    const started = now();
    const clone = t.kind === "clone";      // out on the internet: its certificate is checked
    let settled = false;
    // it never opened: the visitor is told, and it's in the tunnel's requests
    const refused = (status, error) => {
      if (settled) return; settled = true;
      this.record(rt, c, { method: "WS", path: req.url, status, ms: now() - started, inB: 0, outB: 0, error });
    };
    const answer = (code, text) => { if (!socket.destroyed) socket.end(`HTTP/1.1 ${code} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`); };
    socket.on("error", () => socket.destroy());
    let up;
    try {
      up = mod({ host: t.targetHost, port: t.targetPort, method: req.method, path: req.url, headers, agent: false, timeout: this.answerWithin,
                 rejectUnauthorized: clone, ...(clone ? { servername: t.clone.host } : {}) });
    } catch (e) { answer(502, "Bad Gateway"); return refused(502, e.code || e.message); }
    // read while it waits: that's how leaving is noticed (what it says early goes along once the app is there)
    const early = head?.length ? [head] : [];
    const listen = (d) => { early.push(d); if (early.length > 64) socket.pause(); };
    const left = () => { refused(0, "client closed"); up.destroy(); socket.destroy(); };
    socket.on("data", listen); socket.once("end", left); socket.once("close", left); socket.resume();
    up.on("upgrade", (upRes, upSocket, upHead) => {
      if (settled || socket.destroyed) return upSocket.destroy();
      settled = true;
      socket.removeListener("close", left); socket.removeListener("end", left); socket.removeListener("data", listen);
      const lines = [`HTTP/1.1 ${upRes.statusCode} ${upRes.statusMessage}`];
      for (let i = 0; i < upRes.rawHeaders.length; i += 2) lines.push(`${upRes.rawHeaders[i]}: ${upRes.rawHeaders[i + 1]}`);
      socket.write(lines.join("\r\n") + "\r\n\r\n");
      if (upHead?.length) socket.write(upHead);
      for (const d of early) upSocket.write(d);
      // small messages at once, and a side that vanished without a word is noticed
      for (const s of [socket, upSocket]) { s.setTimeout?.(0); s.setNoDelay?.(true); s.setKeepAlive?.(true, 30000); }
      rt.wsActive++; c.active++; c.ws++; rt.stats.ws++;
      c.sockets.add(socket);
      let inB = 0, outB = 0, closed = false;
      socket.on("data", (d) => { inB += d.length; });
      upSocket.on("data", (d) => { outB += d.length; });
      const close = () => {
        if (closed) return; closed = true;
        rt.wsActive--; c.active = Math.max(0, c.active - 1); c.sockets.delete(socket);
        this.record(rt, c, { method: "WS", path: req.url, status: 101, ms: null, inB, outB });
        socket.destroy(); upSocket.destroy();
      };
      upSocket.pipe(socket).pipe(upSocket);
      socket.on("close", close); upSocket.on("close", close);
      socket.on("error", close); upSocket.on("error", close);
    });
    // turned down: the app's own words go through
    up.on("response", (upRes) => {
      refused(upRes.statusCode);
      const lines = [`HTTP/1.1 ${upRes.statusCode} ${upRes.statusMessage}`];
      for (let i = 0; i < upRes.rawHeaders.length; i += 2) {
        if (!HOP.includes(upRes.rawHeaders[i].toLowerCase()) && upRes.rawHeaders[i].toLowerCase() !== "transfer-encoding") lines.push(`${upRes.rawHeaders[i]}: ${upRes.rawHeaders[i + 1]}`);
      }
      if (socket.destroyed) return upRes.destroy();
      socket.write(lines.join("\r\n") + "\r\nConnection: close\r\n\r\n");
      upRes.on("error", () => socket.destroy());
      upRes.pipe(socket);
    });
    up.on("timeout", () => up.destroy(new Error("timeout")));
    up.on("error", (e) => { if (settled) return; refused(502, e.code || e.message); answer(e.message === "timeout" ? 504 : 502, e.message === "timeout" ? "Gateway Timeout" : "Bad Gateway"); });
    up.end();
  }

  // ------------------------------------------------------------- target health
  probe(host, port, timeout = 2500) {
    return new Promise((resolve) => {
      const t0 = now();
      const s = netConnect({ host, port, timeout });
      const end = (up) => { s.destroy(); resolve({ up, ms: up ? now() - t0 : null }); };
      s.once("connect", () => end(true));
      s.once("timeout", () => end(false));
      s.once("error", () => end(false));
    });
  }
  // "https", "http", or null when it can't be told: nothing answers there, or it answers neither.
  // Only on proof, never because an app was slow: this decides how every visit is sent on.
  detectScheme(host, port) {
    return new Promise((resolve) => {
      const s = tlsConnect({ host, port, rejectUnauthorized: false, timeout: 1500, servername: isIP(host) ? undefined : host });
      let there = false;
      const end = (v) => { s.destroy(); resolve(v); };
      s.once("connect", () => { there = true; });
      s.once("secureConnect", () => end("https"));
      s.once("timeout", () => { s.destroy(); resolve(there ? this.speaksHttp(host, port) : null); });
      s.once("error", (e) => {
        const why = `${e.code || ""} ${e.message || ""}`;
        if (/alert|certificate required|unrecognized name/i.test(why)) return end("https");             // it said no, but in TLS
        s.destroy(); resolve(there ? this.speaksHttp(host, port) : null);
      });
    });
  }
  speaksHttp(host, port) {
    return new Promise((resolve) => {
      const q = httpRequest({ host, port, method: "HEAD", path: "/", agent: false, timeout: 2500, headers: { host: hostPort(host, port), "user-agent": "aegis/1 (check)" } }, (r) => { r.resume(); q.destroy(); resolve("http"); });
      q.on("timeout", () => q.destroy()); q.on("error", () => resolve(null)); q.end();
    });
  }
  async healthOne(port) {
    const t = this.get(port);
    if (!t) return;
    const rt = this.runtime(port);
    const { targetHost, targetPort } = t;
    const r = await this.probe(targetHost, targetPort);
    if (this.live.get(port) !== rt || t.targetHost !== targetHost || t.targetPort !== targetPort) return;     // removed or pointed elsewhere meanwhile
    // it just came up: only now can it say whether it speaks HTTP or HTTPS
    if (r.up && rt.health.up !== true && t.autoScheme === true) {
      this.detectScheme(targetHost, targetPort).then((scheme) => {
        if (!scheme || t.autoScheme !== true || t.scheme === scheme || t.targetHost !== targetHost || t.targetPort !== targetPort) return;
        t.scheme = scheme; this.save();
        this.log("tunnels:", port, "speaks", scheme.toUpperCase());
        this.refreshFavicon(port, true);
      });
    }
    if (rt.health.up !== r.up) rt.health.since = now();
    rt.health.up = r.up; rt.health.ms = r.ms; rt.health.checked = now();
    rt.health.history.push({ t: now(), up: r.up, ms: r.ms });
    if (rt.health.history.length > 240) rt.health.history.shift();
    if (r.up && t.enabled && now() - rt.faviconAt > FAVICON_EVERY_MS) this.refreshFavicon(port);
  }
  healthAll() { for (const port of this.tunnels.keys()) this.healthOne(port); }

  // ------------------------------------------------------------- favicon + title
  fetchTarget(t, path, limit) {
    return new Promise((resolve) => {
      const mod = t.scheme === "https" ? httpsRequest : httpRequest;
      const site = t.kind === "site", clone = t.kind === "clone";
      const req = mod({ host: t.targetHost, port: t.targetPort, path: site ? this.sitePath(t, path) : path, method: "GET", timeout: 5000,
                        rejectUnauthorized: site || clone, agent: site || clone ? siteAgent : undefined,
                        headers: { host: site ? t.site.host : clone ? t.clone.host : (t.preserveHost && this.hostFor(t.port)) || hostPort(t.targetHost, t.targetPort),
                                   ...(clone && t.clone.key ? { [CLONE_HEADER]: t.clone.key } : {}),
                                   "user-agent": "aegis/1 (favicon)", accept: "*/*" } }, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && limit > 0) {
          res.resume();
          try {
            const u = new URL(site ? this.siteLocation(t, res.headers.location) : res.headers.location, `${t.scheme}://${hostPort(t.targetHost, t.targetPort)}${path}`);
            if (bare(u.hostname) === t.targetHost || u.hostname === "localhost" || u.hostname === this.hostFor(t.port)) {
              return resolve(this.fetchTarget(t, u.pathname + u.search, limit - 1));
            }
          } catch { /* ignore */ }
          return resolve(null);
        }
        const chunks = []; let size = 0;
        res.on("data", (d) => { size += d.length; if (size > 600000) { req.destroy(); } else chunks.push(d); });
        res.on("end", () => resolve({ status: res.statusCode, type: String(res.headers["content-type"] || ""), body: Buffer.concat(chunks), path }));
        res.on("error", () => resolve(null));
      });
      req.on("timeout", () => req.destroy());
      req.on("error", () => resolve(null));
      req.end();
    });
  }
  async refreshFavicon(port, force) {
    const t = this.get(port);
    if (!t) return;
    const rt = this.runtime(port);
    if (!force && now() - rt.faviconAt < 60000) return;
    rt.faviconAt = now();
    const page = await this.fetchTarget(t, "/", 3);
    const candidates = [];
    if (page && page.status < 400 && /html/i.test(page.type)) {
      const html = page.body.toString("utf8", 0, 200000);
      const title = /<title[^>]*>([^<]{1,600})<\/title>/i.exec(html);
      rt.title = (title && entities(title[1]).replace(/\s+/g, " ").trim().slice(0, 140)) || rt.title;
      const links = html.match(/<link\b[^>]*>/gi) || [];
      const scored = [];
      for (const l of links) {
        const rel = /rel\s*=\s*["']?([^"'>]+)/i.exec(l)?.[1]?.toLowerCase() || "";
        const href = /href\s*=\s*["']([^"']+)["']/i.exec(l)?.[1];
        if (!href || !/icon/.test(rel)) continue;
        const sizes = /sizes\s*=\s*["']?(\d+)/i.exec(l)?.[1];
        scored.push({ href, score: (rel.includes("apple") ? 2 : 3) * 1000 + Math.min(Number(sizes || 32), 256) });
      }
      scored.sort((a, b) => b.score - a.score);
      for (const s of scored) {
        try { const u = new URL(s.href, `http://x${page.path}`); if (u.host === "x") candidates.push(u.pathname + u.search); }
        catch { /* skip */ }
        if (/^data:image\//.test(s.href)) {
          const m = /^data:(image\/[\w+.-]+);base64,(.+)$/.exec(s.href);
          if (m) { this.storeFavicon(rt, port, m[1], Buffer.from(m[2], "base64")); return; }
        }
      }
    }
    candidates.push("/favicon.ico", "/favicon.svg", "/favicon.png", "/apple-touch-icon.png", "/favicon-32x32.png", "/icon.png");
    for (const path of candidates.slice(0, 9)) {
      const r = await this.fetchTarget(t, path, 2);
      if (!r || r.status >= 400 || !r.body.length || r.body.length > 512000) continue;
      const type = r.type.split(";")[0].trim();
      const sniff = r.body.subarray(0, 4).toString("hex");
      const looks = /^image\//.test(type) || sniff === "00000100" || sniff.startsWith("89504e47") || r.body.toString("utf8", 0, 200).includes("<svg");
      if (!looks || /html/.test(type)) continue;
      const finalType = /^image\//.test(type) ? type : sniff === "00000100" ? "image/x-icon" : sniff.startsWith("89504e47") ? "image/png" : "image/svg+xml";
      this.storeFavicon(rt, port, finalType, r.body);
      return;
    }
  }
  storeFavicon(rt, port, type, body) {
    try {
      writeFileSync(this.file(`favicons/${port}`), body);
      rt.favicon = { type: type === "image/svg+xml" ? "image/svg+xml" : type, at: now() };
    } catch (e) { this.log("tunnels: favicon store failed", e.message); }
  }
  favicon(port) {
    const rt = this.live.get(Number(port));
    if (!rt?.favicon) return null;
    try { return { type: rt.favicon.type, body: readFileSync(this.file(`favicons/${Number(port)}`)) }; }
    catch { return null; }
  }

  // ------------------------------------------------------------- DNS (Cloudflare API)
  cf() {
    if (this._cf) return this._cf;
    if (!this.domain?.cert) throw new Error("No Cloudflare certificate.");
    const pem = readFileSync(this.domain.cert, "utf8");
    const b64 = /-----BEGIN [A-Z ]+-----\s*([\s\S]+?)\s*-----END/.exec(pem)[1].replace(/\s+/g, "");
    const d = JSON.parse(Buffer.from(b64, "base64").toString("utf8"));
    this._cf = { zone: d.zoneID, token: d.apiToken, account: d.accountID };
    return this._cf;
  }
  async cfApi(method, path, body) {
    const { zone, token } = this.cf();
    const r = await fetch(`https://api.cloudflare.com/client/v4/zones/${zone}${path}`, {
      method, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(15000),
    });
    const j = await r.json().catch(() => ({}));
    if (!j.success) throw new Error((j.errors || []).map((e) => e.message).join("; ") || `HTTP ${r.status}`);
    return j.result;
  }
  // The zone's records, read-only (what an addon may look at: Burrow Pages
  // checks whether the domain already points at GitHub or GitLab Pages).
  async dnsRecords() {
    if (!this.domain) return [];
    const recs = await this.cfApi("GET", "/dns_records?per_page=1000");
    return recs.map(({ name, type, content, proxied, comment }) => ({ name, type, content, proxied: !!proxied, comment: comment || "" }));
  }
  // A record of ours, made or put right: {id, name, ok, created?}
  async dnsUpsert(name, { type, content, proxied }) {
    const existing = await this.cfApi("GET", `/dns_records?name=${encodeURIComponent(name)}`);
    const rec = existing.find((r) => r.name === name);
    const body = { type, name, content, proxied, ttl: 1, comment: DNS_COMMENT };
    if (rec && rec.type === type && rec.content === content && !!rec.proxied === proxied) return { id: rec.id, name, ok: true };
    if (rec) {
      if (rec.comment !== DNS_COMMENT && !(rec.type === "CNAME" && rec.content === `${this.domain.tunnelId}.cfargotunnel.com`)) {
        throw new Error(`${name} already has a ${rec.type} record that isn't Burrow's.`);
      }
      if (rec.type !== type) { await this.cfApi("DELETE", `/dns_records/${rec.id}`); }
      else { const r = await this.cfApi("PUT", `/dns_records/${rec.id}`, body); return { id: r.id, name, ok: true }; }
    }
    const r = await this.cfApi("POST", "/dns_records", body);
    return { id: r.id, name, ok: true, created: true };
  }
  async dnsCreate(name) {
    const content = `${this.domain.tunnelId}.cfargotunnel.com`;
    const existing = await this.cfApi("GET", `/dns_records?name=${encodeURIComponent(name)}`);
    const rec = existing.find((r) => r.name === name);
    if (rec && rec.type === "CNAME" && rec.content === content && rec.proxied) return { id: rec.id, name, ok: true };
    if (rec) {
      const r = await this.cfApi("PUT", `/dns_records/${rec.id}`, { type: "CNAME", name, content, proxied: true, ttl: 1, comment: DNS_COMMENT });
      return { id: r.id, name, ok: true };
    }
    const r = await this.cfApi("POST", "/dns_records", { type: "CNAME", name, content, proxied: true, ttl: 1, comment: DNS_COMMENT });
    return { id: r.id, name, ok: true, created: true };
  }
  async dnsDelete(name) {
    const content = `${this.domain.tunnelId}.cfargotunnel.com`;
    const recs = await this.cfApi("GET", `/dns_records?name=${encodeURIComponent(name)}`);
    let n = 0;
    for (const r of recs) {
      if (r.type === "CNAME" && r.content === content) { await this.cfApi("DELETE", `/dns_records/${r.id}`); n++; }
    }
    return n ? "deleted" : "none";
  }

  // ------------------------------------------------------------- port discovery
  ports() {
    const run = (cmd, args) => new Promise((resolve) => execFile(cmd, args, { timeout: 8000 }, (e, out) => resolve(e ? "" : String(out))));
    return Promise.all([run("ss", ["-Htlnp"]), run("docker", ["ps", "--format", "{{.Names}}\t{{.Ports}}"])]).then(([ss, dps]) => {
      const byPort = new Map();
      const docker = new Map();
      for (const line of dps.split("\n")) {
        const [name, ports] = line.split("\t");
        for (const m of String(ports || "").matchAll(/(?:[\d.]+|\[::\]|::):(\d+)->(\d+)\/tcp/g)) docker.set(Number(m[1]), `${name} (${m[2]})`);
      }
      for (const line of ss.split("\n")) {
        const f = line.trim().split(/\s+/);
        if (f.length < 4) continue;
        const local = f[3];
        const port = Number(local.slice(local.lastIndexOf(":") + 1));
        const addr = local.slice(0, local.lastIndexOf(":")).replace(/^\[|\]$/g, "");
        if (!port || addr.startsWith("127.0.0.5") || addr.includes("%lo")) continue;
        const proc = /users:\(\("([^"]+)"/.exec(line)?.[1] || "";
        const cur = byPort.get(port) || { port, addrs: [], process: "" };
        if (!cur.addrs.includes(addr)) cur.addrs.push(addr);
        cur.process = docker.get(port) || cur.process || (proc && proc !== "docker-proxy" ? proc : "");
        byPort.set(port, cur);
      }
      return [...byPort.values()]
        .filter((p) => !this.forbidden.has(p.port) && !NOT_HTTP.has(p.port) && p.process !== "cloudflared")
        .map((p) => ({ ...p, local: p.addrs.some((a) => a === "0.0.0.0" || a === "::" || a === "*" || a.startsWith("127.") || a === "::1"),
                       ...((t) => ({ tunneled: !!t, tunnel: t ? { port: t.port, host: this.hostFor(t.port), name: t.name || "" } : null }))(this.localTarget(p.port) || this.tunnels.get(p.port)) }))
        // containers and named web servers first, then the rest by port
        .sort((a, b) => (/\(/.test(b.process) - /\(/.test(a.process)) || (!!b.process - !!a.process) || a.port - b.port);
    });
  }

  stop() { clearInterval(this.saveTimer); clearInterval(this.healthTimer); clearTimeout(this.bootTimer); this.edge.stop(); this.quick?.stopAll(); this.save({ metrics: true }); }
}
