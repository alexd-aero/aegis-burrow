// Tunnel manager UI. No inline handlers (strict CSP): everything is wired
// through data-act attributes and one delegated listener.
import { chrome, AU, addonUpdCard, addonUpdClick, rootRun, rootChip } from "./common.js";
import { page } from "./core/pages.js";
import { loadExt, applyExt } from "./core/ext.js";
import { distroLogo, distroLabel } from "./distros.js";
import * as FLEET from "./fleet.js";

const $ = (s, el = document) => el.querySelector(s);
let app = $("#app");                 // a theme's router puts a new one in when Burrow comes back (P.mount)
const P = page("tunnels");
const S = { fb: {}, fbLoading: {}, intel: {}, intelOpen: null, shield: null, shCheck: null, scanning: false, updAt: 0, view: "list", port: null, list: [], detail: null, ports: null, timer: null, busy: false, modal: null, lastOk: 0,
            mode: "domain", pattern: "", integrations: [], integ: null, integData: null, forgeSummary: {}, addon: null,
            addons: null, scan: null, scanning: false, bridge: null, bridgeBusy: false };

// The views a theme may draw its own way (Weft API 2: its ext/tunnels.js, public/core/ext.js).
// Everything calls them by these names; V holds whose they are. Hooks: K.hooks, below.
const V = { toast: toast0, spark: spark0, bars: bars0, lines: lines0, card: card0, subtabs: subtabs0, renderList: renderList0,
            renderInteg: renderInteg0, renderAddons: renderAddons0, renderAddon: renderAddon0, renderDetail: renderDetail0,
            renderShield: renderShield0, renderExt: renderExt0, renderUptime: renderUptime0, renderL4: renderL40, paint: paint0, render: render0, transition: transition0,
            draw: (el, html) => { el.innerHTML = html; } };      // how a view's markup goes in (a theme may morph it in place)
const toast = (...a) => V.toast(...a), spark = (...a) => V.spark(...a), bars = (...a) => V.bars(...a), lines = (...a) => V.lines(...a);
const card = (...a) => V.card(...a), subtabs = (...a) => V.subtabs(...a), renderList = (...a) => V.renderList(...a);
const renderInteg = (...a) => V.renderInteg(...a), renderAddons = (...a) => V.renderAddons(...a), renderAddon = (...a) => V.renderAddon(...a);
const renderDetail = (...a) => V.renderDetail(...a), renderShield = (...a) => V.renderShield(...a), renderExt = (...a) => V.renderExt(...a);
const renderUptime = (...a) => V.renderUptime(...a), renderL4 = (...a) => V.renderL4(...a);
const render = (...a) => V.render(...a), draw = (...a) => V.draw(...a);
const hooks = { click: null, input: null, change: null, keydown: null, route: null, mount: [], leave: [] };

const h = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtN = (n) => n == null ? "–" : n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e4 ? (n / 1e3).toFixed(1) + "k" : Math.round(n).toLocaleString();
const fmtB = (b) => { if (!b) return "0 B"; const u = ["B", "KB", "MB", "GB", "TB"]; const i = Math.min(4, Math.floor(Math.log(b) / Math.log(1024))); return (b / 1024 ** i).toFixed(i ? 1 : 0) + " " + u[i]; };
const fmtMs = (ms) => ms == null ? "–" : ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toFixed(1) + " s";
const ago = (t) => { if (!t) return "never"; const s = Math.max(0, (Date.now() - t) / 1000); return s < 5 ? "now" : s < 60 ? Math.floor(s) + "s ago" : s < 3600 ? Math.floor(s / 60) + "m ago" : s < 86400 ? Math.floor(s / 3600) + "h ago" : Math.floor(s / 86400) + "d ago"; };
const clock = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const flag = (cc) => /^[A-Z]{2}$/.test(cc || "") && cc !== "XX" && cc !== "T1" ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "";
const displayName = (t) => t.name || t.title || (t.site ? t.site.url.replace(/^https:\/\//, "") : keyName(t));
// What a tunnel is called when it has no name. A port's own tunnel is tunnel-PORT, like its address
// (tunnel-PORT-label.example.com); on a wildcard (NAME.tunnel.example.com) the address starts with its
// subdomain or the port, so that names it. A second tunnel on a port (a mirror) has a hidden key above
// 65535, never shown: its subdomain names it. Port tunnels come as kind "port" (older gates: no kind).
const wildNaming = () => /^NAME\./.test(S.pattern || "");
// the naming pattern as you'd read it: <i>name</i>.tunnel.example.com, tunnel-PORT-label.example.com
const patternHtml = () => h(S.pattern || "").replace(/^NAME\./, "<i>name</i>.");
const keyName = (t) => {
  const port = !t.kind || t.kind === "port";
  if (port && t.port > 65535 && t.sub) return t.sub;
  if (port && wildNaming()) return t.sub || String(t.port);
  return `tunnel-${t.port}`;
};

const ICON = {
  pulse: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l2.5-6 4 12 2.5-6H21"/></svg>',
  download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11M7 10l5 5 5-5M5 20h14"/></svg>',
  doc: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h6"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>',
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/></svg>',
  ext: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>',
  back: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 12H5M11 6l-6 6 6 6"/></svg>',
  edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20h4L19 9l-4-4L4 16v4z"/></svg>',
  tunnel: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 0 1 18 0"/><path d="M7 12a5 5 0 0 1 10 0"/><circle cx="12" cy="12" r="1.5"/><path d="M12 13.5V20"/></svg>',
  lock: '<svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
  globe: '<svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></svg>',
  chev: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m9 6 6 6-6 6"/></svg>',
  play: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d="M7 4.5v15l12.5-7.5z"/></svg>',
  stop: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>',
  restart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 12a8 8 0 1 1-2.6-5.9"/><path d="M20 4v5h-5"/></svg>',
  desk: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
  plug: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 7V3M15 7V3M6 7h12v4a6 6 0 0 1-12 0zM12 17v4"/></svg>',
  up: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19V5M5 12l7-7 7 7"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
  box: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3 8 4.5v9L12 21l-8-4.5v-9z"/><path d="m4 7.5 8 4.5 8-4.5M12 12v9"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 5 5.5V11c0 4.6 3 8.3 7 10 4-1.7 7-5.4 7-10V5.5z"/></svg>',
  key: '<svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 8.7-8.7M17 6l3 3M14.5 8.5l2 2"/></svg>',
  machine: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/></svg>',
  term: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m5 8 4 4-4 4M12 16h7"/></svg>',
};

// ------------------------------------------------------------------ api
async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Gate": "1", ...(opts.headers || {}) } });
  if (r.status === 401) { location.href = "/__gate/login"; throw new Error("Signed out"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
  return j;
}
function setLive(ok, text) {
  if (!document.getElementById("liveState") || !P.alive()) return;
  const el = $("#liveState");
  el.innerHTML = `<i class="dot ${ok ? "ok" : "err"}"></i><span>${h(text)}</span>`;
}
function toast0(msg) {
  document.querySelectorAll(".toast").forEach((t) => t.remove());
  const t = document.createElement("div");
  t.className = "toast"; t.textContent = msg; document.body.append(t);
  setTimeout(() => t.remove(), 2600);
}

// ------------------------------------------------------------------ charts
function spark0(values, w = 320, hgt = 44) {
  const max = Math.max(1, ...values);
  const step = w / Math.max(1, values.length - 1);
  const pts = values.map((v, i) => [i * step, hgt - 3 - (v / max) * (hgt - 8)]);
  const line = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
  const id = "g" + Math.random().toString(36).slice(2, 8);
  const flat = values.every((v) => !v);
  return `<svg class="spark" viewBox="0 0 ${w} ${hgt}" preserveAspectRatio="none" aria-hidden="true">
    <defs><linearGradient id="${id}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#fff" stop-opacity=".16"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient></defs>
    <path d="${line} L${w} ${hgt} L0 ${hgt} Z" fill="url(#${id})"/>
    <path d="${line}" fill="none" stroke="${flat ? "#3a3d42" : "#e8eaed"}" stroke-width="1.4" vector-effect="non-scaling-stroke" stroke-linejoin="round"/>
  </svg>`;
}
function bars0(data, key, { errKey, w = 720, hgt = 150, color = "#d7dade" } = {}) {
  const max = Math.max(1, ...data.map((d) => d[key]));
  const bw = w / data.length;
  let out = `<svg class="chart" viewBox="0 0 ${w} ${hgt}" preserveAspectRatio="none" role="img" aria-label="chart">`;
  for (const f of [0.25, 0.5, 0.75]) out += `<line x1="0" x2="${w}" y1="${(hgt * f).toFixed(1)}" y2="${(hgt * f).toFixed(1)}" stroke="rgba(255,255,255,.05)" vector-effect="non-scaling-stroke"/>`;
  data.forEach((d, i) => {
    const v = d[key], bh = (v / max) * (hgt - 6);
    if (v) out += `<rect x="${(i * bw + bw * 0.15).toFixed(2)}" y="${(hgt - bh).toFixed(2)}" width="${(bw * 0.7).toFixed(2)}" height="${bh.toFixed(2)}" rx="1" fill="${color}" fill-opacity=".72"><title>${h(clock(d.t))}: ${fmtN(v)}</title></rect>`;
    if (errKey && d[errKey]) { const eh = (d[errKey] / max) * (hgt - 6); out += `<rect x="${(i * bw + bw * 0.15).toFixed(2)}" y="${(hgt - eh).toFixed(2)}" width="${(bw * 0.7).toFixed(2)}" height="${eh.toFixed(2)}" rx="1" fill="#ff5a52"/>`; }
  });
  return out + "</svg>";
}
function lines0(data, keys, colors, { w = 720, hgt = 150 } = {}) {
  const max = Math.max(1, ...data.flatMap((d) => keys.map((k) => d[k])));
  const step = w / Math.max(1, data.length - 1);
  let out = `<svg class="chart" viewBox="0 0 ${w} ${hgt}" preserveAspectRatio="none" aria-hidden="true">`;
  for (const f of [0.25, 0.5, 0.75]) out += `<line x1="0" x2="${w}" y1="${(hgt * f).toFixed(1)}" y2="${(hgt * f).toFixed(1)}" stroke="rgba(255,255,255,.05)" vector-effect="non-scaling-stroke"/>`;
  keys.forEach((k, j) => {
    const d = data.map((p, i) => (i ? "L" : "M") + (i * step).toFixed(1) + " " + (hgt - 3 - (p[k] / max) * (hgt - 8)).toFixed(1)).join(" ");
    out += `<path d="${d} L${w} ${hgt} L0 ${hgt} Z" fill="${colors[j]}" fill-opacity=".06"/><path d="${d}" fill="none" stroke="${colors[j]}" stroke-width="1.5" vector-effect="non-scaling-stroke" stroke-linejoin="round"/>`;
  });
  return out + "</svg>";
}

// ------------------------------------------------------------------ pieces
function fav(t, lg) {
  const letter = h((displayName(t)[0] || "T").toUpperCase());
  return `<div class="fav${lg ? " lg" : ""}">${t.favicon ? `<img src="${h(t.favicon)}" alt="" data-fallback="${letter}">` : letter}</div>`;
}
function statusPill(t) {
  if (!t.enabled) return '<span class="pill">paused</span>';
  if (t.quick && t.quick.state === "error") return `<span class="pill err" title="${h(t.quick.error)}">no address</span>`;
  if (!t.url) return '<span class="pill warn"><i class="dot warn"></i>getting an address</span>';
  if (t.dns && t.dns.error) return `<span class="pill err" title="${h(t.dns.error)}">DNS error</span>`;
  if (t.dns && t.dns.ready === false) return '<span class="pill warn" title="The name is reaching public DNS. Opening it before then can make your browser think it doesn\'t exist for a while."><i class="dot warn"></i>DNS on its way</span>';
  if (t.health.up === false) return '<span class="pill err"><i class="dot err"></i>target down</span>';
  if (t.health.up === null) return '<span class="pill">checking</span>';
  return `<span class="pill ok"><i class="dot ok"></i>live · ${fmtMs(t.health.ms)}</span>`;
}
const accessPill = (t) => t.access === "public" ? `<span class="pill warn">${ICON.globe} public</span>`
  : t.access === "password" ? `<span class="pill lock">${ICON.key} password</span>` : `<span class="pill lock">${ICON.lock} login</span>`;
// where it goes: a port, or a Pages site
const targetPill = (t) => t.meta?.repo ? `<span class="pill site">${h(PROVIDER[t.meta.provider] ? PROVIDER[t.meta.provider].replace(" Pages", "") : "repo")} · ${h(t.meta.repo)}${t.meta.branch ? ` @${h(t.meta.branch)}` : ""}</span>`
  : t.kind === "site" ? `<span class="pill site">${h(PROVIDER[t.site.provider] || "Pages")} · ${h(t.site.url.replace(/^https:\/\//, "").replace(/\/$/, ""))}</span>`
  : t.kind === "clone" ? `<span class="pill site${t.clone.lost ? " cut" : ""}">clone · ${h(t.clone.host)}</span>`
  : `<span class="pill">→ ${h(t.targetHost)}:${t.targetPort}</span>`;

// its names on the other domains (Settings → Domain → Other domains)
const alsoOk = (t) => (t.also || []).filter((a) => !a.hidden);
function alsoLine(t) {
  const a = alsoOk(t);
  if (!a.length) return "";
  return `<div class="t-also">also <a href="${h(a[0].url)}" target="_blank" rel="noopener" data-stop>${h(a[0].host)}</a>${a.length > 1 ? `<span class="faint"> +${a.length - 1}</span>` : ""}</div>`;
}
function alsoRows(d) {
  const rows = (d.also || []).map((a) => `<div class="t-url">${a.hidden ? `<span class="faint" title="Not reachable: ${h(a.hidden)}">${h(a.host)} · taken by ${h(a.hidden)}</span>`
    : `<a href="${h(a.url)}" target="_blank" rel="noopener">${h(a.url)}</a><button class="copy" data-act="copy" data-text="${h(a.url)}" aria-label="Copy link">${ICON.copy}</button>`}</div>`);
  return rows.length ? `<div class="d-also">${rows.join("")}</div>` : "";
}
function pickRows(d) {
  const homes = d.homes || [];
  const lives = homes.length > 1 ? `<dt>Domain</dt><dd><select class="input sm d-home" data-act="home" aria-label="Domain it lives on">${homes.map((x) => `<option value="${x.main ? "" : h(x.zone)}" ${(x.main ? !d.home : d.home === x.zone) ? "selected" : ""}>${h(d.sub || d.port)}.${h(x.zone)}</option>`).join("")}</select></dd>` : "";
  const picks = (d.pickable || []).filter((z) => z !== d.home);
  if (!picks.length) return lives;
  return `${lives}<dt>Also on</dt><dd class="d-picks">${picks.map((z) => `<label class="check"><input type="checkbox" data-act="pick-domain" data-zone="${h(z)}" ${d.domains.includes(z) ? "checked" : ""}><span class="mono">${h(d.sub || d.port)}.${h(z)}</span></label>`).join("")}</dd>`;
}
function card0(t) {
  return `<article class="card tcard${t.enabled ? "" : " off"}" data-act="open" data-port="${t.port}">
    <div class="t-top">
      ${fav(t)}
      <div class="grow">
        <div class="t-name">${h(displayName(t))}</div>
        <div class="t-url">${t.url ? `<a href="${h(t.url)}" target="_blank" rel="noopener" data-stop>${h(t.host)}</a>
          <button class="copy" data-act="copy" data-text="${h(t.url)}" title="Copy link" aria-label="Copy link">${ICON.copy}</button>` : `<span class="faint">port ${t.port} · waiting for trycloudflare.com</span>`}</div>
        ${alsoLine(t)}
      </div>
      <label class="switch" title="${t.enabled ? "On" : "Off"}" data-stop><input type="checkbox" data-act="toggle" data-port="${t.port}" ${t.enabled ? "checked" : ""} aria-label="Tunnel on or off"><i></i></label>
    </div>
    <div class="t-meta">${statusPill(t)}${accessPill(t)}${targetPill(t)}${t.wsActive ? `<span class="pill">${t.wsActive} ws</span>` : ""}</div>
    ${spark(t.spark)}
    <div class="t-nums">
      <div><b>${fmtN(t.reqPerMin)}</b><span>req/min</span></div>
      <div><b>${fmtN(t.active)}</b><span>active</span></div>
      <div><b>${fmtN(t.online)}<span class="faint">/${fmtN(t.clients)}</span></b><span>clients</span></div>
      <div><b>${fmtB(t.totals.bytesOut)}</b><span>served</span></div>
    </div>
  </article>`;
}

// ------------------------------------------------------------------ views
// Tunnels | Addons | Selkies Forge: the sides of the Burrow page.
// An addon that stopped on its own: ask before starting it again.
function downCards() {
  return (S.down || []).map((d) => {
    const when = new Date(d.down.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const starting = d.busy || d.down.starting;
    return `<section class="card lit down-card" role="alert">
      <div class="fav">${d.logo ? `<img src="${h(d.logo)}" alt="">` : h(d.name[0])}</div>
      <div class="grow" style="min-width:0">
        <div class="t-name">${h(d.name)} stopped on its own at ${h(when)}</div>
        <div class="faint small">${starting ? "Starting it again…" : d.down.auto ? "It is set to start again by itself." : `Nothing here stopped it${d.down.detail ? `: ${h(d.down.detail)}` : "."} Start it back up?`}</div>
        ${starting ? "" : `<label class="row small down-always"><input type="checkbox" data-down-always="${h(d.id)}"${d.autoRestart ? " checked" : ""}> Next time, start it again without asking</label>`}
      </div>
      ${starting ? '<span class="spin"></span>' : `<div class="row down-acts"><button class="btn sm ghost" data-act="down-leave" data-id="${h(d.id)}">Leave it off</button>
        <button class="btn sm primary" data-act="down-start" data-id="${h(d.id)}">${ICON.restart} Start it</button></div>`}
    </section>`;
  }).join("");
}
function loadDown() {
  return api("/__gate/api/addons/down").then((r) => {
    const was = JSON.stringify(S.down || []), now = JSON.stringify(r.down);
    S.down = r.down;
    if (was !== now) render();
  }).catch(() => {});
}

function subtabs0() {
  const a = S.addon, linked = !!(a && a.addon), upd = !!(a && a.addon && a.addon.update && a.addon.update.available);
  const b = S.bridge, dot = b ? { ok: "ok", warn: "warn", fail: "err", off: "idle" }[b.state] : linked ? "ok" : "idle";
  const installed = S.addons ? S.addons.filter((x) => x.installed).length : null;
  // the Selkies Forge side only when a Forge is on this machine (or already runs us)
  const forgeReal = S.integrations.some((i) => i.full) || !!(a && (a.forge || a.addon));
  const forgeHere = forgeReal || S.view === "forge";
  return `${downCards()}<nav class="subtabs" aria-label="Burrow">
    <button data-act="tab" data-v="list" class="${S.view === "list" ? "on" : ""}">${ICON.tunnel}Tunnels${S.off ? "" : `<span class="count">${S.list.length}</span>`}</button>
    <button data-act="tab" data-v="addons" class="${S.view === "addons" ? "on" : ""}">${ICON.box}Addons${installed != null ? `<span class="count">${installed}</span>` : ""}${AU.list.length ? '<span class="newchip">update</span>' : ""}</button>
    ${S.me?.modules?.fleet ? `<button data-act="tab" data-v="machines" class="${S.view === "machines" ? "on" : ""}">${ICON.machine}Machines${FLEET.machines().length ? `<span class="count">${FLEET.machines().length}</span>` : ""}</button>` : ""}
    <button data-act="tab" data-v="uptime" class="${S.view === "uptime" ? "on" : ""}">${ICON.pulse}Uptime${upBadge()}</button>
    <button data-act="tab" data-v="l4" class="${S.view === "l4" ? "on" : ""}">${ICON.plug || ICON.tunnel}TCP &amp; UDP${L4.data?.tunnels?.length ? `<span class="count">${L4.data.tunnels.length}</span>` : ""}</button>
    ${bulwark() ? "" : `<button data-act="tab" data-v="shield" class="${S.view === "shield" ? "on" : ""}">${ICON.shield}Shield${S.shield?.stats?.bans ? `<span class="count">${S.shield.stats.bans}</span>` : ""}</button>`}
    ${forgeHere ? `<button data-act="tab" data-v="forge" class="${S.view === "forge" ? "on" : ""}"><img class="tab-logo" src="/__gate/logos/forge.svg" alt="">Selkies Forge${forgeReal && (a || b) ? `<i class="dot ${dot}"></i>` : ""}${upd ? '<span class="newchip">update</span>' : ""}</button>` : ""}
  </nav>`;
}

// The tunnels may be live here and still not reach anyone (the relay doctor's last run says so)
function reachCut() {
  const d = S.reach?.last;
  return d && !d.ok && !d.idle && Date.now() - d.at < 30 * 60e3 ? d : null;
}
function reachCard(d) {
  const bad = d.checks.filter((c) => !c.ok), top = bad.find((c) => c.id.startsWith("path:")) || bad[0];
  return `<div class="card panel note-err"><b>Visitors can't reach your tunnels right now.</b>
    <span class="muted">${h((top?.detail || "").replace(/^./, (c) => c.toUpperCase()))}.</span>${top?.hint ? `<p class="small" style="margin:8px 0 0">${h(top.hint)}</p>` : ""}
    ${bad.length > 1 ? `<p class="faint small" style="margin:6px 0 0">${bad.filter((c) => c !== top).map((c) => `${h(c.title)}: ${h(c.detail)}`).join(" · ")}</p>` : ""}
    <div class="row end" style="gap:8px;margin-top:10px"><span class="faint small">checked ${h(new Date(d.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))}</span>
      <button class="btn sm" data-act="reach-fix" ${S.reachBusy ? "disabled" : ""}>${S.reachBusy ? '<i class="spin"></i> Checking…' : "Check and fix now"}</button></div></div>`;
}
function renderList0() {
  const L = S.list;
  if (S.off) {
    app.innerHTML = `<div class="head"><div><h1>Connected apps</h1><p>Burrow (tunnels) is switched off. <a class="link" href="/__gate/settings#modules">Turn it on</a> to publish ports.</p></div></div>
      ${subtabs()}
      ${S.integrations.map(integCard).join("") || '<p class="muted">Nothing has plugged in yet.</p>'}`;
    return;
  }
  const on = L.filter((t) => t.enabled).length;
  const sum = (f) => L.reduce((a, t) => a + f(t), 0);
  const cut = reachCut();
  const sites = L.filter(isSite), ports = L.filter((t) => !isSite(t));
  app.innerHTML = `
    <div class="head">
      <div><h1>Burrow</h1><p>${S.mode === "domain"
        ? `Publish any port at <span class="mono">${patternHtml()}</span>, behind the same post-quantum login.`
        : `Publish any port on ${patternHtml()}, behind the same post-quantum login. <a class="link" href="/__gate/settings#domain">Use your own domain</a>`}</p></div>
      <div class="spacer"></div>
      <button class="btn primary" data-act="new">${ICON.plus} New tunnel</button>
    </div>
    ${subtabs()}
    <div class="stats">
      <div class="card stat"><b>${on}<span class="faint">/${L.length}</span></b><span>${cut ? '<i class="dot err"></i> live here, not reachable' : "tunnels live"}</span></div>
      <div class="card stat"><b>${fmtN(sum((t) => t.reqPerMin))}</b><span>requests / min</span><div class="sub">${fmtN(sum((t) => t.totals.requests))} total</div></div>
      <div class="card stat"><b>${fmtN(sum((t) => t.online))}</b><span>clients online</span><div class="sub">${fmtN(sum((t) => t.active))} open connections</div></div>
      <div class="card stat"><b>${fmtB(sum((t) => t.totals.bytesOut))}</b><span>served</span><div class="sub">${fmtB(sum((t) => t.totals.bytesIn))} received</div></div>
    </div>
    ${cut ? reachCard(cut) : ""}
    ${S.integrations.map(integCard).join("")}
    ${panels()}
    ${!PANELS.has("burrow-pages") && sites.length ? addonUpdCard("burrow-pages") + pagesCard(sites) : ""}
    ${ports.length ? `<div class="grid">${ports.map(card).join("")}</div>` : `
    <div class="card lit empty">
      <div class="big">${ICON.tunnel}</div>
      <h2>No tunnels yet</h2>
      <p>Pick a port running on this machine (or anywhere it can reach) and it gets its own HTTPS address in seconds. Login-protected by default.</p>
      <button class="btn primary" data-act="new">${ICON.plus} New tunnel</button>
    </div>`}`;
}

// ------------------------------------------------------------------ Burrow Pages
// The Burrow Pages addon (github.com/alexd-aero/burrow-pages): GitHub and
// GitLab Pages sites on a subdomain of yours, behind a password. Its sites
// live on this card, not among the ports.
const pagesOn = () => !!S.me?.pages?.installed;
const isSite = (t) => t.kind === "site" || t.app === "burrow-pages";

// Panels that addons bring for this page (their manifest's "burrow": {"ui"}).
// A panel is an ES module: card(ctx) -> HTML, wire(el, ctx) after each paint.
const PANELS = new Map();          // id -> module
const panelWant = new Set();
function loadPanels() {
  for (const x of S.me?.extensions || []) {
    if (panelWant.has(x.ui)) continue;
    panelWant.add(x.ui);
    import(x.ui).then((m) => { PANELS.set(x.id, m); render(); }).catch((e) => console.warn(`panel ${x.id}:`, e));
  }
}
function panelCtx(id) {
  return { id, api: (p, o) => api(`/__gate/api/x/${id}${p}`, o), h, toast, openModal, closeModal, refresh, render, go, ICON, ago, fmtN,
           fav, statusPill, accessPill, targetPill, displayName, siteRow, accessSeg, pwFields, sealedPw, tunnelForm,
           tunnels: S.list.filter((t) => t.app === id || (id === "burrow-pages" && t.kind === "site")),
           mode: S.mode, zone: zoneName(), me: S.me };
}
function panels() {
  return [...PANELS].map(([id, m]) => {
    try { return `${addonUpdCard(id)}<div class="panel-slot" data-panel="${h(id)}">${m.card(panelCtx(id))}</div>`; }
    catch (e) { console.warn(e); return ""; }
  }).join("");
}
function wirePanels() {
  for (const el of document.querySelectorAll("[data-panel]")) {
    const m = PANELS.get(el.dataset.panel);
    try { m?.wire?.(el, panelCtx(el.dataset.panel)); } catch (e) { console.warn(e); }
  }
}
function siteRow(t) {
  return `<div class="prow${t.enabled ? "" : " off"}" data-act="open" data-port="${t.port}" role="link" tabindex="0">
    ${fav(t)}
    <div class="grow"><div class="t-name">${h(displayName(t))}</div>
      <div class="t-url">${t.url ? `<a href="${h(t.url)}" target="_blank" rel="noopener" data-stop>${h(t.host)}</a>
        <button class="copy" data-act="copy" data-text="${h(t.url)}" title="Copy link" aria-label="Copy link">${ICON.copy}</button>` : '<span class="faint">getting an address…</span>'}</div></div>
    <div class="t-meta prow-meta">${statusPill(t)}${accessPill(t)}${targetPill(t)}</div>
    <label class="switch" title="${t.enabled ? "On" : "Off"}" data-stop><input type="checkbox" data-act="toggle" data-port="${t.port}" ${t.enabled ? "checked" : ""} aria-label="Site on or off"><i></i></label>
  </div>`;
}
function pagesCard(sites) {
  const p = S.me?.pages || {}, on = pagesOn();
  return `<section class="card lit pages" id="pagesCard">
    <div class="pages-head">
      <div class="integ-logo"><img src="${h(p.logo || "/__gate/logos/burrow-pages.svg")}" alt=""></div>
      <div class="grow">
        <div class="integ-name">Burrow Pages ${p.version ? `<span class="pill">v${h(p.version)}</span>` : ""}<span class="pill exp">experimental</span></div>
        <div class="integ-sub">${on ? "GitHub &amp; GitLab Pages on your domain, behind your login or a password of their own." : "Not installed: these sites keep their settings, paused, until it is back."}</div>
      </div>
      ${on ? `<button class="btn sm primary" data-act="site-new">${ICON.plus} Add a site</button>` : `<button class="btn sm" data-act="tab" data-v="addons">Install it</button>`}
    </div>
    ${sites.length ? `<div class="pages-list">${sites.map(siteRow).join("")}</div>`
      : `<div class="pages-empty"><p class="muted small">No sites yet. Paste a <span class="mono">you.github.io/project</span> or <span class="mono">gitlab.com/group/project</span> address, pick a subdomain, and it answers there, only to whoever has the password.</p></div>`}
  </section>`;
}

// ------------------------------------------------------------------ addon updates
// An addon with a section on this page (Burrow Pages) gets the same update card
// as Aegis × Burrow itself, right above that section: no trip to Addons. Burrow
// checks addons from a link every few hours, and again when this page opens.
function loadUpdates(fresh) {
  S.updAt = Date.now();
  return api(`/__gate/api/addons/updates${fresh ? "?fresh=1" : ""}`).then((r) => { AU.list = r.updates; render(); }).catch(() => {});
}
// The new copy runs once Burrow reloads it: pick up its panel, then the rest.
async function afterAddonUpdate(id) {
  S.scan = null; S.addons = null;
  const was = (S.me?.extensions || []).find((x) => x.id === id)?.ui;
  for (let i = 0; i < 10; i++) {
    try {
      const me = await api("/__gate/api/me");
      const now = (me.extensions || []).find((x) => x.id === id)?.ui;
      if (!was || (now && now !== was) || i === 9) { S.me = me; loadPanels(); break; }
    } catch { /* restarting */ }
    await new Promise((ok) => setTimeout(ok, 800));
  }
  loadUpdates(false);
}

// ------------------------------------------------------------------ integrations
// A wide card per app that plugged itself in (see aegis/integrations.mjs).
function integCard(i) {
  const sum = S.forgeSummary[i.id];
  const sub = i.full
    ? (sum ? (sum.reachable ? `${sum.desktops} desktop${sum.desktops === 1 ? "" : "s"} · ${sum.running} running` : "not answering") : "desktops, links and tunnels")
    : "connected app";
  return `<article class="card lit integ" data-act="integ" data-id="${h(i.id)}" tabindex="0" role="link" aria-label="${h(i.name)}">
    <div class="integ-logo">${i.logo ? `<img src="${h(i.logo)}" alt="">` : h(i.name[0])}</div>
    <div class="grow">
      <div class="integ-name">${h(i.name)} ${i.version ? `<span class="pill">v${h(i.version)}</span>` : ""}</div>
      <div class="integ-sub">${sum && !sum.reachable ? '<i class="dot err"></i>' : sum ? '<i class="dot ok"></i>' : ""}${h(sub)}</div>
    </div>
    <a class="btn sm" href="${h(i.dashboard)}" target="_blank" rel="noopener" data-stop>${ICON.ext} Dashboard</a>
    <span class="integ-go" aria-hidden="true">${ICON.chev}</span>
  </article>`;
}

function deskLinks(d) {
  const row = (label, url, extra = "") => `<div class="dl-row"><span class="dl-k">${label}</span>
    <a class="mono" href="${h(url)}" target="_blank" rel="noopener">${h(url.replace(/^https?:\/\//, "").replace(/\/$/, ""))}</a>
    <button class="copy" data-act="copy" data-text="${h(url)}" aria-label="Copy link">${ICON.copy}</button>${extra}</div>`;
  const out = [];
  if (d.tunnel && d.tunnel.url) out.push(row("Tunnel", d.tunnel.url, d.tunnel.access === "public" ? `<span class="pill warn">${ICON.globe} public</span>` : `<span class="pill lock">${ICON.lock} login</span>`));
  else if (d.tunnel) out.push('<div class="dl-row"><span class="dl-k">Tunnel</span><span class="faint mono">getting an address…</span></div>');
  if (d.forgeTunnel) out.push(row("Forge link", d.forgeTunnel));
  if (d.localUrl) out.push(row("Local", d.localUrl));
  return out.join("") || '<div class="dl-row"><span class="faint">No links while it is stopped.</span></div>';
}

function deskCard(d) {
  const st = d.running ? `<span class="pill ok"><i class="dot ok"></i>running</span>` : `<span class="pill">${h(d.status)}</span>`;
  return `<article class="card desk${d.running ? "" : " off"}">
    <div class="t-top">
      <div class="fav distro" title="${h(distroLabel(d.family))}">${d.family ? distroLogo(d.family) : ICON.desk}</div>
      <div class="grow"><div class="t-name">${h(d.title)}</div><div class="t-url"><span class="mono">${h(d.name)}</span></div></div>
      ${st}
    </div>
    <div class="t-meta">${d.family ? `<span class="pill">${h(distroLabel(d.family))}</span>` : ""}${d.de ? `<span class="pill">${h(d.de)}</span>` : ""}${d.port ? `<span class="pill">:${d.port}</span>` : ""}${d.tunnel ? `<span class="pill ok">${ICON.lock} via Aegis</span>` : ""}</div>
    <div class="dl">${deskLinks(d)}</div>
    <div class="t-actions">
      ${d.running
        ? `<button class="btn sm" data-act="desk" data-do="stop" data-name="${h(d.name)}">${ICON.stop} Stop</button>
           <button class="btn sm ghost" data-act="desk" data-do="restart" data-name="${h(d.name)}">${ICON.restart} Restart</button>`
        : `<button class="btn sm" data-act="desk" data-do="start" data-name="${h(d.name)}">${ICON.play} Start</button>`}
      <span class="grow"></span>
      ${d.tunnel ? `<button class="btn sm ghost" data-act="open" data-port="${d.tunnel.port}">Traffic</button>
                    <button class="btn sm ghost danger" data-act="unpublish" data-port="${d.tunnel.port}" data-title="${h(d.title)}">Unpublish</button>`
        : d.port ? `<button class="btn sm primary" data-act="publish" data-port="${d.port}" data-title="${h(d.title)}">${ICON.tunnel} Publish</button>` : ""}
    </div>
  </article>`;
}

function renderInteg0() {
  const d = S.integData;
  const i = (d && d.integration) || S.integrations.find((x) => x.id === S.integ);
  if (!i) { draw(app, '<p class="muted">Loading…</p>'); return; }
  const desks = d ? d.desktops : [];
  draw(app, `
    <button class="back" data-act="home">${ICON.back} Burrow</button>
    <section class="card lit d-head">
      <div class="integ-logo lg">${i.logo ? `<img src="${h(i.logo)}" alt="">` : h(i.name[0])}</div>
      <div class="grow">
        <h1>${h(i.name)}</h1>
        <div class="t-meta" style="margin-top:8px">${d ? (d.reachable ? `<span class="pill ok"><i class="dot ok"></i>connected</span>` : `<span class="pill err" title="${h(d.error)}"><i class="dot err"></i>not answering</span>`) : '<span class="pill">checking</span>'}
          ${i.version ? `<span class="pill">v${h(i.version)}</span>` : ""}<span class="pill">${desks.length} desktop${desks.length === 1 ? "" : "s"}</span>${d && d.running ? `<span class="pill">${d.running} running</span>` : ""}</div>
      </div>
      <a class="btn primary" href="${h(i.dashboard)}" target="_blank" rel="noopener">${ICON.ext} Open ${h(i.name)} dashboard</a>
    </section>
    ${d && !d.reachable ? `<div class="card panel note-err"><b>${h(i.name)} is not answering.</b> <span class="muted">${h(d.error)}. Is its web UI running?</span></div>` : ""}
    ${desks.length ? `<div class="grid">${desks.map(deskCard).join("")}</div>` : d && d.reachable ? `
      <div class="card lit empty"><div class="big">${ICON.desk}</div><h2>No desktops yet</h2>
        <p>Desktops you create in ${h(i.name)} show up here with their links, and you can publish any of them through Aegis.</p>
        <a class="btn primary" href="${h(i.dashboard)}" target="_blank" rel="noopener">${ICON.ext} Open ${h(i.name)}</a></div>` : ""}`);
}

// ------------------------------------------------------------------ addon
// Burrow → Addon: Aegis × Burrow as a Selkies Forge addon. What the Forge
// installed (version, commit, linked or fresh), whether an update waits, what
// it can run (scripts, actions, settings), and what it did through Burrow's
// control socket. All of it comes from GET /__gate/api/addon.
const REPO = "https://github.com/alexd-aero/aegis-burrow";
const short = (c) => String(c || "").slice(0, 7);
function addonHero(a) {
  const f = a.forge, ad = a.addon, man = a.manifest;
  const linked = !!ad, upd = linked && ad.update && ad.update.available;
  const forgeLogo = f && f.logo ? f.logo : "/__gate/logos/forge.svg";
  const wire = `<div class="ab-link" aria-hidden="true">
      <div class="ab-node"><img src="/__gate/logos/aegis-burrow.svg" alt=""><b>Aegis × Burrow</b><small class="mono">v${h(man.version || "")}</small></div>
      <div class="ab-wire"><span class="ab-line"><i></i></span><em>${linked ? "addon" : f ? "ready to link" : "no forge"}</em></div>
      <div class="ab-node${f ? "" : " ghost"}"><img src="${h(forgeLogo)}" alt=""><b>Selkies Forge</b><small class="mono">${f && f.version ? "v" + h(f.version) : "–"}</small></div>
    </div>`;
  if (!linked && f) {
    // Not linked yet: Burrow offers to do it (after asking), or shows the way by hand.
    return `<section class="card lit ab-hero ask">
    ${wire}
    <div class="ab-copy">
      <h1>Add Aegis × Burrow to Selkies Forge?</h1>
      <p>Selkies Forge ${h(f.version)} is on this machine. As one of its addons, Aegis × Burrow gets updated, restarted and checked on from the Forge, and Burrow gets the Forge's desktops. Burrow can add itself for you, or you can do it by hand.</p>
      <div class="ab-choices" role="group" aria-label="How to add it">
        <button class="ab-choice primary" data-act="bridge-ask"${S.bridgeBusy ? " disabled" : ""}>
          <span class="ab-choice-i">${S.bridgeBusy ? '<span class="spin"></span>' : ICON.plug}</span>
          <span><b>${S.bridgeBusy ? "Adding…" : "Add it for me"}</b><small>Burrow asks first, then has the Forge add and link it. About a minute.</small></span></button>
        <button class="ab-choice${S.manual ? " on" : ""}" data-act="bridge-manual">
          <span class="ab-choice-i">${ICON.term}</span>
          <span><b>I'll do it myself</b><small>The link to paste and the button to press, on the Forge's own Addons page.</small></span></button>
      </div>
    </div>
  </section>`;
  }
  const title = linked ? "Connected to Selkies Forge, as an addon" : "Not an addon yet";
  const text = linked
    ? `Selkies Forge ${ad.adopted ? "linked the copy that was already on this machine" : "installed it"}${ad.installedAt ? ` ${ago(ad.installedAt * 1000)}` : ""}. It updates, restarts and checks on it from its Addons page, and publishes desktops through Burrow.`
    : `Install Selkies Forge (150+ Linux desktops in the browser): Burrow sees it within a minute and offers to link the two. Its desktops get a card here, and Burrow publishes them.`;
  return `<section class="card lit ab-hero${linked ? " on" : ""}${upd ? " upd" : ""}">
    ${wire}
    <div class="ab-copy">
      <h1>${linked ? `<span class="ab-ok">${ICON.check}</span>` : ""}${h(title)}</h1>
      <p>${text}</p>
      ${linked ? `<div class="t-meta"><span class="pill mono">${h(ad.id)}</span><span class="pill mono">v${h(ad.version)}</span>${ad.commit ? `<span class="pill mono" title="${h(ad.commit)}">${h(short(ad.commit))}</span>` : ""}
        <span class="pill">${ad.adopted ? "linked" : "installed by the Forge"}</span>${ad.state ? `<span class="pill ${ad.state === "running" ? "ok" : ""}"><i class="dot ${ad.state === "running" ? "ok" : "idle"}"></i>${h(ad.state)}</span>` : ""}</div>` : ""}
      <div class="row ab-btns">
        ${linked && ad.page ? `<a class="btn primary" href="${h(ad.page)}" target="_blank" rel="noopener">${ICON.ext} Open in Selkies Forge</a>`
          : `<a class="btn primary" href="https://github.com/adatskov-wcpss/animated-fiesta" target="_blank" rel="noopener">${ICON.ext} Get Selkies Forge</a>`}
        ${f ? `<button class="btn" data-act="integ" data-id="${h(f.id)}">${ICON.desk} Its desktops</button>` : ""}
      </div>
    </div>
  </section>`;
}
function addonSteps(a) {
  const f = a.forge;
  const step = (n, body) => `<li><span class="ab-n">${n}</span><div>${body}</div></li>`;
  return `<section class="card panel ab-steps"><h3>${f ? "Adding it by hand" : "Make it an addon"} <span class="faint">${f ? "two steps" : "three steps"}</span></h3><ol>
    ${f ? "" : step(1, `Install Selkies Forge on this machine:<div class="ab-code mono">curl -fsSL https://raw.githubusercontent.com/adatskov-wcpss/animated-fiesta/main/docker.sh | bash<button class="copy" data-act="copy" data-text="curl -fsSL https://raw.githubusercontent.com/adatskov-wcpss/animated-fiesta/main/docker.sh | bash" aria-label="Copy">${ICON.copy}</button></div>`)}
    ${step(f ? 1 : 2, `${f ? `<a class="link" href="${h(f.dashboard.replace(/#.*$/, ""))}#addons" target="_blank" rel="noopener">Open Selkies Forge's Addons page</a>` : "In Selkies Forge, open <b>Addons</b>"} and paste:<div class="ab-code mono">${REPO}<button class="copy" data-act="copy" data-text="${REPO}" aria-label="Copy">${ICON.copy}</button></div>Or find <b>Aegis × Burrow</b> under <i>Found on this machine</i> there.`)}
    ${step(f ? 2 : 3, `Press <b>Link it</b> (or <b>Add and link</b>). It is already on this machine, so the Forge links it and keeps your login, domain and tunnels. Burrow then adds the Forge back, and this tab lights up within a minute.`)}
  </ol></section>`;
}
// ------------------------------------------------------------------ the bridge's health
function loadBridge(force) {
  if (force) { S.bridge = null; render(); }
  return api("/__gate/api/bridge").then((b) => { S.bridge = b; render(); }).catch(() => {});
}
function bridgePanel() {
  const b = S.bridge;
  if (!b) return `<section class="card panel bridge-panel"><h3>${ICON.shield} Bridge health <span class="faint">checking…</span></h3><div class="skel-row"></div></section>`;
  const word = { ok: "up and private", warn: "up, with something to look at", fail: "needs attention", off: "no Selkies Forge yet" }[b.state];
  const n = b.checks.filter((c) => c.state === "ok").length;
  const row = (c) => `<li class="bc ${c.state}"><span class="bc-i">${{ ok: ICON.check, warn: "!", fail: "✕", off: "–" }[c.state]}</span>
      <div class="grow"><b>${h(c.label)}</b><div class="muted small">${h(c.detail)}</div></div>
      ${c.fix === "connect" && !S.bridgeBusy ? `<button class="btn sm" data-act="bridge-ask">${ICON.plug} Add it</button>` : ""}</li>`;
  const fs = b.forgeSide;
  return `<section class="card panel bridge-panel ${b.state}">
    <h3>${ICON.shield} Bridge health <span class="pill ${b.state === "ok" ? "ok" : b.state === "fail" ? "err" : b.state === "warn" ? "warn" : ""}">${h(word)}</span>
      <span class="faint">${n}/${b.checks.length} pass · ${ago(b.checked)}</span><span class="grow"></span>
      <button class="btn sm ghost" data-act="bridge-check">${ICON.restart} Check again</button></h3>
    <div class="bridge-cols">
      <div><div class="bridge-side">${ICON.shield} Seen from Burrow</div><ul class="bc-list">${b.checks.map(row).join("")}</ul></div>
      ${fs ? `<div><div class="bridge-side"><img src="/__gate/logos/forge.svg" alt=""> Seen from Selkies Forge <span class="pill ${fs.state === "ok" ? "ok" : fs.state === "fail" ? "err" : "warn"}">${h(fs.state || "?")}</span></div>
        <ul class="bc-list">${fs.checks.map(row).join("")}</ul></div>` : ""}
    </div>
  </section>`;
}
// "Add it for me": say exactly what will happen, and only go on with a yes.
function bridgeAsk() {
  const f = S.addon && S.addon.forge;
  if (!f) return;
  const li = (t) => `<li>${t}</li>`;
  openModal(`<h2>Let Burrow add itself to Selkies Forge?</h2>
    <p>Nothing happens until you allow it. This is what Burrow will do:</p>
    <ol class="perm">
      ${li(`<b>Check its own <span class="mono">forge-addon.json</span></b> with the Forge's rules. Nothing leaves this machine.`)}
      ${li(`<b>Ask the Forge</b> at <span class="mono">${h(f.local.replace(/^https?:\/\//, "").replace(/\/$/, ""))}</span> to add <span class="mono">${h(REPO.replace("https://", ""))}</span> (or this machine's copy, if GitHub can't be reached).`)}
      ${li(`<b>The Forge links the copy that is already here.</b> It runs Aegis × Burrow's install script, which keeps your login, domain, tunnels and settings. Aegis restarts for a few seconds, so this page may blink.`)}
      ${li(`<b>Add Selkies Forge as a Burrow addon</b>, from its own checkout, so each shows the other.`)}
    </ol>
    <p class="faint small">To undo it later: the Forge's Addons page → Aegis × Burrow → ⋯ → Uninstall, then Remove (your gate keeps running).</p>
    <div class="modal-actions"><button class="btn ghost" data-act="close">Cancel</button><button class="btn primary" id="permGo">${ICON.plug} Allow and add</button></div>`, (m) => {
    m.querySelector("#permGo").addEventListener("click", () => { closeModal(); bridgeConnect(); });
  });
}
async function bridgeConnect() {
  S.bridgeBusy = true; render();
  let r;
  try { r = await api("/__gate/api/bridge/connect", { method: "POST", body: "{}" }); }
  catch (e) { S.bridgeBusy = false; render(); openModal(`<h2>Could not add it</h2><p class="err-msg">${h(e.message)}</p><p class="muted small">Nothing was changed. You can still add it by hand.</p><div class="modal-actions"><button class="btn primary" data-act="close">Close</button></div>`); return; }
  if (r.local && r.local.error) toast(r.local.error);
  if (!r.forge || r.forge.already || !r.forge.job) { S.bridgeBusy = false; toast("It is already an addon of Selkies Forge"); S.addon = null; loadBridge(true); refresh(); return; }
  // follow the Forge's job: its phase, its log, and Aegis's own restart in the middle
  const jid = r.forge.job.id || r.forge.job;
  let since = 0, misses = 0;
  openModal(`<h2>Adding Aegis × Burrow to Selkies Forge</h2><p id="jobP" class="mono small">asking the Forge…</p>
    <div class="jbar"><i id="jobB" style="width:4%"></i></div><pre class="jlog" id="jobL"></pre>
    <div class="modal-actions" id="jobA"><span class="faint small">Aegis restarts for a moment near the end; this keeps going.</span></div>`);
  S.modal.querySelector(".modal").classList.add("wide");
  const tick = async () => {
    if (!S.modal) { S.bridgeBusy = false; return; }
    try {
      const v = await api(`/__gate/api/bridge/job/${encodeURIComponent(jid)}?since=${since}`);
      misses = 0; since = v.next;
      const L = S.modal.querySelector("#jobL");
      for (const l of v.lines) { const d = document.createElement("div"); d.textContent = l.line; if (l.cls) d.className = l.cls; L.append(d); }
      L.scrollTop = L.scrollHeight;
      S.modal.querySelector("#jobP").textContent = v.state === "running" ? v.phase || "working" : v.state === "done" ? "Linked." : v.error || v.state;
      S.modal.querySelector("#jobB").style.width = Math.round((v.state === "running" ? Math.max(0.04, v.progress) : 1) * 100) + "%";
      if (v.state !== "running") {
        S.bridgeBusy = false;
        S.modal.querySelector(".jbar").classList.add(v.state === "done" ? "ok" : "bad");
        S.modal.querySelector("#jobA").innerHTML = `${v.state === "done" ? `<a class="btn" href="${h(v.page)}" target="_blank" rel="noopener">${ICON.ext} Open in Selkies Forge</a>` : ""}<button class="btn primary" data-act="close">${v.state === "done" ? "Done" : "Close"}</button>`;
        S.addon = null; setTimeout(() => { loadBridge(true); refresh(); }, 1500);
        return;
      }
    } catch { if (++misses > 90) { S.bridgeBusy = false; S.modal.querySelector("#jobP").textContent = "Lost track of it; check the Forge's Addons page."; return; } }
    setTimeout(tick, 1000);
  };
  tick();
}

// ------------------------------------------------------------------ Burrow's addons
// The same addons as Selkies Forge's (one format, read by both). Paste a
// link, or pick from what the scan found on this machine.
const PLAT = { "selkies-forge": "Selkies Forge", burrow: "Burrow" };
function loadScan(fresh) {
  S.scanning = true; if (S.view === "addons") render();
  return api(`/__gate/api/addons/scan${fresh ? "?fresh=1" : ""}`).then((r) => { S.scan = r; })
    .catch((e) => { S.scan = { error: e.message, addons: [], scanned: Date.now() }; })
    .finally(() => { S.scanning = false; if (S.view === "addons") render(); });
}
function adState(a) {
  const st = a.status || {};
  if (a.busy) return `<span class="pill"><span class="spin sm"></span>${h(a.busy.phase || "working")}</span>`;
  if (!a.installed) return a.detected && a.detected.found ? '<span class="pill warn"><i class="dot warn"></i>on this machine</span>' : '<span class="pill">not installed</span>';
  if (st.state === "running") return '<span class="pill ok"><i class="dot ok"></i>running</span>';
  if (st.state === "stopped") return '<span class="pill err"><i class="dot err"></i>stopped</span>';
  if (st.state === "error") return `<span class="pill err" title="${h(st.detail || "")}"><i class="dot err"></i>error</span>`;
  return '<span class="pill ok"><i class="dot ok"></i>installed</span>';
}
// Stopped or in error: say why on the card itself, not in a tooltip.
function adTrouble(a) {
  const st = a.status || {};
  if (!a.installed || a.busy || !["stopped", "error"].includes(st.state)) return "";
  return `<div class="adc-trouble ${st.state}"><b>${st.state === "error" ? "Its status check failed" : "It is not running"}</b>${st.detail ? `<span class="mono">${h(st.detail)}</span>` : ""}
    <span class="faint">Start it tries every way it can be started and writes down why if none works.</span></div>`;
}
const shortSrc = (s) => String(s || "").replace(/^https:\/\/(www\.)?(github\.com\/)?/, "").replace(/^\/home\/[^/]+/, "~");
// "is made for Burrow, not …" is about the addon; the rest are about this machine
const problemText = (ps) => ps.map((p) => (/^is made for/.test(p) ? "It " : "This machine ") + p).join(". ") + ".";
function adCard(a) {
  const upd = a.installed && a.remote && a.remote.up_to_date === false;
  const w = a.ways;
  return `<article class="card lit adc${a.installed ? " on" : ""}${upd ? " upd" : ""}">
    <div class="t-top">
      <div class="fav lg">${a.logo ? `<img src="${h(a.logo)}" alt="">` : h(a.name[0])}</div>
      <div class="grow" style="min-width:0"><div class="t-name">${h(a.name)} <span class="faint mono small">v${h(a.installed && a.installed_version ? a.installed_version : a.version)}</span>${a.hold ? ` <span class="faint small" title="Rolled back from v${h(a.hold.version)}">↩ from v${h(a.hold.version)}</span>` : ""}${upd ? ' <span class="newchip">update</span>' : ""}${a.root ? ` ${rootChip(a.root.reason)}` : ""}</div>
        <div class="t-url"><span class="mono faint small" title="${h(a.source)}">${h(shortSrc(a.source))}</span></div></div>
      ${adState(a)}
    </div>
    <p class="adc-desc">${h(a.description || "No description.")}</p>
    ${a.problems.length ? `<div class="note-err small">${h(problemText(a.problems))}</div>` : ""}
    ${adTrouble(a)}
    ${a.installed && w ? `<div class="dl">${w.burrow && w.burrow.url ? `<div class="dl-row"><span class="dl-k">Burrow</span><a class="mono" href="${h(w.burrow.url)}" target="_blank" rel="noopener">${h(w.burrow.url.replace(/^https:\/\//, ""))}</a></div>` : ""}
      <div class="dl-row"><span class="dl-k">Local</span><span class="mono">${h(w.local)}</span></div></div>` : ""}
    <div class="t-actions">
      ${!a.installed ? `<button class="btn sm primary" data-act="ad-install" data-id="${h(a.id)}"${a.busy || a.problems.length ? " disabled" : ""}>${a.detected && a.detected.found ? "Link it" : "Install"}</button>`
        : a.open_url ? `<a class="btn sm primary" href="${h(a.open_url)}" target="_blank" rel="noopener">${ICON.ext} Open</a>` : ""}
      ${a.installed && w ? (w.burrow ? `<button class="btn sm ghost" data-act="ad-share" data-on="0" data-id="${h(a.id)}">Unpublish</button>`
        : `<button class="btn sm" data-act="ad-share" data-on="1" data-id="${h(a.id)}">${ICON.tunnel} Publish</button>`) : ""}
      ${upd ? `<button class="btn sm ok" data-act="ad-update" data-id="${h(a.id)}">${ICON.up} Update</button>` : ""}
      ${a.installed && !a.busy && ["stopped", "error"].includes(a.status?.state) ? `<button class="btn sm warn" data-act="ad-rescue" data-id="${h(a.id)}">${ICON.play} Start it</button>` : ""}
      <span class="grow"></span>
      <details class="more"><summary class="btn sm ghost icon" aria-label="More">⋯</summary><div class="more-menu">
        ${a.installed ? a.actions.map((x) => `<button data-act="ad-action" data-id="${h(a.id)}" data-action="${h(x.id)}" data-confirm="${h(x.confirm || "")}">${h(x.label)}</button>`).join("") : ""}
        ${a.installed ? `<button data-act="ad-rescue" data-id="${h(a.id)}">Start it and write a report</button><button data-act="ad-reports" data-id="${h(a.id)}">Start reports</button>` : ""}
        <button data-act="ad-check" data-id="${h(a.id)}">Check for updates</button>
        ${a.installed && a.kept?.length ? a.kept.map((k, i) => `<button data-act="ad-rollback" data-id="${h(a.id)}" data-key="${h(k.key)}" data-v="${h(k.version)}">${i ? "" : "Roll back to "}${i ? `…or v${h(k.version)}` : `v${h(k.version)}`} <span class="faint small">kept ${h(ago(k.at))}</span></button>`).join("") : ""}
        ${a.settings.length ? `<button data-act="ad-install" data-id="${h(a.id)}">Settings and reinstall</button>` : ""}
        ${a.links.map((l) => `<a href="${h(l.url)}" target="_blank" rel="noopener">${h(l.label)}</a>`).join("")}
        ${a.installed ? `<button class="danger" data-act="ad-uninstall" data-id="${h(a.id)}">Uninstall</button>` : `<button class="danger" data-act="ad-remove" data-id="${h(a.id)}">Remove from the list</button>`}
      </div></details>
    </div>
  </article>`;
}
function foundRow(e) {
  const only = !e.compatible ? `<span class="pill">${h(e.platforms.map((p) => PLAT[p] || p).join(" + "))} only</span>` : "";
  const st = e.state === "running" ? '<span class="pill ok"><i class="dot ok"></i>running</span>' : e.state === "stopped" ? '<span class="pill err"><i class="dot err"></i>stopped</span>'
    : e.found ? `<span class="pill warn">installed${e.installed_version ? " " + h(e.installed_version) : ""}</span>` : '<span class="pill">not installed</span>';
  return `<div class="fnd${e.compatible ? "" : " off"}">
    <div class="fav">${e.logo ? `<img src="${h(e.logo)}" alt="">` : h(e.name[0])}</div>
    <div class="grow" style="min-width:0"><div class="fnd-n">${h(e.name)} <span class="faint mono small">v${h(e.version)}</span> ${st} ${only}</div>
      <div class="mono faint small fnd-p" title="${h(e.locations.join("\n"))}">${h(shortSrc(e.source))}${e.locations.length > 1 ? ` · ${e.locations.length} copies` : ""}</div></div>
    ${!e.compatible ? "" : e.problems.length ? `<span class="faint small">${h(e.problems[0])}</span>`
      : `<button class="btn sm${e.found ? " primary" : ""}" data-act="ad-add" data-src="${h(e.source)}">${e.found ? "Add and link" : "Add"}</button>`}
  </div>`;
}
function renderAddons0() {
  const list = S.addons, sc = S.scan;
  const found = sc ? sc.addons.filter((e) => !e.registered) : [];
  // what's being typed survives the repaint every few seconds (as on the Shield tab)
  const was = document.getElementById("adSrc");
  const keep = was && { value: was.value, focused: document.activeElement === was, from: was.selectionStart, to: was.selectionEnd, err: document.getElementById("adErr")?.textContent || "" };
  draw(app, `
    <div class="head"><div><h1>Burrow</h1><p>Addons: apps that install beside Burrow. The same format as Selkies Forge's, so one addon works in both unless it says otherwise.</p></div></div>
    ${subtabs()}
    <section class="card panel addbar">
      <form class="row" id="adForm" autocomplete="off">
        <input class="input grow" id="adSrc" spellcheck="false" placeholder="https://github.com/owner/repo  ·  …/tree/main/a/folder  ·  a GitLab link  ·  https://…/addon.zip" aria-label="Addon repository link">
        <button class="btn primary" id="adGo"${S.adding ? " disabled" : ""}>${S.adding ? '<span class="spin sm"></span> Fetching…' : "Add"}</button>
      </form>
      <div class="faint small" style="margin-top:8px">Addons run as you on this machine, like anything you install. Powered by the <a class="link" href="https://github.com/alexd-aero/weft" target="_blank" rel="noopener">Weft Architecture</a> · <a class="link" href="https://github.com/alexd-aero/weft#-the-examples" target="_blank" rel="noopener">examples →</a></div>
      <div id="adErr" class="err-msg"></div>
    </section>
    <section class="found">
      <div class="found-head"><h3>Found on this machine</h3><span class="faint small">${S.scanning ? "looking through your folders for forge-addon.json…" : sc ? `${found.length} not added · ${sc.addons.length - found.length} added` : ""}</span>
        <span class="grow"></span><button class="btn sm ghost" data-act="scan"${S.scanning ? " disabled" : ""}>${S.scanning ? '<span class="spin sm"></span>' : ICON.restart} Scan again</button></div>
      ${found.length ? `<div class="found-grid">${found.map(foundRow).join("")}</div>` : S.scanning ? '<div class="skel-row"></div>' : '<p class="faint small" style="margin:0">Nothing new: every addon on this machine is already in the list.</p>'}
    </section>
    ${!list ? '<p class="muted">Loading…</p>' : list.length ? `<div class="grid">${list.map(adCard).join("")}</div>` : `
      <div class="card lit empty"><div class="big">${ICON.box}</div><h2>No addons yet</h2>
        <p>Paste a repository link above, or add one the scan found.</p></div>`}`);
  if (keep) {
    const i = $("#adSrc");
    i.value = keep.value;
    $("#adErr").textContent = keep.err;
    if (keep.focused) { i.focus({ preventScroll: true }); try { i.setSelectionRange(keep.from, keep.to); } catch {} }
  }
  const form = $("#adForm");
  if (!form.wired) { form.wired = true; form.addEventListener("submit", (e) => { e.preventDefault(); addAddon($("#adSrc").value, $("#adGo")); }); }
}
async function addAddon(src, btn) {
  if (!String(src || "").trim()) return;
  // the bar's button is redrawn by the repaint, so its busy state lives in S
  const bar = !btn || btn.id === "adGo";
  const busy = (on) => {
    if (bar) S.adding = on;
    const b = bar ? $("#adGo") : btn;
    if (!b) return;
    b.disabled = on;
    if (on) b.innerHTML = '<span class="spin sm"></span> Fetching…'; else b.textContent = bar ? "Add" : b.dataset.label || "Add";
  };
  if (!bar && btn && !btn.dataset.label) btn.dataset.label = btn.textContent;
  busy(true);
  const err = $("#adErr"); if (err) err.textContent = "";
  try {
    const r = await api("/__gate/api/addons/add", { method: "POST", body: JSON.stringify({ source: src }) });
    toast(`Added ${r.addon.name}`);
    const i = $("#adSrc"); if (bar && i && i.value.trim() === String(src).trim()) i.value = "";
    S.scan = null; await refresh();
    if (r.addon.detected && r.addon.detected.found && !r.addon.problems.length) installForm(r.addon.id);
  } catch (e) { const el = $("#adErr"); if (el) el.textContent = e.message; else toast(e.message); }
  finally { busy(false); }
}
function installForm(id) {
  const a = (S.addons || []).find((x) => x.id === id);
  if (!a) return;
  if (!a.settings.length) return jobRun(id, "install", { settings: {} });
  const field = (s) => {
    const v = s.value == null ? "" : s.value, idf = "set_" + s.key;
    const icon = s.icon ? `<img class="set-ico" src="${h(s.icon)}" alt="">` : "";
    if (s.type === "bool") return `<label class="kv-row set-bool">${icon}<span class="grow"><b>${h(s.label)}</b>${s.help ? `<div class="faint small">${h(s.help)}</div>` : ""}</span>
      <span class="switch"><input type="checkbox" id="${idf}" data-key="${h(s.key)}"${v ? " checked" : ""}><i></i></span></label>`;
    const input = s.type === "select" ? `<select class="input" id="${idf}" data-key="${h(s.key)}">${s.options.map((o) => `<option value="${h(o.value)}"${String(v) === o.value ? " selected" : ""}>${h(o.label)}</option>`).join("")}</select>`
      : `<input class="input" id="${idf}" data-key="${h(s.key)}" type="${s.type === "password" ? "password" : s.type === "number" ? "number" : "text"}" value="${h(v)}">`;
    return `<label class="field"><span>${icon}${h(s.label)}</span>${input}${s.help ? `<small class="faint">${h(s.help)}</small>` : ""}</label>`;
  };
  openModal(`<h2>${a.detected && a.detected.found && !a.installed ? "Link" : a.installed ? "Reinstall" : "Install"} ${h(a.name)}</h2>
    <p>${a.detected && a.detected.found && !a.installed ? "It is already on this machine: Burrow links it and keeps what it has." : "Its install script runs with these settings."}</p>
    <form id="setF">${a.settings.map(field).join("")}<div class="err-msg" id="setErr"></div>
      <div class="modal-actions"><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn primary">${a.detected && a.detected.found && !a.installed ? "Link it" : "Install"}</button></div></form>`, (m) => {
    m.querySelector("#setF").addEventListener("submit", (e) => {
      e.preventDefault();
      const settings = {};
      m.querySelectorAll("[data-key]").forEach((el) => { settings[el.dataset.key] = el.type === "checkbox" ? el.checked : el.value; });
      closeModal(); jobRun(id, "install", { settings });
    });
  });
}
function uninstallForm(id) {
  const a = (S.addons || []).find((x) => x.id === id);
  openModal(`<h2>Uninstall ${h(a.name)}?</h2><p>Its uninstall script runs. It stays in the list, so you can install it again.</p>
    <label class="kv-row"><span class="grow"><b>Also delete its data</b><div class="faint small">Logins, settings and anything else it kept. Cannot be undone.</div></span><span class="switch"><input type="checkbox" id="unPurge"><i></i></span></label>
    <div class="modal-actions"><button class="btn ghost" data-act="close">Cancel</button><button class="btn danger" id="unGo">Uninstall</button></div>`, (m) => {
    m.querySelector("#unGo").addEventListener("click", () => { const purge = m.querySelector("#unPurge").checked; closeModal(); jobRun(id, "uninstall", { keep_data: !purge }); });
  });
}
async function jobRun(id, op, body, opts = {}) {
  let job;
  // an operation that needs root opens the administrator dialog first (common.js rootRun)
  const a = (S.addons || []).find((x) => x.id === id);
  try {
    const r = await rootRun(id, op, body || {}, { root: a ? a.root : undefined, name: a?.name, logo: a?.logo, ...opts });
    if (!r) return;                              // closed: nothing ran
    job = r.job;
  } catch (e) { toast(e.message); return; }
  jobFollow(job, `/__gate/api/addons/jobs/${job.id}`, (v) => {
    S.scan = null; S.addons = null;
    if ((op === "update" || op === "rollback") && v.state === "done") afterAddonUpdate(id);
  }, true);
}

// One job, one modal: the phase, the bar and the far side's own output.
function jobFollow(job, pollUrl, after, cancellable) {
  let since = 0, done = false;
  openModal(`<h2 id="jobT">${h(job.label)}</h2><p id="jobP" class="mono small">${h(job.phase)}</p>
    <div class="jbar"><i id="jobB" style="width:${Math.round(job.progress * 100)}%"></i></div>
    <pre class="jlog" id="jobL"></pre>
    <div class="modal-actions" id="jobA">${cancellable ? `<button class="btn ghost" data-act="job-cancel" data-job="${job.id}">Cancel</button>` : ""}</div>`);
  S.modal.querySelector(".modal").classList.add("wide");
  const tick = async () => {
    if (!S.modal || done) return;
    try {
      const v = await api(`${pollUrl}?since=${since}`);
      since = v.next;
      const L = S.modal.querySelector("#jobL");
      for (const l of v.lines) { const d = document.createElement("div"); d.textContent = l.line; if (l.cls) d.className = l.cls; L.append(d); }
      L.scrollTop = L.scrollHeight;
      S.modal.querySelector("#jobP").textContent = v.state === "running" ? v.phase : v.state === "done" ? "Done." : v.error || v.state;
      S.modal.querySelector("#jobB").style.width = Math.round((v.state === "running" ? v.progress : 1) * 100) + "%";
      if (v.state !== "running") {
        done = true;
        S.modal.querySelector(".jbar").classList.add(v.state === "done" ? "ok" : "bad");
        const open = v.result && v.result.open_url, rep = v.result && v.result.file && v.aid;
        const failed = v.state !== "done" || (v.result && v.result.ok === false);
        if (rep) S.modal.querySelector("#jobP").textContent = v.result.verdict || S.modal.querySelector("#jobP").textContent;
        if (rep && v.result.ok === false) S.modal.querySelector(".jbar").className = "jbar bad";
        S.modal.querySelector("#jobA").innerHTML = `${rep ? `<button class="btn" data-act="ad-report" data-id="${h(v.aid)}" data-file="${h(v.result.file)}">${ICON.doc} Full report</button>
            <button class="btn" data-act="ad-report-copy" data-id="${h(v.aid)}" data-file="${h(v.result.file)}">${ICON.copy} Copy</button>
            <a class="btn" href="/__gate/api/addons/${h(v.aid)}/report?file=${encodeURIComponent(v.result.file)}&download=1" download>${ICON.download} Download</a>`
          : failed ? `<button class="btn" data-act="job-copy">${ICON.copy} Copy the log</button>` : ""}
          ${!rep && failed && v.aid && v.kind !== "uninstall" ? `<button class="btn warn" data-act="ad-rescue" data-id="${h(v.aid)}">${ICON.play} Start it and write a report</button>` : ""}
          ${open ? `<a class="btn" href="${h(open)}" target="_blank" rel="noopener">${ICON.ext} Open</a>` : ""}<button class="btn primary" data-act="close">Close</button>`;
        after?.(v);
        return;
      }
    } catch { /* Burrow restarting: keep asking */ }
    setTimeout(tick, 700);
  };
  tick();
}
// ---- start reports (burrow/rescue.mjs)
async function fetchReport(id, file) {
  const r = await fetch(`/__gate/api/addons/${encodeURIComponent(id)}/report?file=${encodeURIComponent(file)}`, { credentials: "same-origin" });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.text();
}
async function copyText(text, said) {
  try { await navigator.clipboard.writeText(text); toast(said); }
  catch {                                           // no clipboard API (plain http): select it instead
    const ta = document.createElement("textarea"); ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.append(ta); ta.select(); try { document.execCommand("copy"); toast(said); } catch { toast("Select it and copy by hand"); } ta.remove();
  }
}
async function showReport(id, file) {
  let text;
  try { text = await fetchReport(id, file); } catch (e) { toast(e.message); return; }
  const first = text.split("\n").find((l) => l && !l.startsWith("#")) || "";
  openModal(`<h2 class="rep-h">${ICON.doc} Start report</h2><p class="muted small mono">${h(file)}</p>
    <p class="rep-verdict${/would not start/.test(first) ? " bad" : ""}">${h(first)}</p>
    <pre class="jlog rep">${h(text)}</pre>
    <div class="modal-actions"><button class="btn" data-act="ad-report-copy" data-id="${h(id)}" data-file="${h(file)}">${ICON.copy} Copy</button>
      <a class="btn" href="/__gate/api/addons/${h(id)}/report?file=${encodeURIComponent(file)}&download=1" download>${ICON.download} Download</a>
      <button class="btn warn" data-act="ad-rescue" data-id="${h(id)}">${ICON.play} Run it again</button>
      <button class="btn primary" data-act="close">Close</button></div>`);
  S.modal.querySelector(".modal").classList.add("wide");
}
async function reportList(id) {
  const a = (S.addons || []).find((x) => x.id === id);
  let list = [];
  try { list = (await api(`/__gate/api/addons/${id}/reports`)).reports; } catch (e) { toast(e.message); return; }
  openModal(`<h2>${h(a ? a.name : id)}: start reports</h2>
    ${list.length ? `<ul class="upd-list">${list.map((r) => `<li class="row"><span class="mono small grow">${h(r.file)}</span><span class="faint small">${fmtAgo(r.at)}</span>
        <button class="btn sm" data-act="ad-report" data-id="${h(id)}" data-file="${h(r.file)}">Open</button></li>`).join("")}</ul>`
      : `<p class="muted">None yet. "Start it and write a report" makes one; the last ${5} are kept.</p>`}
    <div class="modal-actions"><button class="btn warn" data-act="ad-rescue" data-id="${h(id)}">${ICON.play} Start it and write a report</button><button class="btn primary" data-act="close">Close</button></div>`);
}
const fmtAgo = (t) => { const s = Math.max(0, (Date.now() - t) / 1000); return s < 60 ? "just now" : s < 3600 ? Math.floor(s / 60) + " min ago" : s < 86400 ? Math.floor(s / 3600) + " h ago" : Math.floor(s / 86400) + " d ago"; };

async function checkUpdates(id) {
  const a = (S.addons || []).find((x) => x.id === id);
  openModal(`<h2>${h(a ? a.name : id)}</h2><p>Asking its repository for newer commits…</p><div class="skel-row"></div>`);
  try {
    const r = await api(`/__gate/api/addons/${id}/check`, { method: "POST", body: "{}" });
    const m = S.modal && S.modal.querySelector(".modal");
    if (!m) return;
    m.innerHTML = r.up_to_date === false
      ? `<div class="upd-hero"><span class="ab-up">${ICON.up}</span><div><h2>Commit <span class="mono">${h(r.remote.short)}</span> is available</h2>
          <p class="muted">${r.remote.version && r.remote.version !== r.local.version ? `v${h(r.local.version)} → v${h(r.remote.version)} · ` : ""}${(r.commits || []).length} new commit${(r.commits || []).length === 1 ? "" : "s"}</p></div></div>
        <ul class="upd-list">${(r.commits || []).slice(0, 8).map((c) => `<li><span class="mono faint">${h(c.short)}</span> ${h(c.subject)}</li>`).join("")}</ul>
        <div class="modal-actions"><button class="btn ghost" data-act="close">Later</button><button class="btn ok" data-act="ad-update" data-id="${h(id)}">${ICON.up} Update</button></div>`
      : `<div class="upd-hero"><span class="ab-ok">${ICON.check}</span><div><h2>Up to date</h2><p class="muted">${h(r.note || `Installed at ${r.local.commit ? r.local.commit.slice(0, 7) : "?"}, the newest commit.`)}</p></div></div>
        <div class="modal-actions"><button class="btn primary" data-act="close">Close</button></div>`;
  } catch (e) { if (S.modal) S.modal.querySelector(".modal").innerHTML = `<h2>Could not check</h2><p class="err-msg">${h(e.message)}</p><div class="modal-actions"><button class="btn primary" data-act="close">Close</button></div>`; }
}

function renderAddon0() {
  const a = S.addon;
  if (!a) { draw(app, `<div class="head"><div><h1>Burrow</h1><p>Loading…</p></div></div>${subtabs()}`); return; }
  const f = a.forge, ad = a.addon, man = a.manifest, c = a.control || { clients: [], activity: [] };
  if (!f && !ad) {
    // No Forge here: nothing to link, and nothing pushed on anyone.
    draw(app, `<div class="head"><div><h1>Burrow</h1><p>Selkies Forge, and linking it with Aegis × Burrow.</p></div></div>
      ${subtabs()}
      <section class="card panel ab-none"><img src="/__gate/logos/forge.svg" alt="" width="44" height="44">
        <div><h3>Selkies Forge isn't on this machine</h3>
        <p class="muted">That's fine: Aegis × Burrow works on its own, and there is nothing to link. If Selkies Forge is ever installed here, Burrow notices within a minute and this tab offers to connect the two.</p></div></section>`);
    return;
  }
  const upd = ad && ad.update, sum = f ? S.forgeSummary[f.id] : null;
  const forgeClient = c.clients.find((x) => x.id === "selkies-forge");
  const calls = c.clients.reduce((n, x) => n + x.calls, 0);
  const chip = (t, cls = "") => `<span class="ab-chip ${cls}">${t}</span>`;
  const who = (id) => id === "selkies-forge" ? `<img src="${h(f && f.logo ? f.logo : "/__gate/logos/forge.svg")}" alt="">Selkies Forge`
    : id === "cli" ? `<span class="ab-ico">${ICON.term}</span>the burrow CLI` : `<span class="ab-ico">${ICON.plug}</span>${h(id)}`;
  draw(app, `
    <div class="head">
      <div><h1>Burrow</h1><p>The engine under Aegis, and how Selkies Forge runs the two of them as one addon.</p></div>
      <div class="spacer"></div>
      <a class="btn ghost" href="${REPO}#-selkies-forge" target="_blank" rel="noopener">${ICON.ext} How it works</a>
    </div>
    ${subtabs()}
    ${addonHero(a)}
    ${bridgePanel()}
    ${upd && upd.available ? `<div class="card ab-update"><span class="ab-up">${ICON.up}</span><div class="grow">
        <b>Commit <span class="mono">${h(short(upd.commit))}</span> is available${upd.version && upd.version !== ad.version ? ` (v${h(upd.version)})` : ""}</b>
        <div class="muted small">${upd.subject ? h(upd.subject) + " · " : ""}found ${ad.checkedAt ? ago(ad.checkedAt * 1000) : "recently"}. Selkies Forge installs it and keeps everything you set up.</div></div>
        ${ad.page ? `<a class="btn ok" href="${h(ad.page)}" target="_blank" rel="noopener">${ICON.up} Update in Selkies Forge</a>` : ""}</div>` : ""}
    ${ad ? `<div class="stats">
      <div class="card stat"><b>v${h(ad.version)}</b><span>installed by the Forge</span><div class="sub">${ad.commit ? h(short(ad.commit)) + " · " : ""}${ad.installedAt ? ago(ad.installedAt * 1000) : "–"}</div></div>
      <div class="card stat"><b class="${upd && upd.available ? "ab-g" : ""}">${!upd ? "–" : upd.available ? "Update" : "Up to date"}</b><span>updates</span><div class="sub">${ad.checkedAt ? "checked " + ago(ad.checkedAt * 1000) : "not checked yet"}</div></div>
      <div class="card stat"><b>${sum ? (sum.reachable ? sum.desktops : "–") : "…"}</b><span>Forge desktops</span><div class="sub">${sum && sum.reachable ? sum.running + " running" : sum ? "not answering" : "asking"}</div></div>
      <div class="card stat"><b>${fmtN(calls)}</b><span>control socket calls</span><div class="sub">${forgeClient ? "Forge: " + ago(forgeClient.last) : "since Aegis started"}</div></div>
    </div>` : !f || S.manual ? addonSteps(a) : ""}
    <div class="d-two">
      <section class="card panel"><h3>How they're linked</h3>
        <dl class="kv">
          <dt>Addon</dt><dd>${h(man.id || "")} · spec ${h(man.spec || 1)}</dd>
          <dt>Source</dt><dd>${ad && ad.source ? `<a class="link" href="${h(ad.source)}" target="_blank" rel="noopener">${h(ad.source.replace(/^https:\/\//, ""))}</a>` : `<a class="link" href="${REPO}" target="_blank" rel="noopener">${REPO.replace(/^https:\/\//, "")}</a>`}</dd>
          <dt>Selkies Forge</dt><dd>${f ? `<a class="link" href="${h(f.dashboard)}" target="_blank" rel="noopener">${h(f.local.replace(/^https?:\/\//, "").replace(/\/$/, ""))}</a>` : "not on this machine"}</dd>
          <dt>Heartbeat</dt><dd>${f && f.heartbeat ? `<i class="dot ${f.fresh ? "ok" : "warn"}"></i> ${ago(f.heartbeat * 1000)}` : "–"}</dd>
          <dt>Drop-in file</dt><dd>${f ? h(f.dropin) : h((man.integration || "~/.config/aegis/integrations") + "/selkies-forge.json")}</dd>
          <dt>Control socket</dt><dd>${h((c.path || "data/control.sock").replace(/^\/home\/[^/]+/, "~"))} · 600</dd>
          <dt>Burrow</dt><dd>${a.burrow.on ? "on" : "off"} · ${a.burrow.tunnels} tunnel${a.burrow.tunnels === 1 ? "" : "s"} · ${a.burrow.mode === "domain" ? "your domain" : "quick tunnels"}</dd>
        </dl>
      </section>
      <section class="card panel"><h3>What the Forge can run <span class="faint">forge-addon.json</span></h3>
        <div class="ab-group"><span class="ab-k">Lifecycle</span><div>${man.scripts.map((s) => chip(h(s), "mono")).join("")}</div></div>
        <div class="ab-group"><span class="ab-k">Actions</span><div>${man.actions.map((x) => chip(h(x.label))).join("")}</div></div>
        <div class="ab-group"><span class="ab-k">Settings</span><div>${man.settings.map((x) => chip(`<span class="mono">${h(x.key)}</span> ${h(x.label)}`)).join("")}</div></div>
        <p class="faint small" style="margin:12px 0 0">${ad ? "On its card's ⋯ menu in Selkies Forge." : "Once it is an addon, on its card's ⋯ menu in Selkies Forge."}</p>
      </section>
    </div>
    <section class="card panel"><h3>Through the control socket <span class="faint">since Aegis started</span></h3>
      ${c.clients.length ? `<div class="ab-clients">${c.clients.map((x) => `<div class="ab-client"><span class="ab-who">${who(x.id)}</span>
          ${x.version ? `<span class="pill mono">${h(x.version)}</span>` : ""}<span class="grow"></span>
          <span class="faint mono small">${fmtN(x.calls)} call${x.calls === 1 ? "" : "s"} · ${ago(x.last)}</span></div>`).join("")}</div>` : ""}
      ${c.activity.length ? `<ul class="ab-feed">${c.activity.map((e) => `<li><span class="faint mono">${clock(e.at)}</span>
          <span class="ab-who sm">${who(e.client)}</span><span>${h(e.action)}</span>
          ${e.port ? `<span class="pill mono">:${e.port}</span>` : ""}${e.name ? `<span class="muted">${h(e.name)}</span>` : ""}</li>`).join("")}</ul>`
        : `<p class="muted" style="margin:${c.clients.length ? "12px" : "0"} 0 0">No changes yet. When Selkies Forge publishes or unpublishes a desktop through Burrow, it shows up here.</p>`}
    </section>`);
}

function renderDetail0() {
  const d = S.detail;
  if (!d) { app.innerHTML = '<p class="muted">Loading…</p>'; return; }
  const tot = d.status["2xx"] + d.status["3xx"] + d.status["4xx"] + d.status["5xx"];
  const pct = (n) => tot ? (n / tot) * 100 : 0;
  const errPct = d.totals.requests ? (d.totals.errors / d.totals.requests) * 100 : 0;
  const lastSec = d.seconds.slice(-10).reduce((a, s) => a + s.req, 0) / 10;
  const blocked = new Set(d.blocked || []);
  app.innerHTML = `
    <button class="back" data-act="home">${ICON.back} All tunnels</button>
    <section class="card lit d-head">
      ${fav(d, true)}
      <div class="grow">
        <h1>${h(displayName(d))}</h1>
        <div class="t-url" style="margin-top:4px"><a href="${h(d.url)}" target="_blank" rel="noopener">${h(d.url)}</a>
          <button class="copy" data-act="copy" data-text="${h(d.url)}" aria-label="Copy link">${ICON.copy}</button></div>
        ${alsoRows(d)}
        <div class="t-meta" style="margin-top:10px">${statusPill(d)}${accessPill(d)}${targetPill(d)}</div>
      </div>
      <div class="row" style="flex-wrap:wrap">
        <div class="seg" role="group" aria-label="Who can open it">
          <button data-act="access" data-v="login" class="${d.access === "login" ? "on" : ""}">Login</button>
          <button data-act="access" data-v="password" class="${d.access === "password" ? "on" : ""}">Password</button>
          ${d.kind === "site" || d.clone?.access === "password" ? "" : `<button data-act="access" data-v="public" class="${d.access === "public" ? "on" : ""}">Public</button>`}
        </div>
        ${d.access === "password" ? `<button class="btn sm" data-act="password">${ICON.key} Change password</button>` : ""}
        ${d.access === "public" ? `<label class="check" title="Off: anyone can open it from any address, even one that's on a blocklist. Attacks and scanners are still stopped by what they send."><input type="checkbox" data-act="ip-checks" ${d.ipChecks !== false ? "checked" : ""}> Check visitors' addresses</label>` : ""}
        <label class="switch" title="On/off"><input type="checkbox" data-act="toggle" data-port="${d.port}" ${d.enabled ? "checked" : ""} aria-label="Tunnel on or off"><i></i></label>
        <a class="btn sm" href="${h(d.url)}" target="_blank" rel="noopener">${ICON.ext} Open</a>
        <button class="btn sm" data-act="edit">${ICON.edit} Edit</button>
        <button class="btn sm danger icon" data-act="delete" title="Delete" aria-label="Delete">${ICON.trash}</button>
      </div>
    </section>
    ${d.clone?.lost ? `<section class="card clone-lost">${ICON.key}<div class="grow"><b>The original turned this clone away</b>
      <span>${d.clone.lost.why === "login" ? `${h(d.clone.host)} is behind its owner's Aegis login now, so it can't be cloned any more. Visitors here see a "cut off" page.`
        : `${h(d.clone.host)} has a new password, and the old one was this clone's way in. Visitors here see a "cut off" page until you type the new one.`}</span></div>
      ${d.clone.lost.why === "login" ? "" : `<button class="btn sm primary" data-act="edit">${ICON.key} Type the new password</button>`}</section>` : ""}

    <div class="d-tiles">
      <div class="card stat"><b>${fmtN(d.totals.requests)}</b><span>requests</span><div class="sub">since ${d.first ? ago(d.first) : "–"}</div></div>
      <div class="card stat"><b>${lastSec.toFixed(1)}</b><span>req / s now</span><div class="sub">${fmtN(d.reqPerMin)} / min</div></div>
      <div class="card stat"><b>${fmtN(d.active)}</b><span>open connections</span><div class="sub">${d.wsActive} websocket${d.wsActive === 1 ? "" : "s"}</div></div>
      <div class="card stat"><b>${fmtN(d.online)}<span class="faint">/${fmtN(d.clients)}</span></b><span>clients online</span><div class="sub">${blocked.size} blocked</div></div>
      <div class="card stat"><b>${fmtB(d.totals.bytesOut)}</b><span>served</span><div class="sub">${fmtB(d.totals.bytesIn)} in</div></div>
      <div class="card stat"><b>${fmtMs(d.latency.p50)}</b><span>median latency</span><div class="sub">p95 ${fmtMs(d.latency.p95)} · ${errPct.toFixed(1)}% err</div></div>
    </div>

    <div class="d-two">
      <section class="card panel"><h3>Requests per minute <span class="faint">last 2 h</span></h3>
        ${bars(d.minutes, "req", { errKey: "err" })}
        <div class="legend"><span><i style="background:#d7dade"></i>requests</span><span><i style="background:#ff5a52"></i>errors</span></div></section>
      <section class="card panel"><h3>Live <span class="faint">last 60 s</span></h3>
        ${bars(d.seconds, "req", { hgt: 110, w: 360 })}
        <h3 style="margin-top:16px">Responses</h3>
        <div class="bar" title="status codes">
          <span style="width:${pct(d.status["2xx"])}%;background:#3ddc97"></span><span style="width:${pct(d.status["3xx"])}%;background:#7aa7ff"></span>
          <span style="width:${pct(d.status["4xx"])}%;background:#f2c14e"></span><span style="width:${pct(d.status["5xx"])}%;background:#ff5a52"></span>
        </div>
        <div class="legend"><span class="s2">2xx ${fmtN(d.status["2xx"])}</span><span class="s3">3xx ${fmtN(d.status["3xx"])}</span><span class="s4">4xx ${fmtN(d.status["4xx"])}</span><span class="s5">5xx ${fmtN(d.status["5xx"])}</span></div>
      </section>
    </div>

    <div class="d-two">
      <section class="card panel"><h3>Bandwidth per minute <span class="faint">last 2 h</span></h3>
        ${lines(d.minutes, ["outB", "inB"], ["#e8eaed", "#7aa7ff"])}
        <div class="legend"><span><i style="background:#e8eaed"></i>served</span><span><i style="background:#7aa7ff"></i>received</span></div></section>
      <section class="card panel"><h3>Target</h3>
        <dl class="kv">
          <dt>${d.kind === "site" ? "Serves" : d.kind === "clone" ? "Clones" : "Address"}</dt><dd>${d.kind === "site" || d.kind === "clone" ? `<a class="link" href="${h(d.target)}" target="_blank" rel="noopener">${h(d.target)}</a>` : h(d.target)}</dd>
          ${d.kind === "clone" ? `<dt>The original</dt><dd>${h(WHO[d.clone.access] || d.clone.access)}${d.clone.lost ? " · <b>cut off</b>" : ""}</dd>` : ""}
          <dt>Who</dt><dd>${d.access === "public" ? "anyone with the link" : d.access === "password" ? `its own password${d.lockSet ? ` (set ${ago(d.lockSet)})` : ""}, or your login` : "your Aegis login"}</dd>
          <dt>Health</dt><dd>${d.health.up === null ? "checking" : d.health.up ? `up · ${fmtMs(d.health.ms)}` : "down"}${d.healthSince ? ` · since ${ago(d.healthSince)}` : ""}</dd>
          <dt>Checked</dt><dd>${ago(d.health.checked)}</dd>
          <dt>Host header</dt><dd>${d.kind === "site" || d.kind === "clone" ? `the ${d.kind === "site" ? "site" : "original"}'s own; nothing about visitors is passed on` : d.preserveHost ? "kept (tunnel name)" : "rewritten to target"}</dd>
          <dt>DNS</dt><dd>${d.dns && d.dns.ok ? "proxied CNAME" : h(d.dns && d.dns.error || "pending")}</dd>
          ${pickRows(d)}
          <dt>Created</dt><dd>${new Date(d.created).toLocaleString()}</dd>
          <dt>WebSockets</dt><dd>${fmtN(d.totals.ws)} total</dd>
        </dl>
        <div class="row" style="margin-top:14px;justify-content:flex-end"><button class="btn sm ghost" data-act="reset">Reset stats</button></div>
      </section>
    </div>

    ${fbPanel(d)}

    <section class="card panel" style="margin-bottom:14px"><div class="row" style="justify-content:space-between;align-items:center"><h3 style="margin:0">Clients <span class="faint">${fmtN(d.clients)} seen</span></h3>${d.clientList.length ? `<button class="btn sm" data-act="scan-clients" ${S.scanning ? "disabled" : ""}>${S.scanning ? '<i class="spin"></i> Checking every IP…' : "Scan all"}</button>` : ""}</div>
      ${d.clientList.length ? `<div class="scroll"><table>
        <thead><tr><th></th><th>Client</th><th>Browser</th><th>Requests</th><th>Served</th><th>Open</th><th>First seen</th><th>Last seen</th><th></th></tr></thead>
        <tbody>${d.clientList.map((c) => `<tr>
          <td><i class="dot ${c.active ? "ok" : Date.now() - c.last < 120000 ? "warn" : "idle"}"></i></td>
          <td class="mono">${flag(c.country)} ${h(c.ip)}${c.country ? ` <span class="faint">${h(c.country)}</span>` : ""}${shieldBadge(c.shield)}${intelBadge(c.ip)}</td>
          <td>${h(c.agent || "–")}</td><td class="mono">${fmtN(c.requests)}</td><td class="mono">${fmtB(c.bytesOut)}</td>
          <td class="mono">${c.active || ""}</td><td class="faint">${ago(c.first)}</td><td>${ago(c.last)}</td>
          <td style="text-align:right">${S.intel[c.ip] ? "" : `<button class="btn sm ghost" data-act="check-ip" data-ip="${h(c.ip)}">Check</button>`}${c.active ? `<button class="btn sm ghost" data-act="kick" data-ip="${h(c.ip)}">Kick</button>` : ""}
            ${blocked.has(c.ip) ? `<button class="btn sm" data-act="unblock" data-ip="${h(c.ip)}">Unblock</button>` : `<button class="btn sm ghost danger" data-act="block" data-ip="${h(c.ip)}" title="Block on this tunnel only">Block</button>`}
            ${c.shield ? c.shield.banned ? `<button class="btn sm" data-act="sh-unban" data-ip="${h(c.ip)}" title="${h(c.shield.banned.reason)}">Unban</button>` : `<button class="btn sm ghost danger" data-act="sh-ban" data-ip="${h(c.ip)}" title="Ban from every tunnel and the dashboard">Ban</button>` : ""}</td>
        </tr>${S.intelOpen === c.ip ? `<tr class="intel-row"><td></td><td colspan="8">${intelDetails(c.ip)}</td></tr>` : ""}`).join("")}</tbody></table></div>` : '<p class="muted" style="margin:0">Nobody has used this tunnel yet.</p>'}
      ${[...blocked].filter((ip) => !d.clientList.some((c) => c.ip === ip)).map((ip) => `<div class="row" style="margin-top:10px"><span class="pill err">blocked</span><span class="mono">${h(ip)}</span><button class="btn sm" data-act="unblock" data-ip="${h(ip)}">Unblock</button></div>`).join("")}
    </section>

    <section class="card panel"><h3>Recent requests <span class="faint">newest first</span></h3>
      ${d.recent.length ? `<div class="scroll"><table>
        <thead><tr><th>Time</th><th>Method</th><th>Path</th><th>Status</th><th>Time</th><th>Size</th><th>Client</th></tr></thead>
        <tbody>${d.recent.map((r) => `<tr>
          <td class="faint mono">${clock(r.t)}</td><td class="mono">${h(r.method)}</td><td class="mono path" title="${h(r.path)}">${h(r.path)}</td>
          <td class="mono s${String(r.status || 5)[0]}">${r.status || h(r.error || "–")}</td><td class="mono">${fmtMs(r.ms)}</td>
          <td class="mono">${fmtB(r.bytes)}</td><td class="mono">${flag(r.country)} ${h(r.ip)}</td></tr>`).join("")}</tbody></table></div>`
        : '<p class="muted" style="margin:0">No requests yet. Open the link to see them arrive here live.</p>'}
    </section>`;
}

// ---- an IP's reputation (burrow/ipintel.mjs) ----
const LEVEL = { malicious: ["err", "malicious"], suspicious: ["warn", "suspicious"], notice: ["", "worth a look"], clean: ["ok", "clean"] };
function intelBadge(ip) {
  const r = S.intel[ip];
  if (!r) return "";
  if (r.loading) return ' <span class="pill"><i class="spin"></i> checking</span>';
  if (r.error) return ` <span class="pill err" title="${h(r.error)}">check failed</span>`;
  const [cls, label] = LEVEL[r.verdict.level] || LEVEL.notice;
  return ` <button type="button" class="pill ${cls}" data-act="intel-open" data-ip="${h(ip)}" title="${h(r.verdict.why.join(" · ") || "nothing on record")}">${label}${r.verdict.why.length ? ` · ${h(r.verdict.why[0])}` : ""}</button>`;
}
function intelDetails(ip) {
  const r = S.intel[ip];
  if (!r || r.loading || r.error) return "";
  if (r.private) return `<div class="faint small">A private or local address: one of yours.</div>`;
  const src = r.sources, o = r.owner || {};
  const line = (name, x, fmt) => `<div class="kv-row"><span>${name}</span><span>${x?.error ? `<span class="faint">couldn't ask: ${h(x.error)}</span>` : fmt(x?.result)}</span></div>`;
  const yes = (t) => `<span class="pill err">${h(t)}</span>`, no = (t) => `<span class="faint">${h(t)}</span>`;
  const pend = r.pending?.length ? `<div class="kv-row"><span></span><span class="faint"><i class="spin"></i> still asking ${h(r.pending.join(", "))}…</span></div>` : "";
  return `<div class="intel">${pend}
    <div class="kv-row"><span>Owner</span><span>${h([o.org, o.city, o.country].filter(Boolean).join(" · ") || "unknown")}${o.hostname ? ` <span class="mono faint">${h(o.hostname)}</span>` : ""}</span></div>
    ${line("GreyNoise", src.greynoise, (g) => !g?.seen ? no("never seen scanning the internet") : `${g.classification === "malicious" ? yes("malicious") : g.scanner ? '<span class="pill warn">mass scanner</span>' : ""} ${g.benign ? '<span class="pill ok">known service</span>' : ""} ${h(g.name || "")} <span class="faint">${g.lastSeen ? "last seen " + h(g.lastSeen) : ""}</span>`)}
    ${line("Blocklists", src.lists, (x) => { const L = (x?.hits || []).filter((l) => l.id !== "tor"); return L.length ? L.map((l) => `<span class="pill ${l.strength === "strong" ? "err" : "warn"}">${h(l.name)}</span>${l.extra?.since ? ` <span class="faint">since ${h(l.extra.since.slice(0, 10))}${l.extra.host ? ` · <span class="mono">${h(l.extra.host)}</span>` : ""}</span>` : ""}`).join(" ") : no("on none of the shield's lists"); })}
    ${line("DNS lists", src.dnsbl, (d) => d?.skipped ? no(d.skipped + ": not checked") : Object.entries(d || {}).map(([k, x]) => x.listed ? yes(`${k}: ${x.why.join(", ")}`) : x.error ? `<span class="faint">${h(k)}: ${h(x.error)}</span>` : `<span class="faint">${h(k)} clean</span>`).join(" · "))}
    ${line("StopForumSpam", src.sfs, (x) => x?.reports ? `${yes(x.reports + " reports")} <span class="faint">last ${h(x.lastSeen || "?")}</span>` : no("no reports"))}
    ${line("Shodan", src.shodan, (x) => !x?.seen ? no("nothing indexed") : `ports <span class="mono">${h(x.ports.join(", ") || "none")}</span>${x.vulns ? ` · ${x.vulns} vulns` : ""}${x.tags.length ? ` · ${h(x.tags.join(", "))}` : ""}`)}
    ${line("Tor", src.tor, (x) => x?.skipped ? no(x.skipped) : x?.exit ? '<span class="pill warn">exit node</span>' : no("not an exit node"))}
  </div>`;
}

// whatever the lookups hadn't answered by the deadline: asked again a moment later
async function askIntel(ip, tries = 0) {
  try { S.intel[ip] = await api(`/__gate/api/ipintel/${encodeURIComponent(ip)}`); }
  catch (ex) { S.intel[ip] = { error: ex.message }; return; }
  if (S.intel[ip].pending?.length && tries < 4) setTimeout(() => askIntel(ip, tries + 1).then(render), 1200);
}

// ------------------------------------------------------------------ the shield (burrow/shield.mjs)
function shieldBadge(sh) {
  if (!sh) return "";
  if (sh.banned) return ` <span class="pill err" title="${h(sh.banned.reason)}">banned</span>`;
  const strong = sh.lists.filter((l) => l.strength === "strong"), weak = sh.lists.filter((l) => l.strength === "weak");
  if (sh.own) return ` <span class="pill warn" title="this machine's own public address: Mysterium and proxyware traffic leaves through it too">this machine</span>`;
  if (sh.trusted || sh.allowed) return ` <span class="pill ok" title="${sh.allowed ? "on your allow list" : "signed in to Aegis from here"}">yours</span>`;
  if (strong.length) return ` <span class="pill err" title="${h(strong.map((l) => l.name).join(", "))}">blocklisted</span>`;
  if (sh.probes) return ` <span class="pill warn" title="asked for paths that look for holes">${sh.probes} probe${sh.probes === 1 ? "" : "s"}</span>`;
  if (weak.length) return ` <span class="pill warn" title="${h(weak.map((l) => l.name).join(", "))}">listed</span>`;
  return "";
}
const ACT = { banned: ["err", "banned"], blocked: ["err", "blocked"], dropped: ["warn", "payload dropped"], probe: ["warn", "probe"],
              lifted: ["ok", "ban lifted"], unbanned: ["ok", "unbanned"] };
const SRC = { list: "blocklist", payload: "payloads", lookup: "lookup", manual: "by you" };
function shSwitch(key, on, title, sub) {
  return `<label class="sh-opt"><span class="grow"><b>${title}</b><span class="faint small">${sub}</span></span>
    <span class="switch"><input type="checkbox" data-act="sh-set" data-k="${key}" ${on ? "checked" : ""} aria-label="${h(title)}"><i></i></span></label>`;
}
// Bulwark (github.com/alexd-aero/bulwark), when installed, takes the built-in shield's place
const bulwark = () => !!S.me?.extensions?.some((x) => x.id === "bulwark");
function renderShield0() {
  if (bulwark()) { location.href = "/__gate/bulwark/"; return; }
  const v = S.shield;
  const head = `<div class="head"><div><h1>Shield</h1><p>Every request to a tunnel or the dashboard is checked first: blocklisted addresses, payloads and the scanners behind them are turned away before they reach an app.</p></div></div>${subtabs()}`;
  if (!v) { draw(app, head + '<p class="muted"><i class="spin"></i> Loading…</p>'); return; }
  const st = v.stats, loaded = v.feeds.filter((f) => f.loadedNow), entries = loaded.reduce((a, f) => a + (f.count || 0), 0);
  const ipCell = (ip, cc) => `<span class="mono">${flag(cc)} ${h(ip)}</span>`;
  const c = S.shCheck;
  // what's being typed survives the repaint every few seconds
  const keep = ["shIp", "shBan", "shAllow"].map((id) => { const i = document.getElementById(id); return [id, i?.value || "", document.activeElement === i]; });
  draw(app, `${head}
    <div class="stats">
      <div class="card stat"><b>${fmtN(st.bans)}</b><span>banned now</span><div class="sub">${fmtN(st.banned)} bans since ${new Date(st.since).toLocaleDateString()}</div></div>
      <div class="card stat"><b>${fmtN(st.blocked)}</b><span>requests turned away</span><div class="sub">from banned addresses</div></div>
      <div class="card stat"><b>${fmtN(st.dropped)}</b><span>payloads dropped</span><div class="sub">never reached an app</div></div>
      <div class="card stat"><b>${v.latency ? `${fmtN(v.latency.p95)}<span class="faint"> ms</span>` : "–"}</b><span>to categorize a new address <span class="faint">(p95)</span></span><div class="sub">${v.latency ? `median ${fmtN(v.latency.p50)} ms · ` : ""}${fmtN(st.checked)} looked up · ${fmtN(entries)} on ${loaded.length} lists</div></div>
    </div>

    <div class="d-two">
      <section class="card panel"><h3>Rules</h3>
        ${shSwitch("auto", v.settings.auto, "Ban automatically", "On a strong blocklist (FireHOL, blocklist.de, CINS, Emerging Threats, IPsum 3+), known attackers, two payloads, or a probe from an address with any mark against it.")}
        ${shSwitch("drop", v.settings.drop, "Drop payloads", "/.env, /.git, ../../etc/passwd, phpunit, ${jndi:…} get a 404 here and never reach the app.")}
        ${shSwitch("lookups", v.settings.lookups, "Look up every new address", "Let through at once and looked up behind (Spamhaus, DroneBL, StopForumSpam, GreyNoise for probes); banned only if it turns out malicious. Known services like search engines and scrapers are left alone, and a shared school or carrier address on Spamhaus alone isn't banned.")}
        <p class="faint small" style="margin:12px 0 0">Never banned: this network, addresses you signed in from (30 days), requests with your session, and your allow list. Signing in lifts a ban on your address.</p>
        ${v.own?.length ? `<p class="faint small" style="margin:8px 0 0">This machine's own public address (<span class="mono">${v.own.map(h).join(", ")}</span>) is neither trusted nor banned: Mysterium and proxyware send other people's traffic out through it. Your session still lets you through from there.</p>` : ""}
      </section>
      <section class="card panel"><h3>Check an address</h3>
        <div class="row" style="gap:8px"><input class="input mono" id="shIp" placeholder="45.148.10.120" autocomplete="off" spellcheck="false" style="flex:1">
          <button class="btn" data-act="sh-check">${c?.loading ? '<i class="spin"></i>' : "Check"}</button></div>
        ${c && !c.loading ? `<div style="margin-top:10px"><div class="row" style="gap:8px;flex-wrap:wrap;align-items:center"><span class="mono">${h(c.ip)}</span>${intelBadge(c.ip)}${shieldBadge(S.intel[c.ip]?.shield)}
            <span class="spacer"></span>${S.intel[c.ip]?.shield?.banned ? `<button class="btn sm" data-act="sh-unban" data-ip="${h(c.ip)}">Unban</button>` : S.intel[c.ip]?.private ? "" : `<button class="btn sm ghost danger" data-act="sh-ban" data-ip="${h(c.ip)}">Ban</button>`}</div>${intelDetails(c.ip)}</div>` : ""}
      </section>
    </div>

    <section class="card panel" style="margin-bottom:14px"><div class="row" style="justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px"><h3 style="margin:0">Banned <span class="faint">${fmtN(st.bans)}</span></h3>
      <div class="row" style="gap:8px"><input class="input mono sm" id="shBan" placeholder="ban an address" autocomplete="off" spellcheck="false" style="width:200px"><button class="btn sm ghost danger" data-act="sh-ban-input">Ban</button></div></div>
      ${v.bans.length ? `<div class="scroll"><table>
        <thead><tr><th>Address</th><th>Why</th><th>By</th><th>Since</th><th>Until</th><th>Requests</th><th></th></tr></thead>
        <tbody>${v.bans.map((b) => `<tr>
          <td>${ipCell(b.ip, b.country)}</td><td class="sh-why" title="${h(b.reason)}">${h(b.reason)}</td><td><span class="pill">${h(SRC[b.source] || b.source)}</span></td>
          <td class="faint">${ago(b.at)}</td><td class="faint">${b.until ? new Date(b.until).toLocaleDateString() : "for good"}</td><td class="mono">${fmtN(b.hits)}</td>
          <td style="text-align:right;white-space:nowrap"><button class="btn sm ghost" data-act="sh-check-ip" data-ip="${h(b.ip)}">Check</button><button class="btn sm" data-act="sh-unban" data-ip="${h(b.ip)}">Unban</button></td></tr>`).join("")}</tbody></table></div>`
        : '<p class="muted" style="margin:0">Nobody is banned yet.</p>'}
    </section>

    <section class="card panel" style="margin-bottom:14px"><h3>Activity <span class="faint">newest first</span></h3>
      ${v.events.length ? `<div class="scroll"><table>
        <thead><tr><th>Time</th><th></th><th>Address</th><th>Where</th><th>Why</th></tr></thead>
        <tbody>${v.events.map((e) => { const [cls, label] = ACT[e.act] || ["", e.act]; return `<tr>
          <td class="faint mono">${ago(e.t)}</td><td><span class="pill ${cls}">${h(label)}</span></td><td>${ipCell(e.ip, e.country)}</td>
          <td class="mono path" title="${h(e.host + (e.path || ""))}">${e.host ? `<span class="faint">${h(e.host.split(".")[0])}</span>` : ""}${h(e.path || "")}</td>
          <td class="sh-why" title="${h(e.why)}">${h(e.why)}</td></tr>`; }).join("")}</tbody></table></div>`
        : '<p class="muted" style="margin:0">Quiet so far.</p>'}
    </section>

    <div class="d-two">
      <section class="card panel"><div class="row" style="justify-content:space-between;align-items:center"><h3 style="margin:0">Blocklists</h3><button class="btn sm ghost" data-act="sh-feeds">Update now</button></div>
        ${v.feeds.map((f) => `<div class="kv-row wide sh-feed"><span><b>${h(f.name)}</b> <span class="pill ${f.strength === "strong" ? "err" : f.strength === "weak" ? "warn" : ""}">${f.strength === "strong" ? "bans" : f.strength === "weak" ? "a mark" : "shown"}</span><br><span class="faint small">${h(f.about)}</span></span>
          <span class="mono small" style="text-align:right">${f.loadedNow ? fmtN(f.count) : "–"}<br><span class="faint">${f.error ? `<span class="s5">${h(f.error)}</span>` : f.at ? ago(f.at) : f.loadedNow ? "from disk" : "downloading…"}</span></span></div>`).join("")}
      </section>
      <section class="card panel"><h3>Yours</h3>
        <div class="row" style="gap:8px;margin-bottom:10px"><input class="input mono sm" id="shAllow" placeholder="always allow an address" autocomplete="off" spellcheck="false" style="flex:1"><button class="btn sm" data-act="sh-allow">Allow</button></div>
        ${v.allow.map((a) => `<div class="kv-row wide"><span>${ipCell(a.ip)} <span class="pill ok">allowed</span></span><span><button class="btn sm ghost" data-act="sh-disallow" data-ip="${h(a.ip)}">Remove</button></span></div>`).join("")}
        ${v.trusted.map((t) => `<div class="kv-row wide"><span>${ipCell(t.ip)} <span class="faint small">signed in</span></span><span class="faint small">${ago(t.at)}</span></div>`).join("") || (v.allow.length ? "" : '<p class="muted small" style="margin:0">Addresses you sign in from show up here.</p>')}
      </section>
    </div>`);
  for (const [id, val, focused] of keep) {
    const i = document.getElementById(id);
    if (!i) continue;
    i.value = val;
    if (focused) { i.focus(); i.setSelectionRange(val.length, val.length); }
  }
}
async function shieldPost(path, body, msg) {
  if (bulwark() && body?.ip && /^\/(ban|unban|allow|disallow)$/.test(path)) {
    await api(`/__gate/api/x/bulwark/ip/${encodeURIComponent(body.ip)}${path}`, { method: "POST", body: JSON.stringify(body) });
    if (msg) toast(msg);
    return refresh();
  }
  S.shield = await api(`/__gate/api/shield${path}`, { method: "POST", body: JSON.stringify(body || {}) });
  if (msg) toast(msg);
  if (S.view === "detail") refresh(); else render();
}
async function shieldCheck(ip) {
  ip = String(ip || "").trim();
  if (!ip) return;
  S.shCheck = { ip, loading: true }; render();
  await askIntel(ip);
  S.shCheck = { ip }; render();
}

function render0() {
  if (S.modal || !P.alive()) return;          // never repaint under an open form, nor while another page is on screen
  V.paint();
}
// what the view draws, then the element a link pointed at (flashed)
function paint0() {
  if (S.view === "detail") renderDetail(); else if (S.view === "integ") renderInteg(); else if (S.view === "forge") renderAddon();
  else if (S.view === "addons") renderAddons(); else if (S.view === "shield") renderShield();
  else if (S.view === "x") { renderExt(); wirePanels(); }
  else if (S.view === "uptime") renderUptime();
  else if (S.view === "l4") renderL4();
  else if (S.view === "machines") FLEET.render(app, subtabs()); else { renderList(); wirePanels(); }
  const to = S.scrollTo && document.getElementById(S.scrollTo);
  if (to) { S.scrollTo = null; to.scrollIntoView({ block: "center" }); to.classList.remove("flash"); void to.offsetWidth; to.classList.add("flash"); }
}
// one addon's panel on a side of its own (#/x/ID)
function renderExt0() {
  const id = S.port;
  if (!PANELS.has(id)) {
    const gone = S.me && !(S.me.extensions || []).some((x) => x.id === id);
    app.innerHTML = `${subtabs()}<div class="card panel">${gone ? `<span class="muted">${h(id)} isn't installed here, or has no panel.</span> <a class="link" href="#/addons">Addons</a>` : '<span class="spin"></span> <span class="muted">Loading…</span>'}</div>`;
    return;
  }
  app.innerHTML = `${subtabs()}${addonUpdCard(id)}<div class="panel-slot" data-panel="${h(id)}">${(() => { try { return PANELS.get(id).card(panelCtx(id)); } catch (e) { console.warn(e); return `<div class="card panel note-err">${h(e.message)}</div>`; } })()}</div>`;
}

// ------------------------------------------------------------------ data
async function refresh() {
  if (S.busy || document.hidden || !P.alive()) return;
  S.busy = true;
  loadDown();
  try {
    if (S.view === "detail") S.detail = await api(`/__gate/api/tunnels/${S.port}`);
    else if (S.view === "shield") S.shield = await api("/__gate/api/shield");
    else if (S.view === "machines") await FLEET.load();
    else if (S.view === "integ") S.integData = await api(`/__gate/api/integrations/${encodeURIComponent(S.integ)}/desktops`);
    else if (S.view === "addons") {
      S.addons = (await api("/__gate/api/addons")).addons;
      if (!S.scan && !S.scanning) loadScan(false);
    } else if (S.view === "forge") {
      S.addon = await api("/__gate/api/addon");
      if (!S.bridge || Date.now() - S.bridge.checked > 30000) loadBridge();
      const f = S.addon.forge, last = f && S.forgeSummary[f.id];
      if (f && !(last && Date.now() - last.at < 15000)) {
        api(`/__gate/api/integrations/${encodeURIComponent(f.id)}/desktops`).then((d) => {
          S.forgeSummary[f.id] = { at: Date.now(), reachable: d.reachable, desktops: d.desktops.length, running: d.running || 0 };
          if (S.view === "forge") render();
        }).catch(() => {});
      }
    } else {
      const r = await api("/__gate/api/tunnels").catch((e) => { if (/switched off/.test(e.message)) return { off: true, tunnels: [] }; throw e; });
      S.off = !!r.off;
      S.list = r.tunnels; S.mode = r.mode; S.pattern = r.pattern; S.domains = r.domains || [];
      S.integrations = (await api("/__gate/api/integrations")).integrations;
      if (Date.now() - S.updAt > 60000) loadUpdates(false);
      if (Date.now() - (S.reachAt || 0) > 30000) {      // the relay doctor: do visitors really get in? (burrow/relaydoctor.mjs)
        S.reachAt = Date.now();
        api("/__gate/api/relay/doctor").then((d) => { S.reach = d; if (S.view === "list") render(); }).catch(() => {});
      }
      if (Date.now() - (S.shieldAt || 0) > 30000) {     // the Shield tab's count
        S.shieldAt = Date.now();
        api("/__gate/api/shield").then((v) => { S.shield = v; if (S.view === "list") render(); }).catch(() => {});
      }
      if (!S.addon || Date.now() - (S.addonAt || 0) > 30000) {       // for the tab's dot
        S.addonAt = Date.now();
        api("/__gate/api/addon").then((a) => { S.addon = a; if (S.view === "list") render(); }).catch(() => {});
      }
      for (const i of S.integrations.filter((x) => x.full)) {
        const last = S.forgeSummary[i.id];
        if (last && Date.now() - last.at < 15000) continue;
        api(`/__gate/api/integrations/${encodeURIComponent(i.id)}/desktops`).then((d) => {
          S.forgeSummary[i.id] = { at: Date.now(), reachable: d.reachable, desktops: d.desktops.length, running: d.running || 0 };
          if (S.view === "list") render();
        }).catch(() => {});
      }
    }
    S.lastOk = Date.now();
    if (S.view === "uptime") loadUptime();
    if (S.view === "l4") loadL4();
    setLive(true, "live");
    render();
  } catch (e) {
    setLive(false, e.message === "No such tunnel." ? "gone" : "offline");
    if (e.message === "No such tunnel.") go("list");
  } finally { S.busy = false; P.ready(); }
}
function schedule() {
  clearInterval(S.timer);
  S.timer = setInterval(refresh, S.view === "detail" ? 2000 : S.view === "machines" ? 10000
                                 : S.view === "forge" || S.view === "addons" ? 5000 : 3000);
}
function go(view, port) {
  const same = S.view === view && S.port === (view === "integ" ? null : port || null);
  S.view = view; S.detail = null;
  if (view === "integ") { S.integ = port; S.integData = null; S.port = null; } else S.port = port || null;
  const want = view === "detail" ? `#/t/${port}` : view === "x" ? `#/x/${port}` : view === "integ" ? `#/i/${encodeURIComponent(port)}` : view === "forge" ? "#/forge"
    : view === "addons" ? "#/addons" : view === "shield" ? "#/shield" : view === "machines" ? "#/machines" : view === "uptime" ? "#/uptime" : view === "l4" ? "#/tcp-udp" : "#/";
  // what the address already said (a load, Back) replaces its entry; a click adds one
  if (location.hash !== want) (S.replaceNav ? history.replaceState : history.pushState).call(history, null, "", want);
  if (view === "uptime") loadUptime();
  if (view === "l4") loadL4();
  schedule();
  V.transition(view, { same });
}
// how one side gives way to the next (a theme may animate it): draw it, fetch it, from the top
function transition0() { render(); refresh(); window.scrollTo(0, 0); }
function fromHash() {
  if (!/\/tunnels$/.test(location.pathname)) return;      // Back to another page: a theme's router has it
  S.replaceNav = true;
  try { fromHash0(); } finally { S.replaceNav = false; }
}
function fromHash0() {
  if (hooks.route && hooks.route(location.hash) === true) return;          // a theme's own address
  if (location.hash === "#/pages") { S.scrollTo = "pagesCard"; history.replaceState(null, "", "#/"); }
  if (location.hash === "#/new") { history.replaceState(null, "", "#/"); go("list"); setTimeout(() => tunnelWizard(), 350); return; }
  const x = /^#\/x\/([a-z0-9-]+)/.exec(location.hash);
  if (x) return go("x", x[1]);
  const m = /^#\/t\/(\d+)/.exec(location.hash);
  const i = /^#\/i\/([a-z0-9-]+)/.exec(location.hash);
  if (m) go("detail", Number(m[1])); else if (i) go("integ", i[1]); else if (/^#\/(forge|addon)$/.test(location.hash)) go("forge");
  else if (location.hash === "#/addons") go("addons"); else if (location.hash === "#/shield") go("shield");
  else if (location.hash === "#/machines") go("machines"); else if (/^#\/?uptime/.test(location.hash)) go("uptime"); else if (location.hash === "#/tcp-udp") go("l4"); else go("list");
}

// ------------------------------------------------------------------ modals
function closeModal() { S.modal?.remove(); S.modal = null; render(); }
function openModal(html, onReady) {
  closeModal();
  const scrim = document.createElement("div");
  scrim.className = "scrim";
  scrim.innerHTML = `<div class="card lit modal" role="dialog" aria-modal="true">${html}</div>`;
  scrim.addEventListener("mousedown", (e) => { if (e.target === scrim) closeModal(); });
  document.body.append(scrim);
  S.modal = scrim;
  onReady?.(scrim);
}

// Where a tunnel lives: the main domain, or another one that carries tunnels (Settings → Domain → Other domains)
const domainPick = (cur) => (S.domains || []).length > 1
  ? `<select class="input mono zone zone-pick" id="fDomain" aria-label="Domain">${S.domains.map((d) => `<option value="${d.main ? "" : h(d.zone)}" ${(d.main ? !cur : cur === d.zone) ? "selected" : ""}>.${h(d.zone)}</option>`).join("")}</select>`
  : `<span class="mono zone">.${h(zoneName() || "your-domain")}</span>`;
// "tunnel-PORT-aegis.example.com" -> "example.com" and "tunnel-3000-aegis"
const zoneName = () => S.mode === "domain" && S.pattern ? S.pattern.split(".").slice(1).join(".") : "";
// the label an address gets when the subdomain is left empty: tunnel-PORT-label, or on a wildcard the port itself
const defaultLabel = (port) => wildNaming() ? String(port || "PORT") : (S.pattern.split(".")[0] || "tunnel-PORT").replace("PORT", port || "PORT");
function previewText(port, sub) {
  if (S.mode !== "domain") return `a random <b>https://….trycloudflare.com</b> address${sub ? `, then <b>https://${h(sub)}.your-domain</b> once a domain is linked` : ""}`;
  if (sub) return `https://<b>${h(sub)}</b>.${h(zoneName())}`;
  if (wildNaming()) return `https://<b>${h(port)}</b>.${h(zoneName())}`;
  const rest = S.pattern.replace(/^tunnel-PORT/, "");
  return `https://<b>tunnel-${h(port)}</b>${h(rest)}`;
}

// Who can open it: the Aegis login (the default), a password of its own, or anyone.
const ACCESS = [["login", "Aegis login"], ["password", "Own password"], ["public", "Public"]];
const accessSeg = (id, cur, site) => `<div class="seg" id="${id}">${ACCESS.filter(([v]) => !(site && v === "public"))
  .map(([v, l]) => `<button type="button" data-v="${v}" class="${cur === v ? "on" : ""}">${l}</button>`).join("")}</div>`;
const pwFields = (locked) => `<div class="pw-box" id="fPwBox">
    <div class="row flexwrap">
      <label class="field grow"><span>Password ${locked ? '<span class="faint">(empty keeps the current one)</span>' : ""}</span><input class="input" id="fPw" type="password" autocomplete="new-password" placeholder="${locked ? "unchanged" : ""}"></label>
      <label class="field grow"><span>Repeat it</span><input class="input" id="fPw2" type="password" autocomplete="new-password"></label>
    </div>
    <p class="faint small pw-note">${ICON.key} Whoever has it gets in; your Aegis login works too. Sealed with ML-KEM-768 + X25519 on its way, kept only as a scrypt hash.</p>
  </div>`;
// the password fields -> {sealedPassword} (or {} to keep it), or throws with what's wrong
async function sealedPw(m, needed) {
  const pw = m.querySelector("#fPw").value, pw2 = m.querySelector("#fPw2").value;
  if (!pw && !needed) return {};
  if (!pw) throw new Error("Type a password.");
  if (pw !== pw2) throw new Error("The two passwords differ.");
  if (!window.AegisSeal) throw new Error("The sealing script didn't load. Reload the page.");
  return { sealedPassword: await window.AegisSeal({ password: pw }) };
}
// what people paste -> what Burrow will serve (the server has the last word)
function siteGuess(v) {
  v = String(v || "").trim().replace(/^https?:\/\//i, "").replace(/^www\./i, "");
  let m = /^(github|gitlab)\.com\/([^/]+)(?:\/(.*))?$/i.exec(v);
  if (m) {
    const host = `${m[2].toLowerCase()}.${m[1].toLowerCase()}.io`;
    let rest = (m[3] || "").split(m[1].toLowerCase() === "github" ? /\/(?:tree|blob)\// : /\/-\//)[0].replace(/\.git$/i, "").replace(/\/+$/, "");
    if (m[1].toLowerCase() === "github") rest = rest.split("/")[0];
    return { provider: m[1].toLowerCase(), url: `${host}/${rest && rest.toLowerCase() !== host ? rest + "/" : ""}` };
  }
  m = /^([a-z0-9-]+\.(github|gitlab)\.io)(\/.*)?$/i.exec(v);
  if (m) return { provider: m[2].toLowerCase(), url: `${m[1].toLowerCase()}${(m[3] || "/").replace(/\/*$/, "/")}` };
  return null;
}
const PROVIDER = { github: "GitHub Pages", gitlab: "GitLab Pages" };

// What the form publishes: a port, another Aegis × Burrow link (a clone), or a Pages site.
const LEADS = {
  port: "Give a port its own HTTPS address. Behind your Aegis login unless you pick otherwise.",
  clone: "Paste a link from another Aegis × Burrow. Public links and links with a password of their own can be cloned onto an address of yours; links behind their owner's login can't.",
  site: "Burrow fetches the site from GitHub or GitLab and serves it on your address, only to whoever has the login or the password.",
};
const GO_LABEL = { port: "Create tunnel", clone: "Clone it", site: "Serve the site" };
const WHO = { public: "public", password: "a password of its own", login: "its owner's Aegis login" };

// ------------------------------------------------------------------ uptime
// Every tunnel watched by itself (Burrow's own health), plus anything else you add: a website, a
// service on your network, a port. Alerts go to the bell and wherever you send them (aegis/uptime.mjs).
const UP = { data: null, err: null, at: 0, busy: false };
const UP_ST = { up: ["ok", "up"], down: ["err", "down"], degraded: ["warn", "slow"], paused: ["idle", "paused"], pending: ["idle", "checking"] };
const pctTxt = (x) => x == null ? "–" : `${x >= 99.995 ? 100 : x.toFixed(x >= 99.9 ? 2 : 1)}%`;
function upBadge() { const d = UP.data?.summary; return d?.down ? `<span class="count bad">${d.down}</span>` : ""; }
async function loadUptime(force) {
  if (UP.busy || (!force && Date.now() - UP.at < 4000)) return;
  UP.busy = true;
  try { UP.data = await api("/__gate/api/uptime"); UP.err = null; } catch (e) { UP.err = e.message; }
  UP.busy = false; UP.at = Date.now();
  if (S.view === "uptime") render();
}
function upSpark(vals) {
  const v = (vals || []).map((x) => (x == null ? null : x)), max = Math.max(1, ...v.filter((x) => x != null));
  const w = 140, hg = 26, pts = v.map((x, i) => (x == null ? null : [(i / Math.max(1, v.length - 1)) * w, hg - (x / max) * (hg - 3) - 1.5])).filter(Boolean);
  if (pts.length < 2) return '<span class="up-nospark"></span>';
  const d = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  return `<svg class="up-spark" viewBox="0 0 ${w} ${hg}" preserveAspectRatio="none" aria-hidden="true"><path class="a" d="${d} L${w} ${hg} L0 ${hg} Z"/><path class="l" d="${d}" vector-effect="non-scaling-stroke"/></svg>`;
}
function upRow(m) {
  const [cls, word] = UP_ST[m.state] || ["idle", m.state];
  const target = m.kind === "tunnel" ? (m.tunnel?.url || "").replace(/^https:\/\//, "") || `port ${m.target}` : m.target;
  return `<div class="up-row${m.enabled ? "" : " off"}" data-act="up-open" data-id="${h(m.id)}" role="button" tabindex="0">
    <i class="dot ${cls}"></i>
    <div class="up-name"><b>${h(m.name)}</b><span class="mono">${h(target)}</span></div>
    <span class="up-state ${cls}">${h(word)}${m.state === "down" && m.cause ? ` · ${h(m.cause)}` : ""}</span>
    ${upSpark(m.spark)}
    <span class="up-ms mono">${m.ms != null ? `${m.ms} ms` : "–"}</span>
    <span class="up-pct" title="24 hours · 7 days · 30 days"><b>${pctTxt(m.uptime?.["24h"])}</b><em>${pctTxt(m.uptime?.["7d"])} · ${pctTxt(m.uptime?.["30d"])}</em></span>
    ${m.cert ? `<span class="pill ${m.cert.warn ? "warn" : ""}" title="certificate">${m.cert.daysLeft}d cert</span>` : '<span></span>'}
    <span class="up-acts" data-stop>
      <button class="iconbtn" data-act="up-check" data-id="${h(m.id)}" title="Check now" aria-label="Check now">${ICON.pulse}</button>
      <label class="switch" title="${m.enabled ? "Watching" : "Paused"}"><input type="checkbox" data-act="up-toggle" data-id="${h(m.id)}" ${m.enabled ? "checked" : ""} aria-label="Watch it"><i></i></label>
    </span>
  </div>`;
}
function renderUptime0() {
  const d = UP.data;
  if (!d) { draw(app, `${subtabs()}<div class="card panel">${UP.err ? `<span class="err-msg">${h(UP.err)}</span>` : '<span class="spin"></span> <span class="muted">Loading…</span>'}</div>`); return; }
  const sm = d.summary, custom = d.monitors.filter((m) => !m.auto), auto = d.monitors.filter((m) => m.auto);
  const order = (a, b) => ({ down: 0, degraded: 1, pending: 2, up: 3, paused: 4 }[a.state] - { down: 0, degraded: 1, pending: 2, up: 3, paused: 4 }[b.state]) || a.name.localeCompare(b.name);
  const avg24 = (() => { const v = d.monitors.filter((m) => m.enabled && m.uptime?.["24h"] != null).map((m) => m.uptime["24h"]); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; })();
  draw(app, `${subtabs()}
    <section class="card up-head">
      <div class="up-big ${sm.down ? "bad" : sm.degraded ? "warn" : "ok"}"><b>${sm.down ? `${sm.down} down` : sm.degraded ? `${sm.degraded} slow` : "All up"}</b><span>${sm.up} up · ${sm.degraded} slow · ${sm.down} down · ${sm.pending} checking · ${sm.paused} paused</span></div>
      <div class="up-cell"><span>Uptime, 24 h</span><b>${pctTxt(avg24)}</b></div>
      <div class="up-cell"><span>Alerts</span><b>${d.alerts.channels ? `${d.alerts.channels} channel${d.alerts.channels === 1 ? "" : "s"}` : "the bell"}</b>${d.alerts.quietNow ? '<em class="faint">quiet hours</em>' : ""}</div>
      <div class="up-btns"><button class="btn" data-act="up-alerts">${ICON.bell || ""}Alerts</button><button class="btn primary" data-act="up-add">${ICON.plus} Watch something</button></div>
    </section>
    ${custom.length ? `<section class="card up-list"><h3>Yours</h3>${custom.sort(order).map(upRow).join("")}</section>` : ""}
    <section class="card up-list"><h3>Tunnels <span class="faint">watched by themselves</span></h3>${auto.length ? auto.sort(order).map(upRow).join("") : '<p class="muted small">No tunnels yet.</p>'}</section>`);
}
// add or change a monitor: a website (https://…) or anything with a port (host:port)
function upForm(m) {
  const edit = !!m, auto = m?.auto;
  openModal(`<h2>${edit ? `Change ${h(m.name)}` : "Watch something"}</h2>
    <p class="muted">${edit ? "" : "A website or a service on your network: Burrow checks it every minute and tells you when it goes down, comes back, slows down, or its certificate is about to run out."}</p>
    <form id="upF" autocomplete="off">
      ${auto ? "" : `<label class="field"><span>Address</span><input class="input mono" id="upT" value="${h(m?.target || "")}" placeholder="https://example.com  or  192.168.1.20:8123" spellcheck="false" required></label>`}
      <label class="field"><span>Name</span><input class="input" id="upN" maxlength="60" value="${h(m?.name || "")}" placeholder="My blog"></label>
      <div class="row flexwrap"><label class="field grow"><span>Every <span class="faint">(seconds)</span></span><input class="input" id="upI" type="number" min="30" max="3600" value="${h(m?.interval || 60)}"></label>
        <label class="field grow"><span>Down after <span class="faint">(failed checks in a row)</span></span><input class="input" id="upC" type="number" min="1" max="10" value="${h(m?.confirm || 2)}"></label>
        <label class="field grow"><span>Slow over <span class="faint">(ms)</span></span><input class="input" id="upS" type="number" min="100" max="60000" value="${h(m?.slowMs || 5000)}"></label></div>
      ${auto ? "" : `<label class="field"><span>The page must say <span class="faint">(optional, websites)</span></span><input class="input" id="upK" maxlength="100" value="${h(m?.expect?.keyword || "")}" placeholder="Welcome"></label>`}
      <div class="err-msg" id="upE"></div>
      <div class="modal-actions">${edit && !auto ? '<button type="button" class="btn danger ghost" id="upDel">Remove</button><span class="spacer"></span>' : ""}<button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn primary" id="upGo">${edit ? "Save" : "Start watching"}</button></div>
    </form>`, (sc) => {
    const q = (id) => sc.querySelector(id);
    q("#upDel")?.addEventListener("click", async () => {
      if (!confirm(`Stop watching ${m.name} and forget its history?`)) return;
      try { await api(`/__gate/api/uptime/${encodeURIComponent(m.id)}`, { method: "DELETE" }); closeModal(); toast("Removed"); loadUptime(true); } catch (ex) { q("#upE").textContent = ex.message; }
    });
    q("#upF").addEventListener("submit", async (e) => {
      e.preventDefault();
      const body = { name: q("#upN").value.trim() || undefined, interval: Number(q("#upI").value), confirm: Number(q("#upC").value), slowMs: Number(q("#upS").value) };
      if (!auto) { body.target = q("#upT").value.trim(); const k = q("#upK").value.trim(); if (k || edit) body.expect = k ? { ...(m?.expect || {}), keyword: k } : { ...(m?.expect || {}), keyword: undefined }; }
      const b = q("#upGo"); b.disabled = true;
      try {
        await api(edit ? `/__gate/api/uptime/${encodeURIComponent(m.id)}` : "/__gate/api/uptime", { method: edit ? "PATCH" : "POST", body: JSON.stringify(body) });
        closeModal(); toast(edit ? "Saved" : "Watching it"); loadUptime(true);
      } catch (ex) { q("#upE").textContent = ex.message; b.disabled = false; }
    });
  });
}
// one monitor: 90 days at a glance, the last day's checks, its incidents
async function upDetail(id) {
  let x;
  try { x = await api(`/__gate/api/uptime/${encodeURIComponent(id)}`); } catch (e) { toast(e.message); return; }
  const m = x.monitor, [cls, word] = UP_ST[m.state] || ["idle", m.state];
  const day = (d) => `<i class="up-day ${d.uptime == null ? "none" : d.uptime >= 99.9 ? "ok" : d.uptime >= 97 ? "warn" : "bad"}" title="${h(d.day)}: ${d.uptime == null ? "no checks" : pctTxt(d.uptime)}"></i>`;
  const ms = x.history.map((p) => p.ms ?? null);
  openModal(`<div class="up-detail"><div class="up-dh"><i class="dot ${cls}"></i><div><h2>${h(m.name)}</h2><span class="mono muted">${h(m.kind === "tunnel" ? m.tunnel?.url || m.target : m.target)}</span></div>
      <span class="up-state ${cls}">${h(word)}</span></div>
    <div class="up-cells"><div><span>24 hours</span><b>${pctTxt(m.uptime?.["24h"])}</b></div><div><span>7 days</span><b>${pctTxt(m.uptime?.["7d"])}</b></div><div><span>30 days</span><b>${pctTxt(m.uptime?.["30d"])}</b></div><div><span>90 days</span><b>${pctTxt(m.uptime?.["90d"])}</b></div><div><span>Average</span><b>${m.avgMs != null ? `${m.avgMs} ms` : "–"}</b></div></div>
    <div class="up-k">The last 90 days</div><div class="up-days">${x.days.map(day).join("")}</div>
    <div class="up-k">Response time, the last checks</div>${upSpark(ms.slice(-120)).replace('class="up-spark"', 'class="up-spark big"')}
    <div class="up-k">Incidents</div>${x.incidents.length ? `<div class="up-incs">${x.incidents.slice(0, 12).map((i) => `<div class="${i.open ? "open" : ""}"><b>${i.open ? "Ongoing" : fmtMs(i.duration)}</b><span>${h(i.cause || i.kind)}</span><em>${new Date(i.start).toLocaleString()}</em></div>`).join("")}</div>` : '<p class="muted small">None. Not one.</p>'}
    <div class="modal-actions"><button class="btn ghost" data-act="close">Close</button><span class="spacer"></span><button class="btn" data-act="up-check" data-id="${h(m.id)}">Check now</button><button class="btn" data-act="up-edit" data-id="${h(m.id)}">Change</button></div></div>`,
    (sc) => sc.querySelector(".modal").classList.add("wide"));
}
// where alerts go besides the bell: a webhook, ntfy, Discord, Slack; quiet hours
async function upAlerts() {
  let a;
  try { a = await api("/__gate/api/uptime/alerts"); } catch (e) { toast(e.message); return; }
  const KINDS = { ntfy: "ntfy (phone push)", discord: "Discord", slack: "Slack", webhook: "A webhook (JSON)" };
  const row = (c, i) => `<div class="up-ch" data-i="${i}"><select class="input sm" data-f="kind">${Object.entries(KINDS).map(([k, l]) => `<option value="${k}" ${c.kind === k ? "selected" : ""}>${h(l)}</option>`).join("")}</select>
      <input class="input mono" data-f="url" value="${h(c.url || "")}" placeholder="${c.kind === "ntfy" ? "https://ntfy.sh/your-topic" : "https://…"}" spellcheck="false">
      <label class="switch" title="On"><input type="checkbox" data-f="enabled" ${c.enabled !== false ? "checked" : ""}><i></i></label>
      <button type="button" class="btn sm" data-ch="test">Test</button><button type="button" class="iconbtn danger" data-ch="rm" aria-label="Remove">${ICON.trash || "×"}</button></div>`;
  const chans = (a.channels || []).map((c) => ({ ...c }));
  openModal(`<h2>Alerts</h2><p class="muted">The bell always gets them. Send them somewhere else too: your phone (ntfy), Discord, Slack, or anything that takes a webhook.</p>
    <div id="upChs">${chans.map(row).join("")}</div>
    <button type="button" class="btn sm" id="upAddCh">${ICON.plus} Add a place</button>
    <div class="row flexwrap up-quiet"><label class="row"><span class="switch"><input type="checkbox" id="upQ" ${a.quiet?.on ? "checked" : ""}><i></i></span><span>Quiet hours</span></label>
      <input class="input sm" id="upQf" type="time" value="${h(a.quiet?.from || "22:00")}"><span class="faint">to</span><input class="input sm" id="upQt" type="time" value="${h(a.quiet?.to || "07:00")}"><span class="faint small">the bell still rings; the rest wait until morning</span></div>
    <div class="err-msg" id="upAE"></div>
    <div class="modal-actions"><button class="btn ghost" data-act="close">Cancel</button><button class="btn primary" id="upAS">Save</button></div>`, (sc) => {
    const box = sc.querySelector("#upChs"), read = () => [...box.querySelectorAll(".up-ch")].map((r) => { const c = chans[Number(r.dataset.i)] || {}; return { ...c, kind: r.querySelector('[data-f="kind"]').value, url: r.querySelector('[data-f="url"]').value.trim(), enabled: r.querySelector('[data-f="enabled"]').checked }; });
    sc.querySelector("#upAddCh").addEventListener("click", () => { const cur = read(); chans.length = 0; chans.push(...cur, { kind: "ntfy", url: "", enabled: true }); box.innerHTML = chans.map(row).join(""); });
    box.addEventListener("click", async (e) => {
      const b = e.target.closest("[data-ch]"); if (!b) return;
      const i = Number(b.closest(".up-ch").dataset.i), cur = read();
      if (b.dataset.ch === "rm") { cur.splice(i, 1); chans.length = 0; chans.push(...cur); box.innerHTML = chans.map(row).join(""); return; }
      b.disabled = true; b.textContent = "Sending…";
      try { const r = await api("/__gate/api/uptime/alerts/test", { method: "POST", body: JSON.stringify(cur[i].id && cur[i].url === chans[i].url ? { id: cur[i].id } : { channel: cur[i] }) }); toast(r.ok ? "Sent: check it arrived" : `Didn't go: ${r.error || r.status}`); }
      catch (ex) { toast(ex.message); }
      b.disabled = false; b.textContent = "Test";
    });
    sc.querySelector("#upAS").addEventListener("click", async () => {
      try { await api("/__gate/api/uptime/alerts", { method: "PUT", body: JSON.stringify({ channels: read().filter((c) => c.url), quiet: { on: sc.querySelector("#upQ").checked, from: sc.querySelector("#upQf").value, to: sc.querySelector("#upQt").value } }) });
        closeModal(); toast("Saved"); loadUptime(true); }
      catch (ex) { sc.querySelector("#upAE").textContent = ex.message; }
    });
  });
}

// ------------------------------------------------------------------ TCP & UDP
// Raw ports for what isn't a website (a game server, SSH, WireGuard), on your VPS: Cloudflare can't
// carry them, so they ride the relay link (burrow/l4.mjs, relay/l4.mjs). No sign-in page exists for
// raw TCP or UDP, so one is public or open only to a list of addresses, checked on the VPS.
const L4 = { data: null, at: 0, busy: false, err: null };
async function loadL4(force) {
  if (L4.busy || (!force && Date.now() - L4.at < 4000)) return;
  L4.busy = true;
  try { L4.data = await api("/__gate/api/tunnels/l4"); L4.err = null; } catch (e) { L4.err = e.message; }
  L4.busy = false; L4.at = Date.now();
  if (S.view === "l4") render();
}
const l4Bytes = (n) => fmtB(n || 0);
function l4Row(t) {
  const L = t.listener || {}, live = t.live || {}, st = !t.enabled ? ["idle", "off"] : L.state === "listening" || L.state === "open" ? ["ok", "listening"] : L.error ? ["err", L.error] : ["idle", L.state || "waiting for the VPS"];
  return `<div class="l4-row${t.enabled ? "" : " off"}">
    <span class="l4-kind ${h(t.kind)}">${h(t.kind.toUpperCase())}</span>
    <div class="l4-name"><b>${h(t.name || t.sub || `port ${t.publicPort}`)}</b><span class="mono">${h(t.named || t.address || "")} → ${h(t.target || "")}</span></div>
    <span class="l4-st ${st[0]}"><i class="dot ${st[0]}"></i>${h(st[1])}</span>
    <span class="l4-n"><b>${live.open ?? L.open ?? 0}</b> ${t.kind === "udp" ? "sessions" : "open"}<em>${l4Bytes(live.bytesIn ?? L.bytesIn)} in · ${l4Bytes(live.bytesOut ?? L.bytesOut)} out</em></span>
    <span class="pill ${t.access === "public" ? "warn" : ""}">${t.access === "public" ? "public" : `${(t.allow || []).length} address${(t.allow || []).length === 1 ? "" : "es"}`}</span>
    <span class="l4-acts">${t.address ? `<button class="copy" data-act="copy" data-text="${h(t.named || t.address)}" title="Copy">${ICON.copy}</button>` : ""}
      <button class="iconbtn" data-act="l4-edit" data-port="${t.port}" title="Change" aria-label="Change">${ICON.gear || "⚙"}</button>
      <label class="switch" title="${t.enabled ? "On" : "Off"}"><input type="checkbox" data-act="l4-toggle" data-port="${t.port}" ${t.enabled ? "checked" : ""} aria-label="On or off"><i></i></label></span>
  </div>`;
}
function renderL40() {
  const d = L4.data;
  if (!d) { draw(app, `${subtabs()}<div class="card panel">${L4.err ? `<span class="err-msg">${h(L4.err)}</span>` : '<span class="spin"></span> <span class="muted">Loading…</span>'}</div>`); return; }
  const noVps = !d.vps;
  draw(app, `${subtabs()}
    <section class="card l4-head"><div><h3>TCP &amp; UDP <span class="faint">for what isn't a website</span></h3>
      <p class="muted small">Game servers (Minecraft, Valheim…), SSH, WireGuard, anything with a port: your VPS listens on a port of its own and hands it to this machine over the relay link. ${h(d.note || "")}</p></div>
      ${noVps ? "" : `<button class="btn primary" data-act="l4-new">${ICON.plus} New TCP/UDP tunnel</button>`}</section>
    ${noVps ? `<section class="card l4-novps"><b>First, a VPS</b><p class="muted">Cloudflare can't carry raw TCP or UDP, so these go through a server of yours: any small VPS, a few dollars a month. Link it once and Aegis sets it up.</p>
      <a class="btn primary" href="/__gate/settings#domain">Link your VPS</a> <span class="faint small">Settings → Domain → Your VPS: paste one command, or let Aegis do it with its password.</span></section>`
      : `<section class="card l4-list">${d.tunnels.length ? d.tunnels.map(l4Row).join("") : '<p class="muted small">None yet. A Minecraft server is TCP 25565; WireGuard is UDP 51820.</p>'}
        <p class="faint small l4-vps">On ${h(d.vps?.host || d.vps || "your VPS")}${d.link?.state ? ` · link ${h(d.link.state)}` : ""}${d.agent?.error ? ` · ${h(d.agent.error)}` : ""}. A cloud provider's own firewall (security group) may still need the port opened there.</p></section>`}`);
}
function l4Form(t) {
  const edit = !!t, d = L4.data?.defaults || {};
  const st = { kind: t?.kind || "tcp", access: t?.access || "public" };
  openModal(`<h2>${edit ? `Change ${h(t.name || `port ${t.publicPort}`)}` : "New TCP/UDP tunnel"}</h2>
    <p class="muted">${edit ? "" : "Your VPS listens on the public port and passes everything to the target here. No login is possible on a raw port: make it public, or open only to the addresses you list."}</p>
    <form id="l4F" autocomplete="off">
      ${edit ? "" : `<div class="field"><span>Kind</span><div class="seg" id="l4K"><button type="button" data-v="tcp" class="on">TCP</button><button type="button" data-v="udp">UDP</button></div></div>`}
      <div class="row flexwrap"><label class="field grow"><span>Public port <span class="faint">(on the VPS)</span></span><input class="input mono" id="l4P" inputmode="numeric" maxlength="5" value="${h(t?.publicPort || "")}" placeholder="25565" ${edit ? "disabled" : ""}></label>
        <label class="field grow"><span>Target here</span><div class="row"><input class="input mono" id="l4H" value="${h(t?.targetHost || "127.0.0.1")}" spellcheck="false" style="flex:2"><input class="input mono" id="l4T" inputmode="numeric" maxlength="5" value="${h(t?.targetPort || "")}" placeholder="same" style="flex:1"></div></label></div>
      <label class="field"><span>Name</span><input class="input" id="l4N" maxlength="60" value="${h(t?.name || "")}" placeholder="Minecraft"></label>
      <div class="field"><span>Who can connect</span><div class="seg" id="l4A"><button type="button" data-v="public" class="${st.access === "public" ? "on" : ""}">Anyone</button><button type="button" data-v="allowlist" class="${st.access === "allowlist" ? "on" : ""}">Only these addresses</button></div></div>
      <label class="field" id="l4AL" ${st.access === "allowlist" ? "" : "hidden"}><span>Addresses <span class="faint">(one per line: 203.0.113.7 or 203.0.113.0/24)</span></span><textarea class="input mono" id="l4L" rows="3">${h((t?.allow || []).join("\\n"))}</textarea></label>
      <p class="faint small">Limits: ${h(d.maxSessions ?? "–")} at once, ${h(d.perIp ?? "–")} per address, ${h(d.newPerMin ?? "–")} new a minute${t?.kind === "udp" || st.kind === "udp" ? `, ${h(d.pps ?? "–")} packets a second` : ""}.</p>
      <div class="err-msg" id="l4E"></div>
      <div class="modal-actions">${edit ? '<button type="button" class="btn danger ghost" id="l4D">Delete</button><span class="spacer"></span>' : ""}<button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn primary" id="l4G">${edit ? "Save" : "Create"}</button></div>
    </form>`, (sc) => {
    const q = (id) => sc.querySelector(id);
    const seg = (id, key, after) => q(id)?.addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b) return; st[key] = b.dataset.v; q(id).querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b)); after?.(); });
    seg("#l4K", "kind"); seg("#l4A", "access", () => { q("#l4AL").hidden = st.access !== "allowlist"; });
    q("#l4D")?.addEventListener("click", async () => {
      if (!confirm(`Delete ${t.name || `port ${t.publicPort}`}? The VPS stops listening on ${t.publicPort}.`)) return;
      try { await api(`/__gate/api/tunnels/${t.port}`, { method: "DELETE" }); closeModal(); toast("Deleted"); loadL4(true); } catch (ex) { q("#l4E").textContent = ex.message; }
    });
    q("#l4F").addEventListener("submit", async (e) => {
      e.preventDefault();
      const body = { name: q("#l4N").value.trim(), targetHost: q("#l4H").value.trim() || "127.0.0.1", access: st.access,
                     allow: st.access === "allowlist" ? q("#l4L").value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean) : [] };
      const tp = q("#l4T").value.trim(); if (tp) body.targetPort = Number(tp);
      if (!edit) { body.kind = st.kind; body.publicPort = Number(q("#l4P").value.trim()); }
      const b = q("#l4G"); b.disabled = true;
      try {
        const r = await api(edit ? `/__gate/api/tunnels/${t.port}` : "/__gate/api/tunnels", { method: edit ? "PATCH" : "POST", body: JSON.stringify(body) });
        closeModal(); toast(edit ? "Saved" : `Listening at ${r.named || r.address || "the VPS"}`); loadL4(true);
      } catch (ex) { q("#l4E").textContent = ex.message; b.disabled = false; }
    });
  });
}

// ------------------------------------------------------------------ the new-tunnel wizard
// Three questions instead of a form: what goes online (what's running here, found for you), where it
// answers (its address, on which domain), and who can open it. Then a look at all three and Create.
// A clone of a link or a Pages site still opens the full form (tunnelForm), and so does Edit.
const KNOWN = { 8096: "Jellyfin", 8920: "Jellyfin", 32400: "Plex", 8123: "Home Assistant", 2283: "Immich", 8384: "Syncthing", 8989: "Sonarr", 7878: "Radarr",
  9696: "Prowlarr", 8686: "Lidarr", 6767: "Bazarr", 5055: "Jellyseerr", 3001: "Uptime Kuma", 4533: "Navidrome", 13378: "Audiobookshelf", 9000: "Portainer",
  9443: "Portainer", 8443: "code-server", 3000: "a web app", 5000: "a web app", 8000: "a web app", 8080: "a web app", 8081: "a web app", 80: "a website", 443: "a website",
  9090: "Prometheus / Cockpit", 19999: "Netdata", 8086: "InfluxDB", 1880: "Node-RED", 6052: "ESPHome", 8888: "Jupyter", 5678: "n8n", 8200: "Duplicati", 51515: "a web app" };
const WZ_WHO = [["login", "Just me (and anyone with my Aegis login)", "The same post-quantum sign-in as this dashboard. The safe default."],
             ["password", "Anyone I give a password to", "A password of its own, for friends or family. Bulwark still watches it."],
             ["public", "Anyone with the link", "No sign-in at all. For things meant to be public, like a website."]];
async function tunnelWizard() {
  if (!S.pattern || !S.domains) { try { const r = await api("/__gate/api/tunnels"); S.mode = r.mode; S.pattern = r.pattern; S.domains = r.domains || []; } catch { /* still works */ } }
  const st = { step: 1, pick: null, host: "127.0.0.1", port: "", sub: "", domain: "", access: "login", name: "", ports: S.ports || null, busy: false, err: "" };
  const zone = () => st.domain || zoneName() || "your-domain";
  const addr = () => S.mode === "domain" ? `https://${st.sub || (wildNaming() ? st.port || "PORT" : defaultLabel(st.port || "PORT"))}.${st.domain || (wildNaming() ? zoneName() : S.pattern.replace(/^tunnel-PORT-[^.]+\./, "") || zoneName())}` : "a random https://….trycloudflare.com address";
  const twin = () => (S.list || []).find((x) => (!x.kind || x.kind === "port") && String(x.port) === String(st.port) && x.port <= 65535);
  const suggest = (p) => String(p.app || KNOWN[p.port] && !/^a web|^a website/.test(KNOWN[p.port]) ? (p.app || KNOWN[p.port]) : /^(MainThread|node|python)/i.test(p.process || "") ? "" : (p.process || "").replace(/\s*\(\d+\)$/, "")).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 30);
  const steps = ["What", "Where", "Who"];
  const dots = () => `<ol class="wz-steps">${steps.map((x, i) => `<li class="${st.step === i + 1 ? "on" : st.step > i + 1 ? "done" : ""}"><b>${i + 1}</b><span>${x}</span></li>`).join("")}</ol>`;
  const procName = (x) => !x ? "" : /^(MainThread|node|nodejs|bun|deno)$/i.test(x) ? "a Node.js app" : /^python\d*(\.\d+)?$/i.test(x) ? "a Python app" : /^(java|docker-proxy)$/i.test(x) ? "" : x;
  const card = (p) => {
    const known = KNOWN[p.port], label = p.app || (known && !/^a /.test(known) ? known : procName(p.process) || known || "something");
    const bind = p.addrs?.find((a) => a !== "0.0.0.0" && a !== "::" && a !== "*" && !a.startsWith("127.") && a !== "::1");
    const host = p.local ? "127.0.0.1" : (bind || "127.0.0.1"), on = st.pick && String(st.pick.port) === String(p.port);
    return `<button type="button" class="wz-found${on ? " on" : ""}${p.tunneled ? " used" : ""}" data-wz="pick" data-port="${p.port}" data-host="${h(host)}" data-label="${h(label)}" data-sug="${h(suggest(p))}">
      <b>${p.port}</b><span>${h(label)}</span>${p.tunneled ? '<em>online already · adds a 2nd address</em>' : p.local ? "<em>this machine only</em>" : ""}</button>`;
  };
  const body = () => {
    if (st.step === 1) return `<h3>What should go online?</h3><p class="muted">Running on this machine right now. Pick one, or type another port or machine.</p>
      <div class="wz-grid">${st.ports == null ? '<div class="wz-wait"><span class="spin"></span> Looking at what is running…</div>' : st.ports.length ? st.ports.slice(0, 30).map(card).join("") : '<p class="muted small">Nothing is listening here that Burrow could publish.</p>'}</div>
      <div class="wz-hand"><span class="faint">Or by hand:</span><input class="input mono" id="wzHost" value="${h(st.host)}" placeholder="127.0.0.1" aria-label="Machine" spellcheck="false"><span class="faint">:</span><input class="input mono" id="wzPort" value="${h(st.port)}" placeholder="port" inputmode="numeric" maxlength="5" aria-label="Port"></div>
      <div class="wz-other"><button type="button" class="wg-link" data-act="l4-go">A game server or anything that isn't a website (TCP/UDP)</button><button type="button" class="wg-link" data-wz="clone">Clone a link instead</button>${pagesOn() ? '<button type="button" class="wg-link" data-wz="site">Add a Pages site</button>' : ""}</div>`;
    if (st.step === 2) return `<h3>Where should it answer?</h3><p class="muted">Its address. Leave it empty for ${h(wildNaming() ? "the port number" : "the default name")}.</p>
      <label class="field"><span>Address</span><div class="addr"><input class="input mono" id="wzSub" maxlength="40" value="${h(st.sub)}" placeholder="${h(S.mode === "domain" ? (wildNaming() ? String(st.port) : defaultLabel(st.port)) : "grafana")}" spellcheck="false" autocapitalize="none">${domainPick(st.domain).replace('id="fDomain"', 'id="wzDomain"')}</div></label>
      <div class="wz-addr mono">${h(addr())}</div>
      ${twin() ? `<p class="note-warn small">Port ${h(st.port)} is already online at ${h(twin().host || keyName(twin()))}: this makes a second address for it, with its own name and who can open it${st.sub ? "" : ", so give it a name"}.</p>` : ""}
      <label class="field"><span>Name <span class="faint">(optional: what the list calls it)</span></span><input class="input" id="wzName" maxlength="60" value="${h(st.name)}" placeholder="${h(st.pick?.label && !/^a /.test(st.pick.label) ? st.pick.label : "")}"></label>`;
    return `<h3>Who can open it?</h3>
      <div class="wz-who">${WZ_WHO.map(([v, t, d]) => `<button type="button" class="wz-opt${st.access === v ? " on" : ""}" data-wz="who" data-v="${v}"><i class="tl-tick"></i><span><b>${h(t)}</b><span>${h(d)}</span></span></button>`).join("")}</div>
      ${st.access === "password" ? pwFields(false) : ""}
      <div class="wz-sum"><div><span>What</span><b class="mono">${h(st.host)}:${h(st.port)}</b>${st.pick?.label ? `<em>${h(st.pick.label)}</em>` : ""}</div><div><span>Where</span><b class="mono">${h(addr())}</b></div>
        <div><span>Who</span><b>${h(WZ_WHO.find(([v]) => v === st.access)[1])}</b></div></div>`;
  };
  const paint = () => {
    const m = S.modal?.querySelector(".modal"); if (!m) return;
    m.querySelector(".wz-body").innerHTML = body();
    m.querySelector(".wz-dots").innerHTML = dots();
    m.querySelector("#wzBack").hidden = st.step === 1;
    m.querySelector("#wzNext").textContent = st.step === 3 ? "Create tunnel" : "Next";
    m.querySelector("#wzErr").textContent = st.err;
    const f = m.querySelector(st.step === 1 ? "#wzPort" : st.step === 2 ? "#wzSub" : "#fPw");
    if (f && st.step !== 1) f.focus();
  };
  const read = () => {
    const v = (id) => S.modal?.querySelector(id)?.value;
    if (st.step === 1) { st.host = (v("#wzHost") ?? st.host).trim() || "127.0.0.1"; st.port = (v("#wzPort") ?? st.port).trim(); }
    if (st.step === 2) { st.sub = (v("#wzSub") ?? st.sub).trim().toLowerCase(); st.name = (v("#wzName") ?? st.name).trim(); const d = S.modal?.querySelector("#wzDomain"); if (d) st.domain = d.value; }
  };
  openModal(`<div class="wz"><div class="wz-top"><h2>New tunnel</h2><div class="wz-dots">${dots()}</div></div>
      <form id="wzF" autocomplete="off"><div class="wz-body">${body()}</div>
      <div class="err-msg" id="wzErr"></div>
      <div class="modal-actions"><button type="button" class="btn ghost" data-act="close">Cancel</button><span class="spacer"></span><button type="button" class="btn" id="wzBack" hidden>Back</button><button class="btn primary" id="wzNext">Next</button></div></form></div>`, (sc) => {
    const m = sc.querySelector(".modal"); m.classList.add("wide", "wz-modal");
    m.addEventListener("input", (e) => {
      if (e.target.id === "wzPort" || e.target.id === "wzHost") { st.pick = null; m.querySelectorAll(".wz-found.on").forEach((x) => x.classList.remove("on")); }
      if (e.target.id === "wzSub") { st.sub = e.target.value.trim().toLowerCase(); m.querySelector(".wz-addr").textContent = addr(); }
    });
    m.addEventListener("change", (e) => { if (e.target.id === "wzDomain") { st.domain = e.target.value; m.querySelector(".wz-addr").textContent = addr(); } });
    m.addEventListener("click", (e) => {
      const b = e.target.closest("[data-wz]"); if (!b) return;
      const a = b.dataset.wz;
      if (a === "pick") { st.pick = { port: b.dataset.port, label: b.dataset.label }; st.port = b.dataset.port; st.host = b.dataset.host; if (!st.sub && b.dataset.sug && !(S.list || []).some((t) => t.sub === b.dataset.sug)) st.sub = b.dataset.sug; st.err = ""; st.step = 2; paint(); }
      if (a === "who") { st.access = b.dataset.v; paint(); }
      if (a === "clone") { closeModal(); tunnelForm(null, null, { mode: "clone" }); }
      if (a === "site") { closeModal(); tunnelForm(null, null, { site: true }); }
    });
    m.querySelector("#wzBack").addEventListener("click", () => { read(); st.err = ""; st.step--; paint(); });
    m.querySelector("#wzF").addEventListener("submit", async (e) => {
      e.preventDefault(); read(); st.err = "";
      if (st.step === 1) {
        if (!/^\d{1,5}$/.test(st.port) || Number(st.port) < 1 || Number(st.port) > 65535) { st.err = "Pick something above, or type a port (1–65535)."; return paint(); }
        st.step = 2; return paint();
      }
      if (st.step === 2) {
        if (st.sub && !/^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/.test(st.sub)) { st.err = "An address is letters, digits and dashes, like jellyfin."; return paint(); }
        if (twin() && !st.sub) { st.err = `Port ${st.port} is online already: give this second address a name.`; return paint(); }
        st.step = 3; return paint();
      }
      const btn = m.querySelector("#wzNext"); btn.disabled = true; btn.textContent = "Creating…";
      try {
        const pw = st.access === "password" ? await sealedPw(m, true) : {};
        const body = { port: st.port, targetHost: st.host, name: st.name || (st.pick?.label && !/^a /.test(st.pick.label) ? st.pick.label : ""), access: st.access, sub: st.sub || null, ...pw };
        if (st.domain) body.domain = st.domain;
        const res = await api("/__gate/api/tunnels", { method: "POST", body: JSON.stringify(body) });
        S.ports = null; closeModal();
        toast(`${res.host || keyName(res)} is live, behind ${res.access === "password" ? "its password" : res.access === "public" ? "nothing: it's public" : "your login"}`);
        go("detail", res.port);
      } catch (ex) { st.err = ex.message; btn.disabled = false; paint(); }
    });
    if (st.ports == null) api("/__gate/api/ports").then(({ ports }) => { S.ports = st.ports = ports.filter((p) => p.port <= 65535); if (st.step === 1) paint(); }).catch(() => { st.ports = []; if (st.step === 1) paint(); });
  });
}

async function tunnelForm(edit, preset, opts = {}) {
  const t = edit || { access: "login", targetHost: "127.0.0.1", scheme: "auto", preserveHost: false, ...(preset || {}) };
  if (!S.pattern || !S.domains) { try { const r = await api("/__gate/api/tunnels"); S.mode = r.mode; S.pattern = r.pattern; S.domains = r.domains || []; } catch { /* the form still works */ } }
  const isSite = edit && t.kind === "site", isClone = edit && t.kind === "clone";
  const managed = edit && !!t.app && !isSite;      // an addon's: it decides where it points
  const siteOnly = !edit && !!opts.site;
  const canSite = !edit && !siteOnly && pagesOn();
  // probe: what the pasted link said about itself ({host, access, name} | {error}) for a clone
  const st = { mode: isSite || siteOnly ? "site" : isClone || (!edit && opts.mode === "clone") ? "clone" : "port", access: t.access || "login",
               probe: isClone ? { host: t.clone.host, access: t.clone.access, name: t.clone.name, url: t.clone.url } : null, probing: null };
  const noPublic = () => st.mode === "site" || (st.mode === "clone" && st.probe?.access === "password");
  const kinds = [["port", "A port"], ["clone", "Clone a link"], ...(canSite ? [["site", `Pages site <span class="pill exp">experimental</span>`]] : [])];
  openModal(`
    <h2>${edit ? `Edit ${h(isSite || isClone ? displayName(t) : keyName(t))}` : siteOnly ? "Add a site" : "New tunnel"}</h2>
    <p id="fLead">${edit ? (isSite ? "Change the site, its address, or who can open it." : isClone ? "Change its address or who can open it, or give it the original's new password." : "Change where it points or who can open it.") : LEADS[st.mode]}</p>
    <form id="tf" autocomplete="off">
      ${!edit && !siteOnly ? `<div class="field"><div class="seg kind-seg" id="fKind">${kinds.map(([v, l]) => `<button type="button" data-v="${v}" class="${st.mode === v ? "on" : ""}">${l}</button>`).join("")}</div></div>` : ""}
      <div id="fSiteBox" ${st.mode === "site" ? "" : "hidden"}>
        <label class="field"><span>The site <span class="faint">(GitHub or GitLab Pages)</span></span>
          <input class="input mono" id="fSite" value="${h(isSite ? t.site.url : "")}" placeholder="you.github.io/project or github.com/you/project" spellcheck="false" autocapitalize="none"></label>
        <div class="site-guess faint small" id="fGuess"></div>
      </div>
      <div id="fCloneBox" ${st.mode === "clone" ? "" : "hidden"}>
        <label class="field"><span>The link <span class="faint">(on another Aegis × Burrow)</span></span>
          <input class="input mono" id="fClone" value="${h(isClone ? t.clone.url : "")}" placeholder="https://radio.tunnel.example.com" spellcheck="false" autocapitalize="none" ${isClone ? "readonly" : ""}></label>
        <div class="clone-probe" id="fProbe"></div>
        <label class="field" id="fSrcPwBox" hidden><span id="fSrcPwLabel">Its password</span>
          <input class="input" id="fSrcPw" type="password" autocomplete="off" placeholder="${isClone ? "only if it changed" : ""}"></label>
      </div>
      <div id="fPortBox" ${st.mode === "port" ? "" : "hidden"}>
      ${edit ? "" : `<label class="field"><span>Port</span><input class="input mono" id="fPort" inputmode="numeric" placeholder="3000" value="${h(t.port || "")}">
        <div class="chips" id="portChips"><span class="faint mono" style="font-size:11.5px">finding open ports…</span></div></label>`}
      <div class="row">
        <label class="field grow"><span>Target host</span><input class="input mono" id="fHost" value="${h(t.targetHost)}" placeholder="127.0.0.1"></label>
        <label class="field" style="width:120px"><span>Target port</span><input class="input mono" id="fTPort" inputmode="numeric" value="${edit ? t.targetPort : ""}" placeholder="same"></label>
      </div>
      </div>
      <label class="field"><span>Name <span class="faint">(optional; the page title is used otherwise)</span></span><input class="input" id="fName" maxlength="60" value="${h(t.name || "")}"></label>
      <label class="field"><span>Address <span class="faint" id="fSubHint"></span></span>
        <div class="addr"><input class="input mono" id="fSub" maxlength="40" value="${h(t.sub || "")}" placeholder="${h(S.mode === "domain" ? defaultLabel(t.port) : "grafana")}" spellcheck="false" autocapitalize="none">${domainPick(t.home)}</div></label>
      <div class="field"><span>Who can open it</span><div id="fAccessBox">${accessSeg("fAccess", st.access, noPublic())}</div></div>
      ${pwFields(!!t.locked)}
      <details class="adv" id="fAdv" ${st.mode === "port" ? "" : "hidden"}><summary>Advanced</summary>
        <div class="row">
          <label class="field grow"><span>Target speaks</span><select class="input" id="fScheme">
            <option value="auto">detect (HTTP or HTTPS)</option><option value="http" ${t.scheme === "http" && edit ? "selected" : ""}>HTTP</option><option value="https" ${t.scheme === "https" && edit ? "selected" : ""}>HTTPS</option></select></label>
        </div>
        <label class="row" style="gap:10px;margin-bottom:14px"><span class="switch"><input type="checkbox" id="fPreserve" ${t.preserveHost ? "checked" : ""}><i></i></span><span style="font-size:13px">Keep the tunnel's Host header <span class="faint">(for apps that need their public name)</span></span></label>
      </details>
      <div class="preview" id="fPreview"></div>
      <div class="err-msg" id="fErr"></div>
      <div class="modal-actions"><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn primary" id="fGo">${edit ? "Save" : GO_LABEL[st.mode]}</button></div>
    </form>`, (m) => {
    const portEl = m.querySelector("#fPort"), subEl = m.querySelector("#fSub"), siteEl = m.querySelector("#fSite"), cloneEl = m.querySelector("#fClone");
    const remote = () => st.mode === "site" || st.mode === "clone";
    const draw = () => {
      m.querySelector("#fSiteBox").hidden = st.mode !== "site";
      m.querySelector("#fCloneBox").hidden = st.mode !== "clone";
      m.querySelector("#fPortBox").hidden = st.mode !== "port" || managed;
      m.querySelector("#fAdv").hidden = st.mode !== "port" || managed;
      if (noPublic() && st.access === "public") st.access = st.mode === "clone" ? "password" : "login";
      m.querySelector("#fAccessBox").innerHTML = accessSeg("fAccess", st.access, noPublic());
      m.querySelector("#fPwBox").hidden = st.access !== "password";
      // a clone of a password link takes the same password unless another one is typed
      const samePw = !edit && st.mode === "clone" && st.probe?.access === "password";
      m.querySelector("#fPw").placeholder = samePw ? "the original's, unless you type another" : t.locked ? "unchanged" : "";
      m.querySelector("#fSubHint").textContent = remote()
        ? (S.mode === "domain" ? `(the subdomain it gets, like ${st.mode === "clone" ? "radio" : "docs"})` : "(used once a domain is linked)")
        : `(optional; ${S.mode === "domain" ? "your own subdomain, empty for the default" : "used once a domain is linked"})`;
      subEl.placeholder = st.mode === "site" ? "docs" : st.mode === "clone" ? "radio" : S.mode === "domain" ? defaultLabel(t.port) : "grafana";
      if (!edit) {
        m.querySelector("#fGo").textContent = GO_LABEL[st.mode];
        m.querySelector("#fLead").textContent = LEADS[st.mode];
      }
      drawProbe();
      upd();
    };
    // what the pasted link said about itself
    const drawProbe = () => {
      const box = m.querySelector("#fProbe"), pw = m.querySelector("#fSrcPwBox"), p = st.probe;
      pw.hidden = !(p && p.access === "password");
      m.querySelector("#fSrcPwLabel").innerHTML = isClone ? `The original's password <span class="faint">(only if it changed)</span>` : `Its password <span class="faint">(the one the link opens with)</span>`;
      if (st.probing) { box.innerHTML = `<span class="faint small">Asking ${h(st.probing)}…</span>`; return; }
      if (!p) { box.innerHTML = ""; return; }
      if (p.error) { box.innerHTML = `<div class="cp-row bad">${ICON.lock}<span>${h(p.error)}</span></div>`; return; }
      const lost = isClone && t.clone.lost;
      box.innerHTML = `<div class="cp-row ${p.access === "login" ? "bad" : lost ? "warn" : "ok"}">${p.access === "public" ? ICON.globe : p.access === "password" ? ICON.key : ICON.lock}
        <span><b>${h(p.name || p.host)}</b> <span class="faint mono">${h(p.host)}</span><br>
        ${lost ? (lost.why === "login" ? "Now behind its owner's Aegis login: the clone is cut off." : "Its password changed: type the new one to bring the clone back.")
          : p.access === "login" ? "Behind its owner's Aegis login: only they can open it, so it can't be cloned."
          : p.access === "password" ? "Has a password of its own: type it once, and this clone opens it from then on."
          : "Public: anyone can open it, so anyone can clone it."}</span></div>`;
    };
    let probeTimer = null, probeSeq = 0;
    const probe = () => {
      clearTimeout(probeTimer);
      const v = cloneEl.value.trim();
      if (!v) { st.probe = null; st.probing = null; return draw(); }
      probeTimer = setTimeout(async () => {
        const seq = ++probeSeq;
        st.probing = v.replace(/^https?:\/\//i, "").split("/")[0]; drawProbe();
        let r;
        try { r = await api("/__gate/api/tunnels/clone-check", { method: "POST", body: JSON.stringify({ url: v }) }); }
        catch (ex) { r = { error: ex.message }; }
        if (seq !== probeSeq) return;
        st.probing = null; st.probe = r;
        if (!r.error && r.access !== "login" && !st.picked) st.access = r.access;       // the same people as the original, unless picked
        if (!r.error && !m.querySelector("#fName").value.trim()) m.querySelector("#fName").placeholder = r.name || "";
        draw();
        if (r.access === "password") m.querySelector("#fSrcPw").focus();
      }, 450);
    };
    const domEl = m.querySelector("#fDomain");
    const upd = () => {
      const sub = subEl.value.trim().toLowerCase(), pv = m.querySelector("#fPreview"), dom = domEl?.value || "";
      const zone = dom || zoneName();
      const at = S.mode === "domain" ? (sub ? `https://<b>${h(sub)}</b>.${h(zone)}` : `https://<b>…</b>.${h(zone)}`) : "a random <b>https://….trycloudflare.com</b> address";
      const who = st.access === "public" ? "open to anyone" : st.access === "password" ? "behind its own password" : "behind your Aegis login";
      if (st.mode === "site") {
        const g = siteGuess(siteEl.value);
        m.querySelector("#fGuess").innerHTML = g ? `${h(PROVIDER[g.provider])} · <span class="mono">https://${h(g.url)}</span>` : siteEl.value.trim() ? "GitHub or GitLab Pages addresses only, for now." : "";
        pv.innerHTML = `${at} <span class="faint">serves</span> ${g ? `<span class="mono">${h(g.url)}</span>` : "the site"} <span class="faint">· ${who}</span>`;
      } else if (st.mode === "clone") {
        const p = st.probe && !st.probe.error ? st.probe : null;
        pv.innerHTML = `${at} <span class="faint">clones</span> ${p ? `<span class="mono">${h(p.host)}</span>` : "the link"} <span class="faint">· ${who}</span>`;
      } else if (dom) pv.innerHTML = `https://<b>${h(sub || (edit ? t.port : (portEl?.value || "").trim() || "PORT"))}</b>.${h(dom)}`;
      else pv.innerHTML = previewText(edit ? t.port : (portEl?.value || "").trim() || "PORT", sub);
      const twin = !edit && st.mode === "port" && (S.list || []).find((x) => !x.kind && String(x.port) === (portEl?.value || "").trim());
      if (twin) {
        pv.innerHTML += `<div class="faint">Port ${h(twin.port)} already has ${h(twin.url ? twin.url.replace(/^https:\/\//, "") : keyName(twin))}: this makes a second address for it, with its own name and who can open it.</div>`;
        const hostEl = m.querySelector("#fHost");
        if (hostEl.value.trim() === "127.0.0.1" && twin.targetHost && twin.targetHost !== hostEl.value) hostEl.value = twin.targetHost;
        m.querySelector("#fTPort").placeholder = String(twin.targetPort || "same");
      } else if (!edit) m.querySelector("#fTPort").placeholder = "same";
    };
    m.querySelector("#fKind")?.addEventListener("click", (e) => {
      const b = e.target.closest("button"); if (!b) return;
      st.mode = b.dataset.v;
      m.querySelectorAll("#fKind button").forEach((x) => x.classList.toggle("on", x === b));
      if (st.mode === "clone" && st.probe && !st.probe.error && st.probe.access !== "login" && !st.picked) st.access = st.probe.access;
      draw();
      ({ site: siteEl, clone: cloneEl, port: portEl })[st.mode]?.focus();
    });
    m.querySelector("#fAccessBox").addEventListener("click", (e) => {
      const b = e.target.closest("button"); if (!b) return;
      st.access = b.dataset.v; st.picked = true; draw();
      if (st.access === "password" && !m.querySelector("#fPw").placeholder.startsWith("the original")) m.querySelector("#fPw").focus();
    });
    portEl?.addEventListener("input", upd);
    subEl.addEventListener("input", upd);
    domEl?.addEventListener("change", upd);
    siteEl.addEventListener("input", upd);
    if (!isClone) cloneEl.addEventListener("input", probe);
    draw();
    ({ site: siteEl, clone: isClone ? subEl : cloneEl, port: portEl })[st.mode]?.focus();
    if (!edit) {
      (S.ports ? Promise.resolve({ ports: S.ports }) : api("/__gate/api/ports")).then(({ ports }) => {
        S.ports = ports;
        const chips = m.querySelector("#portChips");
        if (!chips) return;
        chips.innerHTML = ports.length ? ports.slice(0, 24).map((p) => {
          const bind = p.addrs.find((a) => a !== "0.0.0.0" && a !== "::" && a !== "*" && !a.startsWith("127.") && a !== "::1");
          const host = p.local ? "127.0.0.1" : (bind || "127.0.0.1");
          return `<button type="button" class="chip${p.tunneled ? " used" : ""}" ${p.tunneled ? "disabled" : ""} data-port="${p.port}" data-host="${h(host)}" title="${h(p.addrs.join(", "))}">${p.port}${p.process ? " · " + h(p.process) : ""}</button>`;
        }).join("") : '<span class="faint mono" style="font-size:11.5px">no listening ports found</span>';
        chips.addEventListener("click", (e) => {
          const b = e.target.closest(".chip"); if (!b || b.disabled) return;
          portEl.value = b.dataset.port; m.querySelector("#fHost").value = b.dataset.host; upd();
        });
      }).catch(() => { const c = m.querySelector("#portChips"); if (c) c.innerHTML = ""; });
    }
    m.querySelector("#tf").addEventListener("submit", async (e) => {
      e.preventDefault();
      const err = m.querySelector("#fErr"), btn = m.querySelector("#fGo"), label = btn.textContent;
      err.textContent = ""; btn.disabled = true;
      btn.textContent = edit ? "Saving…" : st.mode === "site" ? "Checking the site…" : st.mode === "clone" ? "Cloning…" : "Creating…";
      try {
        const sub = subEl.value.trim().toLowerCase() || null;
        if (!edit && st.mode === "port" && !(portEl.value || "").trim()) throw new Error("Pick a port.");
        if (st.mode === "site" && !siteEl.value.trim()) throw new Error("Enter the site's address.");
        if (st.mode === "clone" && !cloneEl.value.trim()) throw new Error("Paste the link to clone.");
        if (st.mode === "clone" && st.probe?.error) throw new Error(st.probe.error);
        if (st.mode === "clone" && st.probe?.access === "login") throw new Error("That link is behind its owner's Aegis login, so it can't be cloned.");
        if (remote() && S.mode === "domain" && !sub) throw new Error(`Give the ${st.mode} an address of its own, like ${st.mode === "clone" ? "radio" : "docs"}.`);
        const srcPw = st.mode === "clone" ? m.querySelector("#fSrcPw").value : "";
        if (!edit && st.mode === "clone" && st.probe?.access === "password" && !srcPw) throw new Error("Type the link's password.");
        // a clone of a password link may take the original's password as its own (the server does that)
        const ownOptional = !edit && st.mode === "clone" && st.probe?.access === "password" && !!srcPw;
        const pw = st.access === "password" ? await sealedPw(m, !(t.locked && edit) && !ownOptional) : {};
        let body = { name: m.querySelector("#fName").value.trim(), access: st.access, sub, ...pw };
        if (domEl && (!edit || domEl.value !== (t.home || ""))) body.domain = domEl.value;
        if (srcPw) {
          if (!window.AegisSeal) throw new Error("The sealing script didn't load. Reload the page.");
          body.sealedSourcePassword = await window.AegisSeal({ password: srcPw });
        }
        if (st.mode === "site") body.site = siteEl.value.trim();
        else if (st.mode === "clone") { if (!edit) body.clone = cloneEl.value.trim(); }
        else if (!managed) {
          const scheme = m.querySelector("#fScheme").value;
          Object.assign(body, { targetHost: m.querySelector("#fHost").value.trim() || "127.0.0.1",
                                targetPort: m.querySelector("#fTPort").value.trim() || undefined,
                                preserveHost: m.querySelector("#fPreserve").checked });
          if (scheme !== "auto") body.scheme = scheme;
          if (!edit) body.port = portEl.value.trim();
        }
        const res = edit ? await api(`/__gate/api/tunnels/${t.port}`, { method: "PATCH", body: JSON.stringify(body) })
                         : await api("/__gate/api/tunnels", { method: "POST", body: JSON.stringify(body) });
        S.ports = null;
        closeModal();
        const behind = res.access === "password" ? "its password" : res.access === "public" ? "nothing: it's public" : "your login";
        toast(edit ? "Saved" : st.mode === "site" ? `${res.host || "The site"} is live behind ${behind}`
              : st.mode === "clone" ? `${res.host || "The clone"} is live, behind ${behind}` : `${keyName(res)} is live`);
        go("detail", res.port);
      } catch (ex) {
        err.textContent = ex.message; btn.disabled = false; btn.textContent = label;
      }
    });
  });
}

// ---- if this machine is down: the tunnel's fallback on the relay VPS (burrow/standby.mjs)
function loadFb(port, force) {
  const f = S.fb[port];
  if (S.fbLoading[port] || (!force && f && Date.now() - f.at < 15000)) return;
  S.fbLoading[port] = true;
  api(`/__gate/api/tunnels/${port}/fallback`).then((r) => { S.fb[port] = { ...r, at: Date.now() }; })
    .catch((e) => { S.fb[port] = { offered: false, why: e.message, at: Date.now() }; })
    .finally(() => { S.fbLoading[port] = false; if (S.view === "detail" && S.port === port) render(); });
}
const FB_KINDS = [["off", "Off"], ["folder", "A copy of a folder"], ["page", "A message"]];
function fbStatus(f) {
  const st = f.status;
  if (f.kind === "off") return '<span class="faint">Visitors get your VPS\'s "home isn\'t connected" page.</span>';
  if (!st) return '<span class="faint">Not on your VPS yet.</span>';
  if (st.error) return `<span class="fb-err">${h(st.error)}</span>`;
  return `<span class="fb-ok"><i class="dot ok"></i>On your VPS${f.kind === "folder" ? `: ${fmtN(st.files)} file${st.files === 1 ? "" : "s"} · ${fmtB(st.bytes)}` : ""}${st.syncedAt ? ` · synced ${ago(st.syncedAt)}` : ""}</span>`;
}
function fbPanel(d) {
  loadFb(d.port);
  const f = S.fb[d.port];
  const head = '<h3>If this machine is down <span class="faint">your VPS stands in</span></h3>';
  if (!f) return `<section class="card panel fb-panel">${head}<p class="muted" style="margin:0">Loading…</p></section>`;
  if (!f.offered) return `<section class="card panel fb-panel">${head}<p class="muted" style="margin:0">${h(f.why || "Not available for this tunnel.")}</p></section>`;
  return `<section class="card panel fb-panel">${head}
    <p class="faint small fb-lead">When this machine (or what the tunnel points at) stops answering, your VPS serves this instead, at once, behind the same ${d.access === "public" ? "open door" : d.access === "password" ? "password" : "lock (a password of the fallback's own)"}. It goes back by itself when home answers again.</p>
    <div class="row fb-row" style="flex-wrap:wrap">
      <div class="seg" role="group" aria-label="If this machine is down">${FB_KINDS.map(([v, l]) => `<button data-act="fb-kind" data-v="${v}" class="${f.kind === v ? "on" : ""}">${l}</button>`).join("")}</div>
      <span class="grow"></span>
      ${f.kind !== "off" ? `<button class="btn sm" data-act="fb-edit">${ICON.edit} Change</button>
        <button class="btn sm" data-act="fb-sync" ${S.fbBusy ? "disabled" : ""}>${S.fbBusy === "sync" ? '<i class="spin"></i> Syncing…' : `${ICON.restart} Sync now`}</button>
        <button class="btn sm" data-act="fb-preview" ${f.status?.syncedAt && !f.status?.error ? "" : "disabled"}>${ICON.ext} Preview the fallback</button>` : ""}
    </div>
    ${f.kind === "folder" ? `<dl class="kv fb-kv"><dt>Folder</dt><dd class="mono">${h(f.dir)}</dd></dl>` : ""}
    ${f.kind === "page" ? `<dl class="kv fb-kv"><dt>Title</dt><dd>${h(f.title || "Back soon")}</dd><dt>Message</dt><dd class="fb-msg">${h(f.message)}</dd></dl>` : ""}
    <div class="fb-status small">${fbStatus(f)}</div>
  </section>`;
}
function fbForm(d, kind) {
  const f = S.fb[d.port] || {};
  const needPw = d.access === "login" && !f.hasPassword;
  openModal(`<h2>${kind === "folder" ? "A copy of a folder" : "A message"}</h2>
    <p>${kind === "folder" ? "Its files are copied to your VPS now, and again whenever they change. Up to 2000 files and 50 MB; hidden files are left out." : "A short page that checks every 30 seconds and sends visitors back once this machine answers."}</p>
    <form id="fbF" autocomplete="off">
      ${kind === "folder" ? `<label class="field"><span>Folder on this machine</span><input class="input mono" id="fbDir" spellcheck="false" placeholder="/home/you/site/public" value="${h(f.dir || "")}"></label>`
        : `<label class="field"><span>Title</span><input class="input" id="fbTitle" maxlength="80" placeholder="Back soon" value="${h(f.title || "")}"></label>
           <label class="field"><span>Message</span><textarea class="input" id="fbMsg" rows="4" maxlength="1000" placeholder="This site is taking a short break.">${h(f.message || "")}</textarea></label>`}
      ${d.access === "login" ? `<p class="faint small">This tunnel opens with your Aegis login, which lives on this machine. While it's down, the fallback asks for a password of its own${f.hasPassword ? " (set; type a new one to change it)" : ""}.</p>${pwFields(false)}`
        : `<p class="faint small">${d.access === "password" ? "It opens with the tunnel's own password there too (only its hash goes to the VPS)." : "Anyone can open it, like the tunnel."}</p>`}
      <div class="err-msg" id="fbErr"></div>
      <div class="modal-actions"><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn primary" id="fbGo">Save and sync</button></div>
    </form>`, (m) => {
    (m.querySelector("#fbDir") || m.querySelector("#fbTitle"))?.focus();
    m.querySelector("#fbF").addEventListener("submit", async (e) => {
      e.preventDefault();
      const b = m.querySelector("#fbGo");
      b.disabled = true; b.innerHTML = '<i class="spin"></i> Syncing…';
      try {
        const body = { kind, ...(kind === "folder" ? { dir: m.querySelector("#fbDir").value } : { title: m.querySelector("#fbTitle").value, message: m.querySelector("#fbMsg").value }) };
        if (d.access === "login") Object.assign(body, await sealedPw(m, needPw));
        const r = await api(`/__gate/api/tunnels/${d.port}/fallback`, { method: "PUT", body: JSON.stringify(body) });
        S.fb[d.port] = { ...r, at: Date.now() };
        closeModal();
        toast(r.status?.error ? r.status.error : "The fallback is on your VPS");
      } catch (ex) { m.querySelector("#fbErr").textContent = ex.message; b.disabled = false; b.textContent = "Save and sync"; }
    });
  });
}
async function fbClick(act, el) {
  const d = S.detail;
  if (!d) return;
  if (act === "fb-kind") {
    const v = el.dataset.v, f = S.fb[d.port] || {};
    if (v === "off") {
      if (f.kind === "off") return;
      try { const r = await api(`/__gate/api/tunnels/${d.port}/fallback`, { method: "PUT", body: JSON.stringify({ kind: "off" }) }); S.fb[d.port] = { ...r, at: Date.now() }; toast("No fallback: it's gone from your VPS"); }
      catch (e) { toast(e.message); }
      return render();
    }
    return fbForm(d, v);
  }
  if (act === "fb-edit") return fbForm(d, (S.fb[d.port] || {}).kind);
  if (act === "fb-sync") {
    S.fbBusy = "sync"; render();
    try { const r = await api(`/__gate/api/tunnels/${d.port}/fallback/sync`, { method: "POST", body: "{}" }); S.fb[d.port] = { ...r, at: Date.now() }; toast(r.status?.error || "Synced"); }
    catch (e) { toast(e.message); }
    finally { S.fbBusy = null; render(); }
    return;
  }
  if (act === "fb-preview") {
    const w = window.open("about:blank", "_blank");       // opened now: a popup blocker lets a click's window through
    try { const r = await api(`/__gate/api/tunnels/${d.port}/fallback/preview`, { method: "POST", body: "{}" }); if (w) { w.opener = null; w.location = r.url; } else location.href = r.url; }
    catch (e) { w?.close(); toast(e.message); }
  }
}

// Set or change a tunnel's own password (and switch it to that).
function passwordForm(d) {
  openModal(`<h2>${d.locked ? "Change the password" : "A password of its own"}</h2>
    <p>${h(d.host || displayName(d))} then opens with this password. Your Aegis login keeps working there too.${d.locked ? " Whoever has the old one has to enter the new one." : ""}</p>
    <form id="pwf" autocomplete="off">${pwFields(false)}
      <div class="err-msg" id="pErr"></div>
      <div class="modal-actions"><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn primary" id="pGo">${d.locked ? "Change it" : "Set it"}</button></div>
    </form>`, (m) => {
    m.querySelector("#fPw").focus();
    m.querySelector("#pwf").addEventListener("submit", async (e) => {
      e.preventDefault();
      const b = m.querySelector("#pGo"), label = b.textContent;
      b.disabled = true; b.textContent = "Sealing…";
      try {
        await patch(d.port, { access: "password", ...(await sealedPw(m, true)) });
        closeModal(); toast("It opens with its own password now"); refresh();
      } catch (ex) { m.querySelector("#pErr").textContent = ex.message; b.disabled = false; b.textContent = label; }
    });
  });
}

function confirmDelete(t) {
  openModal(`<h2>Delete ${h(t.kind === "site" ? displayName(t) : keyName(t))}?</h2>
    <p><span class="mono">${h(t.host || "Its address")}</span> stops working right away, open connections are closed, and its DNS record is removed. ${t.kind === "site" ? `The site itself, on ${h(PROVIDER[t.site.provider] || "Pages")}, is not touched.` : `Whatever runs on port ${t.targetPort} is not touched.`}</p>
    <div class="err-msg" id="dErr"></div>
    <div class="modal-actions"><button class="btn ghost" data-act="close">Cancel</button><button class="btn danger" id="dGo">Delete tunnel</button></div>`, (m) => {
    m.querySelector("#dGo").addEventListener("click", async () => {
      const b = m.querySelector("#dGo"); b.disabled = true; b.textContent = "Deleting…";
      try { await api(`/__gate/api/tunnels/${t.port}`, { method: "DELETE" }); closeModal(); toast(`${t.kind === "site" ? displayName(t) : keyName(t)} deleted`); go("list"); }
      catch (ex) { m.querySelector("#dErr").textContent = ex.message; b.disabled = false; b.textContent = "Delete tunnel"; }
    });
  });
}

// ------------------------------------------------------------------ events
const patch = (port, body) => api(`/__gate/api/tunnels/${port}`, { method: "PATCH", body: JSON.stringify(body) });

P.on(document, "click", async (e) => {
  const el = e.target.closest("[data-act]");
  if (!el) return;
  const act = el.dataset.act;
  if (hooks.click && await hooks.click(act, el, e) === true) return;     // a theme's own controls
  if (e.target.closest("[data-stop]") && (act === "open" || act === "up-open")) return;     // links/switches inside a card or a row
  const port = Number(el.dataset.port || S.port);
  if (act === "integ" && e.target.closest("[data-stop]")) return;
  try {
    if (act === "integ" && FLEET.askWhere(S.me, (S.integrations.find((i) => i.id === el.dataset.id) || {}).kind,
                                          (S.integrations.find((i) => i.id === el.dataset.id) || {}).name || "it",
                                          `/__gate/tunnels#/i/${encodeURIComponent(el.dataset.id)}`,
                                          (p) => { if (p.self) go("integ", el.dataset.id); else window.open(p.url, "_blank", "noopener"); })) return;
    if (act === "open") go("detail", port);
    else if (act === "home") go("list");
    else if (act === "tab") el.dataset.v === "x" ? go("x", el.dataset.id) : go(["forge", "addons", "shield", "machines", "uptime", "l4"].includes(el.dataset.v) ? el.dataset.v : "list");
    else if (act.startsWith("fl-")) await FLEET.click(el, act);
    else if (act === "bridge-check") loadBridge(true);
    else if (act === "bridge-ask") bridgeAsk();
    else if (act === "bridge-manual") { S.manual = !S.manual; render(); if (S.manual) setTimeout(() => document.querySelector(".ab-steps")?.scrollIntoView({ behavior: "smooth", block: "center" }), 50); }
    else if (act === "scan") loadScan(true);
    else if (act === "ad-add") addAddon(el.dataset.src, el);
    else if (act === "ad-install") installForm(el.dataset.id);
    else if (act === "ad-update") jobRun(el.dataset.id, "update", {});
    else if (act === "ad-rollback") {
      const a = (S.addons || []).find((x) => x.id === el.dataset.id);
      if (!confirm(`Roll ${a?.name || "this addon"} back to v${el.dataset.v}? Its code from then comes back and its setup runs again; its data and settings are kept. The version it has now is kept too, so you can come back.`)) return;
      el.closest("details")?.removeAttribute("open");
      jobRun(el.dataset.id, "rollback", { version: el.dataset.key });
    }
    else if (act === "ad-rescue") { closeModal(); jobRun(el.dataset.id, "rescue", {}); }
    else if (act === "ad-report") showReport(el.dataset.id, el.dataset.file);
    else if (act === "ad-reports") reportList(el.dataset.id);
    else if (act === "ad-report-copy") { const t = await fetchReport(el.dataset.id, el.dataset.file); copyText(t, "Report copied"); }
    else if (act === "job-copy") copyText([...S.modal.querySelectorAll("#jobL div")].map((d) => d.textContent).join("\n"), "Log copied");
    else if (addonUpdClick(el, render, afterAddonUpdate)) { /* the update card */ }
    else if (act === "ad-check") checkUpdates(el.dataset.id);
    else if (act === "down-start" || act === "down-leave") {
      const always = document.querySelector(`[data-down-always="${CSS.escape(el.dataset.id)}"]`)?.checked;
      el.disabled = true;
      const a = (S.addons || []).find((x) => x.id === el.dataset.id);
      let r;
      try { r = await rootRun(el.dataset.id, "down", { start: act === "down-start", always: !!always }, { root: a ? a.root : undefined, name: a?.name, logo: a?.logo }); }
      catch (err) { el.disabled = false; toast(err.message); return; }
      if (!r) { el.disabled = false; return; }
      toast(act === "down-start" ? "Starting it again" : "Left it off");
      await loadDown(); render();
    }
    else if (act === "ad-action") {
      // a root action's own confirm text goes into the administrator dialog (one question, not two)
      const a = (S.addons || []).find((x) => x.id === el.dataset.id), x = a?.actions.find((y) => y.id === el.dataset.action);
      if (x?.root) { jobRun(el.dataset.id, "action", { action: x.id }, { label: x.label, note: x.confirm || "" }); return; }
      if (el.dataset.confirm && !confirm(el.dataset.confirm)) return;
      jobRun(el.dataset.id, "action", { action: el.dataset.action });
    }
    else if (act === "ad-uninstall") uninstallForm(el.dataset.id);
    else if (act === "ad-remove") { await api(`/__gate/api/addons/${el.dataset.id}/remove`, { method: "POST", body: "{}" }); toast("Removed"); S.scan = null; refresh(); }
    else if (act === "ad-share") { el.disabled = true; await api(`/__gate/api/addons/${el.dataset.id}/share`, { method: "POST", body: JSON.stringify({ on: el.dataset.on === "1" }) }); toast(el.dataset.on === "1" ? "Published through Burrow" : "Unpublished"); refresh(); }
    else if (act === "job-cancel") await api(`/__gate/api/addons/jobs/${el.dataset.job}/cancel`, { method: "POST", body: "{}" });
    else if (act === "reach-fix") {
      S.reachBusy = true; render();
      try { S.reach = await api("/__gate/api/relay/doctor", { method: "POST", body: "{}" }); toast(S.reach.last?.ok ? "Visitors get through again" : "Still not reachable: see why below"); }
      catch (ex) { toast(ex.message); }
      S.reachBusy = false; render();
    }
    else if (act === "new") tunnelWizard();
    else if (act === "up-add") upForm();
    else if (act === "l4-new") l4Form();
    else if (act === "l4-edit") l4Form((L4.data?.tunnels || []).find((t) => String(t.port) === el.dataset.port));
    else if (act === "l4-go") { closeModal(); go("l4"); setTimeout(() => { if (L4.data?.vps) l4Form(); }, 600); }
    else if (act === "up-alerts") upAlerts();
    else if (act === "up-open") upDetail(el.dataset.id);
    else if (act === "up-edit") { closeModal(); upForm(UP.data?.monitors.find((m) => m.id === el.dataset.id)); }
    else if (act === "up-check") { el.disabled = true; try { await api(`/__gate/api/uptime/${encodeURIComponent(el.dataset.id)}/check`, { method: "POST" }); toast("Checked"); } catch (ex) { toast(ex.message); } el.disabled = false; loadUptime(true); }
    else if (act === "site-new") tunnelForm(null, null, { site: true });
    else if (act === "close") closeModal();
    else if (act === "copy") { e.stopPropagation(); await navigator.clipboard.writeText(el.dataset.text); toast("Link copied"); }
    else if (act === "edit") tunnelForm(S.detail);
    else if (act === "delete") confirmDelete(S.detail);
    else if (act === "access") {
      const v = el.dataset.v;
      if (v === "password" && !S.detail?.locked) { passwordForm(S.detail); return; }
      await patch(port, { access: v });
      toast(v === "public" ? "Anyone with the link can open it" : v === "password" ? "It opens with its own password (or your login)" : "Login required"); refresh();
    }
    else if (act === "password") passwordForm(S.detail);
    else if (act === "ip-checks") {
      await patch(port, { ipChecks: el.checked });
      toast(el.checked ? "Visitors' addresses are checked again" : "Addresses aren't checked: attacks and scanners are still stopped"); refresh();
    }
    else if (act.startsWith("fb-")) await fbClick(act, el);
    else if (act === "pick-domain") {
      const z = el.dataset.zone, on = el.checked, cur = new Set(S.detail.domains || []);
      on ? cur.add(z) : cur.delete(z);
      await patch(S.detail.port, { domains: [...cur] });
      toast(on ? `Also at ${S.detail.sub || S.detail.port}.${z}` : `Not on ${z} any more`); refresh();
    }
    else if (act === "check-ip") {
      const ip = el.dataset.ip;
      S.intel[ip] = { loading: true }; render();
      await askIntel(ip); S.intelOpen = ip; render();
    }
    else if (act === "scan-clients") {
      S.scanning = true; render();
      try {
        const j = await api(`/__gate/api/tunnels/${port}/scan`, { method: "POST", body: "{}" });
        Object.assign(S.intel, j.results);
        const bad = Object.values(j.results).filter((r) => r.verdict && ["malicious", "suspicious"].includes(r.verdict.level)).length;
        toast(`${Object.keys(j.results).length} IPs checked · ${bad} flagged`);
      } catch (ex) { toast(ex.message); }
      S.scanning = false; render();
    }
    else if (act === "sh-ban") { await shieldPost("/ban", { ip: el.dataset.ip }, `${el.dataset.ip} banned from everything`); }
    else if (act === "sh-ban-input") { const i = $("#shBan"); if (i.value.trim()) await shieldPost("/ban", { ip: i.value.trim() }, `${i.value.trim()} banned`); }
    else if (act === "sh-unban") { await shieldPost("/unban", { ip: el.dataset.ip }, `${el.dataset.ip} unbanned`); }
    else if (act === "sh-allow") { const i = $("#shAllow"); if (i.value.trim()) await shieldPost("/allow", { ip: i.value.trim() }, `${i.value.trim()} is always let through`); }
    else if (act === "sh-disallow") { await shieldPost("/disallow", { ip: el.dataset.ip }, "Removed"); }
    else if (act === "sh-feeds") { el.disabled = true; el.innerHTML = '<i class="spin"></i> Updating…'; await shieldPost("/feeds", {}, "Lists updated"); }
    else if (act === "sh-check") shieldCheck($("#shIp")?.value);
    else if (act === "sh-check-ip") { shieldCheck(el.dataset.ip); window.scrollTo({ top: 0, behavior: "smooth" }); }
    else if (act === "intel-open") { S.intelOpen = S.intelOpen === el.dataset.ip ? null : el.dataset.ip; render(); }
    else if (act === "kick") { const r = await api(`/__gate/api/tunnels/${port}/kick`, { method: "POST", body: JSON.stringify({ ip: el.dataset.ip }) }); toast(`Closed ${r.kicked} connection${r.kicked === 1 ? "" : "s"}`); refresh(); }
    else if (act === "block") { await patch(port, { block: el.dataset.ip }); toast(`${el.dataset.ip} blocked`); refresh(); }
    else if (act === "unblock") { await patch(port, { unblock: el.dataset.ip }); toast(`${el.dataset.ip} unblocked`); refresh(); }
    else if (act === "reset") { await patch(port, { resetStats: true }); toast("Stats reset"); refresh(); }
    else if (act === "integ") { if (!e.target.closest("[data-stop]")) go("integ", el.dataset.id); }
    else if (act === "desk") {
      el.disabled = true; const what = el.dataset.do;
      toast(`${what === "stop" ? "Stopping" : what === "start" ? "Starting" : "Restarting"} ${el.dataset.name}…`);
      await api(`/__gate/api/integrations/${encodeURIComponent(S.integ)}/desktops/${encodeURIComponent(el.dataset.name)}/${what}`, { method: "POST", body: "{}" });
      toast(`${el.dataset.name}: ${what === "stop" ? "stopped" : what === "start" ? "started" : "restarted"}`); refresh();
    }
    else if (act === "publish") {
      el.disabled = true;
      const res = await api("/__gate/api/tunnels", { method: "POST", body: JSON.stringify({ port: Number(el.dataset.port), targetHost: "127.0.0.1", name: el.dataset.title, access: "login" }) });
      toast(res.url ? `Published at ${res.host}` : "Published; its address is on the way"); refresh();
    }
    else if (act === "unpublish") {
      el.disabled = true;
      await api(`/__gate/api/tunnels/${el.dataset.port}`, { method: "DELETE" });
      toast(`${el.dataset.title} is no longer published`); refresh();
    }
  } catch (ex) { toast(ex.message); }
});

P.on(document, "input", (e) => { hooks.input?.(e); });
P.on(document, "change", async (e) => {
  if (hooks.change && hooks.change(e) === true) return;
  const sw = e.target.closest('[data-act="sh-set"]');
  if (sw) {
    try { S.shield = await api("/__gate/api/shield", { method: "PUT", body: JSON.stringify({ [sw.dataset.k]: sw.checked }) }); render(); }
    catch (ex) { sw.checked = !sw.checked; toast(ex.message); }
    return;
  }
  const hm = e.target.closest('[data-act="home"]');
  if (hm && S.detail) {
    hm.disabled = true;
    try { const r = await patch(S.detail.port, { domain: hm.value }); toast(`Now at ${r?.host || (hm.value ? `${S.detail.sub || S.detail.port}.${hm.value}` : "its main address")}`); refresh(); }
    catch (ex) { hm.disabled = false; toast(ex.message); }
    return;
  }
  const lt = e.target.closest('[data-act="l4-toggle"]');
  if (lt) {
    try { await api(`/__gate/api/tunnels/${lt.dataset.port}`, { method: "PATCH", body: JSON.stringify({ enabled: lt.checked }) }); toast(lt.checked ? "On" : "Off"); loadL4(true); }
    catch (ex) { lt.checked = !lt.checked; toast(ex.message); }
    return;
  }
  const ut = e.target.closest('[data-act="up-toggle"]');
  if (ut) {
    try { await api(`/__gate/api/uptime/${encodeURIComponent(ut.dataset.id)}`, { method: "PATCH", body: JSON.stringify({ enabled: ut.checked }) }); toast(ut.checked ? "Watching it" : "Paused"); loadUptime(true); }
    catch (ex) { ut.checked = !ut.checked; toast(ex.message); }
    return;
  }
  const el = e.target.closest('[data-act="toggle"]');
  if (!el) return;
  e.stopPropagation();
  try { await patch(Number(el.dataset.port), { enabled: el.checked }); toast(el.checked ? "Tunnel on" : "Tunnel paused"); refresh(); }
  catch (ex) { el.checked = !el.checked; toast(ex.message); }
});

P.on(document, "keydown", (e) => {
  if (hooks.keydown && hooks.keydown(e) === true) return;
  if (e.key === "Escape" && S.modal) closeModal();
  if (e.key === "Enter" && e.target.id === "shIp") shieldCheck(e.target.value);
  if (e.key === "Enter" && e.target.id === "shBan") $('[data-act="sh-ban-input"]')?.click();
  if (e.key === "Enter" && e.target.id === "shAllow") $('[data-act="sh-allow"]')?.click();
  const pr = e.target.closest?.(".prow");
  if (pr && e.key === "Enter" && e.target === pr) go("detail", Number(pr.dataset.port));
  const i = e.target.closest?.(".integ");
  if (i && (e.key === "Enter" || e.key === " ") && e.target === i) { e.preventDefault(); go("integ", i.dataset.id); }
});
P.on(document, "visibilitychange", () => { if (!document.hidden) refresh(); });
P.on(window, "popstate", fromHash);
// a favicon that fails to load falls back to the letter
document.addEventListener("error", (e) => {
  const img = e.target;
  if (img.tagName === "IMG" && img.dataset.fallback) img.parentElement.textContent = img.dataset.fallback;
}, true);

// ------------------------------------------------------------------ the theme's extension, then off we go
// K: the page's kit for a theme's ext/tunnels.js. Its views go in V; its own state can live in S.
const K = { V, S, hooks, P, get app() { return app; }, $, h, api, go, render, draw, refresh, renderInteg, renderAddons, renderAddon, renderShield,
            renderDetail, renderList, renderExt, card, subtabs, spark, bars, lines, schedule, toast, openModal, closeModal, ICON, PANELS,
            fmtN, fmtB, fmtMs, ago, clock, flag, displayName, keyName, fav, statusPill, accessPill, targetPill, alsoOk, alsoLine, alsoRows, pickRows, intelDetails, reachCut, PROVIDER,
            downCards, loadDown, reachCard, pagesOn, isSite, panelCtx, wirePanels, loadPanels, siteRow, pagesCard, integCard, deskLinks, deskCard,
            addonHero, addonSteps, bridgePanel, adCard, foundRow, renderList0, card0, subtabs0, renderDetail0, renderInteg0, renderAddons0,
            renderAddon0, renderShield0, renderExt0, paint0, render0, transition0, spark0, bars0, lines0, toast0, tunnelForm, passwordForm,
            confirmDelete, tunnelWizard, renderL40, renderL4, loadL4, L4, l4Form, renderUptime0, renderUptime, loadUptime, upBadge, upRow, UP, fbPanel, intelBadge, shieldBadge, bulwark, zoneName, defaultLabel, previewText, accessSeg, pwFields, wildNaming, patternHtml,
            AU, addonUpdCard, addonUpdClick, rootRun, rootChip, FLEET, distroLogo, distroLabel, chrome };
applyExt("tunnels", await loadExt("tunnels"), K);

// a theme's router brings Burrow back: the new #app, the same state
P.onLeave(() => { clearInterval(S.timer); S.modal?.remove(); S.modal = null; for (const f of hooks.leave) f(); });
P.mount(() => {
  app = $("#app"); S.busy = false; S.lastOk = 0;
  for (const f of hooks.mount) f();
  chrome("tunnels").then((me) => { S.me = me; AU.list = me?.addonUpdates || []; render(); });
  fromHash();
});
FLEET.init({ api, toast, openModal, closeModal, render, jobRun: (job, pollUrl, after) => jobFollow(job, pollUrl, after, false) });
chrome("tunnels").then((me) => { S.me = me; AU.list = me?.addonUpdates || []; S.updAt = Date.now(); loadPanels(); render(); loadUpdates(true); });
fromHash();
