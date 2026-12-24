// Home's widgets: the weather where you are, this machine (CPU, memory, temperature,
// uptime), its disks, its network, and your linked machines. The gate reads all of it
// (aegis/widgets.mjs); this draws it and keeps it fresh every few seconds while Home is
// on screen. Which widgets show and the weather's place: Customize (home.widgets).
import { $, h, api, post, toast } from "./common.js";

export const WIDGETS = [
  ["weather", "Weather", "Now, the next hours and the week, where you are"],
  ["machine", "This machine", "CPU, memory, temperature, uptime"],
  ["storage", "Storage", "Every disk and how full it is"],
  ["network", "Network", "What's going in and out right now"],
  ["machines", "Linked machines", "Your other machines at a glance"],
  ["uptime", "Uptime", "What's up, what's down, from Burrow's watch"],
];
export const W = { snap: null, weather: null, wErr: null, timer: null, wTimer: null, box: null, prefs: null, searching: false, places: null, alive: () => true };

// ------------------------------------------------------------------ numbers people read
const KB = 1024;
export const fmtBytes = (n, d = 1) => n == null ? "–" : n < KB ? `${Math.round(n)} B` : n < KB ** 2 ? `${(n / KB).toFixed(d)} KB` : n < KB ** 3 ? `${(n / KB ** 2).toFixed(d)} MB` : n < KB ** 4 ? `${(n / KB ** 3).toFixed(d)} GB` : `${(n / KB ** 4).toFixed(d)} TB`;
export const fmtRate = (n) => n == null ? "–" : n * 8 < 1e3 ? `${Math.round(n * 8)} b/s` : n * 8 < 1e6 ? `${(n * 8 / 1e3).toFixed(1)} Kb/s` : n * 8 < 1e9 ? `${(n * 8 / 1e6).toFixed(1)} Mb/s` : `${(n * 8 / 1e9).toFixed(2)} Gb/s`;
export const fmtUptime = (s) => { if (s == null) return "–"; const d = Math.floor(s / 86400), hr = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60); return d ? `${d}d ${hr}h` : hr ? `${hr}h ${m}m` : `${m}m`; };
const pct = (a, b) => (b ? Math.round((a / b) * 100) : null);
const level = (p, warn = 80, bad = 92) => (p == null ? "" : p >= bad ? "bad" : p >= warn ? "warn" : "ok");
const tempLevel = (t) => (t == null ? "" : t >= 80 ? "bad" : t >= 68 ? "warn" : "ok");

// a line through the last minutes (values 0..1, or scaled to their own max)
export function sparkPath(vals, { w = 200, hgt = 36, max = null } = {}) {
  const v = vals.map((x) => (x == null ? null : x)), top = max ?? Math.max(1e-9, ...v.filter((x) => x != null));
  const pts = v.map((x, i) => (x == null ? null : [(i / Math.max(1, v.length - 1)) * w, hgt - (Math.min(x, top) / top) * (hgt - 3) - 1.5])).filter(Boolean);
  if (pts.length < 2) return { line: "", area: "" };
  const line = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  return { line, area: `${line} L${pts[pts.length - 1][0].toFixed(1)} ${hgt} L${pts[0][0].toFixed(1)} ${hgt} Z` };
}
function spark(vals, cls, opts) {
  const p = sparkPath(vals, opts);
  return p.line ? `<svg class="wg-spark ${cls}" viewBox="0 0 ${opts?.w || 200} ${opts?.hgt || 36}" preserveAspectRatio="none" aria-hidden="true"><path class="a" d="${p.area}"/><path class="l" d="${p.line}" vector-effect="non-scaling-stroke"/></svg>` : `<div class="wg-spark-empty"></div>`;
}
// a ring for a percentage
function ring(p, cls) {
  const r = 26, c = 2 * Math.PI * r, f = p == null ? 0 : Math.max(0, Math.min(100, p)) / 100;
  return `<svg class="wg-ring ${cls}" viewBox="0 0 64 64" aria-hidden="true"><circle class="t" cx="32" cy="32" r="${r}"/><circle class="v" cx="32" cy="32" r="${r}" style="stroke-dasharray:${(c * f).toFixed(1)} ${c.toFixed(1)}"/></svg>`;
}
const bar = (p, cls = "") => `<div class="wg-bar ${cls}"><i style="width:${p == null ? 0 : Math.max(1.5, Math.min(100, p))}%"></i></div>`;

// ------------------------------------------------------------------ weather
const WORDS = { 0: "Clear", 1: "Mostly clear", 2: "Partly cloudy", 3: "Overcast", 45: "Fog", 48: "Freezing fog", 51: "Light drizzle", 53: "Drizzle", 55: "Heavy drizzle",
  56: "Freezing drizzle", 57: "Freezing drizzle", 61: "Light rain", 63: "Rain", 65: "Heavy rain", 66: "Freezing rain", 67: "Freezing rain", 71: "Light snow", 73: "Snow",
  75: "Heavy snow", 77: "Snow grains", 80: "Showers", 81: "Showers", 82: "Heavy showers", 85: "Snow showers", 86: "Snow showers", 95: "Thunderstorm", 96: "Thunderstorm, hail", 99: "Thunderstorm, hail" };
const kind = (code) => code === 0 ? "clear" : code <= 2 ? "partly" : code === 3 ? "cloud" : code <= 48 ? "fog" : code <= 57 ? "drizzle" : code <= 67 || (code >= 80 && code <= 82) ? "rain" : code <= 77 || code >= 85 && code <= 86 ? "snow" : "storm";
const SVG = (inner) => `<svg viewBox="0 0 48 48" fill="none" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${inner}</svg>`;
const SUN = '<circle class="sun" cx="24" cy="24" r="8"/><path class="sun" d="M24 6v4M24 38v4M6 24h4M38 24h4M11.3 11.3l2.8 2.8M33.9 33.9l2.8 2.8M11.3 36.7l2.8-2.8M33.9 14.1l2.8-2.8"/>';
const MOON = '<path class="moon" d="M30 9a14 14 0 1 0 9 22 11 11 0 0 1-9-22Z"/>';
const CLOUD = (y = 0) => `<path class="cloud" d="M15 ${36 + y}h19a7 7 0 0 0 .6-14 10 10 0 0 0-19.2 2.6A6 6 0 0 0 15 ${36 + y}Z"/>`;
export function weatherIcon(code, day = true) {
  const k = kind(code);
  if (k === "clear") return SVG(day ? SUN : MOON);
  if (k === "partly") return SVG(`<g transform="translate(-6 -6) scale(.8)">${day ? SUN : MOON}</g>${CLOUD(2)}`);
  if (k === "cloud") return SVG(CLOUD(0));
  if (k === "fog") return SVG(`${CLOUD(-6)}<path class="fog" d="M10 36h28M14 41h20"/>`);
  if (k === "drizzle" || k === "rain") return SVG(`${CLOUD(-5)}<path class="rain" d="${k === "rain" ? "M17 35l-2 6M24 35l-2 6M31 35l-2 6" : "M18 36l-1 3M25 36l-1 3M32 36l-1 3"}"/>`);
  if (k === "snow") return SVG(`${CLOUD(-5)}<path class="snow" d="M17 37v4M15 39h4M24 37v4M22 39h4M31 37v4M29 39h4"/>`);
  return SVG(`${CLOUD(-5)}<path class="bolt" d="M25 33l-5 7h5l-3 6"/>`);
}
const deg = (t) => (t == null ? "–" : `${Math.round(t)}°`);
const hourOf = (iso) => { const d = new Date(iso); return isNaN(d) ? "" : d.toLocaleTimeString([], { hour: "numeric" }); };
const clockOf = (iso) => { const d = new Date(iso); return isNaN(d) ? "" : d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }); };
const agoOf = (t) => { const m = Math.round((Date.now() - t) / 60000); return m < 1 ? "just now" : `${m} min ago`; };
const dayOf = (iso, i) => (i === 0 ? "Today" : new Date(iso + "T12:00").toLocaleDateString([], { weekday: "short" }));

const compass = (d) => d == null ? "" : ["N", "NE", "E", "SE", "S", "SW", "W", "NW"][Math.round(((d % 360) + 360) % 360 / 45) % 8];
const uvWord = (u) => u == null ? "–" : `${Math.round(u)} ${u < 3 ? "low" : u < 6 ? "moderate" : u < 8 ? "high" : u < 11 ? "very high" : "extreme"}`;
const alertRow = (a) => `<div class="wx-alert lv-${h(a.level)}" title="${h([a.headline, a.instruction].filter(Boolean).join("\n\n"))}">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 2 20h20L12 3Z"/><path d="M12 10v4M12 17h.01"/></svg>
    <b>${h(a.event)}</b><span>${a.expires ? `until ${h(clockOf(a.expires))}` : ""}</span></div>`;
function weatherBody() {
  const place = W.prefs?.weather;
  if (!place || W.searching) return placePicker(place);
  if (W.wErr && !W.weather) return `<div class="wg-mid"><p class="muted small">${h(W.wErr)}</p><button type="button" class="btn sm" data-wg="place">Pick another place</button></div>`;
  const x = W.weather;
  if (!x) return '<div class="wg-wait"><span class="spin"></span></div>';
  const n = x.now, today = x.days[0] || {}, f = x.units === "f";
  const lo = Math.min(...x.days.map((d) => d.lo)), hi = Math.max(...x.days.map((d) => d.hi)), span = Math.max(1, hi - lo);
  const alerts = x.alerts?.items || [];
  return `${alerts.length ? `<div class="wx-alerts">${alerts.slice(0, 2).map(alertRow).join("")}</div>` : ""}
    <div class="wx-now">
      <div class="wx-ico k-${kind(n.code)}${n.day ? "" : " night"}">${weatherIcon(n.code, n.day)}</div>
      <div class="wx-t"><b>${deg(n.temp)}</b><span>${h(WORDS[n.code] || "")}</span><em>Feels ${deg(n.feels)} · H ${deg(today.hi)} · L ${deg(today.lo)}</em></div>
      <dl class="wx-facts">
        <div><dt>Wind</dt><dd>${h(Math.round(n.wind ?? 0))} ${f ? "mph" : "km/h"} ${compass(n.windDir)}${n.gusts != null && n.gusts > (n.wind ?? 0) + 5 ? ` <small>gusts ${Math.round(n.gusts)}</small>` : ""}</dd></div>
        <div><dt>Humidity</dt><dd>${h(n.humidity ?? "–")}%</dd></div>
        <div><dt>UV index</dt><dd>${h(uvWord(n.uv ?? today.uv))}</dd></div>
        <div><dt>Rain today</dt><dd>${h(today.pop ?? 0)}%${today.rain ? ` <small>${h(today.rain)} ${f ? "in" : "mm"}</small>` : ""}</dd></div>
        <div><dt>Sunrise</dt><dd>${h(clockOf(today.sunrise))}</dd></div>
        <div><dt>Sunset</dt><dd>${h(clockOf(today.sunset))}</dd></div>
      </dl>
    </div>
    <div class="wx-hours">${x.hours.map((hr, i) => `<div><span>${i ? h(hourOf(hr.t)) : "Now"}</span>${weatherIcon(hr.code, hr.day !== false)}<b>${deg(hr.temp)}</b><i>${hr.pop >= 10 ? `${hr.pop}%` : ""}</i></div>`).join("")}</div>
    <div class="wx-days" data-fit>${x.days.map((d, i) => `<div><span class="d">${h(dayOf(d.t, i))}</span><span class="i">${weatherIcon(d.code, true)}</span><span class="p">${d.pop >= 10 ? `${d.pop}%` : ""}</span>
      <em>${deg(d.lo)}</em><span class="r"><i style="left:${(((d.lo - lo) / span) * 100).toFixed(1)}%;right:${(((hi - d.hi) / span) * 100).toFixed(1)}%"></i></span><b>${deg(d.hi)}</b></div>`).join("")}</div>
    <div class="wg-foot wx-foot"><span>Open-Meteo${x.alerts?.supported ? " · NWS alerts" : ""}</span><span>${h(agoOf(x.at))}</span></div>`;
}
function placePicker(place) {
  return `<form class="wx-pick" data-wg-form="place" autocomplete="off">
      <p class="muted small">${place ? "Another place for the weather:" : "Where are you? The weather for a town or city, through this machine."}</p>
      <div class="row"><input class="input" id="wxQ" placeholder="Town or city" maxlength="80" spellcheck="false"><button class="btn sm primary">Search</button>
        ${place ? '<button type="button" class="btn sm ghost" data-wg="cancel">Cancel</button>' : ""}</div>
      ${navigator.geolocation && isSecureContext ? '<button type="button" class="wg-link wx-here" data-wg="here">⌖ Use this device\'s location</button>' : ""}
      <div class="wx-places">${(W.places || []).map((p, i) => `<button type="button" data-wg="pick" data-i="${i}"><b>${h(p.name)}</b><span>${h([p.admin, p.country].filter(Boolean).join(", "))}</span></button>`).join("")}
        ${W.places && !W.places.length ? '<p class="muted small">Nothing by that name.</p>' : ""}</div>
    </form>`;
}

// ------------------------------------------------------------------ the others
function machineBody(m) {
  if (!m) return '<div class="wg-wait"><span class="spin"></span></div>';
  const cpu = m.cpu == null ? null : Math.round(m.cpu * 100), mem = pct(m.mem.used, m.mem.total);
  return `<div class="mc-top">
      <div class="mc-ring">${ring(cpu, level(cpu, 75, 92))}<div><b>${cpu == null ? "…" : cpu + "%"}</b><span>CPU</span></div></div>
      <div class="mc-facts">
        <div><span>Memory</span><b>${fmtBytes(m.mem.used)} <em>/ ${fmtBytes(m.mem.total, 0)}</em></b>${bar(mem, level(mem))}</div>
        <div class="mc-chips">${m.tempC != null ? `<span class="chip ${tempLevel(m.tempC)}">${Math.round(m.tempC)}°C</span>` : ""}<span class="chip">up ${fmtUptime(m.uptime)}</span><span class="chip">load ${h(m.load[0])}</span></div>
      </div>
    </div>
    <div class="wg-graph"><span class="wg-legend"><i class="cpu"></i>CPU <i class="mem"></i>Memory</span>${spark(m.spark.cpu, "cpu", { max: 1 })}${spark(m.spark.mem, "mem", { max: 1 })}</div>
    <div class="wg-foot"><span>${h(m.model || m.os)}</span><span>${h(m.cores)} cores · ${h(m.arch)}</span></div>`;
}
function storageBody(list) {
  if (!list) return '<div class="wg-wait"><span class="spin"></span></div>';
  if (!list.length) return '<p class="muted small">No disks to show here.</p>';
  const [main, ...rest] = list, mp = pct(main.used, main.total);
  const name = (d) => d.mount === "/" ? "System" : d.mount.split("/").pop() || d.mount;
  const top = Math.max(1, ...main.spark.r.map((x, i) => Math.max(x || 0, main.spark.w[i] || 0)));
  const bps = (n) => n == null ? "–" : `${fmtBytes(n)}/s`;
  return `<div class="st-hero">
      <div class="mc-ring">${ring(mp, level(mp, 85, 95))}<div><b>${mp}%</b><span>used</span></div></div>
      <div class="st-facts"><b>${h(name(main))}</b><span class="mono">${h(main.device)} · ${h(main.type)}</span>
        <div class="st-n"><span><b>${fmtBytes(main.used)}</b> used</span><span><b>${fmtBytes(main.free)}</b> free</span><span>${fmtBytes(main.total, 0)} in all</span></div></div>
    </div>
    ${rest.length ? `<div class="st-list" data-fit>${rest.map((d) => { const p = pct(d.used, d.total);
      return `<div class="st-row"><div class="st-k"><b>${h(name(d))}</b><span class="mono">${h(d.mount)}</span><em>${p}%</em></div>${bar(p, level(p, 85, 95))}
        <div class="st-n"><span>${fmtBytes(d.used)} used</span><span>${fmtBytes(d.free)} free of ${fmtBytes(d.total, 0)}</span></div></div>`; }).join("")}</div>` : ""}
    <div class="st-io"><div><span>Reading</span><b>${bps(main.io?.r)}</b></div><div class="w"><span>Writing</span><b>${bps(main.io?.w)}</b></div></div>
    <div class="wg-graph">${spark(main.spark.r, "rd", { max: top })}${spark(main.spark.w, "wr", { max: top })}</div>
    <div class="wg-foot"><span>${list.length} disk${list.length === 1 ? "" : "s"} · ${h(main.device)} activity</span><span>${fmtBytes(list.reduce((a, d) => a + d.free, 0))} free in all</span></div>`;
}
function networkBody(n) {
  if (!n) return '<div class="wg-wait"><span class="spin"></span></div>';
  const both = n.spark.rx.map((x, i) => Math.max(x || 0, n.spark.tx[i] || 0)), top = Math.max(1, ...both);
  return `<div class="nt-now"><div class="down"><span>↓ Down</span><b>${fmtRate(n.rx)}</b></div><div class="up"><span>↑ Up</span><b>${fmtRate(n.tx)}</b></div></div>
    <div class="wg-graph">${spark(n.spark.rx, "rx", { max: top })}${spark(n.spark.tx, "tx", { max: top })}</div>
    <div class="wg-foot"><span class="mono">${h(n.iface)}</span><span>${fmtBytes(n.totalRx, 0)} in · ${fmtBytes(n.totalTx, 0)} out</span></div>`;
}
function uptimeBody(u) {
  if (!u) return '<div class="wg-wait"><span class="spin"></span></div>';
  const s = u.summary, on = u.monitors.filter((m) => m.enabled);
  if (!on.length) return `<div class="wg-mid"><p class="muted small">Nothing is watched yet. Burrow watches every tunnel you turn it on for.</p><a class="btn sm" href="/__gate/tunnels#/uptime">Open Uptime</a></div>`;
  const rank = (m) => (m.state === "down" ? 0 : m.state === "degraded" ? 1 : 2);
  const avg = (() => { const v = on.filter((m) => m.uptime?.["24h"] != null).map((m) => m.uptime["24h"]); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; })();
  return `<div class="ut-now"><div class="${s.down ? "bad" : s.degraded ? "warn" : "ok"}"><b>${s.down ? `${s.down} down` : s.degraded ? `${s.degraded} slow` : "All up"}</b><span>${s.up} of ${s.total - s.paused} up · ${avg == null ? "–" : `${avg.toFixed(avg >= 99.9 ? 2 : 1)}%`} today</span></div></div>
    <div class="ut-list" data-fit>${on.slice().sort((a, b) => rank(a) - rank(b) || String(a.name).localeCompare(String(b.name))).map((m) => `<a href="/__gate/tunnels#/uptime" title="${h(`${m.name}: ${m.state === "down" ? m.cause || "down" : m.state}${m.ms != null ? ` · ${m.ms} ms` : ""}`)}">
      <i class="dot ${m.state === "down" ? "err" : m.state === "degraded" ? "warn" : m.state === "up" ? "ok" : "idle"}"></i><b>${h(m.name)}</b>
      <span>${m.state === "down" ? h(m.cause || "down") : m.ms != null ? `${h(m.ms)} ms` : ""}</span><em>${m.uptime?.["24h"] != null ? `${m.uptime["24h"].toFixed(m.uptime["24h"] >= 99.95 ? 0 : 1)}%` : ""}</em></a>`).join("")}</div>
    <div class="wg-foot"><a class="wg-link" href="/__gate/tunnels#/uptime">Open Uptime →</a><span>${s.total} watched</span></div>`;
}
function machinesBody(list) {
  if (!list?.length) return '<p class="muted small">No linked machines yet. <a class="link" href="/__gate/tunnels#/machines">Link one</a> and it shows here.</p>';
  return `<div class="ms-list" data-fit>${list.map((m) => { const mem = pct(m.memUsed, m.memTotal), load = m.load != null && m.cores ? Math.round((m.load / m.cores) * 100) : null;
    return `<a class="ms-row" href="/__gate/tunnels#/machines"><i class="dot ${m.up ? "ok" : "err"}"></i><b>${h(m.name)}</b>
      <span>${load == null ? "" : `load ${load}%`}</span><span>${mem == null ? "" : `mem ${mem}%`}</span><span>${m.tempC == null ? "" : `${Math.round(m.tempC)}°C`}</span></a>`; }).join("")}</div>
    <div class="wg-foot"><span>${list.filter((m) => m.up).length} of ${list.length} online</span><a class="wg-link" href="/__gate/tunnels#/machines">All machines →</a></div>`;
}

// ------------------------------------------------------------------ fitting the screen
// The board fills the screen under the header: as many columns as suit the width, rows that
// share the height left, the weather twice the size of the rest, and every row full (a card
// next to a gap grows into it). Phones get one column at each card's own height.
const GAP = 14, MINROW = 200, MAXROW = 620, NARROW = 700;
export function pack(ids, cols) {
  const order = ids.includes("weather") ? ["weather", ...ids.filter((x) => x !== "weather")] : ids.slice();
  const grid = [], at = {};
  const taken = (r, c) => !!grid[r]?.[c];
  for (const id of order) {
    const [w, hgt] = id === "weather" ? (cols >= 3 ? [2, 2] : [cols, 1]) : [1, 1];
    find: for (let r = 0; r < 64; r++) for (let c = 0; c + w <= cols; c++) {
      let ok = true;
      for (let y = r; y < r + hgt && ok; y++) for (let x = c; x < c + w; x++) if (taken(y, x)) { ok = false; break; }
      if (!ok) continue;
      for (let y = r; y < r + hgt; y++) { grid[y] ||= []; for (let x = c; x < c + w; x++) grid[y][x] = id; }
      at[id] = { r, c, w, h: hgt };
      break find;
    }
  }
  let empty = 0;
  for (let r = 0; r < grid.length; r++) for (let c = 0; c < cols; c++) {
    if (taken(r, c)) continue;
    const left = c > 0 ? grid[r][c - 1] : null;
    if (left && at[left].h === 1) { at[left].w++; grid[r][c] = left; } else empty++;
  }
  return { at, rows: grid.length, empty };
}
export function plan(ids, width, height) {
  if (!ids.length) return null;
  if (width < NARROW) return { cols: 1 };
  let best = null;
  for (let cols = 2; cols <= 6; cols++) {
    const colW = (width - GAP * (cols - 1)) / cols;
    if (colW < 250 && best) break;
    const { at, rows, empty } = pack(ids, cols);
    const fit = (height - GAP * (rows - 1)) / rows, rowH = Math.max(MINROW, Math.min(MAXROW, fit));
    let score = Math.abs(Math.log(colW / rowH / 1.3)) + empty * 0.8;
    if (fit < MINROW) score += (MINROW - fit) / 45;           // it would have to scroll
    if (!best || score < best.score) best = { cols, rows, rowH: Math.floor(rowH), at, score };
  }
  return best;
}
function layout() {
  const box = W.box;
  if (!box?.isConnected || box.hidden) return;
  const ids = shown(), top = box.getBoundingClientRect().top + scrollY;
  const p = plan(ids, box.clientWidth, innerHeight - top - 20);
  const key = p ? JSON.stringify([p.cols, p.rows, p.rowH, p.at]) : "";
  if (box.dataset.plan !== key) {
    box.dataset.plan = key;
    const stack = !p || p.cols === 1;
    box.classList.toggle("stack", stack); box.classList.toggle("fit", !stack);
    box.style.gridTemplateColumns = stack ? "" : `repeat(${p.cols}, minmax(0, 1fr))`;
    box.style.gridTemplateRows = stack ? "" : `repeat(${p.rows}, ${p.rowH}px)`;
    for (const el of box.querySelectorAll("[data-w]")) {
      const q = !stack && p.at[el.dataset.w];
      el.style.gridArea = q ? `${q.r + 1} / ${q.c + 1} / span ${q.h} / span ${q.w}` : "";
      el.dataset.span = q ? `${q.w}x${q.h}` : "";
    }
  }
  fitLists();
  if (W.deck?.isConnected && box.classList.contains("opening")) deckPlace(W.deck);
}
// lists show as many rows as fit their card, never half a row
function fitLists() {
  for (const list of W.box.querySelectorAll("[data-fit]")) {
    const kids = [...list.children];
    for (const k of kids) k.hidden = false;
    if (W.box.classList.contains("stack")) continue;
    const room = list.clientHeight;
    for (const k of kids) if (k.offsetTop + k.offsetHeight > room + 1) k.hidden = true;
  }
}

// ------------------------------------------------------------------ drawing
const ICONS = {
  weather: '<path d="M12 3v2M5.6 5.6l1.4 1.4M3 12h2M17 7a5 5 0 1 0-8 6"/><path d="M9 20h9a4 4 0 0 0 .4-8 6 6 0 0 0-11.4 1.5A3.3 3.3 0 0 0 9 20Z"/>',
  machine: '<rect x="4" y="4" width="16" height="16" rx="2.5"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 1.5V4M15 1.5V4M9 20v2.5M15 20v2.5M1.5 9H4M1.5 15H4M20 9h2.5M20 15h2.5"/>',
  storage: '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  uptime: '<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>',
  network: '<path d="M7 4v13M3.5 13.5 7 17l3.5-3.5M17 20V7M13.5 10.5 17 7l3.5 3.5"/>',
  machines: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
};
const head = (id, title, extra = "") => `<div class="wg-head"><span class="wg-ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[id]}</svg></span><b>${h(title)}</b>${extra}</div>`;

export function widgetHtml(id) {
  const s = W.snap || {};
  if (id === "weather") {
    const place = W.prefs?.weather;
    return head(id, place ? place.name : "Weather", place && !W.searching ? '<button type="button" class="wg-link" data-wg="place">Change</button>' : "") + weatherBody();
  }
  if (id === "machine") return head(id, s.machine?.name || "This machine") + machineBody(s.machine);
  if (id === "storage") return head(id, "Storage") + storageBody(s.disks);
  if (id === "network") return head(id, "Network") + networkBody(s.network);
  if (id === "machines") return head(id, "Linked machines") + machinesBody(s.machines);
  if (id === "uptime") return head(id, "Uptime") + uptimeBody(W.uptime);
  return "";
}
export const shown = () => {
  const all = WIDGETS.map(([id]) => id), known = W.prefs?.known || [];
  // what you switched on, and any widget newer than your choice
  const on = W.prefs?.on ? all.filter((id) => W.prefs.on.includes(id) || !known.includes(id)) : all;
  return on.filter((id) => id !== "machines" || (W.snap?.machines || []).length);
};
// the cards, made once; their insides repaint when what they show changed (a scrolled hour
// strip stays where it was; focus in the place search survives)
export function paint() {
  const box = W.box; if (!box) return;
  if (W.flying) { W.dirty = true; return; }               // cards in the air: draw when they land
  const ids = shown();
  if (box.dataset.ids !== ids.join(",")) {
    box.dataset.ids = ids.join(","); box.dataset.plan = "";
    box.innerHTML = ids.map((id) => `<section class="card lit wg wg-${id}" data-w="${id}"></section>`).join("");
  }
  box.hidden = !ids.length;
  for (const el of box.querySelectorAll("[data-w]")) {
    if (el.contains(document.activeElement) && document.activeElement.id === "wxQ") continue;
    const html = widgetHtml(el.dataset.w);
    if (el._html === html) continue;
    const strip = el.querySelector(".wx-hours"), x = strip?.scrollLeft || 0;
    el._html = html; el.innerHTML = html;
    if (x) { const s2 = el.querySelector(".wx-hours"); if (s2) s2.scrollLeft = x; }
  }
  layout();
}

// ------------------------------------------------------------------ the opening
// Home opens on one card in the middle that ticks off each widget as its numbers arrive; once
// everything's read, the cards slide out of it into their places, nearest first. Only transform
// and opacity move (the GPU's work), the glass blur waits until they've landed, and the card
// shows at least a moment so the slide never looks like a flicker.
const OPEN = { ms: 900, stagger: 75, min: 650, max: 3000, ease: "cubic-bezier(.16, 1, .3, 1)" };
const frame = () => new Promise((r) => requestAnimationFrame(() => r()));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
function deckPlace(deck) {
  const box = W.box, bw = box.clientWidth, p = box.dataset.plan ? JSON.parse(box.dataset.plan) : null;
  const stack = box.classList.contains("stack");
  const colW = p && !stack ? (bw - GAP * (p[0] - 1)) / p[0] : bw;
  const w = Math.min(420, Math.max(260, colW)), hgt = Math.min(300, Math.max(220, p && !stack ? p[2] : 240));
  const room = stack ? Math.min(box.offsetHeight, innerHeight - (box.getBoundingClientRect().top + scrollY)) : box.offsetHeight;
  deck.style.width = `${Math.min(w, bw)}px`; deck.style.height = `${hgt}px`;
  deck.style.left = `${(bw - Math.min(w, bw)) / 2}px`; deck.style.top = `${Math.max(0, (room - hgt) / 2)}px`;
}
function deckTick(deck) {
  const done = { weather: !W.prefs?.weather || !!W.weather || !!W.wErr, uptime: !!W.uptime };
  for (const el of deck.querySelectorAll("[data-step]")) {
    const id = el.dataset.step;
    if (id in done ? done[id] : !!W.snap) el.classList.add("ok");
  }
}
async function opening() {
  const box = W.box, ids = shown();
  if (!ids.length) { paint(); return; }
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches, warm = !!W.snap;   // back on Home: the numbers are already here
  box.classList.add("opening");
  const deck = document.createElement("div");
  deck.className = "card lit wg-deck";
  deck.setAttribute("role", "status");
  deck.innerHTML = `<div class="wg-deck-logo"><img src="/__gate/logos/aegis-burrow.svg" alt="" width="44" height="44"><i></i></div>
    <b>Getting everything ready</b>
    <div class="wg-deck-steps">${ids.map((id) => `<span data-step="${id}"><i></i>${h((WIDGETS.find((x) => x[0] === id) || [, id])[1])}</span>`).join("")}</div>`;
  paint();
  box.append(deck); W.deck = deck; deckPlace(deck);
  const t0 = performance.now();
  W.upAt = Date.now();                                   // the uptime list is asked for here, not by refresh
  const jobs = [refresh().then(() => deckTick(deck)), loadWeather().then(() => deckTick(deck))];
  if (ids.includes("uptime")) jobs.push(api("/__gate/api/uptime").then((u) => { W.uptime = u; deckTick(deck); }).catch(() => {}));
  await Promise.race([Promise.allSettled(jobs), wait(OPEN.max)]);
  deckTick(deck);
  await wait(Math.max(0, (warm ? 250 : OPEN.min) - (performance.now() - t0)));
  if (!box.isConnected) return;
  paint();
  await frame(); await frame();
  if (calm) { box.classList.remove("opening"); deck.remove(); W.deck = null; return; }
  // where each card lands, and the deck they come out of
  const d = deck.getBoundingClientRect(), cx = d.left + d.width / 2, cy = d.top + d.height / 2;
  const cards = [...box.querySelectorAll("[data-w]")].map((el) => ({ el, r: el.getBoundingClientRect() }))
    .map((c) => ({ ...c, dx: cx - (c.r.left + c.r.width / 2), dy: cy - (c.r.top + c.r.height / 2) }))
    .sort((a, b) => Math.hypot(a.dx, a.dy) - Math.hypot(b.dx, b.dy));
  W.flying = true;
  box.classList.add("flying"); box.classList.remove("opening");
  const runs = cards.map((c, i) => {
    const s0 = Math.min(1, Math.min(d.width / c.r.width, d.height / c.r.height) * 0.92);
    return c.el.animate([
      { transform: `translate(${c.dx.toFixed(1)}px, ${c.dy.toFixed(1)}px) scale(${s0.toFixed(3)})`, opacity: 0 },
      { opacity: 1, offset: 0.3 },
      { transform: "translate(0, 0) scale(1)", opacity: 1 },
    ], { duration: OPEN.ms, delay: 140 + i * OPEN.stagger, easing: OPEN.ease, fill: "backwards" }).finished;
  });
  deck.animate([{ transform: "scale(1)", opacity: 1 }, { transform: "scale(.9)", opacity: 0 }], { duration: 420, delay: 80, easing: "cubic-bezier(.4, 0, .2, 1)", fill: "forwards" })
    .finished.then(() => deck.remove(), () => deck.remove()).then(() => { W.deck = null; });
  await Promise.allSettled(runs);
  box.classList.remove("flying");                      // the glass blur fades back in (CSS)
  W.flying = false;
  if (W.dirty) { W.dirty = false; paint(); }
}

// ------------------------------------------------------------------ keeping it fresh
async function refresh() {
  if (!W.alive() || document.hidden) return;
  try { W.snap = await api("/__gate/api/widgets"); paint(); } catch { /* the next one */ }
  // Uptime moves slower: every 15 s is plenty
  if (shown().includes("uptime") && Date.now() - (W.upAt || 0) > 15000) { W.upAt = Date.now(); try { W.uptime = await api("/__gate/api/uptime"); paint(); } catch { /* none here */ } }
}
export async function loadWeather(force = false) {
  if (!W.prefs?.weather || (!force && W.weather && Date.now() - W.weather.at < 9 * 60e3)) return;
  try { W.weather = await api("/__gate/api/widgets/weather"); W.wErr = null; } catch (e) { W.wErr = e.message; }
  paint();
}
async function savePlace(place) {
  const home = { ...(W.me?.home || {}), widgets: { on: shown(), weather: place, known: W.prefs?.known, saving: true } };
  W.me = await post("/__gate/api/prefs", { home });
  W.prefs = W.me.home?.widgets || W.prefs; W.weather = null; W.searching = false; W.places = null;
  paint(); loadWeather(true);
}
// box: where the cards go; me: /api/me (home.widgets); alive(): Home is on screen
export function start({ box, me, alive }) {
  W.box = box; W.me = me; W.prefs = me?.home?.widgets || null; W.alive = alive || W.alive;
  if (!box) return;
  if (!box.dataset.wired) {
    box.dataset.wired = "1";
    box.addEventListener("click", async (e) => {
      const b = e.target.closest("[data-wg]"); if (!b) return;
      const act = b.dataset.wg;
      if (act === "place") { W.searching = true; W.places = null; paint(); $("#wxQ")?.focus(); }
      if (act === "cancel") { W.searching = false; W.places = null; paint(); }
      if (act === "here") {
        b.disabled = true; b.textContent = "Asking this device…";
        navigator.geolocation.getCurrentPosition(async (pos) => {
          try { await savePlace({ name: "My location", lat: pos.coords.latitude, lon: pos.coords.longitude, units: W.prefs?.weather?.units || (/^en-US|^en-LR|^my/i.test(navigator.language) ? "f" : "c") }); } catch (ex) { toast(ex.message); }
        }, (err) => { toast(err.code === 1 ? "The browser wasn't allowed to say where you are: type a town instead." : "Couldn't get this device's location."); paint(); }, { timeout: 15000, maximumAge: 3600e3 });
      }
      if (act === "pick") { const p = W.places?.[Number(b.dataset.i)]; if (p) try { await savePlace({ name: p.name, lat: p.lat, lon: p.lon, units: W.prefs?.weather?.units || (p.cc === "US" || p.cc === "LR" || p.cc === "MM" ? "f" : "c") }); } catch (ex) { toast(ex.message); } }
    });
    box.addEventListener("submit", async (e) => {
      if (!e.target.matches('[data-wg-form="place"]')) return;
      e.preventDefault();
      const q = $("#wxQ")?.value.trim(); if (!q) return;
      try { W.places = (await api(`/__gate/api/widgets/places?q=${encodeURIComponent(q)}`)).places; } catch (ex) { toast(ex.message); W.places = []; }
      const was = q; paint(); const i = $("#wxQ"); if (i) { i.value = was; }
    });
  }
  if (!W.watching) {
    W.watching = true;
    addEventListener("resize", () => { if (W.box?.isConnected) layout(); });
    // something above the board grew or shrank (a banner, the chips): fit again, in the next frame.
    // Fitting changes the page's height, and doing that inside the observer makes the browser raise
    // "ResizeObserver loop completed…", which read as an error of the theme's.
    let fit = 0;
    new ResizeObserver(() => { if (!fit) fit = requestAnimationFrame(() => { fit = 0; if (W.box?.isConnected) layout(); }); }).observe(document.documentElement);
    document.fonts?.ready.then(() => W.box?.isConnected && layout());
  }
  if (W.opened !== box) { W.opened = box; opening(); } else { paint(); refresh(); loadWeather(); }
  clearInterval(W.timer); W.timer = setInterval(refresh, 3000);
  clearInterval(W.wTimer); W.wTimer = setInterval(() => loadWeather(), 10 * 60e3);
}
export function stop() { clearInterval(W.timer); clearInterval(W.wTimer); W.timer = W.wTimer = null; }
// Customize changed which widgets show or the units
export function setPrefs(prefs, me) { W.prefs = prefs; if (me) W.me = me; W.weather = null; paint(); loadWeather(true); }
