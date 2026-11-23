// Home's widgets: this machine (CPU, memory, temperature, uptime), its disks, its
// network, your linked machines, and the weather where you are. Everything is read
// here, on the gate: the dashboard's content policy keeps pages from calling other
// sites, so the weather comes through this machine too (Open-Meteo: free, no key).
//
// CPU and network are rates, so they're sampled every few seconds while someone is
// looking (a page asked in the last minute) and kept as a short history for the sparks.
import { readFileSync, statfsSync, readdirSync, existsSync } from "node:fs";
import { cpus, hostname, loadavg, uptime as osUptime, totalmem, freemem, platform, release, arch } from "node:os";

const SAMPLE_MS = 3000, KEEP = 100;
const REAL_FS = new Set(["ext4", "ext3", "ext2", "xfs", "btrfs", "f2fs", "zfs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "apfs", "hfsplus"]);
const read = (p) => { try { return readFileSync(p, "utf8"); } catch { return ""; } };

// ------------------------------------------------------------------ this machine
function cpuTimes() {
  const line = read("/proc/stat").split("\n")[0] || "";
  const n = line.split(/\s+/).slice(1).map(Number);
  if (n.length < 4) {          // not Linux: Node's view of the cores
    let idle = 0, total = 0;
    for (const c of cpus()) { const t = c.times; idle += t.idle; total += t.user + t.nice + t.sys + t.idle + t.irq; }
    return { idle, total };
  }
  const idle = n[3] + (n[4] || 0), total = n.reduce((a, b) => a + (b || 0), 0);
  return { idle, total };
}
function memInfo() {
  const m = Object.fromEntries(read("/proc/meminfo").split("\n").map((l) => /^(\w+):\s+(\d+)/.exec(l)).filter(Boolean).map((x) => [x[1], Number(x[2]) * 1024]));
  const total = m.MemTotal || totalmem(), avail = m.MemAvailable ?? freemem();
  return { total, used: Math.max(0, total - avail), swapTotal: m.SwapTotal || 0, swapUsed: Math.max(0, (m.SwapTotal || 0) - (m.SwapFree || 0)) };
}
// the hottest sensor that says it's the CPU (or the first one there is), in °C
function tempC() {
  let best = null;
  try {
    for (const z of readdirSync("/sys/class/thermal").filter((x) => x.startsWith("thermal_zone"))) {
      const t = Number(read(`/sys/class/thermal/${z}/temp`)) / 1000, type = read(`/sys/class/thermal/${z}/type`).trim();
      if (!Number.isFinite(t) || t <= 0 || t > 150) continue;
      const cpuish = /cpu|soc|x86_pkg|package|k10temp|coretemp/i.test(type);
      if (!best || (cpuish && !best.cpuish) || (cpuish === best.cpuish && t > best.t)) best = { t, cpuish };
    }
  } catch { /* no sensors (a VM, a container) */ }
  return best ? Math.round(best.t * 10) / 10 : null;
}
function model() {
  const dt = read("/proc/device-tree/model").replace(/\0/g, "").trim();
  if (dt) return dt;
  const dmi = read("/sys/devices/virtual/dmi/id/product_name").trim();
  return dmi && !/to be filled|default string/i.test(dmi) ? dmi : (cpus()[0]?.model || "").trim();
}
function osName() {
  const m = /^PRETTY_NAME="?([^"\n]+)"?/m.exec(read("/etc/os-release"));
  return m ? m[1] : `${platform()} ${release()}`;
}

// ------------------------------------------------------------------ disks
// Real filesystems only (no tmpfs, overlays, snaps or bind mounts of the same disk), the
// biggest first; a disk mounted twice counts once.
export function disks(mounts = read("/proc/mounts")) {
  const seen = new Set(), out = [];
  for (const line of mounts.split("\n")) {
    const [dev, mnt, type] = line.split(" ");
    if (!dev || !REAL_FS.has(type) || !dev.startsWith("/dev/") || /\/loop\d/.test(dev) || seen.has(dev)) continue;
    const path = mnt.replace(/\\040/g, " ");
    if (/^\/(snap|var\/lib\/docker|run|sys|proc|boot)\b/.test(path)) continue;          // /boot, /boot/firmware: not where things are kept
    let s;
    try { s = statfsSync(path); } catch { continue; }
    const total = s.blocks * s.bsize, free = s.bavail * s.bsize;
    if (total < 256 * 2 ** 20) continue;              // a firmware partition, not storage
    seen.add(dev);
    out.push({ mount: path, device: dev.replace(/^\/dev\//, ""), type, total, used: Math.max(0, total - s.bfree * s.bsize), free });
  }
  return out.sort((a, b) => (a.mount === "/" ? -1 : b.mount === "/" ? 1 : b.total - a.total)).slice(0, 8);
}

// ------------------------------------------------------------------ network
// The interface the default route leaves by (else the busiest real one): bytes so far.
function defaultIface() {
  for (const l of read("/proc/net/route").split("\n").slice(1)) { const f = l.split("\t"); if (f[1] === "00000000" && f[0]) return f[0]; }
  return null;
}
function netBytes() {
  const want = defaultIface();
  let best = null;
  for (const l of read("/proc/net/dev").split("\n").slice(2)) {
    const m = /^\s*([^:]+):\s*(.*)$/.exec(l); if (!m) continue;
    const name = m[1].trim(), f = m[2].trim().split(/\s+/).map(Number);
    if (name === "lo" || /^(docker|veth|br-|virbr|cni|flannel)/.test(name)) continue;
    const x = { name, rx: f[0], tx: f[8] };
    if (name === want) return x;
    if (!best || x.rx + x.tx > best.rx + best.tx) best = x;
  }
  return best;
}

// ------------------------------------------------------------------ disk activity
// Bytes read and written so far, per disk and partition (/proc/diskstats counts 512-byte sectors).
const BLOCK = /^(sd[a-z]+\d*|nvme\d+n\d+(p\d+)?|mmcblk\d+(p\d+)?|vd[a-z]+\d*|xvd[a-z]+\d*|hd[a-z]+\d*)$/;
function diskBytes() {
  const out = {};
  for (const l of read("/proc/diskstats").split("\n")) {
    const f = l.trim().split(/\s+/);
    if (f.length < 10 || !BLOCK.test(f[2])) continue;
    out[f[2]] = { r: Number(f[5]) * 512, w: Number(f[9]) * 512 };
  }
  return out;
}

export class Widgets {
  constructor({ log = () => {}, fleet = null, fetchImpl = globalThis.fetch } = {}) {
    this.log = log; this.fleet = fleet; this.fetch = fetchImpl;
    this.hist = [];                 // [{t, cpu, mem, rx, tx}] newest last
    this.last = null; this.timer = null; this.wanted = 0;
    this.weatherCache = new Map();  // "lat,lon,units" -> {at, data}
    this.alertCache = new Map();    // "lat,lon" -> {at, ttl, body}
  }
  // Sampling runs all the time (it reads a few numbers from /proc every 3 s), so the graphs
  // are already full when someone opens Home
  touch() {
    this.wanted = Date.now();
    if (!this.timer) { this.sample(); this.timer = setInterval(() => this.sample(), SAMPLE_MS); this.timer.unref?.(); }
  }
  stop() { clearInterval(this.timer); this.timer = null; }
  sample() {
    const c = cpuTimes(), n = netBytes(), now = Date.now(), m = memInfo(), io = diskBytes();
    const p = this.last;
    const pt = { t: now, cpu: null, mem: m.total ? m.used / m.total : null, rx: null, tx: null, io: {} };
    if (p) {
      const dt = (now - p.t) / 1000, dTotal = c.total - p.c.total;
      if (dTotal > 0) pt.cpu = Math.max(0, Math.min(1, 1 - (c.idle - p.c.idle) / dTotal));
      if (n && p.n && n.name === p.n.name && dt > 0) { pt.rx = Math.max(0, (n.rx - p.n.rx) / dt); pt.tx = Math.max(0, (n.tx - p.n.tx) / dt); }
      if (dt > 0) for (const [k, v] of Object.entries(io)) { const o = p.io?.[k]; if (o) pt.io[k] = { r: Math.max(0, (v.r - o.r) / dt), w: Math.max(0, (v.w - o.w) / dt) }; }
    }
    this.last = { t: now, c, n, io };
    if (p) { this.hist.push(pt); if (this.hist.length > KEEP) this.hist.shift(); }
  }
  machine() {
    const m = memInfo(), h = this.hist, cur = h[h.length - 1] || {};
    return { name: hostname(), model: model(), os: osName(), arch: arch(), cores: cpus().length, load: loadavg().map((x) => Math.round(x * 100) / 100),
             cpu: cur.cpu ?? null, mem: m, tempC: tempC(), uptime: Math.round(osUptime()),
             spark: { cpu: h.map((x) => x.cpu), mem: h.map((x) => x.mem) } };
  }
  network() {
    const n = this.last?.n, h = this.hist, cur = h[h.length - 1] || {};
    return n ? { iface: n.name, rx: cur.rx ?? null, tx: cur.tx ?? null, totalRx: n.rx, totalTx: n.tx, spark: { rx: h.map((x) => x.rx), tx: h.map((x) => x.tx) } } : null;
  }
  // your linked machines (Settings → Modules → Machines), as the hub last saw them
  machines() {
    if (!this.fleet?.enabled?.()) return [];
    try {
      return this.fleet.view().machines.map((m) => ({ id: m.id, name: m.name || m.hostname, up: m.up, os: m.os, model: m.specs?.model || "",
        load: m.usage?.load ?? null, cores: m.usage?.cores ?? null, memUsed: m.usage?.memUsed ?? null, memTotal: m.usage?.memTotal ?? null,
        tempC: m.usage?.tempC ?? null, uptime: m.usage?.uptime ?? null, disk: m.usage?.disk || null, lastSeen: m.lastSeen || m.probedAt || null }));
    } catch { return []; }
  }
  snapshot() {
    this.touch();
    const h = this.hist, cur = h[h.length - 1] || {};
    const list = disks().map((d) => ({ ...d, io: cur.io?.[d.device] || null, spark: { r: h.map((x) => x.io?.[d.device]?.r ?? null), w: h.map((x) => x.io?.[d.device]?.w ?? null) } }));
    return { at: Date.now(), machine: this.machine(), disks: list, network: this.network(), machines: this.machines() };
  }

  // ---------------------------------------------------------------- weather
  // Open-Meteo: current conditions, today's hours and the next days. Kept 10 minutes per place.
  async weather({ lat, lon, units = "c" } = {}) {
    lat = Number(lat); lon = Number(lon);
    if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) throw new Error("Pick a place for the weather first.");
    const f = units === "f";
    const key = `${lat.toFixed(3)},${lon.toFixed(3)},${f ? "f" : "c"}`, hit = this.weatherCache.get(key);
    if (hit && Date.now() - hit.at < 10 * 60e3) return hit.data;
    const q = new URLSearchParams({ latitude: lat.toFixed(4), longitude: lon.toFixed(4), timezone: "auto", forecast_days: "7",
      current: "temperature_2m,apparent_temperature,relative_humidity_2m,weather_code,is_day,wind_speed_10m,wind_direction_10m,wind_gusts_10m,precipitation,uv_index,pressure_msl,cloud_cover",
      hourly: "temperature_2m,precipitation_probability,weather_code,is_day",
      daily: "weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max,precipitation_sum,sunrise,sunset,uv_index_max,wind_speed_10m_max",
      temperature_unit: f ? "fahrenheit" : "celsius", wind_speed_unit: f ? "mph" : "kmh", precipitation_unit: f ? "inch" : "mm" });
    const r = await this.fetch(`https://api.open-meteo.com/v1/forecast?${q}`, { signal: AbortSignal.timeout(10000), headers: { "User-Agent": "aegis-burrow" } });
    if (!r.ok) throw new Error(`The weather service said ${r.status}.`);
    const j = await r.json();
    const c = j.current || {}, d = j.daily || {}, hr = j.hourly || {};
    const nowIdx = Math.max(0, (hr.time || []).findIndex((t) => t >= (c.time || "").slice(0, 13)));
    const data = {
      at: Date.now(), units: f ? "f" : "c", tz: j.timezone || "",
      now: { temp: c.temperature_2m, feels: c.apparent_temperature, humidity: c.relative_humidity_2m, code: c.weather_code, day: !!c.is_day, wind: c.wind_speed_10m,
             windDir: c.wind_direction_10m ?? null, gusts: c.wind_gusts_10m ?? null, precip: c.precipitation, uv: c.uv_index ?? null, pressure: c.pressure_msl ?? null, cloud: c.cloud_cover ?? null },
      hours: (hr.time || []).slice(nowIdx, nowIdx + 24).map((t, i) => ({ t, temp: hr.temperature_2m[nowIdx + i], pop: hr.precipitation_probability?.[nowIdx + i] ?? null,
                                                                     code: hr.weather_code?.[nowIdx + i], day: hr.is_day ? !!hr.is_day[nowIdx + i] : true })),
      days: (d.time || []).map((t, i) => ({ t, code: d.weather_code[i], hi: d.temperature_2m_max[i], lo: d.temperature_2m_min[i], pop: d.precipitation_probability_max?.[i] ?? null,
                                              rain: d.precipitation_sum?.[i] ?? null, uv: d.uv_index_max?.[i] ?? null, wind: d.wind_speed_10m_max?.[i] ?? null,
                                              sunrise: d.sunrise?.[i] || null, sunset: d.sunset?.[i] || null })),
    };
    this.weatherCache.set(key, { at: Date.now(), data });
    if (this.weatherCache.size > 20) this.weatherCache.delete(this.weatherCache.keys().next().value);
    return data;
  }
  // a place by name -> [{name, admin, country, lat, lon}]. "Springfield, IL", "springfield il" and "Peoria
  // Illinois" work too: a US state at the end narrows the search to it (gweather's way).
  async geocode(q) {
    q = String(q || "").trim().slice(0, 80);
    if (q.length < 2) return [];
    const { city, state } = parsePlace(q);
    const ask = async (extra = {}) => {
      const r = await this.fetch(`https://geocoding-api.open-meteo.com/v1/search?${new URLSearchParams({ name: city, count: "10", language: "en", format: "json", ...extra })}`,
                                 { signal: AbortSignal.timeout(8000), headers: { "User-Agent": "aegis-burrow" } });
      if (!r.ok) throw new Error(`The place search said ${r.status}.`);
      return (await r.json()).results || [];
    };
    let list = state ? await ask({ countryCode: "US" }) : await ask();
    if (state) { const inState = list.filter((x) => x.admin1 === state); list = inState.length ? inState : list.length ? list : await ask(); }
    return list.slice(0, 8).map((x) => ({ name: x.name, admin: x.admin1 || "", country: x.country || "", cc: x.country_code || "", lat: x.latitude, lon: x.longitude }));
  }

  // ---------------------------------------------------------------- weather alerts
  // Warnings, watches and advisories from the US National Weather Service (api.weather.gov: free,
  // keyless, official), for US places. Every 3.5 minutes, every minute while a warning is on.
  async alerts({ lat, lon } = {}) {
    lat = Number(lat); lon = Number(lon);
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) return { supported: false, items: [] };
    // roughly the US, its territories and nearby waters; elsewhere there's no NWS to ask
    const us = lat > 17 && lat < 72 && ((lon > -180 && lon < -64) || lon > 170) || (lat > 13 && lat < 21 && lon > 144 && lon < 146);
    if (!us) return { supported: false, items: [] };
    const key = `${lat.toFixed(4)},${lon.toFixed(4)}`, hit = this.alertCache.get(key);
    if (hit && Date.now() - hit.at < hit.ttl) return hit.body;
    try {
      const r = await this.fetch(`https://api.weather.gov/alerts/active?point=${key}`, { signal: AbortSignal.timeout(12000),
        headers: { "User-Agent": "aegis-burrow (homelab dashboard)", Accept: "application/geo+json" } });
      if (r.status === 404 || r.status === 400) { const body = { supported: false, items: [] }; this.alertCache.set(key, { at: Date.now(), ttl: 6 * 3600e3, body }); return body; }
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const items = parseAlerts(await r.json());
      const urgent = items.some((a) => a.level === "tornado" || a.level === "warning");
      const body = { supported: true, items, urgent, at: Date.now() };
      this.alertCache.set(key, { at: Date.now(), ttl: urgent ? 55e3 : 205e3, body });
      if (this.alertCache.size > 20) this.alertCache.delete(this.alertCache.keys().next().value);
      return body;
    } catch (e) {
      // a warning mustn't vanish because one check failed: keep what we last knew
      if (hit) return { ...hit.body, stale: true };
      return { supported: true, items: [], error: e.message };
    }
  }
}

// ------------------------------------------------------------------ places and alerts (from gweather)
const STATES = { AL: "Alabama", AK: "Alaska", AZ: "Arizona", AR: "Arkansas", CA: "California", CO: "Colorado", CT: "Connecticut", DE: "Delaware",
  DC: "District of Columbia", FL: "Florida", GA: "Georgia", HI: "Hawaii", ID: "Idaho", IL: "Illinois", IN: "Indiana", IA: "Iowa", KS: "Kansas",
  KY: "Kentucky", LA: "Louisiana", ME: "Maine", MD: "Maryland", MA: "Massachusetts", MI: "Michigan", MN: "Minnesota", MS: "Mississippi",
  MO: "Missouri", MT: "Montana", NE: "Nebraska", NV: "Nevada", NH: "New Hampshire", NJ: "New Jersey", NM: "New Mexico", NY: "New York",
  NC: "North Carolina", ND: "North Dakota", OH: "Ohio", OK: "Oklahoma", OR: "Oregon", PA: "Pennsylvania", RI: "Rhode Island", SC: "South Carolina",
  SD: "South Dakota", TN: "Tennessee", TX: "Texas", UT: "Utah", VT: "Vermont", VA: "Virginia", WA: "Washington", WV: "West Virginia",
  WI: "Wisconsin", WY: "Wyoming", PR: "Puerto Rico" };
const STATE_NAMES = new Map(Object.values(STATES).map((n) => [n.toLowerCase(), n]));
function resolveState(x) {
  const t = String(x || "").replace(/\./g, "").replace(/\b(usa|us|united states)\b/gi, "").trim().toLowerCase();
  if (!t) return null;
  return t.length === 2 ? STATES[t.toUpperCase()] || null : STATE_NAMES.get(t) || null;
}
// "Springfield, IL" / "springfield il" / "peoria illinois" -> { city, state }
export function parsePlace(q) {
  const clean = String(q).replace(/\s+/g, " ").trim(), parts = clean.split(",").map((x) => x.trim()).filter(Boolean);
  if (parts.length >= 2) { const st = resolveState(parts[1]); if (st) return { city: parts[0], state: st }; return { city: parts[0], state: null }; }
  const tokens = clean.replace(/\b(usa|united states)$/i, "").trim().split(" ");
  for (const n of [2, 1]) if (tokens.length > n) { const st = resolveState(tokens.slice(-n).join(" ")); if (st) return { city: tokens.slice(0, -n).join(" "), state: st }; }
  return { city: clean, state: null };
}
const EVENT_RANK = { "Tornado Warning": 100, "Extreme Wind Warning": 96, "Flash Flood Warning": 90, "Severe Thunderstorm Warning": 88, "Hurricane Warning": 86,
  "Storm Surge Warning": 85, "Tornado Watch": 80, "Severe Thunderstorm Watch": 70, "Hurricane Watch": 68, "Flash Flood Watch": 60, "Flood Warning": 58, "Winter Storm Warning": 56 };
const LEVEL_RANK = { tornado: 5, warning: 4, watch: 3, advisory: 2, statement: 1 };
export function alertLevel(p) {
  const ev = p.event || "";
  if (/^Tornado (Warning|Emergency)/i.test(ev)) return "tornado";
  if (/Warning$/i.test(ev) || p.severity === "Extreme") return "warning";
  if (/Watch$/i.test(ev)) return "watch";
  if (/Advisory$/i.test(ev)) return "advisory";
  return "statement";
}
export function parseAlerts(geo) {
  return (geo?.features || []).map((f) => f.properties || {}).filter((p) => p.status === "Actual" && p.messageType !== "Cancel").map((p) => ({
    id: p.id || "", event: p.event || "Weather alert", level: alertLevel(p), headline: p.headline || "", area: p.areaDesc || "",
    instruction: String(p.instruction || "").replace(/\s+/g, " ").trim().slice(0, 400), expires: p.ends || p.expires || null, sender: p.senderName || "",
  })).sort((a, b) => (LEVEL_RANK[b.level] - LEVEL_RANK[a.level]) || ((EVENT_RANK[b.event] || 0) - (EVENT_RANK[a.event] || 0)) || String(a.expires || "").localeCompare(String(b.expires || ""))).slice(0, 6);
}

// What a weather code means (WMO), for the words under the temperature.
export const WEATHER = {
  0: "Clear", 1: "Mostly clear", 2: "Partly cloudy", 3: "Overcast", 45: "Fog", 48: "Freezing fog",
  51: "Light drizzle", 53: "Drizzle", 55: "Heavy drizzle", 56: "Freezing drizzle", 57: "Freezing drizzle",
  61: "Light rain", 63: "Rain", 65: "Heavy rain", 66: "Freezing rain", 67: "Freezing rain",
  71: "Light snow", 73: "Snow", 75: "Heavy snow", 77: "Snow grains", 80: "Showers", 81: "Showers", 82: "Heavy showers",
  85: "Snow showers", 86: "Snow showers", 95: "Thunderstorm", 96: "Thunderstorm, hail", 99: "Thunderstorm, hail",
};
export const hasProc = () => existsSync("/proc/stat");
