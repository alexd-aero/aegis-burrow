// Home's widgets: this machine (CPU, memory, temperature, uptime), its disks, its
// network, your linked machines, and the weather where you are. Everything is read
// here, on the gate: the dashboard's content policy keeps pages from calling other
// sites, so the weather comes through this machine too (Open-Meteo: free, no key).
//
// CPU and network are rates, so they're sampled every few seconds while someone is
// looking (a page asked in the last minute) and kept as a short history for the sparks.
import { readFileSync, statfsSync, readdirSync, existsSync } from "node:fs";
import { cpus, hostname, loadavg, uptime as osUptime, totalmem, freemem, platform, release, arch } from "node:os";

const SAMPLE_MS = 3000, KEEP = 100, IDLE_MS = 60000;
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

export class Widgets {
  constructor({ log = () => {}, fleet = null, fetchImpl = globalThis.fetch } = {}) {
    this.log = log; this.fleet = fleet; this.fetch = fetchImpl;
    this.hist = [];                 // [{t, cpu, mem, rx, tx}] newest last
    this.last = null; this.timer = null; this.wanted = 0;
    this.weatherCache = new Map();  // "lat,lon,units" -> {at, data}
  }
  // someone is looking: keep sampling for a minute more
  touch() {
    this.wanted = Date.now();
    if (!this.timer) { this.sample(); this.timer = setInterval(() => { if (Date.now() - this.wanted > IDLE_MS) this.stop(); else this.sample(); }, SAMPLE_MS); this.timer.unref?.(); }
  }
  stop() { clearInterval(this.timer); this.timer = null; }
  sample() {
    const c = cpuTimes(), n = netBytes(), now = Date.now(), m = memInfo();
    const p = this.last;
    const pt = { t: now, cpu: null, mem: m.total ? m.used / m.total : null, rx: null, tx: null };
    if (p) {
      const dt = (now - p.t) / 1000, dTotal = c.total - p.c.total;
      if (dTotal > 0) pt.cpu = Math.max(0, Math.min(1, 1 - (c.idle - p.c.idle) / dTotal));
      if (n && p.n && n.name === p.n.name && dt > 0) { pt.rx = Math.max(0, (n.rx - p.n.rx) / dt); pt.tx = Math.max(0, (n.tx - p.n.tx) / dt); }
    }
    this.last = { t: now, c, n };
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
    return { at: Date.now(), machine: this.machine(), disks: disks(), network: this.network(), machines: this.machines() };
  }

  // ---------------------------------------------------------------- weather
  // Open-Meteo: current conditions, today's hours and the next days. Kept 10 minutes per place.
  async weather({ lat, lon, units = "c" } = {}) {
    lat = Number(lat); lon = Number(lon);
    if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) throw new Error("Pick a place for the weather first.");
    const f = units === "f";
    const key = `${lat.toFixed(3)},${lon.toFixed(3)},${f ? "f" : "c"}`, hit = this.weatherCache.get(key);
    if (hit && Date.now() - hit.at < 10 * 60e3) return hit.data;
    const q = new URLSearchParams({ latitude: lat.toFixed(4), longitude: lon.toFixed(4), timezone: "auto", forecast_days: "6",
      current: "temperature_2m,apparent_temperature,relative_humidity_2m,weather_code,is_day,wind_speed_10m,precipitation",
      hourly: "temperature_2m,precipitation_probability,weather_code", daily: "weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max,sunrise,sunset",
      temperature_unit: f ? "fahrenheit" : "celsius", wind_speed_unit: f ? "mph" : "kmh", precipitation_unit: f ? "inch" : "mm" });
    const r = await this.fetch(`https://api.open-meteo.com/v1/forecast?${q}`, { signal: AbortSignal.timeout(10000), headers: { "User-Agent": "aegis-burrow" } });
    if (!r.ok) throw new Error(`The weather service said ${r.status}.`);
    const j = await r.json();
    const c = j.current || {}, d = j.daily || {}, hr = j.hourly || {};
    const nowIdx = Math.max(0, (hr.time || []).findIndex((t) => t >= (c.time || "")));
    const data = {
      at: Date.now(), units: f ? "f" : "c", tz: j.timezone || "",
      now: { temp: c.temperature_2m, feels: c.apparent_temperature, humidity: c.relative_humidity_2m, code: c.weather_code, day: !!c.is_day, wind: c.wind_speed_10m, precip: c.precipitation },
      hours: (hr.time || []).slice(nowIdx, nowIdx + 12).map((t, i) => ({ t, temp: hr.temperature_2m[nowIdx + i], pop: hr.precipitation_probability?.[nowIdx + i] ?? null, code: hr.weather_code?.[nowIdx + i] })),
      days: (d.time || []).map((t, i) => ({ t, code: d.weather_code[i], hi: d.temperature_2m_max[i], lo: d.temperature_2m_min[i], pop: d.precipitation_probability_max?.[i] ?? null,
                                              sunrise: d.sunrise?.[i] || null, sunset: d.sunset?.[i] || null })),
    };
    this.weatherCache.set(key, { at: Date.now(), data });
    if (this.weatherCache.size > 20) this.weatherCache.delete(this.weatherCache.keys().next().value);
    return data;
  }
  // a place by name -> [{name, admin, country, lat, lon}]
  async geocode(q) {
    q = String(q || "").trim().slice(0, 80);
    if (q.length < 2) return [];
    const r = await this.fetch(`https://geocoding-api.open-meteo.com/v1/search?${new URLSearchParams({ name: q, count: "8", language: "en", format: "json" })}`,
                               { signal: AbortSignal.timeout(8000), headers: { "User-Agent": "aegis-burrow" } });
    if (!r.ok) throw new Error(`The place search said ${r.status}.`);
    const j = await r.json();
    return (j.results || []).map((x) => ({ name: x.name, admin: x.admin1 || "", country: x.country || "", cc: x.country_code || "", lat: x.latitude, lon: x.longitude }));
  }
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
