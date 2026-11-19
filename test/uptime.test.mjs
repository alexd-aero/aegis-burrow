// Uptime: checks and alerts (aegis/uptime.mjs). Every test runs on a fake clock
// with fake fetch/connect: nothing leaves this machine. The last ones try the
// real network functions against servers on 127.0.0.1 only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, statSync, existsSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHmac } from "node:crypto";
import { createServer } from "node:http";
import { createServer as createHttps } from "node:https";
import { execFileSync } from "node:child_process";
import { Uptime, formatAlert, parseStatus, statusOk, parseHttpTarget, parseHostPort, uptimeOf, causeOf, maskUrl, duration,
         nodeFetch, nodeConnect, guardedLookup, LIMITS } from "../aegis/uptime.mjs";

const tmp = () => mkdtempSync(join(tmpdir(), "uptime-test-"));
const T0 = Date.UTC(2026, 10, 19, 12, 0, 0);
const MIN = 60e3, HOUR = 3600e3, DAY = 864e5;
const err = (code, msg = code) => Object.assign(new Error(msg), { code });

// An engine on a fake clock: checks answer what `answer` says, alerts (POSTs) are recorded.
function rig(opts = {}) {
  const clock = { t: opts.t ?? T0 };
  const bell = { notes: [], resolved: [], notify(n) { this.notes.push(n); return "n"; }, resolve(k) { this.resolved.push(k); } };
  const posts = [];
  let answer = opts.answer || (() => ({ status: 200, ms: 40 }));
  const fetchImpl = async (url, o) => {
    if (o.method === "POST") {
      let json = null; try { json = JSON.parse(o.body); } catch { /* ntfy: text */ }
      posts.push({ url, headers: o.headers, body: o.body, json, at: clock.t });
      const r = (opts.postAnswer || (() => ({ status: 200 })))(url, o);
      if (r instanceof Error) throw r;
      return r;
    }
    const r = await answer(url, o);
    if (r instanceof Error) throw r;
    return r;
  };
  const u = new Uptime({
    dataDir: opts.dataDir || tmp(), now: () => clock.t, random: () => 0, fetchImpl, bell, log: () => {},
    connectImpl: opts.connect || (async () => ({ ms: 5 })), tunnels: opts.tunnels, guard: opts.guard, concurrency: opts.concurrency,
    link: "/__gate/tunnels#uptime", dashboardUrl: () => "https://dash.example.com", saveDelay: 60e3,
  });
  return { u, clock, bell, posts, setAnswer: (f) => { answer = f; }, advance: (ms) => { clock.t += ms; } };
}
const view = (u, id) => u.detail(id).monitor;

test("one failed check stays up, two make it down, one good check brings it back", async () => {
  const r = rig();
  const m = r.u.create({ name: "Shop", target: "https://shop.example.com/health" });
  assert.equal(m.kind, "http");
  assert.equal(m.state, "pending");
  assert.deepEqual(m.expect, { status: ["200-399"], keyword: null });
  await r.u.tick();
  assert.equal(view(r.u, m.id).state, "up");
  assert.equal(view(r.u, m.id).ms, 40);

  r.setAnswer(() => ({ status: 502, ms: 30 }));
  r.advance(MIN); await r.u.tick();
  let v = view(r.u, m.id);
  assert.equal(v.state, "up", "one failure isn't an outage");
  assert.equal(v.failing, 1);
  assert.equal(r.bell.notes.length, 0);

  r.advance(MIN); await r.u.tick();
  let d = r.u.detail(m.id);
  assert.equal(d.monitor.state, "down");
  assert.equal(d.monitor.cause, "HTTP 502");
  assert.equal(d.monitor.since, T0 + MIN, "down since the first failed check");
  assert.equal(d.incidents.length, 1);
  assert.equal(d.incidents[0].open, true);
  assert.equal(r.bell.notes.length, 1);
  assert.equal(r.bell.notes[0].level, "critical");
  assert.equal(r.bell.notes[0].title, "Shop is down");
  assert.equal(r.bell.notes[0].link, "/__gate/tunnels#uptime");

  r.advance(MIN); await r.u.tick();
  assert.equal(r.bell.notes.length, 1, "still down: no second notice");

  r.setAnswer(() => ({ status: 200, ms: 35 }));
  r.advance(MIN); await r.u.tick();
  d = r.u.detail(m.id);
  assert.equal(d.monitor.state, "up");
  assert.equal(d.incidents[0].open, false);
  assert.equal(d.incidents[0].duration, 3 * MIN);
  assert.deepEqual(r.bell.resolved, [`uptime-${m.id}`], "the down notice is marked read");
  assert.equal(r.bell.notes.at(-1).level, "info");
  assert.equal(r.bell.notes.at(-1).title, "Shop is back up");
  assert.match(r.bell.notes.at(-1).body, /down for 3 min \(HTTP 502\)/);
  assert.deepEqual(d.history.map((h) => h.state), ["up", "down", "down", "down", "up"]);
  assert.equal(d.history[1].cause, "HTTP 502");
  r.u.stop();
});

test("tcp checks, and why they fail, the way a person says it", async () => {
  const seen = [];
  let fail = null;
  const r = rig({ connect: async (o) => { seen.push(o); if (fail) throw err(fail); return { ms: 3 }; } });
  const m = r.u.create({ kind: "tcp", target: "db.lan:5432", timeout: 5, confirm: 1 });
  assert.equal(m.name, "db.lan:5432");
  await r.u.tick();
  assert.equal(view(r.u, m.id).state, "up");
  assert.equal(seen[0].host, "db.lan");
  assert.equal(seen[0].port, 5432);
  assert.equal(seen[0].timeoutMs, 5000);
  assert.equal(typeof seen[0].lookup, "function", "the real connect gets a guarded lookup");

  fail = "ECONNREFUSED";
  r.advance(MIN); await r.u.tick();
  assert.equal(view(r.u, m.id).state, "down", "confirm: 1 means the first failure");
  assert.equal(view(r.u, m.id).cause, "connection refused");
  fail = "ETIMEDOUT";
  r.advance(MIN); await r.u.tick();
  assert.equal(view(r.u, m.id).cause, "timeout after 5 s", "the latest reason shows");
  assert.equal(r.u.detail(m.id).incidents[0].cause, "connection refused", "the incident keeps how it began");

  assert.equal(causeOf(err("ENOTFOUND"), 10), "address not found (DNS)");
  assert.equal(causeOf(err("EHOSTUNREACH"), 10), "host unreachable");
  assert.equal(causeOf(err("ECONNRESET"), 10), "connection reset");
  assert.equal(causeOf(err("CERT_HAS_EXPIRED"), 10), "certificate expired");
  assert.match(causeOf(err("DEPTH_ZERO_SELF_SIGNED_CERT"), 10), /not trusted/);
  assert.equal(causeOf(err("ERR_TLS_CERT_ALTNAME_INVALID"), 10), "certificate is for another name");
  assert.equal(duration(45e3), "45 s");
  assert.equal(duration(125 * MIN), "2 h 5 min");
  assert.equal(duration(3 * DAY + 2 * HOUR), "3 d 2 h");
  r.u.stop();
});

test("slow for two checks in a row is degraded; fast again ends it; slow then down is one down alert", async () => {
  let ms = 1500, status = 200;
  const r = rig({ answer: () => ({ status, ms }) });
  r.u.setAlerts({ channels: [{ kind: "webhook", url: "https://hooks.example.com/a", events: ["down", "up", "degraded"] }] });
  const m = r.u.create({ target: "https://api.example.com/", slowMs: 1000 });
  await r.u.tick();
  assert.equal(view(r.u, m.id).state, "up", "one slow answer is just slow");
  r.advance(MIN); await r.u.tick();
  let v = view(r.u, m.id);
  assert.equal(v.state, "degraded");
  assert.equal(v.cause, "slow: answered in 1.5 s (over 1 s)");
  assert.equal(r.bell.notes.at(-1).level, "warn");
  assert.equal(r.posts.length, 1);
  assert.equal(r.posts[0].json.event, "degraded");

  ms = 200;
  r.advance(MIN); await r.u.tick();
  assert.equal(view(r.u, m.id).state, "up");
  assert.equal(r.posts.at(-1).json.event, "up");
  assert.equal(r.posts.at(-1).json.title, "api.example.com is fast again");

  // slow, slow (degraded), then failing: the degraded incident ends quietly, the down one speaks
  ms = 1500;
  r.advance(MIN); await r.u.tick();
  r.advance(MIN); await r.u.tick();
  assert.equal(view(r.u, m.id).state, "degraded");
  const before = r.posts.length;
  status = 503;
  r.advance(MIN); await r.u.tick();
  r.advance(MIN); await r.u.tick();
  assert.equal(view(r.u, m.id).state, "down");
  const sent = r.posts.slice(before).map((p) => p.json.event);
  assert.deepEqual(sent, ["down"], "no \"fast again\" between slow and down");
  const inc = r.u.detail(m.id).incidents;
  assert.equal(inc[0].kind, "down");
  assert.equal(inc[1].kind, "degraded");
  assert.equal(inc[1].ended, "down");
  r.u.stop();
});

test("uptime % comes from the hourly rollups: 24 h, 7 d, 30 d, 90 d", async () => {
  const h = Math.floor(T0 / HOUR);
  const hours = [[h - 2000, 10, 0, 0, 0], [h - 200, 100, 50, 0, 0], [h - 30, 100, 90, 0, 0], [h - 1, 60, 60, 0, 0], [h, 30, 29, 0, 0]];
  assert.equal(uptimeOf(hours, T0, 24), 98.888);           // (60 + 29) / 90
  assert.equal(uptimeOf(hours, T0, 7 * 24), 94.21);        // 179 / 190
  assert.equal(uptimeOf(hours, T0, 30 * 24), 78.965);      // 229 / 290
  assert.equal(uptimeOf(hours, T0, 90 * 24), 76.333);      // 229 / 300
  assert.equal(uptimeOf([], T0, 24), null, "no checks: no number");
  assert.equal(uptimeOf([[h, 1000000, 999999, 0, 0]], T0, 24), 99.999, "never rounded up to 100 when it was down once");
  assert.equal(uptimeOf([[h, 5, 5, 0, 0]], T0, 24), 100);

  // the same through the engine: a check an hour for three days
  let i = 0;
  const r = rig({ answer: () => ({ status: [5, 6, 7, 70].includes(i) ? 500 : 200, ms: 100 + i }) });
  const m = r.u.create({ target: "https://hourly.example.com/", interval: 3600 });
  for (i = 0; i < 72; i++) { await r.u.tick(); r.advance(HOUR); }
  r.advance(-HOUR);
  const v = view(r.u, m.id);
  assert.equal(v.state, "up");
  assert.equal(v.uptime["24h"], 95.833, "23 of the last 24 up");
  assert.equal(v.uptime["7d"], 94.444, "68 of 72");
  assert.equal(v.uptime["90d"], 94.444);
  const d = r.u.detail(m.id);
  assert.equal(d.hours.length, 72);
  assert.equal(d.history.length, 24, "full resolution only for the last day");
  assert.equal(d.incidents.length, 1, "the single failure at hour 70 was never confirmed");
  assert.equal(d.incidents[0].duration, 3 * HOUR);
  assert.equal(d.days.length, 90);
  assert.equal(d.days.reduce((s, x) => s + x.checks, 0), 72);
  assert.equal(v.spark.length, 24);
  assert.equal(v.spark.at(-2), null, "a failed check has no response time");
  r.u.stop();
});

test("everything survives a restart: monitors, history, incidents, channels, and what was already sent", async () => {
  const dir = tmp();
  const r = rig({ dataDir: dir });
  r.u.setAlerts({ channels: [{ kind: "ntfy", name: "Phone", url: "https://ntfy.sh/aegis-secret-topic", token: "tk_abc" }], remindMinutes: 0 });
  const a = r.u.create({ name: "Web", target: "https://web.example.com/" });
  const b = r.u.create({ kind: "tcp", target: "[::1]:22", enabled: true });
  await r.u.tick();
  r.setAnswer(() => ({ status: 500, ms: 9 }));
  r.advance(MIN); await r.u.tick();
  r.advance(MIN); await r.u.tick();
  assert.equal(view(r.u, a.id).state, "down");
  assert.equal(r.posts.length, 1);
  assert.equal(existsSync(join(dir, "uptime.json")), true, "a change the user made is saved at once");
  r.u.stop();
  assert.equal(statSync(join(dir, "uptime.json")).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(dir), ["uptime.json"], "no tmp file left behind");
  const saved = JSON.parse(readFileSync(join(dir, "uptime.json"), "utf8"));
  assert.equal(saved.v, 1);
  assert.equal(saved.monitors.length, 2);

  const r2 = rig({ dataDir: dir, t: r.clock.t, answer: () => ({ status: 500, ms: 9 }) });
  const strip = (l) => l.monitors.map(({ nextCheck, ...x }) => x);
  assert.deepEqual(strip(r2.u.list()), strip(r.u.list()));
  const noNext = (d) => ({ ...d, monitor: { ...d.monitor, nextCheck: null } });
  assert.deepEqual(noNext(r2.u.detail(a.id)), noNext(r.u.detail(a.id)));
  assert.deepEqual(r2.u.alertsView().channels, r.u.alertsView().channels);
  assert.equal(r2.u.alerts.channels[0].token, "tk_abc");
  r2.advance(MIN); await r2.u.tick();
  assert.equal(r2.posts.length, 0, "the down alert went out before the restart: not again");
  assert.equal(view(r2.u, b.id).target, "[::1]:22");
  r2.u.stop();

  // a broken file is kept aside, and the engine starts fresh
  const dir2 = tmp();
  writeFileSync(join(dir2, "uptime.json"), "{not json");
  const r3 = rig({ dataDir: dir2 });
  assert.equal(r3.u.list().monitors.length, 0);
  assert.equal(readFileSync(join(dir2, "uptime.json.bad"), "utf8"), "{not json");
  r3.u.stop();
});

test("HTTPS certificates: a warning 14 days out, once; renewed ends it; expired is down", async () => {
  let certTo = T0 + 20 * DAY;
  const r = rig({ answer: () => ({ status: 200, ms: 20, cert: { validTo: certTo, issuer: "R3" } }) });
  r.u.setAlerts({ channels: [{ kind: "webhook", url: "https://hooks.example.com/cert" }] });
  const m = r.u.create({ name: "Store", target: "https://store.example.com/" });
  await r.u.tick();
  let v = view(r.u, m.id);
  assert.deepEqual(v.cert, { validTo: certTo, daysLeft: 20, issuer: "R3", checked: T0, warn: false });
  assert.equal(r.posts.length, 0);

  certTo = r.clock.t + 10 * DAY + HOUR;
  r.advance(MIN); await r.u.tick();
  v = view(r.u, m.id);
  assert.equal(v.state, "up", "a certificate running out soon isn't down");
  assert.equal(v.cert.warn, true);
  const inc = r.u.detail(m.id).incidents[0];
  assert.equal(inc.kind, "cert");
  assert.equal(inc.cause, "certificate expires in 10 days");
  assert.equal(r.bell.notes.at(-1).level, "warn");
  assert.equal(r.bell.notes.at(-1).title, "Store: certificate expires in 10 days");
  assert.equal(r.posts.length, 1);
  assert.equal(r.posts[0].json.event, "cert");
  assert.match(r.posts[0].json.message, /runs out on \d{4}-\d\d-\d\d/);
  r.advance(MIN); await r.u.tick();
  r.advance(MIN); await r.u.tick();
  assert.equal(r.posts.length, 1, "warned once");

  certTo = r.clock.t + 90 * DAY;
  r.advance(MIN); await r.u.tick();
  assert.equal(r.posts.length, 2);
  assert.equal(r.posts[1].json.event, "cert-ok");
  assert.ok(r.bell.resolved.includes(`uptime-cert-${m.id}`));
  assert.equal(view(r.u, m.id).cert.warn, false);

  certTo = r.clock.t - HOUR;            // ran out (with insecure: true a check still sees it)
  r.advance(MIN); await r.u.tick();
  r.advance(MIN); await r.u.tick();
  v = view(r.u, m.id);
  assert.equal(v.state, "down");
  assert.equal(v.cause, "certificate expired");
  assert.deepEqual(r.posts.slice(2).map((p) => p.json.event), ["cert", "down"]);

  // certWarnDays: 0 never warns
  const r2 = rig({ answer: () => ({ status: 200, ms: 20, cert: { validTo: T0 + 2 * DAY } }) });
  const q = r2.u.create({ target: "https://quiet.example.com/", certWarnDays: 0 });
  await r2.u.tick();
  assert.equal(r2.u.detail(q.id).incidents.length, 0);
  r.u.stop(); r2.u.stop();
});

test("alerts: once per incident per channel, a reminder when asked, and the recovery once", async () => {
  const r = rig();
  r.u.setAlerts({ channels: [{ kind: "webhook", name: "Ops", url: "https://hooks.example.com/aegis", secret: "s3cret" }], remindMinutes: 30 });
  const m = r.u.create({ name: "API", target: "https://api.example.com/health" });
  await r.u.tick();
  r.setAnswer(() => err("ECONNREFUSED"));
  r.advance(MIN); await r.u.tick();
  r.advance(MIN); await r.u.tick();
  assert.equal(r.posts.length, 1);
  const p = r.posts[0];
  assert.equal(p.url, "https://hooks.example.com/aegis");
  assert.equal(p.json.event, "down");
  assert.equal(p.json.title, "API is down");
  assert.equal(p.json.message, "Connection refused (https://api.example.com/health).");
  assert.equal(p.json.monitor.id, m.id);
  assert.equal(p.json.incident.cause, "connection refused");
  assert.equal(p.json.link, "https://dash.example.com/__gate/tunnels#uptime");
  assert.equal(p.headers["x-aegis-signature"], "sha256=" + createHmac("sha256", "s3cret").update(p.body).digest("hex"));
  const downAt = p.at;

  while (r.clock.t < downAt + 29 * MIN) { r.advance(MIN); await r.u.tick(); }
  assert.equal(r.posts.length, 1, "29 minutes down: still the one alert");
  r.advance(MIN); await r.u.tick();
  assert.equal(r.posts.length, 2);
  assert.equal(r.posts[1].json.event, "reminder");
  assert.equal(r.posts[1].json.title, "API is still down");
  assert.match(r.posts[1].json.message, /^Down for 31 min: connection refused/);
  for (let i = 0; i < 30; i++) { r.advance(MIN); await r.u.tick(); }
  assert.equal(r.posts.length, 3, "and again 30 minutes later");

  r.setAnswer(() => ({ status: 200, ms: 10 }));
  r.advance(MIN); await r.u.tick();
  assert.equal(r.posts.length, 4);
  assert.equal(r.posts[3].json.event, "up");
  assert.equal(r.posts[3].json.title, "API is back up");
  for (let i = 0; i < 40; i++) { r.advance(MIN); await r.u.tick(); }
  assert.equal(r.posts.length, 4, "nothing more once it's over");
  assert.deepEqual(r.u.detail(m.id).incidents[0].notified, ["Ops"]);
  const log = r.u.alertsView().log;
  assert.deepEqual(log.map((x) => x.event), ["up", "reminder", "reminder", "down"]);
  assert.ok(log.every((x) => x.ok && x.status === 200));

  // reminders off (the default): the down alert, the recovery, nothing between
  const r2 = rig();
  r2.u.setAlerts({ channels: [{ kind: "slack", url: "https://hooks.slack.com/services/T/B/x" }] });
  r2.u.create({ target: "https://b.example.com/", confirm: 1 });
  r2.setAnswer(() => ({ status: 500 }));
  for (let i = 0; i < 120; i++) { await r2.u.tick(); r2.advance(MIN); }
  assert.equal(r2.posts.length, 1);
  r.u.stop(); r2.u.stop();
});

test("quiet hours hold the channels (never the bell); what's still true is sent when they end", async () => {
  const r = rig({ t: Date.UTC(2026, 10, 19, 22, 30) });
  r.u.setAlerts({ channels: [{ kind: "ntfy", url: "https://ntfy.sh/aegis-test" }], quiet: { on: true, from: "22:00", to: "07:00", tz: "UTC" } });
  assert.equal(r.u.alertsView().quietNow, true);
  const m = r.u.create({ name: "NAS", kind: "tcp", target: "nas.lan:445", confirm: 1 });
  const flaky = r.u.create({ name: "Printer", kind: "tcp", target: "printer.lan:631", confirm: 1 });
  let nasUp = false, printerUp = false;
  r.u.connectImpl = async ({ host }) => { if ((host === "nas.lan" && !nasUp) || (host === "printer.lan" && !printerUp)) throw err("EHOSTUNREACH"); return { ms: 2 }; };
  await r.u.tick();
  assert.equal(view(r.u, m.id).state, "down");
  assert.equal(r.posts.length, 0, "quiet hours");
  assert.equal(r.bell.notes.filter((n) => n.level === "critical").length, 2, "the bell rings anyway");
  printerUp = true;                       // the printer comes back before morning
  r.clock.t = Date.UTC(2026, 10, 20, 3, 0); await r.u.tick();
  assert.equal(view(r.u, flaky.id).state, "up");
  r.clock.t = Date.UTC(2026, 10, 20, 6, 59); await r.u.tick();
  assert.equal(r.posts.length, 0);
  r.clock.t = Date.UTC(2026, 10, 20, 7, 0); await r.u.tick();
  assert.equal(r.posts.length, 1, "the NAS is still down at 07:00: sent; the printer's night is over: not");
  assert.equal(r.posts[0].headers.title, "NAS is down");
  nasUp = true;
  r.advance(MIN); await r.u.tick();
  assert.equal(r.posts.length, 2);
  assert.equal(r.posts[1].headers.tags, "white_check_mark");

  // a window that doesn't cross midnight
  r.u.setAlerts({ quiet: { on: true, from: "12:00", to: "13:30", tz: "UTC" } });
  r.clock.t = Date.UTC(2026, 10, 20, 13, 29); assert.equal(r.u.inQuiet(r.clock.t), true);
  r.clock.t = Date.UTC(2026, 10, 20, 13, 30); assert.equal(r.u.inQuiet(r.clock.t), false);
  r.u.setAlerts({ quiet: { on: false } });
  assert.equal(r.u.inQuiet(Date.UTC(2026, 10, 20, 12, 15)), false);
  r.u.stop();
});

test("webhook payloads: generic JSON (signed), ntfy, Discord, Slack", async () => {
  const r = rig({ answer: () => ({ status: 503 }) });
  const m = r.u.create({ name: "Shop <!channel> @everyone Москва", target: "https://shop.example.com/", confirm: 1 });
  await r.u.tick();
  const inc = r.u.data.get(m.id).incidents[0];
  const ev = r.u.eventFor("open", r.u.get(m.id), inc);
  assert.equal(ev.event, "down");

  const hook = formatAlert({ kind: "webhook", secret: "k" }, ev);
  assert.equal(hook.headers["content-type"], "application/json");
  assert.deepEqual(JSON.parse(hook.body), ev);
  assert.equal(hook.headers["x-aegis-signature"], "sha256=" + createHmac("sha256", "k").update(hook.body).digest("hex"));
  assert.equal(formatAlert({ kind: "webhook" }, ev).headers["x-aegis-signature"], undefined);

  const ntfy = formatAlert({ kind: "ntfy", token: "tk_1" }, ev);
  assert.equal(ntfy.body, "HTTP 503 (https://shop.example.com/).");
  assert.equal(ntfy.headers.priority, "5");
  assert.equal(ntfy.headers.tags, "rotating_light");
  assert.equal(ntfy.headers.authorization, "Bearer tk_1");
  assert.equal(ntfy.headers.click, "https://dash.example.com/__gate/tunnels#uptime");
  assert.match(ntfy.headers.title, /^=\?UTF-8\?B\?[A-Za-z0-9+/=]+\?=$/, "a non-Latin title is RFC 2047-encoded");
  assert.equal(Buffer.from(ntfy.headers.title.slice(10, -2), "base64").toString(), ev.title);
  assert.equal(formatAlert({ kind: "ntfy" }, { ...ev, title: "plain" }).headers.title, "plain");

  const discord = JSON.parse(formatAlert({ kind: "discord" }, ev).body);
  assert.deepEqual(discord.allowed_mentions, { parse: [] }, "@everyone in a name pings no one");
  assert.equal(discord.embeds[0].title, ev.title);
  assert.equal(discord.embeds[0].color, 0xe5484d);
  assert.equal(discord.embeds[0].url, ev.link);
  assert.deepEqual(discord.embeds[0].fields.map((f) => f.name), ["Target", "Cause", "Duration"]);

  const slack = JSON.parse(formatAlert({ kind: "slack" }, ev).body);
  assert.ok(!slack.text.includes("<!channel>"), "no <!channel> through a name");
  assert.ok(slack.text.includes("&lt;!channel&gt;"));
  assert.equal(slack.attachments[0].color, "#e5484d");
  assert.equal(slack.attachments[0].title_link, ev.link);
  assert.equal(slack.attachments[0].ts, Math.floor(T0 / 1000));

  const test_ = r.u.eventFor("test", null, null, T0, { name: "Phone" });
  assert.equal(test_.event, "test");
  assert.match(test_.message, /"Phone" channel works/);
  assert.equal(JSON.parse(formatAlert({ kind: "discord" }, test_).body).embeds[0].color, 0x5aa6ff);
  r.u.stop();
});

test("validation: bad addresses, the gate's own ports, odd settings and too many monitors are refused", async () => {
  const guard = (host, port) => ["127.0.0.1", "localhost", "::1"].includes(host) && [4310, 4443].includes(Number(port)) ? "That's this gate's own port." : null;
  const r = rig({ guard });
  const no = (b, re) => assert.throws(() => r.u.create(b), re);
  no({ target: "ftp://example.com/" }, /host:port/);
  no({ kind: "http", target: "ftp://example.com/" }, /Only http/);
  no({ kind: "http", target: "javascript:alert(1)" }, /Only http/);
  no({ kind: "http", target: "file:///etc/passwd" }, /Only http/);
  no({ kind: "http", target: "not a url" }, /isn't a web address/);
  no({ target: "https://user:pw@example.com/" }, /passwords/);
  no({ target: "https://" + "a".repeat(2100) + ".com/" }, /too long/);
  no({ target: "http://127.0.0.1:4310/__gate/api/me" }, /gate's own port/);
  no({ target: "http://localhost:4310/" }, /gate's own port/);
  no({ kind: "tcp", target: "localhost:4443" }, /gate's own port/);
  no({ kind: "tcp", target: "db.lan" }, /host:port/);
  no({ kind: "tcp", target: "db.lan:0" }, /1-65535/);
  no({ kind: "tcp", target: "db.lan:70000" }, /1-65535/);
  no({ kind: "tcp", target: "[zz]:22" }, /host:port/);
  no({ kind: "tcp", target: "bad_host!:22" }, /host:port|host name/);
  no({ target: "https://a.example.com/", interval: 10 }, /30 to 3600/);
  no({ target: "https://a.example.com/", interval: 4000 }, /30 to 3600/);
  no({ target: "https://a.example.com/", interval: 59.5 }, /30 to 3600/);
  no({ target: "https://a.example.com/", timeout: 0 }, /1 to 60/);
  no({ target: "https://a.example.com/", timeout: 61 }, /1 to 60/);
  no({ target: "https://a.example.com/", interval: 30, timeout: 45 }, /can't be longer/);
  no({ target: "https://a.example.com/", confirm: 0 }, /1 to 10/);
  no({ target: "https://a.example.com/", slowMs: 50 }, /slowMs/);
  no({ target: "https://a.example.com/", foo: 1 }, /"foo" isn't a monitor setting/);
  no({ kind: "tunnel", target: "3000" }, /watched by themselves/);
  no({ kind: "ping", target: "example.com" }, /raw sockets/);
  no({ kind: "dns", target: "example.com" }, /"http" or "tcp"/);
  no({ target: "https://a.example.com/", method: "HEAD", expect: { keyword: "ok" } }, /needs the page/);
  no({ target: "https://a.example.com/", method: "DELETE" }, /GET" or "HEAD/);
  no({ target: "https://a.example.com/", expect: { status: "abc" } }, /isn't a status code/);
  no({ target: "https://a.example.com/", expect: { status: ["600"] } }, /100 to 599/);
  no({ target: "https://a.example.com/", expect: { status: "399-200" } }, /low to high/);
  no({ target: "https://a.example.com/", expect: { code: 200 } }, /"code" isn't something/);
  no({ target: "https://a.example.com/", expect: [200] }, /expect is an object/);
  no({ target: "https://a.example.com/", enabled: "yes" }, /true or false/);
  no({ target: "https://a.example.com/", insecure: 1 }, /true or false/);
  no({ kind: "tcp", target: "db.lan:5432", expect: { status: "200" } }, /for http checks/);
  no({ kind: "tcp", target: "db.lan:5432", certWarnDays: 3 }, /for http checks/);
  no([], /JSON object/);
  no(null, /JSON object/);

  // what is fine
  assert.equal(r.u.create({ target: "http://127.0.0.1:3000/" }).target, "http://127.0.0.1:3000/", "a LAN service, a local app: fine");
  assert.equal(r.u.create({ kind: "tcp", target: "[::1]:22" }).target, "[::1]:22");
  assert.deepEqual(r.u.create({ target: "https://b.example.com/x#frag", expect: { status: [200, "300-308", "418"] } }).expect.status, ["200", "300-308", "418"]);
  assert.deepEqual(parseStatus("200-299, 418"), ["200-299", "418"]);
  assert.equal(statusOk(["200-299", "418"], 418), true);
  assert.equal(statusOk(["200-299"], 302), false);
  assert.equal(parseHttpTarget("https://Example.COM:8443/a?b=1#c").url, "https://example.com:8443/a?b=1");
  assert.deepEqual(parseHostPort("tcp://DB.lan:5432"), { host: "db.lan", port: 5432, target: "db.lan:5432" });

  // a PATCH can't change the kind, or slip past the checks
  const m = r.u.create({ target: "https://c.example.com/" });
  assert.throws(() => r.u.update(m.id, { kind: "tcp" }), /kind can't change/);
  assert.throws(() => r.u.update(m.id, { target: "http://[::1]:4310/" }), /gate's own port/);
  assert.throws(() => r.u.update(m.id, { timeout: 90 }), /1 to 60/);
  assert.equal(r.u.update(m.id, { interval: 30, timeout: 30 }).timeout, 30);
  assert.throws(() => r.u.update(m.id, { interval: 3600, timeout: 61 }), /1 to 60/);
  // its own view sent back is fine (read-only fields are ignored)
  assert.equal(r.u.update(m.id, view(r.u, m.id)).target, "https://c.example.com/");

  // alert settings
  const bad = (b, re) => assert.throws(() => r.u.setAlerts(b), re);
  bad({ channels: [{ kind: "email", url: "https://x.example.com/" }] }, /one of: webhook, ntfy, discord, slack/);
  bad({ channels: [{ kind: "webhook", url: "ftp://x.example.com/" }] }, /Only http/);
  bad({ channels: [{ kind: "webhook" }] }, /needs its address/);
  bad({ channels: [{ kind: "webhook", url: "http://localhost:4310/" }] }, /gate's own port/);
  bad({ channels: [{ kind: "webhook", url: "https://x.example.com/", events: ["boom"] }] }, /events/);
  bad({ channels: [{ kind: "webhook", url: "https://x.example.com/", events: [] }] }, /events/);
  bad({ channels: [{ kind: "webhook", url: "https://x.example.com/", token: "t" }] }, /token is for ntfy/);
  bad({ channels: [{ kind: "ntfy", url: "https://ntfy.sh/x", token: "has space" }] }, /printable/);
  bad({ channels: [{ kind: "ntfy", url: "https://ntfy.sh/x", color: "red" }] }, /"color" isn't a channel setting/);
  bad({ channels: Array.from({ length: 21 }, () => ({ kind: "webhook", url: "https://x.example.com/" })) }, /20 channels/);
  bad({ channels: "nope" }, /is a list/);
  bad({ quiet: { on: true, from: "25:00" } }, /HH:MM/);
  bad({ quiet: { on: true, tz: "Mars/Olympus_Mons" } }, /isn't a time zone/);
  bad({ quiet: { on: "yes" } }, /true or false/);
  bad({ remindMinutes: 3 }, /5 to 1440/);
  bad({ remindMinutes: 2000 }, /5 to 1440/);
  bad({ sms: true }, /"sms" isn't an alert setting/);
  assert.deepEqual(r.u.alertsView().channels, [], "nothing half-saved after a refusal");

  // 200 monitors at most
  const many = rig();
  for (let i = 0; i < LIMITS.monitors; i++) many.u.custom.push({ id: `m-${String(i).padStart(8, "0")}`, kind: "tcp", target: `h${i}.lan:22`, name: `h${i}`, interval: 60, timeout: 10, confirm: 2, slowMs: 5000, enabled: true });
  const full = await many.u.route("POST", "/uptime", async () => ({ target: "https://one-more.example.com/" }));
  assert.equal(full.status, 409);
  assert.match(full.json.error, /200 monitors/);
  r.u.stop(); many.u.stop();
});

test("never more than 8 checks at once (or what concurrency says), and all of them run", async () => {
  for (const [limit, want] of [[undefined, 8], [3, 3]]) {
    let inFlight = 0, max = 0;
    const releases = [];
    const r = rig({ concurrency: limit, answer: () => new Promise((res) => { inFlight++; max = Math.max(max, inFlight); releases.push(() => { inFlight--; res({ status: 200, ms: 10 }); }); }) });
    const ids = [];
    for (let i = 0; i < 20; i++) ids.push(r.u.create({ target: `https://s${i}.example.com/` }).id);
    let done = false;
    const p = r.u.tick().then(() => { done = true; });
    for (let rounds = 0; !done && rounds < 100; rounds++) {
      await new Promise((res) => setImmediate(res));
      assert.ok(inFlight <= want, `${inFlight} at once`);
      for (const f of releases.splice(0)) f();
    }
    await p;
    assert.equal(max, want);
    assert.ok(ids.every((id) => view(r.u, id).state === "up"));
    r.u.stop();
  }
});

test("every tunnel is a monitor by itself, reading the tunnel's own health; it can be switched off", async () => {
  const dir = tmp();
  const list = [
    { port: 3000, name: "grafana", target: "127.0.0.1:3000", url: "https://grafana.tunnel.example.com", enabled: true, health: { up: true, ms: 2, checked: T0 } },
    { port: 8080, name: null, target: "127.0.0.1:8080", enabled: true, health: { up: null, ms: null, checked: null } },
  ];
  let tunnels = list;
  const r = rig({ dataDir: dir, tunnels: () => tunnels, answer: () => { throw new Error("a tunnel isn't probed again"); },
                  connect: () => { throw new Error("a tunnel isn't probed again"); } });
  const call = (method, path, body) => r.u.route(method, path, async () => body ?? {});
  let l = (await call("GET", "/uptime")).json;
  assert.deepEqual(l.monitors.map((m) => [m.id, m.kind, m.name, m.auto, m.target]), [["tunnel-3000", "tunnel", "grafana", true, "3000"], ["tunnel-8080", "tunnel", "port 8080", true, "8080"]]);
  assert.deepEqual(l.monitors[0].tunnel, { port: 3000, target: "127.0.0.1:3000", url: "https://grafana.tunnel.example.com", enabled: true });

  await r.u.tick();
  assert.equal(view(r.u, "tunnel-3000").state, "up");
  assert.equal(view(r.u, "tunnel-3000").ms, 2);
  assert.equal(view(r.u, "tunnel-8080").state, "pending", "Burrow hasn't probed it yet: nothing recorded");
  assert.equal(r.u.detail("tunnel-8080").history.length, 0);

  list[0].health = { up: false, ms: null, checked: r.clock.t + MIN };
  r.advance(MIN); await r.u.tick();
  assert.equal(view(r.u, "tunnel-3000").state, "up");
  r.advance(MIN); list[0].health.checked = r.clock.t; await r.u.tick();
  let v = view(r.u, "tunnel-3000");
  assert.equal(v.state, "down");
  assert.equal(v.cause, "nothing answers at 127.0.0.1:3000");
  assert.equal(r.bell.notes.at(-1).title, "grafana is down");

  // Burrow stopped looking (stale health): nothing is made up
  const n = r.u.detail("tunnel-3000").history.length;
  r.advance(5 * MIN); await r.u.tick();
  assert.equal(r.u.detail("tunnel-3000").history.length, n);

  // a tunnel's monitor can't be made, or pointed elsewhere; it can be renamed, slowed down and switched off
  assert.equal((await call("POST", "/uptime", { kind: "tunnel", target: "3000" })).status, 400);
  assert.match((await call("PATCH", "/uptime/tunnel-8080", { target: "127.0.0.1:9" })).json.error, /tunnel's own health/);
  let res = await call("PATCH", "/uptime/tunnel-8080", { name: "API", interval: 300, enabled: false });
  assert.equal(res.status, 200);
  assert.equal(res.json.monitor.name, "API");
  assert.equal(res.json.monitor.state, "paused");
  assert.equal(res.json.monitor.interval, 300);
  res = await call("PATCH", "/uptime/tunnel-8080", { name: "" });
  assert.equal(res.json.monitor.name, "port 8080", "an empty name: the tunnel's own again");
  // DELETE switches it off (it would only come back), and the open incident ends quietly
  res = await call("DELETE", "/uptime/tunnel-3000");
  assert.equal(res.json.off, true);
  assert.equal(res.json.monitor.state, "paused");
  assert.ok(r.bell.resolved.includes("uptime-tunnel-3000"));
  assert.equal(r.u.detail("tunnel-3000").incidents[0].ended, "paused");
  r.u.stop();

  // switched off stays off after a restart
  const r2 = rig({ dataDir: dir, t: r.clock.t, tunnels: () => tunnels });
  assert.equal(view(r2.u, "tunnel-8080").enabled, false);
  assert.equal(view(r2.u, "tunnel-3000").enabled, false);
  assert.equal((await r2.u.route("PATCH", "/uptime/tunnel-3000", async () => ({ enabled: true }))).json.monitor.state, "pending");

  // a tunnel removed: its monitor goes from the list at once, its history after a day
  tunnels = list.filter((t) => t.port !== 3000);
  assert.deepEqual(r2.u.list().monitors.map((m) => m.id), ["tunnel-8080"]);
  assert.equal((await r2.u.route("GET", "/uptime/tunnel-3000", async () => ({}))).status, 404);
  assert.ok(r2.u.data.has("tunnel-3000"));
  r2.advance(DAY + MIN); await r2.u.tick();
  assert.equal(r2.u.data.has("tunnel-3000"), false);
  r2.u.stop();
});

test("the API: create, list, detail, check now, change, alerts (masked), test, delete", async () => {
  const r = rig({ postAnswer: (url) => (url.includes("broken") ? { status: 404, body: "<h1>Unknown Webhook</h1>" } : { status: 204 }) });
  const call = (method, path, body) => r.u.route(method, path, async () => { if (body === "bad") throw new SyntaxError("Unexpected token"); return body ?? {}; });
  let res = await call("POST", "/uptime", { name: "Blog", target: "https://blog.example.com", interval: 120, expect: { status: [200, "300-308"], keyword: "Welcome" } });
  assert.equal(res.status, 200);
  const id = res.json.monitor.id;
  assert.match(id, /^m-[0-9a-f]{8}$/);
  assert.equal(res.json.monitor.target, "https://blog.example.com/");
  assert.deepEqual(res.json.monitor.expect, { status: ["200", "300-308"], keyword: "Welcome" });
  r.setAnswer((url, o) => { assert.equal(o.readBody, LIMITS.body, "a keyword reads the page"); return { status: 200, ms: 50, body: "<h1>welcome home</h1>" }; });
  res = await call("POST", `/uptime/${id}/check`);
  assert.equal(res.json.monitor.state, "up", "the keyword is found whatever its case");
  r.setAnswer(() => ({ status: 200, ms: 50, body: "<h1>maintenance</h1>" }));
  res = await call("POST", `/uptime/${id}/check`);
  assert.equal(res.json.monitor.failing, 1);
  assert.equal(r.u.detail(id).history.at(-1).cause, '"Welcome" isn\'t on the page');

  res = await call("GET", "/uptime");
  assert.deepEqual(Object.keys(res.json).sort(), ["alerts", "limits", "monitors", "now", "summary"]);
  const mv = res.json.monitors[0];
  for (const k of ["id", "name", "kind", "target", "interval", "timeout", "expect", "state", "since", "ms", "cause", "lastCheck", "nextCheck", "uptime", "avgMs", "spark", "cert", "incident"]) assert.ok(k in mv, k);
  assert.deepEqual(Object.keys(mv.uptime), ["24h", "7d", "30d", "90d"]);
  assert.equal(mv.uptime["24h"], 50);
  assert.deepEqual(mv.spark, [50, null]);
  assert.deepEqual(res.json.summary, { total: 1, up: 1, down: 0, degraded: 0, paused: 0, pending: 0 });

  res = await call("GET", `/uptime/${id}`);
  assert.deepEqual(Object.keys(res.json).sort(), ["days", "history", "hours", "incidents", "monitor"]);
  assert.equal(res.json.history.length, 2);
  assert.equal(res.json.days.length, 90);

  res = await call("PATCH", `/uptime/${id}`, { interval: 300, expect: { keyword: null } });
  assert.equal(res.json.monitor.interval, 300);
  assert.deepEqual(res.json.monitor.expect, { status: ["200", "300-308"], keyword: null });
  assert.equal((await call("GET", "/uptime/m-00000000")).status, 404);
  assert.equal((await call("PATCH", "/uptime/m-00000000", {})).status, 404);
  assert.equal((await call("PUT", "/uptime")).status, 405);
  assert.equal((await call("GET", "/uptime/nope")).status, 404);
  assert.equal((await call("POST", "/uptime", "bad")).json.error, "The body isn't JSON.");
  assert.equal(await r.u.route("GET", "/tunnels", async () => ({})), null, "not ours");

  // alert channels: the address comes back masked, and sending the masked one back keeps the real one
  const secretUrl = "https://discord.com/api/webhooks/123456/abcdefSECRETtoken";
  res = await call("PUT", "/uptime/alerts", { channels: [{ kind: "discord", name: "Ops", url: secretUrl }], remindMinutes: 60 });
  assert.equal(res.status, 200);
  const ch = res.json.channels[0];
  assert.equal(ch.url, "https://discord.com/…oken");
  assert.equal(ch.url, maskUrl(secretUrl));
  assert.ok(!JSON.stringify(res.json).includes("abcdefSECRET"));
  assert.deepEqual(ch.events, ["down", "up", "cert"]);
  res = await call("PUT", "/uptime/alerts", (await call("GET", "/uptime/alerts")).json);
  assert.equal(res.status, 200, "a GET sent straight back is a valid PUT");
  assert.equal(r.u.alerts.channels[0].url, secretUrl);
  assert.equal(r.u.alerts.channels[0].id, ch.id);
  assert.equal(res.json.remindMinutes, 60);

  res = await call("POST", "/uptime/alerts/test", { id: ch.id });
  assert.deepEqual(res.json, { ok: true, status: 204, channel: "Ops" });
  assert.equal(r.posts.at(-1).url, secretUrl);
  assert.equal(JSON.parse(r.posts.at(-1).body).embeds[0].title, "A test from Aegis × Burrow uptime");
  res = await call("POST", "/uptime/alerts/test", { channel: { kind: "webhook", url: "https://hooks.example.com/broken" } });
  assert.equal(res.json.ok, false);
  assert.equal(res.json.error, "the channel answered HTTP 404: Unknown Webhook");
  assert.equal((await call("POST", "/uptime/alerts/test", { id: "c-00000000" })).status, 404);
  assert.equal(r.u.alerts.channels.length, 1, "testing an unsaved channel doesn't save it");
  for (let i = 0; i < 8; i++) await call("POST", "/uptime/alerts/test", { id: ch.id });
  assert.equal((await call("POST", "/uptime/alerts/test", { id: ch.id })).status, 429, "ten tests a minute");
  assert.equal((await call("GET", "/uptime/alerts")).json.channels[0].last.ok, true);

  res = await call("DELETE", `/uptime/${id}`);
  assert.deepEqual(res.json, { removed: id });
  assert.equal((await call("GET", "/uptime")).json.monitors.length, 0);
  assert.equal(r.u.data.has(id), false);
  r.u.stop();
});

test("a channel that fails is tried again later, then given up on", async () => {
  const r = rig({ postAnswer: () => ({ status: 500 }) });
  r.u.setAlerts({ channels: [{ kind: "webhook", url: "https://hooks.example.com/down" }] });
  r.u.create({ target: "https://x.example.com/", confirm: 1 });
  r.setAnswer(() => ({ status: 500 }));
  for (let i = 0; i < 45; i++) { await r.u.tick(); r.advance(MIN); }
  const at = r.posts.map((p) => Math.round((p.at - T0) / MIN));
  assert.deepEqual(at, [0, 1, 3, 7, 15, 31], "after 1, 2, 4, 8 and 16 minutes, then no more");
  const log = r.u.alertsView().log;
  assert.equal(log.length, 6);
  assert.ok(log.every((x) => !x.ok && x.error === "the channel answered HTTP 500"));
  assert.equal(r.u.alertsView().channels[0].last.ok, false);
  r.setAnswer(() => ({ status: 200 }));
  for (let i = 0; i < 5; i++) { await r.u.tick(); r.advance(MIN); }
  assert.equal(r.posts.length, 6, "the down alert never got through: no \"back up\" either");
  r.u.stop();
});

test("start() spreads the first checks over half a minute; stop() saves", async () => {
  const dir = tmp();
  const r = rig({ dataDir: dir });
  r.u.random = () => 0.5;
  const a = r.u.create({ target: "https://a.example.com/" });
  r.u.next.delete(a.id);
  r.u.start();
  assert.equal(r.u.next.get(a.id), T0 + 15e3);
  r.u.update(a.id, { name: "renamed" });
  r.u.stop();
  assert.equal(r.u.timer, null);
  assert.equal(JSON.parse(readFileSync(join(dir, "uptime.json"), "utf8")).monitors[0].name, "renamed");
});

// ------------------------------------------------------------------ the real network functions, on loopback only

const listen = (srv) => new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv.address().port)));

test("nodeFetch and nodeConnect against 127.0.0.1: status, body, no redirects, timeouts, the guarded lookup", async () => {
  let gotBody = null;
  const srv = createServer((req, res) => {
    if (req.url === "/ok") { res.writeHead(200, { "content-type": "text/html" }); return res.end("<p>hello Welcome</p>"); }
    if (req.url === "/moved") { res.writeHead(301, { location: "http://169.254.169.254/" }); return res.end(); }
    if (req.url === "/hang") return;                              // never answers
    if (req.method === "POST") { let b = ""; req.on("data", (c) => { b += c; }); req.on("end", () => { gotBody = { b, type: req.headers["content-type"] }; res.writeHead(204); res.end(); }); return; }
    res.writeHead(503); res.end("down");
  });
  const port = await listen(srv);
  try {
    const ok = await nodeFetch(`http://127.0.0.1:${port}/ok`, { readBody: 1000 });
    assert.equal(ok.status, 200);
    assert.equal(ok.body, "<p>hello Welcome</p>");
    assert.equal(ok.cert, null);
    assert.equal(typeof ok.ms, "number");
    assert.equal((await nodeFetch(`http://127.0.0.1:${port}/moved`)).status, 301, "a redirect is an answer, never followed");
    assert.equal((await nodeFetch(`http://127.0.0.1:${port}/x`)).status, 503);
    await assert.rejects(nodeFetch(`http://127.0.0.1:${port}/hang`, { timeoutMs: 150 }), (e) => e.code === "ETIMEDOUT");
    const posted = await nodeFetch(`http://127.0.0.1:${port}/hook`, { method: "POST", headers: { "content-type": "application/json" }, body: '{"a":1}' });
    assert.equal(posted.status, 204);
    assert.deepEqual(gotBody, { b: '{"a":1}', type: "application/json" });

    // a name that leads to a refused address is refused, whatever the name
    const guard = (h, p) => (/^(127\.|::1$|::ffff:127\.)/.test(h) && p === port ? "That's this gate's own port." : null);
    await assert.rejects(nodeFetch(`http://localhost:${port}/ok`, { lookup: guardedLookup(guard, port) }), (e) => e.code === "EFORBIDDEN" && /own port/.test(e.message));
    await assert.rejects(nodeConnect({ host: "localhost", port, lookup: guardedLookup(guard, port) }), (e) => e.code === "EFORBIDDEN");

    const c = await nodeConnect({ host: "127.0.0.1", port });
    assert.equal(typeof c.ms, "number");
    const closed = await new Promise((res) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => res(p)); }); });
    await assert.rejects(nodeConnect({ host: "127.0.0.1", port: closed }), (e) => e.code === "ECONNREFUSED");

    // the engine with its own network functions
    const u = new Uptime({ dataDir: tmp(), log: () => {} });
    const m = u.create({ target: `http://127.0.0.1:${port}/ok`, expect: { keyword: "welcome" } });
    const bad = u.create({ target: `http://127.0.0.1:${port}/x`, confirm: 1 });
    const refused = u.create({ kind: "tcp", target: `127.0.0.1:${closed}`, confirm: 1 });
    await u.tick();
    assert.equal(view(u, m.id).state, "up");
    assert.equal(view(u, bad.id).cause, "HTTP 503");
    assert.equal(view(u, refused.id).cause, "connection refused");
    u.stop();
  } finally { srv.close(); }
});

test("nodeFetch reads an HTTPS certificate's expiry, and a self-signed one fails unless insecure", async (t) => {
  const dir = tmp();
  try {
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "5", "-subj", "/CN=localhost",
                             "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")], { stdio: "ignore" });
  } catch { t.skip("no openssl here"); return; }
  const srv = createHttps({ key: readFileSync(join(dir, "k.pem")), cert: readFileSync(join(dir, "c.pem")) }, (req, res) => res.end("secure"));
  const port = await listen(srv);
  try {
    const r = await nodeFetch(`https://127.0.0.1:${port}/`, { insecure: true });
    assert.equal(r.status, 200);
    const days = (r.cert.validTo - Date.now()) / DAY;
    assert.ok(days > 4 && days <= 5, `${days} days left`);
    await assert.rejects(nodeFetch(`https://127.0.0.1:${port}/`), (e) => /not trusted/.test(causeOf(e, 10)));

    // through the engine: a 5-day certificate warns (14 days by default)
    const u = new Uptime({ dataDir: tmp(), log: () => {} });
    const m = u.create({ target: `https://127.0.0.1:${port}/`, insecure: true });
    await u.tick();
    const v = view(u, m.id);
    assert.equal(v.state, "up");
    assert.equal(v.cert.warn, true);
    assert.equal(v.cert.daysLeft, 4);
    u.stop();
  } finally { srv.close(); }
});

test("a tunnel switched off in Burrow rests: not down, and what was open ends quietly", async () => {
  const { Uptime } = await import("../aegis/uptime.mjs");
  const { mkdtempSync } = await import("node:fs"); const { tmpdir } = await import("node:os"); const { join } = await import("node:path");
  let tunnels = [{ port: 5000, name: "Pi app", target: "127.0.0.1:5000", enabled: true, health: { up: false, ms: null, checked: Date.now() } }];
  const u = new Uptime({ dataDir: mkdtempSync(join(tmpdir(), "up-off-")), log: () => {}, tunnels: () => tunnels, fetchImpl: async () => { throw new Error("no"); }, connectImpl: async () => { throw new Error("no"); } });
  u.syncTunnels();
  assert.equal(u.monitors().find((m) => m.id === "tunnel-5000").enabled, true);
  tunnels = [{ ...tunnels[0], enabled: false }];
  u.syncTunnels();
  const m = u.monitors().find((x) => x.id === "tunnel-5000");
  assert.equal(m.enabled, false, "a switched-off tunnel's monitor rests");
  u.stop?.();
});
