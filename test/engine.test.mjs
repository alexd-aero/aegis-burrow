// The tunnel engine under real traffic and real edits: nothing half-applied, nothing
// left hanging, nothing cut that shouldn't be.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import http from "node:http";
import net from "node:net";
import * as TUN from "../burrow/tunnels.mjs";
const { TunnelManager } = TUN, entities = (v) => TUN.entities(v);

const DOMAIN = { mainHost: "aegis.example.com", tunnelId: "t-1", cert: "/nonexistent" };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, what, ms = 3000) {
  const t0 = Date.now();
  while (!fn()) { if (Date.now() - t0 > ms) assert.fail(`never happened: ${what}`); await wait(15); }
}

function manager({ domain = DOMAIN, records = {}, scheme = "http" } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "burrow-eng-"));
  const tm = new TunnelManager({ dataDir: dir, domain, quick: null, forbiddenPorts: [4310], log: () => {} });
  const dns = [];
  tm.cfApi = async (method, path, body) => {
    dns.push(`${method} ${path}`);
    await wait(5);
    if (method === "GET") { const m = /name=([^&]+)/.exec(path); return (m && records[decodeURIComponent(m[1])]) || []; }
    return { id: "r" + dns.length, ...body };
  };
  if (scheme) tm.detectScheme = async () => scheme;
  tm.refreshFavicon = () => {}; tm.healthOne = () => {};
  tm.dnsAnswers = async () => true;
  return { tm, dns, saved: () => JSON.parse(readFileSync(join(dir, "tunnels.json"), "utf8")).tunnels };
}

// an app on a free port, and a front that hands every request to the tunnel, as the gate does
async function rig(tm, app, { upgrade, spec = {} } = {}) {
  const socks = new Set();
  const srv = http.createServer(app);
  srv.on("connection", (s) => { socks.add(s); s.on("close", () => socks.delete(s)); });
  if (upgrade) srv.on("upgrade", upgrade);
  srv.listen(0, "127.0.0.1"); await once(srv, "listening");
  const port = srv.address().port;
  const t = await tm.create({ port, access: "public", ...spec });
  const front = http.createServer((q, s) => tm.proxy(t.port, q, s, { stripCookie: (c) => c }));
  front.on("upgrade", (q, s, head) => tm.proxyUpgrade(t.port, q, s, head, { stripCookie: (c) => c }));
  front.listen(0, "127.0.0.1"); await once(front, "listening");
  const close = () => { tm.stop(); srv.close(); srv.closeAllConnections(); front.close(); front.closeAllConnections(); for (const s of socks) s.destroy(); };
  return { srv, socks, port, key: t.port, at: front.address().port, close };
}
const get = (port, path = "/", headers = {}) => new Promise((ok, no) => {
  http.get({ host: "127.0.0.1", port, path, headers, agent: false }, (r) => { let b = ""; r.on("data", (d) => { b += d; }); r.on("end", () => ok({ status: r.statusCode, headers: r.headers, body: b })); r.on("error", no); }).on("error", no);
});

// ---------------------------------------------------------------- edits

test("an edit that is refused changes nothing at all", async () => {
  const { tm, saved } = manager({ records: { "mail.example.com": [{ type: "MX", name: "mail.example.com", content: "x" }] } });
  try {
    await tm.create({ port: 3000, name: "Before", access: "login" });
    const was = JSON.stringify(tm.get(3000));
    await assert.rejects(tm.update(3000, { name: "After", access: "public", enabled: false, targetPort: 3001, preserveHost: true, sub: "mail" }), /already has a MX record/);
    assert.equal(JSON.stringify(tm.get(3000)), was);
    await assert.rejects(tm.update(3000, { name: "After", domain: "nowhere.example.net" }));
    assert.equal(JSON.stringify(tm.get(3000)), was);
    assert.equal(saved()[0].name, "Before");
  } finally { tm.stop(); }
});

test("a target is checked on an edit as it is on creation", async () => {
  const { tm } = manager();
  try {
    await tm.create({ port: 3000 });
    for (const targetPort of [99999, -1, "abc", 1.5]) await assert.rejects(tm.update(3000, { targetPort }), /1.65535/, String(targetPort));
    for (const targetHost of ["bad host", "a/b", "http://x"]) await assert.rejects(tm.update(3000, { targetHost }), /target/i, targetHost);
    await assert.rejects(tm.update(3000, { targetPort: 4310 }), /Aegis itself/);
    await assert.rejects(tm.create({ port: 3005, targetPort: 4310 }), /Aegis itself/);
    assert.equal((await tm.update(3000, { targetHost: "192.0.2.9", targetPort: 4310 })).targetPort, 4310, "the same port on another machine is fine");
  } finally { tm.stop(); }
});

test("HTTP or HTTPS: what was picked stays, and an app that is off doesn't turn HTTPS into HTTP", async () => {
  const { tm } = manager({ scheme: null });
  let answer = "https", asked = 0;
  tm.detectScheme = async () => { asked++; return answer; };
  try {
    assert.equal((await tm.create({ port: 3000 })).scheme, "https");
    answer = "http";
    assert.equal((await tm.update(3000, { targetPort: 3001, scheme: "https" })).scheme, "https", "picked by hand");
    assert.equal(tm.summary(tm.get(3000)).autoScheme, false);
    answer = null;                                                   // nothing answers there right now
    assert.equal((await tm.update(3000, { targetPort: 3002, scheme: "auto" })).scheme, "https");
    asked = 0;
    await tm.update(3000, { targetHost: "127.0.0.1", targetPort: 3002, name: "x" });
    assert.equal(asked, 0, "the same target again isn't a change");
    answer = "http";
    const t = await tm.update(3000, { scheme: "auto" });
    assert.equal(t.scheme, "http"); assert.equal(t.autoScheme, true);
  } finally { tm.stop(); }
});

test("two at once never share a key or a name", async () => {
  const { tm } = manager();
  try {
    await tm.create({ port: 3000, sub: "one" });
    const r = await Promise.allSettled([tm.create({ port: 3000, sub: "two" }), tm.create({ port: 3000, sub: "three" }), tm.create({ port: 3000, sub: "two" })]);
    assert.deepEqual(r.map((x) => x.status), ["fulfilled", "fulfilled", "rejected"]);
    assert.notEqual(r[0].value.port, r[1].value.port);
    assert.equal(tm.tunnels.size, 3);
    const u = await Promise.allSettled([tm.update(3000, { sub: "same" }), tm.update(r[0].value.port, { sub: "same" })]);
    assert.deepEqual(u.map((x) => x.status), ["fulfilled", "rejected"]);
    // a block while an edit is under way survives it
    const slow = tm.update(3000, { sub: "later" });
    await tm.update(3000, { block: "203.0.113.9" });
    await slow;
    assert.deepEqual(tm.get(3000).blocked, ["203.0.113.9"]);
    assert.equal(tm.get(3000).sub, "later");
  } finally { tm.stop(); }
});

test("saving the same address again doesn't ask Cloudflare", async () => {
  const { tm, dns } = manager();
  try {
    await tm.create({ port: 3000, sub: "one" });
    dns.length = 0;
    await tm.update(3000, { sub: "One", name: "New name" });
    assert.deepEqual(dns, []);
    assert.equal(tm.get(3000).name, "New name");
  } finally { tm.stop(); }
});

test("an address can be pasted whole", async () => {
  const { tm } = manager();
  try {
    await tm.create({ port: 3000 });
    assert.equal((await tm.update(3000, { sub: "https://photos.example.com/" })).sub, "photos");
    tm.naming = { ...tm.naming, mode: "wildcard", prefix: "tunnel" };
    tm.useDomain(DOMAIN);
    assert.equal(tm.wbase, "tunnel.example.com");
    assert.equal((await tm.update(3000, { sub: "Music.tunnel.example.com" })).sub, "music");
  } finally { tm.stop(); }
});

test("only addresses can be blocked", async () => {
  const { tm } = manager();
  try {
    await tm.create({ port: 3000 });
    await assert.rejects(tm.update(3000, { block: "everyone" }), /address/);
    await tm.update(3000, { block: "2001:db8::1" });
    assert.deepEqual(tm.get(3000).blocked, ["2001:db8::1"]);
  } finally { tm.stop(); }
});

test("ports that are online already, whatever their tunnel's own number is", async () => {
  const { tm } = manager();
  try {
    await tm.create({ port: 3000, targetPort: 8123 });
    await tm.create({ port: 5000, targetHost: "192.0.2.4", targetPort: 8096 });
    assert.equal(tm.localTarget(8123)?.port, 3000);
    assert.equal(tm.localTarget(3000), null);
    assert.equal(tm.localTarget(8096), null, "that's on another machine");
  } finally { tm.stop(); }
});

test("asking first: is that address free, and what answers there", async () => {
  const { tm } = manager({ scheme: null, records: { "mail.example.com": [{ type: "MX", name: "mail.example.com", content: "x" }] } });
  const srv = http.createServer((q, s) => { s.setHeader("content-type", "text/html"); s.end("<title>Bob&#39;s &amp; Terry</title>"); }).listen(0, "127.0.0.1");
  await once(srv, "listening");
  const p = srv.address().port;
  try {
    await tm.create({ port: p, sub: "shop", name: "Shop" });
    const n = (x) => tm.nameCheck(x);
    assert.deepEqual(await n({ port: p, sub: "shop" }), { ok: true, sub: "shop", host: "shop.example.com", same: true });
    assert.deepEqual(await n({ port: p, sub: "store" }), { ok: true, sub: "store", host: "store.example.com", same: false });
    assert.match((await n({ targetPort: 9, sub: "shop" })).why, /^Shop already uses shop/);
    assert.match((await n({ targetPort: 9, sub: "mail" })).why, /MX record/);
    assert.match((await n({ targetPort: 9, sub: "-" })).why, /letters, digits/);
    assert.match((await n({ targetPort: p, sub: "" })).why, /needs a name/);
    assert.equal((await n({ targetPort: 9, sub: "" })).host, "tunnel-9-aegis.example.com");
    assert.equal((await n({ port: p, sub: "shop", domain: "nowhere.example.net" })).ok, false);
    const t = await tm.targetCheck({ host: "localhost", port: p });
    assert.equal(t.up, true); assert.equal(t.scheme, "http"); assert.equal(t.title, "Bob's & Terry"); assert.equal(t.here, true); assert.equal(t.tunnel.port, p);
    assert.equal((await tm.targetCheck({ host: "127.0.0.1", port: 1 })).up, false);
    assert.match((await tm.targetCheck({ host: "127.0.0.1", port: 4310 })).why, /Aegis itself/);
    assert.match((await tm.targetCheck({ host: "http://x", port: 80 })).why, /without http/);
    assert.match((await tm.targetCheck({ host: "x", port: "" })).why, /1-65535/);
    assert.equal(tm.tunnels.size, 1, "asking changes nothing");
  } finally { tm.stop(); srv.close(); srv.closeAllConnections(); }
});

test("HTTP or HTTPS is only said once it's proven", async () => {
  const { tm } = manager({ scheme: null });
  const raw = net.createServer((c) => { c.on("error", () => {}); c.write("SSH-2.0-x\r\n"); }).listen(0, "127.0.0.1"); await once(raw, "listening");
  const web = http.createServer((q, s) => { s.statusCode = 401; s.end(); }).listen(0, "127.0.0.1"); await once(web, "listening");
  try {
    assert.equal(await tm.detectScheme("127.0.0.1", web.address().port), "http");
    assert.equal(await tm.detectScheme("127.0.0.1", raw.address().port), null, "a raw port speaks neither");
    assert.equal(await tm.detectScheme("127.0.0.1", 1), null, "nothing there, nothing known");
    assert.equal((await tm.targetCheck({ host: "127.0.0.1", port: raw.address().port })).answers, false);
  } finally { tm.stop(); raw.close(); web.close(); web.closeAllConnections(); }
});

test("Aegis's own port is only its own on this machine", async () => {
  const { tm } = manager();
  try {
    await assert.rejects(tm.create({ port: 4310, sub: "me" }), /Aegis itself/);
    await assert.rejects(tm.create({ port: 4310, targetHost: "localhost", sub: "me" }), /Aegis itself/);
    await assert.rejects(tm.create({ port: 4310, targetHost: "192.168.1.50" }), /address of its own/);
    assert.match((await tm.nameCheck({ targetPort: 4310, sub: "" })).why, /address of its own/);
    const t = await tm.create({ port: 4310, targetHost: "192.168.1.50", sub: "nas" });
    assert.ok(t.port > 65535); assert.equal(t.targetPort, 4310); assert.equal(t.targetHost, "192.168.1.50"); assert.equal(t.host, "nas.example.com");
  } finally { tm.stop(); }
});

test("titles read as people wrote them", () => {
  assert.equal(entities("Tom &amp; Jerry&#39;s &lt;box&gt; &#x2014; caf&eacute; &nope;"), "Tom & Jerry's <box> — café &nope;");
});

// ---------------------------------------------------------------- traffic

test("an app on an IPv6 address", async (ctx) => {
  const { tm } = manager();
  const hosts = [];
  const srv = http.createServer((q, s) => { hosts.push(q.headers.host); s.end("six"); });
  srv.listen(0, "::1");
  const up = await Promise.race([once(srv, "listening").then(() => true), once(srv, "error").then(() => false)]);
  if (!up) { tm.stop(); return ctx.skip("no IPv6 here"); }
  const p = srv.address().port;
  const t = await tm.create({ port: p, targetHost: "[::1]", access: "public" });
  const front = http.createServer((q, s) => tm.proxy(t.port, q, s, { stripCookie: (c) => c })).listen(0, "127.0.0.1"); await once(front, "listening");
  try {
    assert.equal(t.target, `http://[::1]:${p}`);
    const r = await get(front.address().port);
    assert.equal(r.status, 200); assert.equal(r.body, "six");
    assert.deepEqual(hosts, [`[::1]:${p}`]);
  } finally { tm.stop(); srv.close(); srv.closeAllConnections(); front.close(); front.closeAllConnections(); }
});

test("a quiet stream isn't cut once it has started; an app that never answers is", async () => {
  const { tm } = manager();
  tm.answerWithin = 120;
  const r = await rig(tm, (q, s) => { if (q.url === "/never") return; s.writeHead(200, { "Content-Type": "text/event-stream" }); s.write("a"); setTimeout(() => s.end("b"), 450); });
  try {
    const x = await get(r.at, "/events");
    assert.equal(x.body, "ab");
    assert.equal((await get(r.at, "/never")).status, 504);
  } finally { r.close(); }
});

test("a visitor who leaves lets go of the app too", async () => {
  const { tm } = manager();
  let gone = 0;
  const r = await rig(tm, (q, s) => { s.on("close", () => gone++); if (q.url === "/wait") return; s.writeHead(200); s.write("x"); });
  try {
    for (const path of ["/stream", "/wait"]) {
      const before = gone;
      const c = http.get({ host: "127.0.0.1", port: r.at, path, agent: false }, (res) => res.resume()); c.on("error", () => {});
      await wait(80); c.destroy();
      await until(() => gone === before + 1, `${path}: the app hears about it`);
    }
    const rt = tm.live.get(r.key);
    assert.equal(rt.inflight, 0);
    assert.equal([...rt.clients.values()][0].active, 0);
  } finally { r.close(); }
});

test("an app that dies halfway ends the visitor's download instead of hanging it", async () => {
  const { tm } = manager();
  const r = await rig(tm, (q, s) => { s.writeHead(200, { "Content-Length": "1000" }); s.write("part"); setTimeout(() => q.socket.destroy(), 30); });
  try {
    await assert.rejects(Promise.race([get(r.at), wait(2000).then(() => ({ hung: true }))]).then((x) => { if (!x.hung) throw new Error("ended"); return x; }));
    assert.equal(tm.live.get(r.key).inflight, 0);
    assert.equal(tm.live.get(r.key).stats.errors, 1);
  } finally { r.close(); }
});

test("a kept connection the app just closed is tried once more, not shown as an error", async () => {
  const { tm } = manager();
  let n = 0;
  const seen = [];
  // every connection answers one request, then hangs up on the second without a word
  const srv = net.createServer((s) => { let used = false; s.on("error", () => {}); s.on("data", (d) => { n++; seen.push(d.toString().split(" ")[0]); if (used) return s.destroy(); used = true; s.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"); }); });
  srv.listen(0, "127.0.0.1"); await once(srv, "listening");
  const t = await tm.create({ port: srv.address().port, access: "public" });
  const front = http.createServer((q, s) => tm.proxy(t.port, q, s, { stripCookie: (c) => c })).listen(0, "127.0.0.1"); await once(front, "listening");
  try {
    for (let i = 0; i < 3; i++) { const x = await get(front.address().port); assert.equal(x.status, 200, `request ${i + 1}`); assert.equal(x.body, "ok"); await wait(20); }
    // something that changes things is never sent twice
    const post = await new Promise((ok, no) => { const q = http.request({ host: "127.0.0.1", port: front.address().port, method: "POST", agent: false }, (r) => { r.resume(); ok(r.statusCode); }); q.on("error", no); q.end("x"); });
    assert.equal(post, 502);
    assert.equal(seen.filter((m) => m === "POST").length, 1);
  } finally { tm.stop(); srv.close(); front.close(); front.closeAllConnections(); }
});

test("connection headers are each side's own", async () => {
  const { tm } = manager();
  const r = await rig(tm, (q, s) => { s.setHeader("Connection", "close"); s.setHeader("X-App", "1"); s.end("ok"); });
  try {
    const x = await get(r.at, "/", {});
    assert.equal(x.headers["keep-alive"], undefined);
    assert.equal(x.headers["x-app"], "1");
  } finally { r.close(); }
});

// ---------------------------------------------------------------- websockets

const hello = (path = "/") => `GET ${path} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: x\r\nSec-WebSocket-Version: 13\r\n\r\n`;
async function ws(port, path) {
  const s = net.connect(port, "127.0.0.1"); let text = "";
  s.on("data", (d) => { text += d; }); s.on("error", () => {});
  const st = { s, get text() { return text; }, closed: false };
  s.on("close", () => { st.closed = true; });
  await once(s, "connect"); s.write(hello(path));
  return st;
}
const accept = (q, s) => { s.on("error", () => {}); s.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"); s.on("data", (d) => s.write(d)); };

test("a WebSocket the app turns down says why", async () => {
  const { tm } = manager();
  const r = await rig(tm, (q, s) => s.end(), { upgrade: (q, s) => { s.end("HTTP/1.1 426 Upgrade Required\r\nX-Reason: old\r\nContent-Length: 9\r\n\r\nupdate me"); } });
  try {
    const c = await ws(r.at);
    await until(() => c.closed, "closed");
    assert.match(c.text, /^HTTP\/1\.1 426 /); assert.match(c.text, /x-reason: old/i); assert.match(c.text, /update me$/);
  } finally { r.close(); }
});

test("a WebSocket to an app that is off gets an answer", async () => {
  const { tm } = manager();
  const r = await rig(tm, (q, s) => s.end());
  try {
    r.srv.close(); r.srv.closeAllConnections(); await wait(30);
    const c = await ws(r.at);
    await until(() => c.closed, "closed");
    assert.match(c.text, /^HTTP\/1\.1 502 /);
  } finally { r.close(); }
});

test("a visitor who leaves before the WebSocket opens lets go of the app", async () => {
  const { tm } = manager();
  let gone = false;
  const r = await rig(tm, (q, s) => s.end(), { upgrade: (q, s) => { s.on("error", () => {}); s.on("end", () => { gone = true; s.destroy(); }); s.resume(); } });
  try {
    const c = await ws(r.at); await wait(60); c.s.destroy();
    await until(() => gone, "the app's side closes");
    assert.equal(tm.live.get(r.key).wsActive, 0);
  } finally { r.close(); }
});

test("resetting the numbers keeps hold of who is connected", async () => {
  const { tm } = manager();
  const r = await rig(tm, (q, s) => s.end(), { upgrade: accept });
  try {
    const c = await ws(r.at); await until(() => /101/.test(c.text), "open");
    await tm.update(r.key, { resetStats: true });
    assert.equal(tm.get(r.key).port, r.key);
    assert.equal(tm.live.get(r.key).stats.requests, 0);
    assert.equal(tm.kick(r.key, null), 1);
    await until(() => c.closed, "kicked");
    assert.equal(tm.live.get(r.key).wsActive, 0);
  } finally { r.close(); }
});

test("a door that closes, closes for those already inside", async () => {
  const { tm } = manager();
  const r = await rig(tm, (q, s) => s.end(), { upgrade: accept });
  try {
    const open = async () => { const c = await ws(r.at); await until(() => /101/.test(c.text), "open"); return c; };
    let c = await open();
    await tm.update(r.key, { name: "Only a name", access: "public" });
    await wait(40); assert.equal(c.closed, false, "a new name disturbs nobody");
    await tm.update(r.key, { access: "login" });
    await until(() => c.closed, "public to login");
    c = await open();
    await tm.update(r.key, { access: "password", password: "first one" });
    c = await open();
    await tm.update(r.key, { password: "second one" });
    await until(() => c.closed, "a new password");
    c = await open();
    await tm.update(r.key, { access: "public" });
    await wait(40); assert.equal(c.closed, false, "opening up disturbs nobody");
  } finally { r.close(); }
});
