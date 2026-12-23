// Raw TCP and UDP tunnels through the VPS (relay/l4.mjs, burrow/l4.mjs, agent 1.9):
// the frames, the VPS's side and home's side joined by a local socket (standing in
// for the SSH link), the agent's signed control API with the agent as it's shipped
// (one file), and the tunnel manager's checks. Everything binds 127.0.0.1, port 0.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer as netServer, connect as netConnect } from "node:net";
import { createSocket } from "node:dgram";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes, createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { l4Encode, L4Decoder, L4_TYPE, L4_MAX_PAYLOAD, L4_WINDOW, L4Edge, cleanCidrs, cleanL4Limits, cleanL4Table, l4AllowList, L4_LIMITS } from "../relay/l4.mjs";
import { L4Home, cleanL4, dialAgent, L4_NO_LOGIN } from "../burrow/l4.mjs";
import { sign } from "../relay/agent.mjs";
import { RelayLink, agentCode, AGENT_VERSION } from "../burrow/relaylink.mjs";
import { TunnelManager } from "../burrow/tunnels.mjs";
import { Burrow } from "../burrow/index.mjs";

const tmp = () => mkdtempSync(join(tmpdir(), "l4-test-"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const listen = (srv) => new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv.address().port)));
const freeTcp = async () => { const s = netServer(); const p = await listen(s); await new Promise((r) => s.close(r)); return p; };
const freeUdp = () => new Promise((r) => { const u = createSocket("udp4"); u.bind(0, "127.0.0.1", () => { const p = u.address().port; u.close(() => r(p)); }); });
async function until(fn, ms = 5000, what = "the condition") {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return; await sleep(10); }
  throw new Error(`timed out waiting for ${what}`);
}
const sha = (b) => createHash("sha256").update(b).digest("hex");
// a seeded generator, so the fuzz is the same every run
function prng(seed) { return () => { seed |= 0; seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }

// ---- targets on this machine
async function tcpEcho() {
  const srv = netServer({ allowHalfOpen: true }, (s) => { s.on("error", () => {}); s.pipe(s); });
  return { srv, port: await listen(srv), close: () => { srv.close(); } };
}
async function udpEcho() {
  const u = createSocket("udp4");
  u.on("message", (m, r) => u.send(m, r.port, r.address));
  await new Promise((r) => u.bind(0, "127.0.0.1", r));
  return { u, port: u.address().port, close: () => u.close() };
}
// send, half-close, and take everything until the other end closes
function tcpRoundTrip(port, data) {
  return new Promise((resolve, reject) => {
    const c = netConnect({ port, host: "127.0.0.1", allowHalfOpen: true });
    const got = [];
    c.on("data", (d) => got.push(d));
    c.on("end", () => { c.end(); resolve(Buffer.concat(got)); });
    c.on("error", reject);
    c.on("connect", () => c.end(data));
  });
}
// a connection the far end closes or resets without a byte: -> "closed" | "reset" | "refused"
function tcpTurnedAway(port) {
  return new Promise((resolve) => {
    const c = netConnect({ port, host: "127.0.0.1" });
    let data = 0;
    c.on("data", (d) => { data += d.length; });
    c.on("error", (e) => resolve(e.code === "ECONNREFUSED" ? "refused" : e.code === "ECONNRESET" ? "reset" : e.code));
    c.on("close", () => resolve(data ? `got ${data} bytes` : "closed"));
    c.on("connect", () => c.write("anyone there?"));
  });
}
function udpClient() {
  const u = createSocket("udp4"), got = [];
  u.on("message", (m) => got.push(m));
  return new Promise((r) => u.bind(0, "127.0.0.1", () => r({ u, got, send: (port, m) => u.send(m, port, "127.0.0.1"), close: () => u.close() })));
}

// The VPS's side and home's side, with a local socket for the SSH link between them.
async function loop({ idleMs = 60000 } = {}) {
  const banned = new Set();
  const edge = new L4Edge({ bind: "127.0.0.1", idleMs, banned: (ip) => banned.has(ip) });
  const link = netServer((sock) => edge.attach(sock));
  const linkPort = await listen(link);
  const targets = new Map(), stats = new Map();
  const home = new L4Home({
    dial: () => new Promise((ok, no) => { const s = netConnect(linkPort, "127.0.0.1", () => { s.off("error", no); ok(s); }); s.once("error", no); }),
    target: (k) => targets.get(k) || null,
    stats: (k) => { if (!stats.has(k)) stats.set(k, { open: 0, total: 0, bytesIn: 0, bytesOut: 0, failed: 0, dropped: 0, last: null, peers: new Map() }); return stats.get(k); },
    log: () => {},
  });
  home.want(true);
  await until(() => edge.mux && home.mux, 5000, "the stream");
  return { edge, home, targets, stats, banned, link,
           close() { home.stop(); edge.close(); link.close(); } };
}

// ------------------------------------------------------------------ the frames
test("frames: round trips, cut anywhere, many to a chunk, and what breaks them", () => {
  const rnd = prng(42);
  const sizes = [0, 1, 8, 9, 10, 1000, 32 * 1024, 65507, L4_MAX_PAYLOAD];
  const types = [...Object.values(L4_TYPE), 200];
  const frames = [];
  for (const [i, n] of sizes.entries()) for (const id of [0, 1, 4096, 0xffffffff]) {
    const payload = Buffer.alloc(n); for (let j = 0; j < n; j += 997) payload[j] = (j + i) & 255;
    frames.push({ type: types[(i + id) % types.length], id, payload });
  }
  const wire = Buffer.concat(frames.map((f) => l4Encode(f.type, f.id, f.payload)));
  const same = (got, want, how) => {
    assert.equal(got.length, want.length, `${how}: as many frames`);
    for (let i = 0; i < want.length; i++) {
      assert.equal(got[i].type, want[i].type, `${how}: type of ${i}`); assert.equal(got[i].id, want[i].id, `${how}: id of ${i}`);
      assert.ok(got[i].payload.equals(want[i].payload), `${how}: payload of ${i} (${want[i].payload.length} bytes)`);
    }
  };
  same(new L4Decoder().push(wire), frames, "all at once");
  // cut at random places, from single bytes to big pieces
  for (let round = 0; round < 40; round++) {
    const d = new L4Decoder(), out = [];
    const most = [3, 17, 4096, 70000][round % 4];
    for (let at = 0; at < wire.length;) { const n = 1 + Math.floor(rnd() * most); out.push(...d.push(wire.subarray(at, at + n))); at += n; }
    same(out, frames, `cut round ${round}`);
    assert.equal(d.size, 0, "nothing left over");
  }
  // byte by byte through the small ones (every header split every way)
  const small = frames.filter((f) => f.payload.length <= 1000), sw = Buffer.concat(small.map((f) => l4Encode(f.type, f.id, f.payload)));
  const d = new L4Decoder(), out = [];
  for (let i = 0; i < sw.length; i++) out.push(...d.push(sw.subarray(i, i + 1)));
  same(out, small, "byte by byte");
  // a string payload is its UTF-8
  assert.equal(new L4Decoder().push(l4Encode(L4_TYPE.RST, 7, "gone ✓"))[0].payload.toString(), "gone ✓");
  // what can't be a frame
  assert.throws(() => l4Encode(256, 1), /one byte/);
  assert.throws(() => l4Encode(1, -1), /32 bits/);
  assert.throws(() => l4Encode(1, 2 ** 32), /32 bits/);
  assert.throws(() => l4Encode(3, 1, Buffer.alloc(L4_MAX_PAYLOAD + 1)), /at most/);
  const huge = Buffer.alloc(9); huge[0] = 3; huge.writeUInt32BE(1, 1); huge.writeUInt32BE(L4_MAX_PAYLOAD + 1, 5);
  assert.throws(() => new L4Decoder().push(huge), /at most/, "a length past the limit breaks the stream at once, before the bytes come");
  const d2 = new L4Decoder();
  assert.deepEqual(d2.push(Buffer.alloc(0)), []);
  assert.deepEqual(d2.push(huge.subarray(0, 8)), [], "an unfinished header waits");
});

test("allow-lists, limits and the agent's table: what they take and what they match", () => {
  assert.deepEqual(cleanCidrs(["203.0.113.7", " 203.0.113.0/24 ", "2001:DB8::/32", "203.0.113.7"]), ["203.0.113.7/32", "203.0.113.0/24", "2001:db8::/32"]);
  for (const bad of ["1.2.3.4/33", "x", "1.2.3/24", "::/129", "1.2.3.4/8/1", "fe80::1%eth0", "1.2.3.4/-1", "", "1.2.3.4/ 8"]) assert.throws(() => cleanCidrs([bad]), /isn't an address or a range/, bad);
  assert.throws(() => cleanCidrs("1.2.3.4"), /a list/);
  assert.throws(() => cleanCidrs(Array(65).fill("1.2.3.4")), /64/);
  const al = l4AllowList(["203.0.113.0/24", "2001:db8::/32"]);
  assert.equal(al.check("203.0.113.200", "ipv4"), true);
  assert.equal(al.check("198.51.100.1", "ipv4"), false);
  assert.equal(al.check("2001:db8::5", "ipv6"), true);
  assert.equal(al.check("2001:db9::5", "ipv6"), false);
  assert.equal(l4AllowList(null), null);

  assert.deepEqual(cleanL4Limits(undefined), { ...L4_LIMITS });
  assert.deepEqual(cleanL4Limits({ maxSessions: "10", pps: 50 }), { ...L4_LIMITS, maxSessions: 10, pps: 50 });
  for (const bad of [{ maxSessions: 0 }, { perIp: 1.5 }, { newPerMin: "lots" }, { pps: 1e9 }]) assert.throws(() => cleanL4Limits(bad), /whole number/, JSON.stringify(bad));

  const t = cleanL4Table([
    { key: 70001, kind: "tcp", port: 25565, allow: null },
    { key: 70002, kind: "udp", port: 51820, allow: ["10.0.0.0/8"], limits: { pps: 10 } },
    { key: 70003, kind: "sctp", port: 9 },
    { key: 70004, kind: "udp", port: 0 },
    { key: 70005, kind: "udp", port: 4000, path: "wireguard" },
    { key: 70006, kind: "tcp", port: 4001, allow: [] },
    { key: 70001, kind: "tcp", port: 4002 },
  ]);
  assert.deepEqual(t.map((x) => x.error && x.error.split(" ")[0]), [null, null, "kind", "the", "there's", "an", "tunnel"]);
  assert.match(t[4].error, /no "wireguard" path here yet/, "the WireGuard path is a marked extension point, not a feature");
  assert.deepEqual([t[1].allow, t[1].limits.pps], [["10.0.0.0/8"], 10]);
  assert.throws(() => cleanL4Table({}), /a list/);
  assert.throws(() => cleanL4Table(Array(65).fill({ key: 1 })), /up to 64/);
  assert.throws(() => cleanL4Table([{ kind: "tcp", port: 1 }]), /its key/);
});

test("what a TCP or UDP tunnel may be (home's checks, before anything is kept)", () => {
  const env = { sshPort: 2222, reserved: [18451] };
  const ok = cleanL4({ kind: "tcp", publicPort: 25565, allow: ["198.51.100.7"] }, null, { env });
  assert.deepEqual([ok.access, ok.allow, ok.targetHost, ok.targetPort, ok.low], ["allowlist", ["198.51.100.7/32"], "127.0.0.1", 25565, false], "a list means an allow-list; the target defaults to the same port here");
  assert.equal(cleanL4({ kind: "udp", publicPort: 53, access: "public", targetHost: "[::1]", targetPort: 5353 }, null, { env }).targetHost, "::1");
  assert.equal(cleanL4({ kind: "udp", publicPort: 53, access: "public" }, null, { env }).low, true, "below 1024: the VPS has to say it's free first");
  const no = (spec, re, was = null) => assert.throws(() => cleanL4(spec, was, { env, taken: (k, p) => (p === 7777 && k === "tcp" ? "taken, by a test" : null) }), re, JSON.stringify(spec));
  no({ kind: "tcp", publicPort: 25565, access: "login" }, /No login is possible for raw TCP or UDP/);
  no({ kind: "tcp", publicPort: 25565, access: "password" }, /No login is possible/);
  no({ kind: "tcp", publicPort: 25565 }, /Say who may connect/);
  no({ kind: "tcp", publicPort: 25565, access: "allowlist" }, /at least one address/);
  no({ kind: "tcp", publicPort: 25565, access: "allowlist", allow: ["nope"] }, /isn't an address/);
  no({ kind: "sctp", publicPort: 25565, access: "public" }, /tcp or udp/);
  for (const p of [0, 65536, 1.5, "x", null]) no({ kind: "tcp", publicPort: p, access: "public" }, /public port/);
  no({ kind: "tcp", publicPort: 80, access: "public" }, /web traffic/);
  no({ kind: "udp", publicPort: 443, access: "public" }, /web traffic/);
  no({ kind: "tcp", publicPort: 2222, access: "public" }, /SSH/);
  no({ kind: "tcp", publicPort: 18451, access: "public" }, /relay agent's own/);
  no({ kind: "tcp", publicPort: 7777, access: "public" }, /taken, by a test/);
  no({ kind: "tcp", publicPort: 25565, access: "public", targetHost: "a b" }, /target host/);
  no({ kind: "tcp", publicPort: 25565, access: "public", targetPort: 70000 }, /Target port/);
  no({ kind: "tcp", publicPort: 25565, access: "public", limits: { maxSessions: -1 } }, /limits\.maxSessions/);
  // a change: only what changes is sent
  const was = { kind: "udp", publicPort: 51820, targetHost: "10.0.0.2", targetPort: 51820, access: "public", allow: [], limits: { ...L4_LIMITS }, name: "wg" };
  no({ kind: "tcp" }, /can't change/, was);
  const c = cleanL4({ allow: ["10.1.0.0/16"] }, was, { env });
  assert.deepEqual([c.access, c.allow, c.targetHost, c.name], ["allowlist", ["10.1.0.0/16"], "10.0.0.2", "wg"], "a list on a public tunnel makes it an allow-list");
  no({ allow: [] }, /at least one/, { ...was, access: "allowlist", allow: ["10.1.0.0/16"] });
  assert.deepEqual(cleanL4({ access: "public" }, { ...was, access: "allowlist", allow: ["10.1.0.0/16"] }, { env }).allow, [], "public again: the list goes");
  assert.equal(cleanL4({ limits: { pps: 9 } }, was, { env }).limits.maxSessions, L4_LIMITS.maxSessions, "limits change one at a time");
});

// ------------------------------------------------------------------ the VPS's side and home's, joined
test("TCP through the stream: echoes, big transfers, many at once, half-closes, a target that's down", async () => {
  const L = await loop(), echo = await tcpEcho();
  try {
    const port = await freeTcp();
    L.targets.set(70001, { kind: "tcp", targetHost: "127.0.0.1", targetPort: echo.port, enabled: true });
    let v = await L.edge.apply([{ key: 70001, kind: "tcp", port }]);
    assert.equal(v.listeners[70001].state, "listening");
    assert.equal((await tcpRoundTrip(port, Buffer.from("hello, minecraft"))).toString(), "hello, minecraft", "and the half-close comes back as the end");
    // big: many windows' worth, each way at once
    const big = randomBytes(6 * 1024 * 1024);
    assert.equal(sha(await tcpRoundTrip(port, big)), sha(big), "6 MiB, byte for byte");
    // many at once, each its own stream
    const many = await Promise.all(Array.from({ length: 24 }, (_, i) => { const b = randomBytes(64 * 1024 + i); return tcpRoundTrip(port, b).then((got) => sha(got) === sha(b)); }));
    assert.ok(many.every(Boolean), "24 connections at once, none mixed up");
    const st = L.stats.get(70001);
    await until(() => st.open === 0, 3000, "every connection closed at home");
    assert.equal(st.total, 26);
    assert.equal(st.bytesIn, st.bytesOut, "as much back as in (an echo)");
    assert.ok(st.bytesIn >= big.length);
    assert.equal(st.peers.get("127.0.0.1").total, 26, "who connected, by address");
    v = L.edge.view().listeners[70001];
    assert.equal(v.conns, 26); assert.equal(v.open, 0); assert.equal(v.bytesIn, st.bytesIn, "the VPS counts the same bytes in");
    await until(() => L.edge.mux.streams.size === 0 && L.home.mux.streams.size === 0, 3000, "no stream left either side");

    // a target that isn't there: the player's connection ends, with nothing
    L.targets.set(70002, { kind: "tcp", targetHost: "127.0.0.1", targetPort: await freeTcp(), enabled: true });
    const p2 = await freeTcp();
    await L.edge.apply([{ key: 70001, kind: "tcp", port }, { key: 70002, kind: "tcp", port: p2 }]);
    assert.match(await tcpTurnedAway(p2), /closed|reset/);
    await until(() => L.stats.get(70002)?.failed === 1, 3000, "the failure counted");
    // a tunnel home doesn't have (or not of that kind): refused at home, never connected anywhere
    await L.edge.apply([{ key: 70003, kind: "tcp", port: p2 }]);
    assert.match(await tcpTurnedAway(p2), /closed|reset/);
    L.targets.set(70003, { kind: "udp", targetHost: "127.0.0.1", targetPort: echo.port, enabled: true });
    assert.match(await tcpTurnedAway(p2), /closed|reset/, "a UDP tunnel's key doesn't open TCP");
  } finally { L.close(); echo.close(); }
});

test("TCP backpressure: a target that stops reading stops the player, and the relay holds a window, not the transfer", async () => {
  const L = await loop();
  let held = null;
  const sink = netServer({ allowHalfOpen: true }, (s) => { held = s; s.pause(); });
  const sinkPort = await listen(sink);
  try {
    const port = await freeTcp();
    L.targets.set(70001, { kind: "tcp", targetHost: "127.0.0.1", targetPort: sinkPort, enabled: true });
    await L.edge.apply([{ key: 70001, kind: "tcp", port }]);
    const data = randomBytes(32 * 1024 * 1024);            // more than every kernel buffer on the way can hold
    const c = netConnect({ port, host: "127.0.0.1", allowHalfOpen: true });
    c.on("error", () => {});
    await new Promise((r) => c.on("connect", r));
    for (let i = 0; i < data.length; i += 1 << 20) c.write(data.subarray(i, i + (1 << 20)));       // in pieces, so what's still waiting shows
    c.end();
    await until(() => held, 3000, "the target's connection");
    const rec = L.edge.listeners.get(70001), st = L.stats.get(70001);
    // let it fill whatever the kernels hold, then watch it stand still
    let last = -1;
    await until(async () => { const now = rec.stats.bytesIn; const still = now === last && now > 0; last = now; if (!still) await sleep(150); return still; }, 15000, "the relay to stop reading");
    const samples = [];
    for (let i = 0; i < 10; i++) { samples.push([rec.stats.bytesIn, st.bytesIn]); await sleep(20); }
    for (const [read, flushed] of samples) assert.ok(read - flushed <= L4_WINDOW + 64 * 1024, `the relay holds at most a window (+ one read): ${read - flushed}`);
    assert.equal(samples[0][0], samples.at(-1)[0], "the VPS stopped reading from the player");
    assert.ok(rec.stats.bytesIn < data.length, "and didn't take the transfer in");
    assert.ok(c.writableLength >= 8 * 1024 * 1024, `the rest waits at the player (${c.writableLength} bytes)`);
    assert.ok([...L.edge.mux.streams.values()][0].credit <= 0, "out of credit, so not reading");
    // the target reads again: everything arrives, in order
    const got = [];
    held.on("data", (d) => got.push(d));
    const ended = new Promise((r) => held.on("end", r));
    held.resume();
    await ended;
    assert.equal(sha(Buffer.concat(got)), sha(data), "32 MiB, intact, once the target read again");
    held.end();
  } finally { L.close(); sink.close(); }
});

test("UDP through the stream: sessions per client, big datagrams, idle sessions end, limits and the session cap", async () => {
  const L = await loop({ idleMs: 250 }), echo = await udpEcho();
  const clients = [];
  try {
    const port = await freeUdp();
    L.targets.set(70010, { kind: "udp", targetHost: "127.0.0.1", targetPort: echo.port, enabled: true });
    await L.edge.apply([{ key: 70010, kind: "udp", port, limits: { maxSessions: 3, pps: 1000 } }]);
    for (let i = 0; i < 3; i++) clients.push(await udpClient());
    for (const [i, c] of clients.entries()) for (let j = 0; j < 5; j++) c.send(port, Buffer.from(`client ${i} #${j}`));
    await until(() => clients.every((c) => c.got.length === 5), 3000, "every echo");
    for (const [i, c] of clients.entries()) assert.deepEqual(c.got.map(String).sort(), [0, 1, 2, 3, 4].map((j) => `client ${i} #${j}`), "each gets its own back");
    const rec = L.edge.listeners.get(70010);
    assert.equal(rec.sessions.size, 3);
    // a fourth is over the cap: dropped, and counted
    const extra = await udpClient(); clients.push(extra);
    extra.send(port, Buffer.from("me too"));
    await sleep(150);
    assert.equal(extra.got.length, 0); assert.equal(rec.stats.limited, 1);
    // a big datagram stays one datagram
    const big = randomBytes(60000);
    clients[0].got.length = 0; clients[0].send(port, big);
    await until(() => clients[0].got.length === 1, 3000, "the big echo");
    assert.ok(clients[0].got[0].equals(big));
    // idle: the sessions end on the VPS and at home (its sockets close)
    await until(() => rec.sessions.size === 0, 3000, "idle sessions to end");
    await until(() => L.stats.get(70010).open === 0 && L.home.mux.streams.size === 0, 3000, "home to let go");
    assert.equal(L.stats.get(70010).total, 3);
    // and a new datagram is a new session that works
    extra.send(port, Buffer.from("now?"));
    await until(() => extra.got.length === 1, 3000, "a new session");
    assert.equal(String(extra.got[0]), "now?");
    assert.equal(L.stats.get(70010).total, 4);
    // datagrams a second per session: past that, dropped
    await L.edge.apply([{ key: 70010, kind: "udp", port, limits: { pps: 5 } }]);
    const burst = clients[1]; burst.got.length = 0;
    const dropped = rec.stats.dropped;
    for (let i = 0; i < 40; i++) burst.send(port, Buffer.from(`b${i}`));
    await sleep(300);
    assert.ok(burst.got.length >= 5 && burst.got.length <= 7, `about 5 through (${burst.got.length})`);
    assert.ok(rec.stats.dropped - dropped >= 33, "the rest dropped, and counted");
  } finally { for (const c of clients) c.close(); L.close(); echo.close(); }
});

test("who may connect: allow-lists and bans on the VPS, new connections a minute, at once per address; changes let go of who's out", async () => {
  const L = await loop(), echo = await tcpEcho();
  try {
    const port = await freeTcp(), uport = await freeUdp();
    const ue = await udpEcho();
    L.targets.set(70001, { kind: "tcp", targetHost: "127.0.0.1", targetPort: echo.port, enabled: true });
    L.targets.set(70002, { kind: "udp", targetHost: "127.0.0.1", targetPort: ue.port, enabled: true });
    const table = (allow, limits = {}) => [{ key: 70001, kind: "tcp", port, allow, limits }, { key: 70002, kind: "udp", port: uport, allow }];
    await L.edge.apply(table(["10.9.9.0/24"]));
    assert.match(await tcpTurnedAway(port), /reset|closed/);
    const u = await udpClient();
    u.send(uport, Buffer.from("hi")); await sleep(150);
    assert.equal(u.got.length, 0, "a datagram from outside the list goes nowhere");
    const v = L.edge.view().listeners;
    assert.equal(v[70001].refused, 1); assert.equal(v[70002].refused, 1);
    assert.equal(L.stats.get(70001), undefined, "nothing reached home");
    await L.edge.apply(table(["127.0.0.0/8"]));
    assert.equal(String(await tcpRoundTrip(port, "in")), "in");
    u.send(uport, Buffer.from("hi")); await until(() => u.got.length === 1, 2000, "the echo");
    // banned by the edge: turned away whatever the list says
    L.banned.add("127.0.0.1");
    assert.match(await tcpTurnedAway(port), /reset|closed/);
    L.banned.clear();
    // a list that no longer has them: the open connection is let go
    const open = netConnect({ port, host: "127.0.0.1" }); open.on("error", () => {});
    await new Promise((r) => open.on("connect", r));
    await until(() => L.edge.listeners.get(70001).conns.size === 1, 2000, "the connection");
    const gone = new Promise((r) => open.on("close", r));
    await L.edge.apply(table(["10.0.0.0/8"]));
    await gone;
    // new connections a minute from one address
    await L.edge.apply(table(null, { newPerMin: 3 }));
    for (let i = 0; i < 3; i++) assert.equal(String(await tcpRoundTrip(port, `n${i}`)), `n${i}`);
    assert.match(await tcpTurnedAway(port), /reset|closed/, "the fourth in a minute");
    assert.ok(L.edge.view().listeners[70001].limited >= 1);
    // at once from one address
    await L.edge.apply(table(null, { perIp: 2 }));
    L.edge.listeners.get(70001).rates.clear();
    const held = [];
    for (let i = 0; i < 2; i++) { const c = netConnect({ port, host: "127.0.0.1" }); c.on("error", () => {}); held.push(c); await new Promise((r) => c.on("connect", r)); }
    await until(() => L.edge.listeners.get(70001).conns.size === 2, 2000, "two open");
    assert.match(await tcpTurnedAway(port), /reset|closed/, "a third at once");
    for (const c of held) c.destroy();
    u.close(); ue.close();
  } finally { L.close(); echo.close(); }
});

test("a tunnel taken off closes its port and its connections; no home, no entry; the stream comes back by itself", async () => {
  const L = await loop(), echo = await tcpEcho();
  try {
    const port = await freeTcp();
    L.targets.set(70001, { kind: "tcp", targetHost: "127.0.0.1", targetPort: echo.port, enabled: true });
    await L.edge.apply([{ key: 70001, kind: "tcp", port }]);
    const open = netConnect({ port, host: "127.0.0.1" }); open.on("error", () => {});
    await new Promise((r) => open.on("connect", r));
    await until(() => L.stats.get(70001)?.open === 1, 2000, "home to have it");
    const gone = new Promise((r) => open.on("close", r));
    const v = await L.edge.apply([]);
    assert.deepEqual(v.listeners, {});
    await gone;
    assert.equal(await tcpTurnedAway(port), "refused", "nothing listens there now");
    await until(() => L.stats.get(70001).open === 0, 2000, "home let go too");

    // home away: connections are turned away on the VPS, and counted
    await L.edge.apply([{ key: 70001, kind: "tcp", port }]);
    L.home.want(false);
    await until(() => !L.edge.mux, 2000, "the stream to go");
    assert.match(await tcpTurnedAway(port), /reset|closed/);
    assert.equal(L.edge.view().listeners[70001].offline, 1);
    assert.equal(L.home.view().state, "off");
    L.home.want(true);
    await until(() => L.edge.mux && L.home.mux, 5000, "the stream again");
    assert.equal(String(await tcpRoundTrip(port, "back")), "back");
    // the link drops under it: home dials again by itself
    const links = L.edge.home.links;
    L.edge.mux.socket.destroy();
    await until(() => L.edge.home.links > links && L.home.mux, 8000, "home to dial again");
    assert.equal(String(await tcpRoundTrip(port, "again")), "again");
    // two tables at once (the one kept from before a restart, and home's first): in turn, the last one wins
    const moved = await freeTcp();
    const [first, last] = await Promise.all([L.edge.apply([{ key: 70001, kind: "tcp", port }]), L.edge.apply([{ key: 70001, kind: "tcp", port: moved }])]);
    assert.deepEqual([first.listeners[70001].port, last.listeners[70001].port, last.listeners[70001].state], [port, moved, "listening"]);
    assert.equal(await tcpTurnedAway(port), "refused");
    assert.equal(String(await tcpRoundTrip(moved, "moved")), "moved");
  } finally { L.close(); echo.close(); }
});

// ------------------------------------------------------------------ the agent, as shipped, over its signed control API
test("the agent as it's shipped (one file, 1.10): signed table, probe and stream; ports that aren't a tunnel's; it keeps the table across a restart", async () => {
  const code = agentCode();
  assert.doesNotMatch(code, /from "\.\/l4\.mjs"/, "no import of a file the VPS doesn't have");
  assert.match(code, /export class L4Edge/);
  assert.match(code, new RegExp(`export const VERSION = "${AGENT_VERSION.replace(/\./g, "\\.")}"`));
  const dir = tmp(), file = join(dir, "agent.mjs");
  writeFileSync(file, code);
  execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });             // what the agent itself checks before it takes an update
  const shipped = await import(file);
  assert.equal(shipped.VERSION, "1.10.0");
  assert.ok(shipped.FEATURES.includes("l4"));

  const key = randomBytes(32), ctl = await freeTcp(), echo = await tcpEcho(), ue = await udpEcho();
  const cfg = { key: key.toString("base64url"), suffix: ".tunnel.example.com", upstreamPort: await freeTcp(), controlPort: ctl, httpPort: await freeTcp(),
                mode: "caddy", certDir: join(dir, "certs"), reload: false, firewall: false, sshd: false, sshPorts: [22], l4Bind: "127.0.0.1", udpIdleMs: 300 };
  let agent = shipped.startAgent(cfg, { log: () => {} });
  await sleep(100);
  // this machine's end: the link (no ssh here: the agent's control port is what the -L forward reaches)
  const link = new RelayLink({ dataDir: join(dir, "home"), log: () => {} });
  link.state = { ...link.state, key: key.toString("base64url"), vps: { host: "203.0.113.7", port: 22 }, installed: { at: Date.now(), version: "1.10.0", mode: "caddy" } };
  link.localCtl = ctl; link.link = { state: "up", since: Date.now(), error: null };
  link.agent = await link.control("GET", "/status");
  assert.equal(link.agent.version, "1.10.0"); assert.ok(link.can("l4")); assert.equal(link.outdated(), null);
  assert.deepEqual(link.agent.l4, { home: "waiting", listeners: 0 });
  // an agent before this one is sent this one
  assert.equal(new RelayLink({ dataDir: join(dir, "x"), log: () => {} }).outdated.call({ agent: { version: "1.8.0", features: ["update"] }, can: (f) => f === "update" }), "update");

  const tm = new TunnelManager({ dataDir: join(dir, "burrow"), domain: { mainHost: "dash.example.com", tunnelId: "t-1", cert: "/nonexistent" }, quick: null, forbiddenPorts: [], log: () => {},
                                 naming: { mode: "wildcard", prefix: "tunnel", certs: "worker" } });
  tm.l4Env = () => ({ host: "203.0.113.7", sshPort: 22, reserved: [ctl, cfg.upstreamPort, cfg.httpPort] });
  tm.beforeL4 = async ({ kind, publicPort }) => { const r = await link.probeL4(kind, publicPort); if (!r.free && r.tunnel == null) throw new Error(r.why); };
  const home = new L4Home({ dial: () => link.dialL4(), target: (k) => tm.l4Target(k), stats: (k) => tm.l4Live(k), log: () => {} });
  const busy = netServer(), busyPort = await listen(busy);
  try {
    const tport = await freeTcp(), uport = await freeUdp();
    const mc = await tm.create({ kind: "tcp", publicPort: tport, targetPort: echo.port, access: "public", name: "Minecraft", sub: "mc" });
    const wg = await tm.create({ kind: "udp", publicPort: uport, targetPort: ue.port, allow: ["127.0.0.0/8"], name: "WireGuard" });
    await assert.rejects(tm.create({ kind: "tcp", publicPort: busyPort, access: "public" }), /Something else on your VPS uses port/, "the VPS said that port is somebody else's");
    assert.equal(tm.listL4().length, 2, "and nothing was kept");
    let r = await link.syncL4(tm.l4Table());
    tm.setL4Agent(r);
    assert.equal(r.listeners[mc.port].state, "listening"); assert.equal(r.listeners[wg.port].state, "listening");
    assert.equal(tm.l4Summary(tm.l4.get(mc.port)).listener.state, "listening");
    // what never becomes a tunnel's port, said by the agent itself
    const bad = await link.control("POST", "/l4", { tunnels: [{ key: 1, kind: "tcp", port: 443 }, { key: 2, kind: "tcp", port: 22 }, { key: 3, kind: "tcp", port: ctl }, { key: 4, kind: "tcp", port: busyPort }, { key: 5, kind: "udp", port: 2200 }], reserved: [2200] });
    assert.match(bad.listeners[1].error, /HTTPS/); assert.match(bad.listeners[2].error, /SSH/); assert.match(bad.listeners[3].error, /relay's own/);
    assert.match(bad.listeners[4].error, /Something else on your VPS uses port \d+\/tcp/); assert.match(bad.listeners[5].error, /SSH port, which your Aegis's link uses/);
    assert.equal(busy.listening, true, "what something else holds stays theirs");
    assert.deepEqual(await link.probeL4("tcp", busyPort).then((x) => x.free), false);
    assert.deepEqual(await link.probeL4("udp", await freeUdp()), { free: true });
    r = await link.syncL4(tm.l4Table()); tm.setL4Agent(r);
    // nobody but this Aegis opens the stream
    await assert.rejects(dialAgent({ port: ctl, sign: (m, u) => sign(randomBytes(32), { host: "agent", ip: "-", method: m, url: u }) }), (e) => e.status === 401 && /not signed/.test(e.message));
    await assert.rejects(dialAgent({ port: ctl, path: "/l4/other", sign: (m, u) => sign(key, { host: "agent", ip: "-", method: m, url: u }) }), (e) => e.status === 404);

    home.want(true);
    await until(() => home.mux, 5000, "the stream through the control port");
    assert.equal(String(await tcpRoundTrip(tport, "steve joined")), "steve joined");
    const u = await udpClient();
    u.send(uport, Buffer.from("handshake")); await until(() => u.got.length === 1, 3000, "the UDP echo");
    let s = tm.l4Summary(tm.l4.get(mc.port));
    assert.equal(s.address, `203.0.113.7:${tport}`); assert.equal(s.target, `tcp://127.0.0.1:${echo.port}`);
    assert.equal(s.live.total, 1); assert.equal(s.live.bytesIn, 12); assert.equal(s.live.bytesOut, 12);
    assert.equal(tm.details(wg.port).clientList[0].ip, "127.0.0.1", "who used it");
    // the WireGuard session goes idle and ends at both ends
    await until(() => tm.l4Live(wg.port).open === 0, 3000, "the idle session to end at home");
    // taken off: its port closes on the VPS
    await tm.remove(mc.port);
    tm.setL4Agent(await link.syncL4(tm.l4Table()));
    assert.equal(await tcpTurnedAway(tport), "refused");
    assert.deepEqual(JSON.parse(readFileSync(join(dir, "l4.json"), "utf8")).tunnels.map((t) => t.key), [wg.port], "kept for a restart");
    // a restart (an update, say): the UDP port is back before home calls again
    home.want(false); agent.close(); await sleep(100);
    agent = shipped.startAgent(cfg, { log: () => {} });
    await until(async () => (await link.l4Status().catch(() => null))?.listeners?.[wg.port]?.state === "listening", 3000, "the port back after a restart");
    home.want(true);
    await until(() => home.mux, 5000, "the stream again");
    u.got.length = 0; u.send(uport, Buffer.from("again")); await until(() => u.got.length === 1, 3000, "the echo after the restart");
    u.close();
  } finally { home.stop(); agent.close(); echo.close(); ue.close(); busy.close(); tm.stop(); }
});

// ------------------------------------------------------------------ the tunnel manager and its routes
function manager() {
  const tm = new TunnelManager({ dataDir: tmp(), domain: { mainHost: "dash.example.com", tunnelId: "t-1", cert: "/nonexistent" }, quick: null, forbiddenPorts: [4301], log: () => {},
                                 naming: { mode: "wildcard", prefix: "tunnel", certs: "worker" } });
  tm.naming = { ...tm.naming, certs: "self", route: "vps", relay: "203.0.113.7" };
  tm.cfApi = async (method, path, body) => (method === "GET" ? [] : { id: "r1", ...body });
  tm.ensureWildcard = async () => ({ id: "w", name: "*.tunnel.example.com", ready: true });
  tm.detectScheme = async () => "http"; tm.refreshFavicon = () => {}; tm.healthOne = () => {}; tm.dnsAnswers = async () => true;
  return tm;
}

test("the tunnel manager: TCP and UDP tunnels kept apart from websites, checked, listed with live stats, and kept", async () => {
  const tm = manager(), changes = [], asked = [];
  try {
    await assert.rejects(tm.create({ kind: "tcp", publicPort: 25565, access: "public" }), /link one first/, "no VPS, no TCP tunnel");
    tm.l4Env = () => ({ host: "203.0.113.7", sshPort: 2222, reserved: [18450, 18451, 18452] });
    tm.onL4 = () => changes.push(Date.now());
    await assert.rejects(tm.create({ kind: "udp", publicPort: 53, access: "public" }), /below 1024/, "a low port, and nobody to ask the VPS");
    tm.beforeL4 = async (q) => { asked.push(q); if (q.publicPort === 9999) throw new Error("Something else on your VPS uses port 9999/tcp."); };
    const web = await tm.create({ port: 3000, sub: "mc" });
    const mc = await tm.create({ kind: "tcp", publicPort: 25565, targetHost: "192.168.1.20", access: "public", name: "Minecraft", sub: "mc" });
    assert.ok(mc.port > 70000 && mc.port !== web.port);
    assert.deepEqual([mc.kind, mc.address, mc.named, mc.target, mc.access, mc.url, mc.listener.state, mc.live.open],
                     ["tcp", "203.0.113.7:25565", "mc.tunnel.example.com:25565", "tcp://192.168.1.20:25565", "public", null, "pending", 0]);
    assert.deepEqual(asked.at(-1), { kind: "tcp", publicPort: 25565, low: false, key: null }, "the VPS is asked whether the port is free");
    const bedrock = await tm.create({ kind: "udp", publicPort: 25565, targetHost: "192.168.1.20", targetPort: 19132, allow: ["198.51.100.0/24"] });
    assert.equal(bedrock.access, "allowlist", "the same number on UDP is another port");
    const dns = await tm.create({ kind: "udp", publicPort: 53, access: "public", targetHost: "192.168.1.1" });
    assert.equal(asked.at(-1).low, true);
    await assert.rejects(tm.create({ kind: "tcp", publicPort: 25565, access: "public" }), /already "Minecraft"'s/);
    await assert.rejects(tm.create({ kind: "tcp", publicPort: 9999, access: "public" }), /Something else on your VPS/);
    await assert.rejects(tm.create({ kind: "tcp", publicPort: 2222, access: "public" }), /SSH/);
    await assert.rejects(tm.create({ kind: "tcp", publicPort: 18451, access: "public" }), /agent's own/);
    await assert.rejects(tm.create({ kind: "tcp", publicPort: 7000, access: "login" }), /No login is possible/);
    await assert.rejects(tm.create({ kind: "tcp", publicPort: 7000, access: "public", sub: "-x" }), /letters, digits/);
    // a website's name:port on the VPS is taken for TCP
    await tm.create({ port: 5002, parent: web.port, publicPort: 8443 });
    await assert.rejects(tm.create({ kind: "tcp", publicPort: 8443, access: "public" }), /website tunnel's/);
    assert.equal((await tm.create({ kind: "udp", publicPort: 8443, access: "public" })).kind, "udp", "UDP 8443 is free");
    await assert.rejects(tm.create({ port: 5003, parent: web.port, publicPort: 25565 }), /a TCP tunnel's \(Minecraft\)/, "and the other way round");

    // kept apart: websites list, route and match as before
    assert.deepEqual(tm.list().map((t) => t.port), [web.port, 5002]);
    assert.equal(tm.listL4().length, 4);
    assert.equal(tm.matchHost("mc.tunnel.example.com"), web.port, "the TCP tunnel's name routes no website");
    assert.deepEqual(tm.l4Table(), { reserved: [2222], tunnels: tm.listL4().map((t) => ({ key: t.port, kind: t.kind, port: t.publicPort, allow: t.access === "public" ? null : t.allow, limits: t.limits })) });

    // changes
    await assert.rejects(tm.update(mc.port, { kind: "udp" }), /can't change/);
    await assert.rejects(tm.update(mc.port, { access: "password", password: "x" }), /No login is possible/);
    const n = asked.length;
    let u = await tm.update(mc.port, { name: "Survival", allow: ["203.0.113.0/24"] });
    assert.deepEqual([u.name, u.access, u.allow, asked.length], ["Survival", "allowlist", ["203.0.113.0/24"], n], "the same port isn't asked about again");
    u = await tm.update(mc.port, { publicPort: 25566, limits: { maxSessions: 20 } });
    assert.deepEqual([u.publicPort, u.limits.maxSessions, u.limits.pps, asked.at(-1).key], [25566, 20, L4_LIMITS.pps, mc.port]);
    await assert.rejects(tm.update(mc.port, { allow: [] }), /at least one/);
    u = await tm.update(mc.port, { enabled: false });
    assert.equal(u.listener.state, "off");
    assert.ok(!tm.l4Table().tunnels.some((t) => t.key === mc.port), "off: not on the VPS");
    await tm.update(mc.port, { enabled: true });
    // what the VPS said, on each summary
    tm.setL4Agent({ home: { state: "up" }, listeners: { [mc.port]: { kind: "tcp", port: 25566, state: "listening", error: null, open: 2, conns: 9, refused: 3, limited: 1, offline: 0, dropped: 0, bytesIn: 10, bytesOut: 20, last: 5 } } });
    const sm = tm.listL4().find((t) => t.port === mc.port);
    assert.deepEqual([sm.listener.state, sm.listener.refused, sm.listener.open], ["listening", 3, 2]);
    assert.equal(tm.listL4().find((t) => t.port === dns.port).listener.state, "pending");
    tm.setL4Agent({ error: "the agent on 203.0.113.7 is 1.8.0" });
    assert.match(tm.listL4()[0].listener.error, /1\.8\.0/);
    // kept across a restart, under their own key
    tm.save();
    const saved = JSON.parse(readFileSync(join(tm.dataDir, "tunnels.json"), "utf8"));
    assert.deepEqual(saved.tunnels.map((t) => t.port), [web.port, 5002], "an older Aegis reading this sees websites only");
    assert.equal(saved.l4.length, 4);
    const again = new TunnelManager({ dataDir: tm.dataDir, domain: { mainHost: "dash.example.com", tunnelId: "t-1", cert: "/nonexistent" }, quick: null, forbiddenPorts: [], log: () => {} });
    assert.deepEqual(again.listL4().map((t) => [t.port, t.kind, t.publicPort]), tm.listL4().map((t) => [t.port, t.kind, t.publicPort]));
    again.stop();
    // keys never collide with sites, clones and mirrors
    assert.ok(!tm.l4.has(tm.freeKey()) && !tm.tunnels.has(tm.freeKey()));
    const before = changes.length;
    assert.deepEqual(await tm.remove(bedrock.port), { removed: bedrock.port, dns: "none" });
    assert.equal(changes.length, before + 1, "the agent hears of it");
    assert.equal(tm.listL4().length, 3);
  } finally { tm.stop(); }
});

test("the routes: POST/PATCH/DELETE /tunnels take TCP and UDP, GET lists them apart, and access is said plainly", async () => {
  const tm = manager();
  tm.l4Env = () => ({ host: "2001:db8::7", sshPort: 22, reserved: [] });
  tm.beforeL4 = async () => {};
  const kicked = [];
  tm.l4Kick = (k, ip) => { kicked.push([k, ip]); return 1; };
  // Burrow's routes, on a stand-in for the rest of Burrow
  const B = { on: true, tunnels: tm, standby: null, sitesAllowed: () => false, peekIp: () => null };
  const call = (method, path, body) => Burrow.prototype.handle.call(B, method, path, async () => body || {});
  try {
    // (the socket and the dashboard turn a throw into a 400 with this message)
    await assert.rejects(call("POST", "/tunnels", { kind: "tcp", publicPort: 2456, access: "login" }), (e) => e.message === L4_NO_LOGIN);
    let r = await call("POST", "/tunnels", { kind: "udp", publicPort: 2456, targetHost: "192.168.1.30", targetPort: 2456, access: "public", name: "Valheim" });
    assert.equal(r.status, 200);
    const key = r.json.port;
    assert.equal(r.json.address, "[2001:db8::7]:2456", "an IPv6 VPS in brackets");
    const list = await call("GET", "/tunnels");
    assert.deepEqual(list.json.tunnels, [], "websites only");
    assert.deepEqual(list.json.l4.map((t) => t.port), [key]);
    const l4 = await call("GET", "/tunnels/l4");
    assert.deepEqual([l4.json.tunnels.length, l4.json.vps, l4.json.note === L4_NO_LOGIN, l4.json.defaults.maxSessions], [1, "2001:db8::7", true, L4_LIMITS.maxSessions]);
    const d = await call("GET", `/tunnels/${key}`);
    assert.deepEqual([d.json.kind, d.json.clientList, d.json.note === L4_NO_LOGIN], ["udp", [], true]);
    r = await call("PATCH", `/tunnels/${key}`, { allow: ["192.0.2.0/24"] });
    assert.deepEqual([r.status, r.json.access], [200, "allowlist"]);
    r = await call("POST", `/tunnels/${key}/kick`, { ip: "192.0.2.9" });
    assert.deepEqual([r.json.kicked, kicked], [1, [[key, "192.0.2.9"]]]);
    assert.equal((await call("GET", `/tunnels/${key}/favicon`)).status, 404);
    r = await call("DELETE", `/tunnels/${key}`);
    assert.deepEqual(r.json, { removed: key, dns: "none" });
    assert.equal((await call("GET", `/tunnels/${key}`)).status, 404);
    assert.ok(existsSync(join(tm.dataDir, "tunnels.json")));
  } finally { tm.stop(); }
});
