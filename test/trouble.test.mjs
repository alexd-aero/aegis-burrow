// When something is in the way: the pages (relay/pages.mjs), what each failure of an
// app means (burrow/trouble.mjs) and trace IDs (aegis/trace.mjs), from the VPS to home.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { errorPage, traceId, TRACE_RE, PAGE_JS } from "../relay/pages.mjs";
import { sign, startAgent, PAGE_CSP, visitorStep } from "../relay/agent.mjs";
import { agentCode } from "../burrow/relaylink.mjs";
import { appTrouble } from "../burrow/trouble.mjs";
import { Traces, newTrace, cleanTrace, tracePage } from "../aegis/trace.mjs";

const listen = (s) => new Promise((r) => s.listen(0, "127.0.0.1", () => r(s.address().port)));

test("trace IDs: their shape, all different, and read back however they're typed", () => {
  const seen = new Set();
  for (let i = 0; i < 5000; i++) { const id = traceId(randomBytes(8)); assert.match(id, TRACE_RE); seen.add(id); }
  assert.equal(seen.size, 5000);
  assert.equal(cleanTrace("k7m2 9xq4 tdhw"), "K7M2-9XQ4-TDHW");
  assert.equal(cleanTrace("K7M29XQ4TDHW"), "K7M2-9XQ4-TDHW");
  assert.equal(cleanTrace("O7M2-9XQ4-TDHI"), "07M2-9XQ4-TDH1", "O is 0, I is 1");
  for (const bad of ["", null, "K7M2", "../../etc", "K7M2-9XQ4-TDHW-1"]) assert.equal(cleanTrace(bad), null);
});

test("the page: everything it's given is text, not markup, and its script matches the policy", () => {
  const x = '<img src=x onerror=alert(1)>"\'';
  const h = errorPage({ code: "APP-STOPPED", title: x, text: x, host: x, trace: "K7M2-9XQ4-TDHW", way: [{ icon: "app", name: x, sub: x, state: "bad" }], facts: [[x, x]], auto: 6 });
  assert.ok(!h.includes("<img src=x"), "escaped everywhere");
  assert.match(h, /K7M2-9XQ4-TDHW/); assert.match(h, /<noscript><meta http-equiv="refresh" content="6">/);
  assert.ok(!/For you, the owner/.test(h));
  assert.ok(PAGE_CSP.includes(`'sha256-${createHash("sha256").update(PAGE_JS).digest("base64")}'`), "the one script it runs is the one allowed");
  assert.ok(h.includes(`<script>${PAGE_JS}</script>`));
  assert.doesNotThrow(() => new Function(PAGE_JS));
});

test("what went wrong with an app, in words; addresses and ports only in the owner's part", () => {
  const at = { scheme: "http", host: "192.168.1.50", port: 8080 };
  const code = (c, m = c) => Object.assign(new Error(m), { code: c });
  for (const [e, want] of [[code("ECONNREFUSED"), "APP-STOPPED"], [new Error("timeout"), "APP-SLOW"], [code("EHOSTUNREACH"), "APP-UNREACHABLE"], [code("ENOTFOUND"), "APP-NOT-FOUND"],
    [code("HPE_INVALID_CONSTANT"), "APP-MISMATCH"], [code("CERT_HAS_EXPIRED"), "APP-CERTIFICATE"], [code("ECONNRESET", "socket hang up"), "APP-HUNG-UP"], [code("EWHATEVER"), "APP-FAILED"]]) {
    const o = appTrouble(e, at);
    assert.equal(o.code, want);
    assert.ok(!/192\.168|8080|E[A-Z]{4}/.test(`${o.title} ${o.text} ${o.sub}`), `${want}: nothing about the inside`);
    assert.match(o.owner.text, /192\.168\.1\.50/, `${want}: the owner sees where`);
  }
  assert.ok(!appTrouble(code("ECONNREFUSED"), { ...at, host: "<b>" }).owner.text.includes("<b>"));
});

test("kept: failures for a week, over a restart; never the query", () => {
  const d = mkdtempSync(join(tmpdir(), "traces-")), file = join(d, "t.json");
  try {
    const t = new Traces({ file }), a = newTrace(), b = newTrace(), old = newTrace(), now = Date.now();
    t.add({ id: a, t: now, status: 200, host: "a.example.com", path: "/" });
    t.add({ id: b, t: now, status: 502, code: "APP-STOPPED", host: "a.example.com", path: "/x" });
    t.add({ id: old, t: now - 8 * 864e5, status: 502, code: "APP-STOPPED", host: "a.example.com", path: "/" });
    assert.equal(t.get(a).status, 200);
    assert.deepEqual(t.failures().map((r) => r.id), [b]);
    t.stop();
    const u = new Traces({ file });
    assert.equal(u.get(b).code, "APP-STOPPED"); assert.equal(u.get(a), null, "good visits aren't written down"); assert.equal(u.get(old), null);
    writeFileSync(file, "{broken"); assert.deepEqual(new Traces({ file }).failures(), []);
    const page = tracePage({ title: "Aegis", q: "x", r: { ...t.get(b), ip: "203.0.113.9", via: "relay", method: "GET", ua: "<script>1</script>", why: "<b>", stop: "app", app: "<i>Notes", ms: 3 }, list: [], step: visitorStep, doors: () => [] });
    assert.ok(!/<b>\s*<\/|<i>Notes|<script>1/.test(page)); assert.match(page, /Notes wasn(&#39;|')t running/);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("the relay gives each visit its ID and sends it home; a visitor can't bring their own; home gone, the relay remembers", async () => {
  const d = mkdtempSync(join(tmpdir(), "relay-trace-")), key = randomBytes(32), seen = [];
  const home = createServer((q, r) => { seen.push(q.headers); r.end("hi"); }), upstreamPort = await listen(home);
  const free = async () => { const s = createServer(), p = await listen(s); await new Promise((r) => s.close(r)); return p; };
  const controlPort = await free();
  const agent = startAgent({ key: key.toString("base64url"), suffix: ".tunnel.example.com", upstreamPort, controlPort, httpPort: await free(), mode: "caddy", certDir: join(d, "certs"),
                             caddySite: join(d, "caddy", "aegis-relay.caddy"), replaces: join(d, "old.caddy"), reload: false }, { log: () => {} });
  await new Promise((r) => setTimeout(r, 100));
  const port = agent.front.address().port;
  const get = (p, headers = {}, method = "GET", to = port) => new Promise((ok, no) => { const r = request({ host: "127.0.0.1", port: to, path: p, method, headers }, (x) => { let b = ""; x.on("data", (c) => { b += c; }); x.on("end", () => ok({ status: x.statusCode, h: x.headers, body: b })); }); r.on("error", no); r.end(); });
  const visit = (p, h = {}, m) => get(p, { host: "notes.tunnel.example.com", "x-aegis-client": "203.0.113.9", accept: "text/html", ...h }, m);
  try {
    assert.equal((await visit("/x?token=1", { "x-aegis-relay-trace": "AAAA-AAAA-AAAA" })).body, "hi");
    const id = seen[0]["x-aegis-relay-trace"];
    assert.match(id, TRACE_RE); assert.notEqual(id, "AAAA-AAAA-AAAA", "ours, not the visitor's");
    home.closeAllConnections(); await new Promise((r) => home.close(r));
    const r = await visit("/y?token=1");
    assert.equal(r.status, 502); assert.match(r.h["x-aegis-page"], /^HOME-/); assert.ok(r.body.includes(r.h["x-aegis-trace"]));
    assert.ok(!/token=1|127\.0\.0\.1/.test(r.body));
    const ask = (q) => { const url = `/trace?id=${q}`; return get(url, { "x-aegis-relay": sign(key, { host: "agent", ip: "-", method: "GET", url }) }, "GET", controlPort); };
    const kept = JSON.parse((await ask(r.h["x-aegis-trace"])).body), t = kept.trace || kept;
    assert.equal(t.ip, "203.0.113.9"); assert.equal(t.path, "/y"); assert.match(t.code, /^HOME-/);
    assert.equal((await get("/trace?id=" + r.h["x-aegis-trace"], {}, "GET", controlPort)).status, 401, "only your Aegis may ask");
    const h = await visit("/y", {}, "HEAD");
    assert.equal(h.body, ""); assert.match(h.h["x-aegis-page"], /^HOME-/);
    const j = JSON.parse((await visit("/y", { accept: "application/json" })).body);
    assert.match(j.code, /^HOME-/); assert.match(j.trace, TRACE_RE);
  } finally { agent.close(); home.close(); rmSync(d, { recursive: true, force: true }); }
});

test("the agent still ships as one file, with the pages in it", () => {
  const code = agentCode();
  assert.ok(code.includes("export function errorPage") || code.includes("function errorPage"));
  assert.ok(!/from "\.\.?\//.test(code), "nothing left to import from beside it");
});

test("a page that swapped in without the sealing script loads it by itself", () => {
  const common = readFileSync(new URL("../public/common.js", import.meta.url), "utf8");
  assert.match(common, /export async function seal/);
  for (const f of ["tunnels.js", "settings.js", "welcome.js"]) assert.ok(!readFileSync(new URL(`../public/${f}`, import.meta.url), "utf8").includes("window.AegisSeal"), `${f} goes through seal()`);
});
