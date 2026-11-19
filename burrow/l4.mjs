// Burrow, layer 4: raw TCP and UDP tunnels (kind "tcp" and "udp"), through your
// VPS. Cloudflare can't carry raw TCP or UDP publicly, so these always go through
// Aegis Relay (burrow/relaylink.mjs, agent 1.9+): its agent listens on the
// tunnel's public port there, and every connection, or every UDP session, comes
// home over one stream inside the SSH link (relay/l4.mjs has the frames and the
// VPS's side). This file is the home side: it keeps that stream up while it's
// needed, and connects each stream to the tunnel's target on this machine or the
// LAN, never anywhere the agent names.
//
// A tunnel:  {port: its key (70001…), kind: "tcp" | "udp", publicPort, targetHost,
//             targetPort, access: "public" | "allowlist", allow: [cidr…], limits, name, sub}
// It answers at <vps>:<publicPort>; with the wildcard pointed at the VPS also at
// <sub>.<zone>:<publicPort> (a DNS name is only an address: any port works on it).
//
// No login is possible for raw TCP or UDP: there's no page to show one on. So a
// tunnel is public, or open only to a list of addresses, checked on the VPS
// before anything reaches this machine, with limits on how many connect and how
// fast (relay/l4.mjs).

import { connect as netConnect, isIP } from "node:net";
import { createSocket } from "node:dgram";
import { lookup } from "node:dns";
import { request as httpRequest } from "node:http";
import { L4Mux, l4Pipe, cleanCidrs, cleanL4Limits, L4_LIMITS } from "../relay/l4.mjs";

export { L4_LIMITS };
export const L4_NO_LOGIN = "No login is possible for raw TCP or UDP (there's no page to show one on): such a tunnel is public, " +
  "or open only to a list of addresses (CIDRs, like 203.0.113.0/24), checked on your VPS before anything reaches this machine.";
export const L4_NO_VPS = "TCP and UDP tunnels go through your VPS (Cloudflare can't carry raw TCP or UDP publicly): " +
  "link one first under Settings → Domain → Your VPS.";
const UDP_IDLE_MS = 120000;           // the agent ends idle sessions at 60 s; this is in case its word never came
const CONNECT_MS = 10000;
const MAX_PEERS = 500;

// A TCP or UDP tunnel's settings, checked: a new one (was = null) or a change to
// one (spec holds only what changes). env: {sshPort, reserved: [ports]}: the VPS's
// SSH port and the relay agent's own. taken(kind, port) -> why it's taken, or null.
// -> {kind, publicPort, targetHost, targetPort, access, allow, limits, name, low}
export function cleanL4(spec, was, { env = {}, taken = () => null } = {}) {
  const has = (k) => spec[k] !== undefined;
  if (was && has("kind") && spec.kind !== was.kind) throw new Error("A tunnel's kind (tcp or udp) can't change: make a new one.");
  const kind = was ? was.kind : spec.kind;
  if (kind !== "tcp" && kind !== "udp") throw new Error("kind is tcp or udp.");
  const publicPort = Number(has("publicPort") ? spec.publicPort : was?.publicPort);
  if (!Number.isInteger(publicPort) || publicPort < 1 || publicPort > 65535) throw new Error("Pick the public port on your VPS: 1024 to 65535 (or a lower one, if it's free there).");
  if (publicPort === 80 || publicPort === 443) throw new Error(`Port ${publicPort} is your VPS's web traffic (the tunnels' HTTPS): pick another.`);
  if (publicPort === Number(env.sshPort || 22)) throw new Error(`Port ${publicPort} is your VPS's SSH, which this machine's link to it uses: pick another.`);
  if ((env.reserved || []).includes(publicPort)) throw new Error(`Port ${publicPort} is the relay agent's own: pick another.`);
  const clash = taken(kind, publicPort);
  if (clash) throw new Error(clash);
  const targetHost = String((has("targetHost") ? spec.targetHost : was?.targetHost) || "127.0.0.1").trim().replace(/^\[(.*)\]$/, "$1") || "127.0.0.1";
  if (!/^[a-zA-Z0-9.:-]{1,253}$/.test(targetHost)) throw new Error("That target host does not look right.");
  const targetPort = Number((has("targetPort") ? spec.targetPort : was?.targetPort) || publicPort);
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) throw new Error("Target port must be 1-65535.");
  // who may connect: said outright, implied by a list, or as it was
  if (spec.access === "login" || spec.access === "password") throw new Error(L4_NO_LOGIN);
  const listGiven = has("allow") && Array.isArray(spec.allow) && spec.allow.length > 0;
  const access = has("access") ? spec.access : listGiven ? "allowlist" : was?.access;
  if (access !== "public" && access !== "allowlist") throw new Error(`Say who may connect: access "public", or an allow-list (allow: ["203.0.113.0/24", …]). ${L4_NO_LOGIN}`);
  const allow = access === "public" ? [] : cleanCidrs(has("allow") ? spec.allow : was?.allow || []);
  if (access === "allowlist" && !allow.length) throw new Error("An allow-list needs at least one address or range, like 203.0.113.7 or 203.0.113.0/24.");
  const limits = cleanL4Limits(has("limits") ? { ...(was?.limits || {}), ...(spec.limits || {}) } : was?.limits);
  const name = String((has("name") ? spec.name : was?.name) || "").slice(0, 60);
  return { kind, publicPort, targetHost, targetPort, access, allow, limits, name, low: publicPort < 1024 };
}

// Dial the agent's control port (through the link's -L forward) and turn a signed
// GET /l4/link into the stream. sign(method, url) -> the x-aegis-relay header.
export function dialAgent({ port, sign, host = "127.0.0.1", path = "/l4/link", timeout = CONNECT_MS }) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host, port, path, method: "GET", agent: false, timeout,
      headers: { connection: "Upgrade", upgrade: "aegis-l4", "x-aegis-relay": sign("GET", path) } });
    req.on("upgrade", (res, sock, head) => {
      sock.setTimeout(0);
      if (head?.length) sock.unshift(head);
      resolve(sock);
    });
    req.on("response", (res) => {
      let b = "";
      res.on("data", (d) => { b += d; });
      res.on("end", () => {
        let j = null; try { j = JSON.parse(b); } catch { /* not JSON */ }
        const e = new Error(j?.error || (res.statusCode === 404 ? "the agent has no TCP/UDP tunnels (it needs 1.9)" : `HTTP ${res.statusCode}`));
        e.status = res.statusCode; reject(e);
      });
    });
    req.on("timeout", () => req.destroy(new Error("the agent didn't answer")));
    req.on("error", reject);
    req.end();
  });
}

// The stream home, kept up while wanted, and what comes through it.
//   dial()       -> a socket speaking the frames (dialAgent through the link)
//   target(key)  -> the tunnel's settings, or null (gone, or switched off)
//   stats(key)   -> the tunnel's live counters (tunnels.mjs l4Live), changed in place
export class L4Home {
  constructor({ dial, target, stats = () => null, log = console.log, pingMs = 15000 }) {
    Object.assign(this, { dial, target, stats, log, pingMs });
    this.wanted = false; this.mux = null; this.dialing = false; this.timer = null; this.backoff = 1000;
    this.state = { state: "off", since: Date.now(), error: null, links: 0 };
    this.sweep = setInterval(() => this.tick(), 15000);
    this.sweep.unref?.();
  }
  want(on) {
    this.wanted = !!on;
    if (this.wanted && !this.mux && !this.dialing && !this.timer) this.connect();
    if (!this.wanted) {
      clearTimeout(this.timer); this.timer = null;
      if (this.mux) this.mux.close("not needed now");
      if (this.state.state !== "off") this.state = { ...this.state, state: "off", since: Date.now(), error: null };
    }
  }
  async connect() {
    this.timer = null;
    if (!this.wanted || this.mux || this.dialing) return;
    this.dialing = true;
    if (this.state.state !== "down") this.state = { ...this.state, state: "connecting", since: Date.now() };
    try {
      const sock = await this.dial();
      if (!this.wanted) { sock.destroy(); return; }
      const mux = new L4Mux(sock, { side: "home", pingMs: this.pingMs });
      this.mux = mux; this.backoff = 1000;
      this.state = { state: "up", since: Date.now(), error: null, links: this.state.links + 1 };
      this.log("l4: the stream to your VPS is up");
      mux.on("open", (s, info) => this.accept(mux, s, info));
      mux.on("close", (why) => {
        if (this.mux !== mux) return;
        this.mux = null;
        this.state = { ...this.state, state: this.wanted ? "down" : "off", since: Date.now(), error: this.wanted ? why : null };
        if (this.wanted) { this.log(`l4: the stream to your VPS dropped (${why}); again in ${Math.round(this.backoff / 1000)}s`); this.retry(); }
      });
    } catch (e) {
      this.state = { ...this.state, state: "down", since: Date.now(), error: e.message };
      this.retry();
    } finally { this.dialing = false; }
  }
  retry() {
    if (!this.wanted || this.timer) return;
    this.timer = setTimeout(() => this.connect(), this.backoff);
    this.timer.unref?.();
    this.backoff = Math.min(30000, this.backoff * 2);
  }

  // a new connection or session from the VPS: to this tunnel's own target, or refused
  accept(mux, s, info) {
    const key = Number(info?.tunnel), t = Number.isInteger(key) ? this.target(key) : null;
    if (!t || t.kind !== info.kind) return mux.reset(s, "no such tunnel here");
    const st = this.stats(key) || { open: 0, total: 0, bytesIn: 0, bytesOut: 0, failed: 0, dropped: 0, last: null, peers: new Map() };
    const ip = String(info.peer || "").replace(/^\[?([^\]]*?)\]?:\d+$/, "$1");
    const peer = this.peer(st, ip);
    st.open++; st.total++; st.last = Date.now(); peer.open++; peer.total++;
    s.l4 = { key, ip };
    let ended = false;
    const end = () => { if (ended) return; ended = true; st.open--; peer.open--; peer.last = Date.now(); };
    const tally = {
      wrote: (n) => { st.bytesIn += n; peer.bytesIn += n; st.last = peer.last = Date.now(); },     // from the player, on to the target
      read: (n) => { st.bytesOut += n; peer.bytesOut += n; st.last = peer.last = Date.now(); },    // from the target, back to the player
    };
    if (t.kind === "tcp") return this.tcp(mux, s, t, st, tally, end);
    this.udp(mux, s, t, st, tally, end);
  }
  tcp(mux, s, t, st, tally, end) {
    const sock = netConnect({ host: t.targetHost, port: t.targetPort, allowHalfOpen: true });
    let connected = false;
    sock.setTimeout(CONNECT_MS, () => { if (!connected) { st.failed++; mux.reset(s, `${t.targetHost}:${t.targetPort} didn't answer`); sock.destroy(); } });
    sock.once("connect", () => { connected = true; sock.setTimeout(0); sock.setKeepAlive(true, 30000); sock.setNoDelay(true); });
    sock.on("error", (e) => { if (!connected && !s.dead) { st.failed++; mux.reset(s, `${t.targetHost}:${t.targetPort}: ${e.code || e.message}`); } });
    sock.on("close", end);
    l4Pipe(mux, s, sock, tally);
  }
  udp(mux, s, t, st, tally, end) {
    // a socket of its own per session, so the target's replies find their way back
    const queue = [];
    let u = null, ready = false;
    s.last = Date.now();
    s.ondgram = (buf) => {
      s.last = Date.now();
      if (!ready) { if (queue.length < 64) queue.push(buf); else st.dropped++; return; }
      u.send(buf, (err) => { if (!err) tally.wrote(buf.length); });
    };
    const done = () => { if (u) { try { u.close(); } catch { /* closed */ } u = null; } end(); };
    s.onrst = done;
    const host = t.targetHost.replace(/^\[(.*)\]$/, "$1");
    const go = (addr) => {
      if (s.dead) return end();
      u = createSocket(isIP(addr) === 6 ? "udp6" : "udp4");
      u.on("error", (e) => { if (!s.dead) mux.reset(s, `${t.targetHost}:${t.targetPort}: ${e.code || e.message}`); });
      u.on("message", (m) => {
        s.last = Date.now();
        tally.read(m.length);
        if (!mux.dgram(s, m)) st.dropped++;
      });
      u.connect(t.targetPort, addr, () => {
        ready = true;
        for (const b of queue.splice(0)) u.send(b, (err) => { if (!err) tally.wrote(b.length); });
      });
    };
    if (isIP(host)) go(host);
    else lookup(host, (err, addr) => { if (err) { st.failed++; mux.reset(s, `${host}: ${err.code || err.message}`); return; } go(addr); });
  }
  peer(st, ip) {
    let p = st.peers.get(ip);
    if (!p) {
      if (st.peers.size >= MAX_PEERS) { const oldest = [...st.peers.values()].filter((x) => !x.open).sort((a, b) => a.last - b.last)[0]; if (oldest) st.peers.delete(oldest.ip); }
      p = { ip, first: Date.now(), last: Date.now(), open: 0, total: 0, bytesIn: 0, bytesOut: 0 };
      st.peers.set(ip, p);
    }
    return p;
  }
  // a UDP session the agent forgot to end (its word lost with a link that dropped)
  tick() {
    if (!this.mux) return;
    const now = Date.now();
    for (const s of [...this.mux.streams.values()]) if (s.info?.kind === "udp" && now - (s.last || 0) > UDP_IDLE_MS) this.mux.reset(s, "idle");
  }
  // drop one tunnel's connections and sessions (one address's, or all) -> how many
  kick(key, ip) {
    if (!this.mux) return 0;
    let n = 0;
    for (const s of [...this.mux.streams.values()]) if (s.l4?.key === key && (!ip || s.l4.ip === ip)) { this.mux.reset(s, "kicked"); n++; }
    return n;
  }
  view() { return { ...this.state, wanted: this.wanted, streams: this.mux ? this.mux.streams.size : 0 }; }
  stop() { this.want(false); clearInterval(this.sweep); }
}
