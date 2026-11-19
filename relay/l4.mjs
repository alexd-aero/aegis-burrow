// Aegis Relay, layer 4 (agent 1.9+): raw TCP and UDP through your VPS, for what
// isn't a website (game servers, SSH, WireGuard, Minecraft). Cloudflare can't
// carry raw TCP or UDP publicly; a VPS of yours can.
//
//   a player ──TCP or UDP──▶ the VPS, <public port> (L4Edge, below, in the agent)
//            ──▶ one multiplexed stream inside the SSH link the relay already has
//            ──▶ your Aegis (burrow/l4.mjs), which connects to the tunnel's target
//
// The stream: your Aegis dials the agent's control port through the link's -L
// forward (the way every signed control call goes) and asks for an upgrade,
// GET /l4/link, signed like any other control call. So sshd and the aegis-relay
// user's two forwards stay exactly as they are, and only your Aegis can open it.
// One stream at a time: a new one takes the place of the old.
//
// Frames, both ways: type (1 byte), stream id (4, big-endian), length (4), payload.
//   HELLO   id 0, JSON {v, side}: the first frame each way
//   OPEN    agent -> home: a new connection or UDP session, JSON {kind, tunnel, peer}
//   DATA    bytes of a TCP stream (cut to L4_CHUNK)
//   WINDOW  credit (u32): the receiver wrote that many bytes on; send that many more
//   FIN     no more bytes from this side (TCP's half-close)
//   RST     the stream is gone (an error, a refusal, a session gone idle): why, in words
//   DGRAM   one UDP datagram, whole
//   PING / PONG  id 0, the payload echoed: is the other end still there
// A type this side doesn't know is skipped, so a later version can add one.
// Only the agent opens streams, and home connects only to targets of its own
// tunnels (it never takes a host or port from the agent).
//
// Flow control: a TCP stream may have L4_WINDOW bytes in flight each way. A
// sender out of credit stops reading its socket (TCP's own backpressure carries
// that back to the player, or to the target), and the receiver gives credit back
// once the bytes are written out of its socket: one slow player can't fill the
// link for everyone else, and neither end holds more than a window per stream.
// Datagrams get no credit: UDP may drop, so they are dropped (and counted) when
// the link is backed up, never queued without end.
//
// Who may connect is decided on the VPS, before anything reaches home. No login
// is possible for raw TCP or UDP, so a tunnel is public, or open to a list of
// addresses (CIDRs). Every tunnel has limits too: how many at once (in all, and
// from one address), how many new ones a minute from one address, and, for UDP,
// datagrams a second per session. Addresses the edge has banned (POST /edge) are
// turned away here as well.
//
// Both sides import this one file: your Aegis (burrow/l4.mjs) and the agent
// (relay/agent.mjs). The agent is shipped as ONE file, with this one inlined in
// place of its import (burrow/relaylink.mjs agentCode), because an agent that
// updates itself only ever receives agent.mjs. That is why every name here is
// prefixed (l4…/L4…): they share one scope with the agent's own once inlined,
// and a clash there wouldn't parse (the agent refuses an update that doesn't).

import { createServer as l4NetServer, BlockList as L4BlockList, isIP as l4IsIP } from "node:net";
import { createSocket as l4UdpSocket } from "node:dgram";
import { EventEmitter as L4Emitter } from "node:events";

export const L4_PROTO = 1;
export const L4_TYPE = Object.freeze({ HELLO: 1, OPEN: 2, DATA: 3, WINDOW: 4, FIN: 5, RST: 6, DGRAM: 7, PING: 8, PONG: 9 });
export const L4_HEADER = 9;
export const L4_MAX_PAYLOAD = 256 * 1024;      // past any datagram (65,507 bytes) and any DATA we cut
export const L4_CHUNK = 32 * 1024;
export const L4_WINDOW = 256 * 1024;
const L4_LINK_HIGH = 1024 * 1024;              // the link's own send buffer past which TCP streams wait
const L4_DGRAM_BACKLOG = 2 * 1024 * 1024;      // ... and past which datagrams are dropped
const L4_EMPTY = Buffer.alloc(0);

// ------------------------------------------------------------------ the frames
export function l4Header(type, id, length) {
  const h = Buffer.allocUnsafe(L4_HEADER);
  h[0] = type; h.writeUInt32BE(id, 1); h.writeUInt32BE(length, 5);
  return h;
}
export function l4Encode(type, id, payload = L4_EMPTY) {
  if (!Number.isInteger(type) || type < 0 || type > 255) throw new RangeError("a frame's type is one byte");
  if (!Number.isInteger(id) || id < 0 || id > 0xffffffff) throw new RangeError("a stream id is 32 bits");
  const body = typeof payload === "string" ? Buffer.from(payload) : payload;
  if (body.length > L4_MAX_PAYLOAD) throw new RangeError(`a frame carries at most ${L4_MAX_PAYLOAD} bytes`);
  return Buffer.concat([l4Header(type, id, body.length), body]);
}
// Whole frames out of a byte stream cut anywhere. Bytes are joined only when a
// frame spans the pieces they came in, so each byte is copied a couple of times
// at most, whatever the cuts. A frame longer than allowed breaks the stream (throws).
export class L4Decoder {
  constructor(max = L4_MAX_PAYLOAD) { this.max = max; this.parts = []; this.size = 0; this.need = 0; }
  push(chunk) {
    if (chunk?.length) { this.parts.push(chunk); this.size += chunk.length; }
    const out = [];
    for (;;) {
      if (!this.need) {
        if (this.size < L4_HEADER) break;
        const len = this.front(L4_HEADER).readUInt32BE(5);
        if (len > this.max) throw new Error(`a frame of ${len} bytes (at most ${this.max})`);
        this.need = L4_HEADER + len;
      }
      if (this.size < this.need) break;
      const f = this.take(this.need);
      this.need = 0;
      out.push({ type: f[0], id: f.readUInt32BE(1), payload: f.subarray(L4_HEADER) });
    }
    return out;
  }
  front(n) {
    if (this.parts[0].length < n) this.parts = [Buffer.concat(this.parts, this.size)];
    return this.parts[0];
  }
  take(n) {
    const first = this.front(n), f = first.subarray(0, n);
    if (first.length === n) this.parts.shift(); else this.parts[0] = first.subarray(n);
    this.size -= n;
    return f;
  }
}

// ------------------------------------------------------------------ the mux
class L4Stream {
  constructor(mux, id, info) {
    this.mux = mux; this.id = id; this.info = info;
    this.credit = mux.window;            // what this side may still send
    this.unacked = 0;                    // received, not yet written on
    this.flushed = 0;                    // written on, not yet credited back
    this.localFin = false; this.remoteFin = false; this.dead = false; this.paused = false;
    this.ondata = this.ondgram = this.onfin = this.onrst = this.onwake = null;
  }
}
// One side of the stream. side "agent" opens streams, side "home" takes them
// (event "open" (stream, info)); "close" (why) once, when the link is gone.
export class L4Mux extends L4Emitter {
  constructor(socket, { side, window = L4_WINDOW, pingMs = 15000 } = {}) {
    super();
    this.socket = socket; this.side = side; this.window = window;
    this.streams = new Map(); this.nextId = 1;
    this.closed = false; this.choked = false; this.peer = null; this.lastSeen = Date.now();
    this.dec = new L4Decoder();
    socket.setNoDelay?.(true);
    socket.on("data", (d) => this.onData(d));
    socket.on("drain", () => this.unchoke());
    socket.on("error", (e) => this.close(e.message));
    socket.on("close", () => this.close("the link closed"));
    // a link that went quiet (a dead SSH session can look alive for a while) is let go
    this.timer = setInterval(() => {
      if (Date.now() - this.lastSeen > pingMs * 3) return this.close("the other end stopped answering");
      const p = Buffer.allocUnsafe(8); p.writeDoubleBE(Date.now()); this.send(L4_TYPE.PING, 0, p);
    }, pingMs);
    this.timer.unref?.();
    this.send(L4_TYPE.HELLO, 0, Buffer.from(JSON.stringify({ v: L4_PROTO, side })));
  }
  onData(d) {
    let frames;
    try { frames = this.dec.push(d); } catch (e) { return this.close(`a broken frame: ${e.message}`); }
    this.lastSeen = Date.now();
    for (const f of frames) { if (this.closed) return; this.onFrame(f); }
  }
  onFrame({ type, id, payload }) {
    const T = L4_TYPE;
    if (id === 0) {
      if (type === T.PING) this.send(T.PONG, 0, payload);
      else if (type === T.HELLO) {
        try { this.peer = JSON.parse(payload.toString("utf8")); } catch { this.peer = {}; }
        if (this.peer.v !== L4_PROTO) return this.close(`the other end speaks version ${this.peer.v} of this, not ${L4_PROTO}`);
        this.emit("hello", this.peer);
      }
      return;
    }
    let s = this.streams.get(id);
    if (type === T.OPEN) {
      if (this.side !== "home" || s) return this.sendRst(id, "refused");
      let info;
      try { info = JSON.parse(payload.toString("utf8")); } catch { return this.sendRst(id, "a broken OPEN"); }
      s = new L4Stream(this, id, info);
      this.streams.set(id, s);
      this.emit("open", s, info);
      return;
    }
    if (!s) { if (type === T.DATA || type === T.DGRAM) this.sendRst(id, "no such stream"); return; }   // late frames for one that's gone
    if (type === T.DATA) {
      s.unacked += payload.length;
      // a sender may overdraw by one read of its socket, never by a window
      if (s.unacked > this.window * 2) return this.reset(s, "sent past its window");
      s.ondata?.(payload);
    } else if (type === T.WINDOW) {
      if (payload.length >= 4) { s.credit += payload.readUInt32BE(0); s.onwake?.(); }
    } else if (type === T.FIN) { s.remoteFin = true; s.onfin?.(); }
    else if (type === T.RST) { this.streams.delete(id); s.dead = true; s.onrst?.(payload.toString("utf8") || "reset"); }
    else if (type === T.DGRAM) s.ondgram?.(payload);
  }
  send(type, id, payload = L4_EMPTY) {
    if (this.closed) return false;
    const sock = this.socket;
    sock.cork();
    sock.write(l4Header(type, id, payload.length));
    if (payload.length) sock.write(payload);
    sock.uncork();
    if (sock.writableLength > L4_LINK_HIGH) this.choked = true;
    return true;
  }
  sendRst(id, why) { this.send(L4_TYPE.RST, id, Buffer.from(String(why).slice(0, 200))); }
  open(info) {
    if (this.closed) return null;
    let id = this.nextId;
    while (this.streams.has(id)) id = (id % 0xffffffff) + 1;
    this.nextId = (id % 0xffffffff) + 1;
    const s = new L4Stream(this, id, info);
    this.streams.set(id, s);
    this.send(L4_TYPE.OPEN, id, Buffer.from(JSON.stringify(info)));
    return s;
  }
  data(s, buf) {
    for (let i = 0; i < buf.length; i += L4_CHUNK) {
      const part = buf.subarray(i, i + L4_CHUNK);
      this.send(L4_TYPE.DATA, s.id, part);
      s.credit -= part.length;
    }
  }
  // -> false when it was dropped (no link, or the link is backed up)
  dgram(s, buf) {
    if (this.closed || s.dead || buf.length > L4_MAX_PAYLOAD || this.socket.writableLength > L4_DGRAM_BACKLOG) return false;
    return this.send(L4_TYPE.DGRAM, s.id, buf);
  }
  grant(s, n) { const b = Buffer.allocUnsafe(4); b.writeUInt32BE(n); this.send(L4_TYPE.WINDOW, s.id, b); }
  fin(s) { if (s.localFin || s.dead) return; s.localFin = true; this.send(L4_TYPE.FIN, s.id); }
  // gone, and the other end told (its socket closes too)
  reset(s, why) {
    if (s.dead) return;
    s.dead = true; this.streams.delete(s.id);
    this.sendRst(s.id, why || "reset");
    s.onrst?.(why || "reset");
  }
  // done both ways: nothing left to say
  forget(s) { s.dead = true; this.streams.delete(s.id); }
  unchoke() {
    if (!this.choked || this.socket.writableLength > L4_LINK_HIGH / 2) return;
    this.choked = false;
    for (const s of this.streams.values()) s.onwake?.();
  }
  close(why) {
    if (this.closed) return;
    this.closed = true;
    clearInterval(this.timer);
    this.socket.destroy();
    const all = [...this.streams.values()];
    this.streams.clear();
    for (const s of all) { s.dead = true; try { s.onrst?.(why); } catch { /* its own business */ } }
    this.emit("close", why);
  }
}

// A TCP socket on one end of a stream: bytes both ways within the stream's credit,
// FIN for a half-close (sockets need allowHalfOpen), RST for anything else.
// count: {read(n), wrote(n)}: bytes read from this socket, and written out of it.
// The caller resumes the socket when it's ready (a server's are paused on connect).
export function l4Pipe(mux, s, sock, count = {}) {
  s.onwake = () => { if (s.paused && s.credit > 0 && !mux.choked && !s.dead) { s.paused = false; sock.resume(); } };
  sock.on("data", (d) => {
    if (s.dead) return;
    count.read?.(d.length);
    mux.data(s, d);
    if (s.credit <= 0 || mux.choked) { s.paused = true; sock.pause(); }
  });
  sock.on("end", () => mux.fin(s));
  sock.on("error", () => { /* "close" follows */ });
  sock.on("close", () => {
    if (s.dead) return;
    if (s.localFin && s.remoteFin) mux.forget(s); else mux.reset(s, "closed");
  });
  s.ondata = (d) => {
    sock.write(d, (err) => {
      if (err || s.dead) return;
      count.wrote?.(d.length);
      s.unacked -= d.length; s.flushed += d.length;
      if (s.flushed >= mux.window / 4) { mux.grant(s, s.flushed); s.flushed = 0; }
    });
  };
  s.onfin = () => sock.end();
  s.onrst = () => { s.dead = true; if (!sock.destroyed) sock.destroy(); };
}

// ------------------------------------------------------------------ what a tunnel may be (both sides check)
export const L4_LIMITS = Object.freeze({ maxSessions: 256, perIp: 32, newPerMin: 120, pps: 2000 });
const L4_LIMIT_RANGE = { maxSessions: [1, 10000], perIp: [1, 1000], newPerMin: [1, 10000], pps: [1, 100000] };
export function cleanL4Limits(x) {
  const out = {};
  for (const [k, [lo, hi]] of Object.entries(L4_LIMIT_RANGE)) {
    const raw = x && typeof x === "object" ? x[k] : undefined;
    const v = raw == null || raw === "" ? L4_LIMITS[k] : Number(raw);
    if (!Number.isInteger(v) || v < lo || v > hi) throw new Error(`limits.${k} is a whole number from ${lo} to ${hi}.`);
    out[k] = v;
  }
  return out;
}
// "203.0.113.7", "203.0.113.0/24", "2001:db8::/32" -> each with its prefix written out
export function cleanCidrs(list) {
  if (!Array.isArray(list)) throw new Error("allow is a list of addresses or ranges (CIDRs), like 203.0.113.0/24.");
  if (list.length > 64) throw new Error("An allow-list holds 64 addresses or ranges at most.");
  const out = [];
  for (const raw of list) {
    const s = String(raw ?? "").trim(), [addr, bits, more] = s.split("/"), v = l4IsIP(addr);
    const bad = () => new Error(`${s.slice(0, 60) || "(empty)"} isn't an address or a range (CIDR) like 203.0.113.0/24.`);
    if (!v || more !== undefined || addr.includes("%")) throw bad();
    const max = v === 4 ? 32 : 128, n = bits === undefined ? max : /^\d{1,3}$/.test(bits) ? Number(bits) : NaN;
    if (!(n >= 0 && n <= max)) throw bad();
    out.push(`${addr.toLowerCase()}/${n}`);
  }
  return [...new Set(out)];
}
export function l4AllowList(cidrs) {
  if (!cidrs) return null;
  const b = new L4BlockList();
  for (const c of cidrs) { const [a, n] = c.split("/"); b.addSubnet(a, Number(n), l4IsIP(a) === 6 ? "ipv6" : "ipv4"); }
  return b;
}
// The table your Aegis sends (POST /l4): [{key, kind, port, allow: [cidr] | null, limits, path}].
// The shape is checked as a whole; an entry that doesn't check out comes back with .error.
export function cleanL4Table(list) {
  if (!Array.isArray(list) || list.length > 64) throw new Error("tunnels is a list of up to 64");
  const keys = new Set();
  return list.map((e) => {
    const key = Number(e?.key);
    if (!Number.isInteger(key) || key < 1 || key > 99999) throw new Error("every tunnel has its key (1 to 99999)");
    const out = { key, kind: e.kind, port: Number(e.port), allow: null, limits: { ...L4_LIMITS }, path: "mux", error: null };
    try {
      if (keys.has(key)) throw new Error(`tunnel ${key} is in the table twice`);
      keys.add(key);
      if (out.kind !== "tcp" && out.kind !== "udp") throw new Error("kind is tcp or udp");
      if (!Number.isInteger(out.port) || out.port < 1 || out.port > 65535) throw new Error("the port is 1 to 65535");
      if (e.allow != null) {
        out.allow = cleanCidrs(e.allow);
        if (!out.allow.length) throw new Error("an allow-list with nobody on it");
      }
      out.limits = cleanL4Limits(e.limits);
      // EXTENSION POINT (WireGuard): see "the way datagrams travel" in L4Edge
      if (e.path != null && e.path !== "mux") throw new Error(`there's no "${e.path}" path here yet: datagrams go over the link`);
    } catch (err) { out.error = err.message; }
    return out;
  });
}

// ------------------------------------------------------------------ the agent's side: the public ports
const l4Plain = (ip) => String(ip || "").replace(/^::ffff:(?=\d+\.)/, "");
const l4Peer = (ip, port) => (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`);
const l4PortError = (e, port, kind) => e.code === "EADDRINUSE" ? `Something else on your VPS uses port ${port}/${kind}.`
  : e.code === "EACCES" ? `Your VPS won't let the relay use port ${port}/${kind}.` : e.message;
// a refused connection is reset, so the other end knows at once
const l4Refuse = (sock) => { try { if (sock.resetAndDestroy) sock.resetAndDestroy(); else sock.destroy(); } catch { sock.destroy(); } };

// The tunnels' public ports on the VPS, and the stream home.
//   reserved(kind) -> Map(port -> what it is): never a tunnel's
//   banned(ip)     -> true for an address the edge turns away
//   firewall       {open(port, proto) -> how | false, close(port, proto, how)}
//   save(table)    the table as it was last applied, for a restart
//   idleMs         a UDP session with nothing either way this long is over
export class L4Edge {
  constructor({ log = () => {}, bind = "0.0.0.0", idleMs = 60000, pingMs = 15000, reserved = () => new Map(), banned = () => false, firewall = null, save = null } = {}) {
    Object.assign(this, { log, bind, idleMs, pingMs, reserved, banned, firewall, save });
    this.listeners = new Map();          // key -> its listener, sessions and counters
    this.homeReserved = new Set();       // ports your Aegis says are taken (its SSH port)
    this.mux = null;
    this.home = { state: "waiting", since: Date.now(), error: null, links: 0 };
    this.sweep = setInterval(() => this.tick(), Math.max(50, Math.min(5000, Math.floor(idleMs / 4))));
    this.sweep.unref?.();
  }

  // a stream from home (the caller checked its signature)
  attach(socket, head) {
    if (this.mux) this.mux.close("another link took its place");
    if (head?.length) socket.unshift(head);
    const mux = new L4Mux(socket, { side: "agent", pingMs: this.pingMs });
    this.mux = mux;
    this.home = { state: "up", since: Date.now(), error: null, links: this.home.links + 1 };
    this.log("l4: home is connected");
    mux.on("close", (why) => {
      if (this.mux !== mux) return;
      this.mux = null;
      this.home = { state: "down", since: Date.now(), error: why, links: this.home.links };
      this.log(`l4: home went away (${why})`);
    });
  }

  // The table in full: listeners start and stop to match it. -> view()
  // One at a time (the table kept from before a restart and home's first one can cross).
  apply(list, opts) {
    const run = (this.applying || Promise.resolve()).then(() => this.applyNow(list, opts));
    this.applying = run.catch(() => {});
    return run;
  }
  async applyNow(list, { reserved = [] } = {}) {
    const want = cleanL4Table(list);
    this.homeReserved = new Set((Array.isArray(reserved) ? reserved : []).map(Number).filter((p) => Number.isInteger(p) && p > 0 && p < 65536));
    // gone, moved to another port, or failed before (tried again now): closed, with every connection on it
    for (const rec of [...this.listeners.values()]) {
      const w = want.find((x) => x.key === rec.key);
      if (!w || w.error || w.kind !== rec.kind || w.port !== rec.port || rec.state !== "listening") this.stop(rec, w ? "moved" : "the tunnel was removed");
    }
    for (const w of want) {
      const rec = this.listeners.get(w.key);
      if (rec) this.retune(rec, w); else await this.start(w);
    }
    try { this.save?.({ tunnels: want.filter((w) => !w.error).map(({ key, kind, port, allow, limits }) => ({ key, kind, port, allow, limits })), reserved: [...this.homeReserved] }); }
    catch (e) { this.log("l4: couldn't keep the table:", e.message); }
    return this.view();
  }

  // why a port can't be a tunnel's here, or null
  reservedWhy(kind, port, key) {
    const r = this.reserved(kind);
    if (r.has(port)) return `Port ${port} is ${r.get(port)}.`;
    if (this.homeReserved.has(port)) return `Port ${port} is your VPS's SSH port, which your Aegis's link uses.`;
    for (const x of this.listeners.values()) if (x.key !== key && x.kind === kind && x.port === port) return `Port ${port}/${kind} is another tunnel's.`;
    return null;
  }

  async start(w) {
    const rec = { key: w.key, kind: w.kind, port: w.port, allow: w.allow, allowList: null, limits: w.limits, state: "starting", error: null,
                  srv: null, udp: null, conns: new Set(), sessions: new Map(), perIp: new Map(), rates: new Map(), opened: false,
                  stats: { conns: 0, refused: 0, limited: 0, offline: 0, dropped: 0, bytesIn: 0, bytesOut: 0, last: null } };
    this.listeners.set(w.key, rec);
    if (w.error) { rec.state = "error"; rec.error = w.error; return; }
    try { rec.allowList = l4AllowList(w.allow); } catch (e) { rec.state = "error"; rec.error = e.message; return; }
    const why = this.reservedWhy(w.kind, w.port, w.key);
    if (why) { rec.state = "error"; rec.error = why; return; }
    await new Promise((done) => {
      rec.settle = done;                 // stopped before it was listening: nothing more to wait for
      const failed = (e) => { rec.state = "error"; rec.error = l4PortError(e, w.port, w.kind); try { rec.udp?.close(); } catch { /* never bound */ } rec.srv = rec.udp = null; done(); };
      const listening = (h) => {
        h.on("error", (e) => this.log(`l4: ${w.port}/${w.kind}:`, e.message));
        rec.state = "listening";
        rec.opened = this.firewall?.open(w.port, w.kind) || false;
        this.log(`l4: ${w.port}/${w.kind} answers for tunnel ${w.key}${rec.opened ? ` (opened in ${rec.opened})` : ""}`);
        done();
      };
      if (w.kind === "tcp") {
        const srv = l4NetServer({ allowHalfOpen: true, pauseOnConnect: true }, (sock) => this.accept(rec, sock));
        rec.srv = srv;
        srv.once("error", failed);
        srv.once("listening", () => { srv.off("error", failed); listening(srv); });
        srv.listen({ port: w.port, host: this.bind, exclusive: true });
      } else {
        const u = l4UdpSocket({ type: this.bind.includes(":") ? "udp6" : "udp4" });
        rec.udp = u;
        u.once("error", failed);
        u.once("listening", () => { u.off("error", failed); listening(u); });
        u.on("message", (msg, rinfo) => this.datagram(rec, msg, rinfo));
        u.bind({ port: w.port, address: this.bind, exclusive: true });
      }
    });
  }

  stop(rec, why, { keepFirewall = false } = {}) {
    if (this.listeners.get(rec.key) === rec) this.listeners.delete(rec.key);
    if (rec.srv) { try { rec.srv.close(); } catch { /* not listening */ } }
    for (const sock of rec.conns) sock.destroy();
    for (const ss of [...rec.sessions.values()]) this.endSession(rec, ss, why);
    if (rec.udp) { try { rec.udp.close(); } catch { /* closed */ } }
    rec.srv = rec.udp = null;
    if (rec.opened && !keepFirewall) this.firewall?.close(rec.port, rec.kind, rec.opened);
    if (rec.state === "listening") this.log(`l4: ${rec.port}/${rec.kind} closed (${why})`);
    rec.state = "closed";
    rec.settle?.();
  }

  // the same port, new rules: whoever they leave out is let go now
  retune(rec, w) {
    rec.allow = w.allow; rec.allowList = l4AllowList(w.allow); rec.limits = w.limits;
    for (const sock of rec.conns) if (!this.allowed(rec, sock.l4ip)) sock.destroy();
    for (const ss of [...rec.sessions.values()]) if (!this.allowed(rec, ss.ip)) this.endSession(rec, ss, "no longer allowed");
  }
  allowed(rec, ip) {
    if (this.banned(ip)) return false;
    return !rec.allowList || rec.allowList.check(ip, l4IsIP(ip) === 6 ? "ipv6" : "ipv4");
  }
  // -> null (in), or what turned it away: "refused" (who), "offline" (home isn't there), "limited"
  admit(rec, ip) {
    if (!this.allowed(rec, ip)) return "refused";
    if (!this.mux) return "offline";
    const L = rec.limits, open = rec.kind === "tcp" ? rec.conns.size : rec.sessions.size;
    if (open >= L.maxSessions || (rec.perIp.get(ip) || 0) >= L.perIp) return "limited";
    // new ones from one address: a bucket that fills at newPerMin a minute
    const now = Date.now(), b = rec.rates.get(ip) || { tokens: L.newPerMin, at: now };
    b.tokens = Math.min(L.newPerMin, b.tokens + ((now - b.at) * L.newPerMin) / 60000); b.at = now;
    rec.rates.set(ip, b);
    if (b.tokens < 1) return "limited";
    b.tokens -= 1;
    return null;
  }
  hold(rec, ip, n) {
    const v = (rec.perIp.get(ip) || 0) + n;
    if (v > 0) rec.perIp.set(ip, v); else rec.perIp.delete(ip);
  }

  accept(rec, sock) {
    const ip = l4Plain(sock.remoteAddress);
    const why = this.admit(rec, ip);
    if (why) { rec.stats[why]++; return l4Refuse(sock); }
    const s = this.mux.open({ kind: "tcp", tunnel: rec.key, peer: l4Peer(ip, sock.remotePort) });
    if (!s) { rec.stats.offline++; return l4Refuse(sock); }
    sock.l4ip = ip;
    rec.conns.add(sock); this.hold(rec, ip, 1);
    rec.stats.conns++; rec.stats.last = Date.now();
    sock.setKeepAlive(true, 30000); sock.setNoDelay(true);
    l4Pipe(this.mux, s, sock, {
      read: (n) => { rec.stats.bytesIn += n; rec.stats.last = Date.now(); },
      wrote: (n) => { rec.stats.bytesOut += n; rec.stats.last = Date.now(); },
    });
    sock.on("close", () => { if (rec.conns.delete(sock)) this.hold(rec, ip, -1); });
    sock.resume();
  }

  // ---- UDP: each address:port that writes to the port is a session, until it's idle for idleMs
  // The way datagrams travel home. EXTENSION POINT (WireGuard): today every
  // datagram goes over the TCP stream above (UDP over TCP), which works through
  // the SSH link from anywhere, but one lost TCP segment holds up every datagram
  // behind it, which fast games feel. A later carrier could send them through a
  // WireGuard tunnel between this VPS and home instead, UDP all the way, with the
  // same sessions, allow-list and limits as here: it would sit beside the mux,
  // be chosen per tunnel by the table's `path` (only "mux" exists now, see
  // cleanL4Table), and take over the two lines marked CARRIER below. Nothing here
  // speaks WireGuard yet.
  datagram(rec, msg, rinfo) {
    const k = `${rinfo.address}|${rinfo.port}`, now = Date.now();
    let ss = rec.sessions.get(k);
    if (!ss) {
      const ip = l4Plain(rinfo.address), why = this.admit(rec, ip);
      if (why) { rec.stats[why]++; return; }
      const s = this.mux.open({ kind: "udp", tunnel: rec.key, peer: l4Peer(ip, rinfo.port) });          // CARRIER
      if (!s) { rec.stats.offline++; return; }
      ss = { k, s, ip, addr: rinfo.address, port: rinfo.port, last: now, tokens: rec.limits.pps, at: now };
      rec.sessions.set(k, ss); this.hold(rec, ip, 1);
      rec.stats.conns++;
      s.ondgram = (buf) => {
        if (!rec.udp) return;
        ss.last = Date.now(); rec.stats.bytesOut += buf.length; rec.stats.last = ss.last;
        rec.udp.send(buf, ss.port, ss.addr, () => { /* a reply that couldn't go is UDP's to lose */ });
      };
      s.onrst = () => this.endSession(rec, ss, null);
    }
    // datagrams a second per session: past that they're dropped
    ss.tokens = Math.min(rec.limits.pps, ss.tokens + ((now - ss.at) * rec.limits.pps) / 1000); ss.at = now;
    if (ss.tokens < 1) { rec.stats.dropped++; return; }
    ss.tokens -= 1;
    ss.last = now;
    if (!this.mux || !this.mux.dgram(ss.s, msg)) { rec.stats.dropped++; return; }                       // CARRIER
    rec.stats.bytesIn += msg.length; rec.stats.last = now;
  }
  // why: say so home (its socket for the session closes), or null when home ended it
  endSession(rec, ss, why) {
    if (rec.sessions.get(ss.k) !== ss) return;
    rec.sessions.delete(ss.k); this.hold(rec, ss.ip, -1);
    if (why && !ss.s.dead) ss.s.mux.reset(ss.s, why);
  }
  tick() {
    const now = Date.now();
    for (const rec of this.listeners.values()) {
      for (const ss of [...rec.sessions.values()]) if (now - ss.last > this.idleMs) this.endSession(rec, ss, "idle");
      for (const [ip, b] of rec.rates) if (now - b.at > 60e3) rec.rates.delete(ip);
    }
  }

  // Is a port free here for a tunnel? -> {free, why?, tunnel?} (a tunnel of yours that has it)
  probe(kind, port) {
    port = Number(port);
    if (kind !== "tcp" && kind !== "udp") return Promise.reject(new Error("kind is tcp or udp"));
    if (!Number.isInteger(port) || port < 1 || port > 65535) return Promise.reject(new Error("the port is 1 to 65535"));
    for (const r of this.listeners.values()) if (r.kind === kind && r.port === port && r.state === "listening") return Promise.resolve({ free: false, why: `Port ${port}/${kind} is a tunnel's already.`, tunnel: r.key });
    const why = this.reservedWhy(kind, port, null);
    if (why) return Promise.resolve({ free: false, why });
    return new Promise((done) => {
      const no = (e) => done({ free: false, why: l4PortError(e, port, kind) });
      if (kind === "tcp") {
        const s = l4NetServer();
        s.once("error", no);
        s.listen({ port, host: this.bind, exclusive: true }, () => s.close(() => done({ free: true })));
      } else {
        const u = l4UdpSocket({ type: this.bind.includes(":") ? "udp6" : "udp4" });
        u.once("error", (e) => { try { u.close(); } catch { /* never bound */ } no(e); });
        u.bind({ port, address: this.bind, exclusive: true }, () => u.close(() => done({ free: true })));
      }
    });
  }

  view() {
    return {
      home: { ...this.home, streams: this.mux ? this.mux.streams.size : 0 },
      listeners: Object.fromEntries([...this.listeners.values()].map((r) => [r.key, {
        kind: r.kind, port: r.port, state: r.state, error: r.error, open: r.kind === "tcp" ? r.conns.size : r.sessions.size, ...r.stats }])),
    };
  }
  close() {
    clearInterval(this.sweep);
    for (const rec of [...this.listeners.values()]) this.stop(rec, "the agent is stopping", { keepFirewall: true });
    this.mux?.close("the agent is stopping");
  }
}
