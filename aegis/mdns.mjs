// Local names on your own network, without any DNS server: multicast DNS (RFC 6762), the way
// printers and Macs find each other. Phones and computers ask "who is aegis.local?" on
// 224.0.0.251:5353; this answers with this machine's address on that network, for the names
// it was given (the dashboard's, and one per tunnel: jellyfin.local…). It only ever answers
// for its own names, and only A/AAAA (and ANY) questions; it never asks anything itself.
//
// It shares port 5353 with Avahi or anything else that listens there (SO_REUSEADDR), so the
// machine's own name keeps working as before.
import dgram from "node:dgram";
import { networkInterfaces } from "node:os";
import { EventEmitter } from "node:events";

const GROUP = "224.0.0.251", PORT = 5353, TTL = 120;
const A = 1, AAAA = 28, ANY = 255, IN = 1;

// ---------------------------------------------------------------- packets
function readName(buf, off) {
  const labels = []; let jumped = false, end = off, guard = 0;
  for (;;) {
    if (off >= buf.length || ++guard > 128) throw new Error("bad name");
    const len = buf[off];
    if (len === 0) { if (!jumped) end = off + 1; break; }
    if ((len & 0xc0) === 0xc0) { if (!jumped) end = off + 2; off = ((len & 0x3f) << 8) | buf[off + 1]; jumped = true; continue; }
    labels.push(buf.toString("utf8", off + 1, off + 1 + len)); off += 1 + len;
  }
  return { name: labels.join(".").toLowerCase(), end };
}
// the questions in a query: [{name, type, unicast}]
export function parseQuery(buf) {
  if (buf.length < 12) return null;
  const flags = buf.readUInt16BE(2), qd = buf.readUInt16BE(4);
  if (flags & 0x8000) return null;                       // a response, not a question
  const qs = []; let off = 12;
  for (let i = 0; i < qd && i < 32; i++) {
    const { name, end } = readName(buf, off);
    const type = buf.readUInt16BE(end), cls = buf.readUInt16BE(end + 2);
    qs.push({ name, type, unicast: !!(cls & 0x8000) });
    off = end + 4;
  }
  return { id: buf.readUInt16BE(0), questions: qs };
}
function writeName(name) {
  const parts = name.split(".").filter(Boolean);
  return Buffer.concat([...parts.map((p) => { const b = Buffer.from(p, "utf8"); return Buffer.concat([Buffer.from([b.length]), b]); }), Buffer.from([0])]);
}
// an authoritative answer: A (and AAAA) records for the names asked
export function buildAnswer(id, records) {
  const head = Buffer.alloc(12);
  head.writeUInt16BE(id, 0); head.writeUInt16BE(0x8400, 2); head.writeUInt16BE(records.length, 6);
  const rr = records.map((r) => {
    const name = writeName(r.name), meta = Buffer.alloc(10);
    meta.writeUInt16BE(r.type, 0); meta.writeUInt16BE(IN | 0x8000, 2);      // cache-flush: we're the only owner of these names
    meta.writeUInt32BE(TTL, 4);
    const data = r.type === A ? Buffer.from(r.addr.split(".").map(Number)) : v6bytes(r.addr);
    meta.writeUInt16BE(data.length, 8);
    return Buffer.concat([name, meta, data]);
  });
  return Buffer.concat([head, ...rr]);
}
function v6bytes(a) {
  const [h, t = ""] = a.split("::"), hp = h ? h.split(":") : [], tp = t ? t.split(":") : [];
  const all = [...hp, ...Array(8 - hp.length - tp.length).fill("0"), ...tp];
  const b = Buffer.alloc(16); all.forEach((x, i) => b.writeUInt16BE(parseInt(x || "0", 16), i * 2));
  return b;
}

// this machine's addresses on its local networks (not loopback, not docker bridges)
export function lanAddresses(ifaces = networkInterfaces()) {
  const v4 = [], v6 = [];
  for (const [name, list] of Object.entries(ifaces)) {
    if (/^(lo|docker|br-|veth|virbr|tailscale|wg|tun)/.test(name)) continue;
    for (const a of list || []) {
      if (a.internal) continue;
      if (a.family === "IPv4" && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a.address)) v4.push(a.address);
      if (a.family === "IPv6" && /^fe80:/i.test(a.address)) v6.push(a.address.split("%")[0]);
    }
  }
  return { v4, v6 };
}

export class Mdns extends EventEmitter {
  // names(): ["aegis.local", "jellyfin.local", …]; log
  constructor({ names = () => [], log = () => {}, socket = null } = {}) {
    super(); this.names = names; this.log = log; this.sock = socket; this.answered = 0;
  }
  start() {
    if (this.sock) return;
    const s = dgram.createSocket({ type: "udp4", reuseAddr: true });
    s.on("error", (e) => { this.log("mdns:", e.message); try { s.close(); } catch { /* gone */ } this.sock = null; });
    s.on("message", (msg, rinfo) => this.onQuery(msg, rinfo));
    s.bind(PORT, () => {
      try { s.addMembership(GROUP); s.setMulticastTTL(255); s.setMulticastLoopback(true); } catch (e) { this.log("mdns: multicast:", e.message); }
      this.log(`mdns: answering for ${this.names().join(", ") || "nothing yet"}`);
    });
    this.sock = s;
  }
  stop() { try { this.sock?.close(); } catch { /* gone */ } this.sock = null; }
  // the records a query should get (pure: the tests call it)
  answersFor(q, addrs = lanAddresses()) {
    const mine = new Set(this.names().map((n) => n.toLowerCase()));
    const out = [];
    for (const x of q.questions) {
      if (!mine.has(x.name)) continue;
      if (x.type === A || x.type === ANY) for (const a of addrs.v4.slice(0, 2)) out.push({ name: x.name, type: A, addr: a });
      if (x.type === AAAA || x.type === ANY) for (const a of addrs.v6.slice(0, 1)) out.push({ name: x.name, type: AAAA, addr: a });
    }
    return out;
  }
  onQuery(msg, rinfo) {
    let q;
    try { q = parseQuery(msg); } catch { return; }
    if (!q) return;
    const recs = this.answersFor(q);
    if (!recs.length) return;
    const pkt = buildAnswer(rinfo.port === PORT ? 0 : q.id, recs);      // a one-shot (legacy) asker gets its id back, unicast
    const unicast = rinfo.port !== PORT || q.questions.some((x) => x.unicast);
    this.sock?.send(pkt, unicast ? rinfo.port : PORT, unicast ? rinfo.address : GROUP);
    this.answered++;
  }
}
