// Local names: an mDNS question for one of ours gets this machine's LAN address; others get nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseQuery, buildAnswer, Mdns, lanAddresses } from "../aegis/mdns.mjs";

const query = (name, type = 1, unicast = false) => {
  const head = Buffer.alloc(12); head.writeUInt16BE(0x1234, 0); head.writeUInt16BE(1, 4);
  const labels = Buffer.concat([...name.split(".").map((p) => Buffer.concat([Buffer.from([p.length]), Buffer.from(p)])), Buffer.from([0])]);
  const tail = Buffer.alloc(4); tail.writeUInt16BE(type, 0); tail.writeUInt16BE(1 | (unicast ? 0x8000 : 0), 2);
  return Buffer.concat([head, labels, tail]);
};

test("a question for one of our names gets its address; anyone else's gets nothing", () => {
  const m = new Mdns({ names: () => ["aegis.local", "jellyfin.local"] });
  const addrs = { v4: ["192.168.1.50"], v6: ["fe80::1"] };
  assert.deepEqual(m.answersFor(parseQuery(query("Jellyfin.local")), addrs), [{ name: "jellyfin.local", type: 1, addr: "192.168.1.50" }]);
  assert.deepEqual(m.answersFor(parseQuery(query("printer.local")), addrs), []);
  assert.equal(m.answersFor(parseQuery(query("aegis.local", 255)), addrs).length, 2, "ANY: A and AAAA");
});

test("the answer is a well-formed DNS response with the address in it", () => {
  const pkt = buildAnswer(0, [{ name: "aegis.local", type: 1, addr: "192.168.1.50" }]);
  assert.equal(pkt.readUInt16BE(2) & 0x8000, 0x8000, "a response");
  assert.equal(pkt.readUInt16BE(6), 1, "one answer");
  assert.deepEqual([...pkt.subarray(pkt.length - 4)], [192, 168, 1, 50]);
  assert.equal(parseQuery(pkt), null, "a response isn't taken for a question");
});

test("LAN addresses skip loopback, docker and VPN interfaces", () => {
  const got = lanAddresses({ lo: [{ family: "IPv4", address: "127.0.0.1", internal: true }], docker0: [{ family: "IPv4", address: "172.17.0.1" }],
    tailscale0: [{ family: "IPv4", address: "100.66.1.2" }], eth0: [{ family: "IPv4", address: "192.168.1.50" }, { family: "IPv6", address: "fe80::5%eth0" }] });
  assert.deepEqual(got, { v4: ["192.168.1.50"], v6: ["fe80::5"] });
});
