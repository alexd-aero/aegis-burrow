import test from "node:test";
import assert from "node:assert/strict";
import { runs, pick, isProblem } from "../public/tunnel-traffic.js";

const r = (path, status, ip = "203.0.113.5", x = {}) => ({ t: 1, method: "GET", path, status, ip, ms: 5, bytes: 10, ...x });

test("the same request again right away is one line with a count", () => {
  const out = runs([r("/a", 200, undefined, { ms: 9 }), r("/a", 200, undefined, { ms: 20 }), r("/a", 404), r("/a", 200), r("/a", 200, "203.0.113.6")]);
  assert.deepEqual(out.map((x) => [x.status, x.ip, x.n]), [[200, "203.0.113.5", 2], [404, "203.0.113.5", 1], [200, "203.0.113.5", 1], [200, "203.0.113.6", 1]]);
  assert.equal(out[0].ms, 20); assert.equal(out[0].bytes, 20);
});

test("requests are found by path, code, address, or only the ones that went wrong", () => {
  const list = [r("/shop?x=1", 200), r("/admin", 404), r("/pay", 500, "203.0.113.6"), r("/gone", 0, "203.0.113.6", { error: "refused" })];
  assert.deepEqual(pick(list, { bad: true }).map((x) => x.path), ["/admin", "/pay", "/gone"]);
  assert.deepEqual(pick(list, { q: " SHOP " }).map((x) => x.path), ["/shop?x=1"]);
  assert.deepEqual(pick(list, { q: "500" }).map((x) => x.path), ["/pay"]);
  assert.deepEqual(pick(list, { ip: "203.0.113.6", q: "refused" }).map((x) => x.path), ["/gone"]);
  assert.equal(pick(list).length, 4); assert.ok(isProblem(list[3]) && !isProblem(list[0]));
});
