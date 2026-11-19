// "Do it for me" on a VPS: what's checked before anything runs, and the command it sends.
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkTarget, remoteCommand, runOnVps } from "../aegis/vpsrun.mjs";

test("a VPS target: an address, a user, a port", () => {
  assert.deepEqual(checkTarget({ host: "203.0.113.7" }), { host: "203.0.113.7", port: 22, user: "root" });
  assert.throws(() => checkTarget({ host: "a b" }), /address/);
  assert.throws(() => checkTarget({ host: "1.2.3.4", user: "root; rm -rf /" }), /user/);
  assert.throws(() => checkTarget({ host: "1.2.3.4", port: 70000 }), /port/);
});

test("the remote command fetches the script to a file and runs it as root (sudo -S when not root)", () => {
  const url = "https://dash.example.com/__gate/relay/agent.sh?t=abc";
  assert.match(remoteCommand(url, "root"), /curl -fsSL '.*' -o "\$t" && bash "\$t"/);
  assert.match(remoteCommand(url, "ubuntu"), /sudo -S -p '' bash "\$t"/);
  assert.throws(() => remoteCommand("http://x/'; rm -rf /", "root"), /bad script/);
});

test("nothing runs without a password or a key; a missing ssh says so", async () => {
  assert.throws(() => runOnVps({ host: "203.0.113.7", command: "true" }), /password/);
  const j = runOnVps({ host: "203.0.113.7", password: "x", command: "true", ssh: "/nonexistent/ssh" });
  const r = await j.done;
  assert.equal(r.ok, false);
  assert.ok(j.lines.some((l) => /ssh isn't installed/.test(l.line)));
});
