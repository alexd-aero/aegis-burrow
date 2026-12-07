// the janitor (aegis/janitor.mjs): old installer backups and cut-off temp files go,
// everything else stays
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, utimesSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tidy } from "../aegis/janitor.mjs";

test("janitor clears old backups and stale temp files, keeps the rest", () => {
  const home = mkdtempSync(join(tmpdir(), "janitor-")), data = join(home, "data");
  try {
    mkdirSync(join(data, "relay"), { recursive: true });
    mkdirSync(join(data, "addons", "x"), { recursive: true });
    const old = (p) => { const t = (Date.now() - 30 * 864e5) / 1000; utimesSync(p, t, t); };
    mkdirSync(join(home, "backup-2.9.0-20261013-140438")); writeFileSync(join(home, "backup-2.9.0-20261013-140438", "f"), "x".repeat(1000));
    old(join(home, "backup-2.9.0-20261013-140438"));
    mkdirSync(join(home, "backup-3.0.0-20261201-120000"));                 // recent: stays
    mkdirSync(join(home, "backup-mine"));                                  // not the installer's: stays
    old(join(home, "backup-mine"));
    writeFileSync(join(data, "metrics.json.tmp"), "half"); old(join(data, "metrics.json.tmp"));
    writeFileSync(join(data, "relay", "link.json.tmp"), "half"); old(join(data, "relay", "link.json.tmp"));
    writeFileSync(join(data, "uptime.json.tmp"), "being written");        // fresh: stays
    writeFileSync(join(data, "addons", "x", "a.tmp"), "addon's own"); old(join(data, "addons", "x", "a.tmp"));
    writeFileSync(join(data, "state.json"), "{}"); old(join(data, "state.json"));
    writeFileSync(join(data, "state.json.bak-1"), "{}"); old(join(data, "state.json.bak-1"));
    const r = tidy({ home, dataDir: data });
    assert.equal(r.backups, 1); assert.equal(r.tmp, 2);
    assert.ok(r.freed >= 1000);
    assert.ok(!existsSync(join(home, "backup-2.9.0-20261013-140438")));
    for (const p of ["backup-3.0.0-20261201-120000", "backup-mine", "data/uptime.json.tmp", "data/addons/x/a.tmp", "data/state.json", "data/state.json.bak-1"])
      assert.ok(existsSync(join(home, p)), p);
  } finally { rmSync(home, { recursive: true, force: true }); }
});

test("janitor prunes through the updater and addons it is given", () => {
  const home = mkdtempSync(join(tmpdir(), "janitor-"));
  try {
    let kept = 5, pruned = 0;
    const updater = { kept: () => new Array(kept), prune: () => { kept = 2; } };
    const addons = { pruneVersions: () => { pruned = 4; return 4; } };
    const r = tidy({ home, dataDir: join(home, "data"), updater, addons });
    assert.equal(r.versions, 3); assert.equal(r.addonVersions, 4); assert.equal(pruned, 4);
  } finally { rmSync(home, { recursive: true, force: true }); }
});
