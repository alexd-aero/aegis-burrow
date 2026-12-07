// The janitor: clears what Aegis leaves behind over time, once a few minutes
// after the gate starts and then every day. It never touches settings, data
// you made, or the running version:
//   - earlier gate versions past the updater's KEEP, and addon checkouts past
//     KEEP_VERSIONS (older releases kept more of both)
//   - backup-<version>-<date> folders the old installer left in AEGIS_HOME,
//     once they are two weeks old
//   - *.tmp files left by a write that was cut off, once they are an hour old
import { readdirSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";

const DAY = 864e5;
const OLD_BACKUP = /^backup-\d+(\.\d+)+-\d{8}-\d{6}$/;

// bytes under a path (files only; links are not followed)
export function sizeOf(path) {
  let st;
  try { st = statSync(path, { throwIfNoEntry: false }); } catch { return 0; }
  if (!st) return 0;
  if (!st.isDirectory()) return st.size;
  let n = 0;
  try { for (const e of readdirSync(path)) n += sizeOf(join(path, e)); } catch { /* unreadable */ }
  return n;
}

// *.tmp files under dir, a few levels down, skipping folders named in skip
function tmpFiles(dir, depth, skip, out = []) {
  let entries = [];
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) { if (depth > 0 && !skip.has(e.name)) tmpFiles(p, depth - 1, skip, out); }
    else if (e.isFile() && e.name.endsWith(".tmp")) out.push(p);
  }
  return out;
}

// home: AEGIS_HOME, dataDir: its data/, updater/addons: the gate's own (optional)
export function tidy({ home, dataDir, updater, addons, log = () => {}, now = Date.now() } = {}) {
  const before = sizeOf(home);
  const done = { versions: 0, addonVersions: 0, backups: 0, tmp: 0 };
  if (updater) {
    const n = updater.kept().length;
    try { updater.prune(); } catch (e) { log("janitor: versions:", e.message); }
    done.versions = n - updater.kept().length;
  }
  if (addons) { try { done.addonVersions = addons.pruneVersions(); } catch (e) { log("janitor: addon versions:", e.message); } }
  let names = [];
  try { names = readdirSync(home); } catch { /* no home */ }
  for (const n of names) {
    if (!OLD_BACKUP.test(n)) continue;
    const p = join(home, n);
    try { if (now - statSync(p).mtimeMs > 14 * DAY) { rmSync(p, { recursive: true, force: true }); done.backups++; } } catch { /* gone */ }
  }
  for (const p of tmpFiles(dataDir, 3, new Set(["addons", "apps", "node_modules"]))) {
    try { if (now - statSync(p).mtimeMs > 3600e3) { rmSync(p, { force: true }); done.tmp++; } } catch { /* gone */ }
  }
  const freed = Math.max(0, before - sizeOf(home));
  if (freed > 0) log(`janitor: freed ${(freed / 1e6).toFixed(1)} MB (old versions ${done.versions}, addon versions ${done.addonVersions}, old backups ${done.backups}, leftover temp files ${done.tmp})`);
  return { ...done, freed };
}
