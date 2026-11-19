// A theme's extensions (Weft API 2). A theme can bring ext/<page>.js modules
// (common, home, tunnels, settings) that draw some of a page's views their own way,
// instead of replacing the page's whole script: the page keeps its logic (forms,
// requests, what's new in every update) and the theme only says how things look.
//
// The page hands its kit K to the module's extend(K): its state (K.S), helpers, and
// K.V, the table of views a theme may draw. extend returns the views it replaces
// ({ renderList(), card(t), … }) and may set hooks on K.hooks. A view of the theme's
// that throws is reported (the host's bar offers the default look) and the page's own
// draws instead, so a theme can't leave a page blank. Core, never replaced by a theme.
const cfg = (() => { try { return JSON.parse(document.getElementById("weft-host")?.textContent || "{}"); } catch { return {}; } })();

export const extUrl = (name) => cfg.ext?.[name] || null;

function report(where, e) {
  const err = e instanceof Error ? e : new Error(String(e));
  err.message = `theme ${where}: ${err.message}`;
  console.error(err);
  try { reportError(err); } catch { /* old browser: the console has it */ }
}

// the theme's module for this page, or null (none, or it didn't load)
export async function loadExt(name) {
  const url = extUrl(name);
  if (!url) return null;
  try { return await import(url); } catch (e) { report(`ext/${name}.js`, e); return null; }
}

// a theme's view that throws hands over to the page's own (once per paint)
function guard(where, f, orig) {
  return function guarded(...a) {
    try { return f.apply(this, a); } catch (e) { report(where, e); return orig ? orig.apply(this, a) : ""; }
  };
}

// K: the page's kit. Returns what the theme replaced (names), for the record.
export function applyExt(name, mod, K) {
  if (!mod || typeof mod.extend !== "function") return [];
  let out;
  try { out = mod.extend(K) || {}; } catch (e) { report(`ext/${name}.js`, e); return []; }
  const done = [];
  for (const [k, f] of Object.entries(out)) {
    if (typeof f !== "function") continue;
    if (!(k in K.V)) { console.warn(`theme ext/${name}.js: ${k} isn't a view this page has`); continue; }
    K.V[k] = guard(`ext/${name}.js ${k}()`, f, K.V[k]);
    done.push(k);
  }
  return done;
}
