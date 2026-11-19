// The dashboard's pages (Home, Burrow, Settings) as pieces that come and go in one
// document. A theme may swap them in place (Weft API 2) instead of loading each one
// from scratch: it fetches the next page, puts its <main> in, and mounts that page's
// module again (a module runs once per document). Core, never replaced by a theme.
//
//   const P = page("tunnels");     // in the page's module
//   P.on(window, "keydown", fn)     // a listener that only acts while this page is on screen
//   P.onLeave(fn)                   // timers to stop when the page goes
//   P.mount(fn)                     // what runs when the page comes back (the router calls it)
//   P.ready()                       // it has drawn itself: a theme's entrance can play
//
// document.body.dataset.aegisPage is the page on screen. Events on window:
// "aegis:leave" (before a swap) and "aegis:ready" ({detail: page}).
const REG = (window.AegisPages ||= {});

export function page(name) {
  document.body.dataset.aegisPage ||= name;
  const alive = () => document.body.dataset.aegisPage === name;
  const mounts = [];
  REG[name] = { mount() { for (const f of mounts) f(); } };
  return {
    name, alive,
    on: (t, ev, fn, o) => t.addEventListener(ev, (e) => { if (alive()) return fn(e); }, o),
    onLeave: (fn) => addEventListener("aegis:leave", () => { if (alive()) fn(); }),
    mount: (fn) => { mounts.push(fn); },
    ready: () => { if (alive()) dispatchEvent(new CustomEvent("aegis:ready", { detail: name })); },
  };
}
