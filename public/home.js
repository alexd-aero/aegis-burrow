// The home page: one tile per app behind the gate. What shows, in what
// order, under which name, and any links of your own are yours to set with
// Settings → Customize the home page (/?customize=1; the gear opens Settings).
// Saved in data/state.json (home).
import { $, h, api, post, toast, ICONS, updateBanner, freshUpdate, notices, dashSwitch, AU, addonUpdCard, addonUpdClick } from "./common.js";
import { askWhere } from "./fleet.js";
import { page } from "./core/pages.js";
import { loadExt, applyExt } from "./core/ext.js";
import * as WG from "./widgets.js";

let opts = $("#opts"), extra = $("#extra");          // a theme's router puts new ones in when Home comes back (P.mount)
const P = page("home");
const S = { me: null, draft: null, termixJob: false };
// The views a theme may draw its own way (Weft API 2: its ext/home.js): a tile, the tiles, the greeting,
// where banners go, Customize's background field. hooks.afterRender(me) runs after every paint.
const V = { tile: (...a) => tile0(...a), tiles: (list) => list.map((t) => tile(t)).join(""), greet: (text) => { $("#greet").textContent = text; },
            anchor: () => opts, tileSize: () => [250, 330], bgField: (d) => `<div class="field"><span>Background</span>${segOf("background", d.background, [["nature", "Landscape"], ["grid", "Grid"], ["glow", "Glow"], ["plain", "Plain"]])}</div>` };
const tile = (...a) => V.tile(...a);
const hooks = { afterRender: null, mount: [], leave: [] };
const segOf = (name, val, choices) => `<div class="seg" data-seg="${name}">${choices.map(([v, l]) =>
    `<button type="button" data-v="${v}" class="${String(val) === String(v) ? "on" : ""}">${l}</button>`).join("")}</div>`;


const GEAR = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z"/></svg>';
const LINK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/></svg>';
const UP = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m6 15 6-6 6 6"/></svg>';
const DOWN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>';
const EYE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYEOFF = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l18 18M10.6 5.1A10.6 10.6 0 0 1 12 5c6.5 0 10 7 10 7a17.6 17.6 0 0 1-3.2 4.2M6.6 6.6C3.8 8.4 2 12 2 12s3.5 7 10 7c1.8 0 3.4-.5 4.8-1.3"/></svg>';
const TRASH = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/></svg>';

// Every tile this install could show, before your choices apply.
function available(me) {
  const out = [];
  if (me.termix) out.push({ id: "termix", href: "/__gate/open/termix", img: "/__gate/logos/termix.svg", title: "Termix", text: "SSH terminals, files and hosts.", foot: location.host });
  if (me.modules.burrow) out.push({ id: "burrow", href: "/__gate/tunnels", img: "/__gate/logos/burrow.svg", title: "Burrow",
    text: "Publish a port on its own address, with live traffic and clients.",
    foot: !me.domain ? "trycloudflare.com" : /^NAME\./.test(me.pattern || "") ? me.pattern.replace(/^NAME\./, "name.") : `tunnel-PORT-${me.domain.mainHost}` });
  for (const i of me.integrations) {
    // a tile opens the app itself: under this dashboard when it's mounted here, else its own address
    // (Burrow's page about it, with its desktops and tunnels, is a tab in Burrow and in ⌘K)
    const mount = me.mounts?.[i.kind] || me.mounts?.[i.id];
    const href = mount ? `${String(mount).replace(/\/?$/, "/")}` : i.dashboard || `/__gate/tunnels#/i/${encodeURIComponent(i.id)}`;
    out.push({ id: "app:" + i.id, app: i.kind, href, ext: !mount && !!i.dashboard && !String(i.dashboard).startsWith("/"), img: i.logo, title: i.name,
               text: i.full ? "Desktops in your browser: open it, or manage them in Burrow." : "Open its dashboard.", foot: i.version ? `v${i.version}` : "connected" });
  }
  const FOOT = { starting: "starting…", failed: "didn't start, trying again", off: "not running" };
  for (const a of (me.apps || [])) out.push({ id: "addon:" + a.id, href: a.href, img: a.logo, title: a.name, text: a.text,
                                              foot: FOOT[a.state] || "behind your Aegis login", wait: !!a.state });
  for (const l of (me.home?.links || [])) {
    let host = l.url;
    try { host = new URL(l.url, location.href).host; } catch { /* keep */ }
    out.push({ id: l.id, href: l.url, ext: !l.url.startsWith("/"), link: true, icon: l.icon, title: l.title, text: l.text || "", foot: host });
  }
  return out;
}

function arranged(me, home) {
  const all = available(me);
  const order = home?.order || [];
  const pos = (t) => { const i = order.indexOf(t.id); return i < 0 ? 1000 + all.indexOf(t) : i; };
  return all.map((t) => ({ ...t, title: home?.titles?.[t.id] || t.title, text: home?.texts?.[t.id] ?? t.text,
                           hidden: (home?.hidden || []).includes(t.id) })).sort((a, b) => pos(a) - pos(b));
}

function iconOf(t) {
  if (t.img) return `<span class="ico img" aria-hidden="true"><img src="${h(t.img)}" alt=""></span>`;
  if (t.icon && /^(https?:\/\/|\/)/.test(t.icon)) return `<span class="ico img" aria-hidden="true"><img src="${h(t.icon)}" alt=""></span>`;
  if (t.icon) return `<span class="ico emoji" aria-hidden="true">${h(t.icon)}</span>`;
  return `<span class="ico" aria-hidden="true">${t.link ? LINK : ICONS.tunnel}</span>`;
}

function tile0(t) {
  return `<a href="${h(t.href)}" class="card lit opt${t.wait ? " wait" : ""}"${t.app ? ` data-app="${h(t.app)}"` : ""}${t.ext ? ' target="_blank" rel="noopener"' : ""}>
    ${iconOf(t)}
    <div><h2>${h(t.title)}</h2>${t.text ? `<p>${h(t.text)}</p>` : ""}</div>
    <div class="go"><span>${h(t.foot || "")}</span>${t.ext ? ICONS.ext : ICONS.arrow}</div>
  </a>`;
}

function termixOffer(st) {
  const running = S.termixJob || st?.job?.state === "running";
  const failed = st?.job?.state === "error";
  return `<section class="card lit offer" id="termixOffer">
    <img class="offer-logo" src="/__gate/logos/termix.svg" alt="" width="52" height="52">
    <div class="grow">
      <h2>Add Termix?</h2>
      <p>SSH terminals, file manager and saved hosts in the browser, behind this same post-quantum login. One Docker container, only reachable through Aegis.</p>
      ${running ? `<p class="mono faint offer-log">${h(st?.job?.lines?.slice(-1)[0] || "starting…")}</p>` : ""}
      ${failed ? `<p class="mono offer-log err-msg">${h(st.job.error)}</p>` : ""}
    </div>
    <div class="offer-actions">
      <button class="btn primary" data-act="termix-install" ${running || (st && !st.docker) ? "disabled" : ""}>${running ? '<i class="spin"></i> Installing' : "Install Termix"}</button>
      <button class="btn ghost sm" data-act="termix-later">Not now</button>
    </div>
  </section>`;
}

// Addons with an update (Bulwark, Burrow Pages…): the same cards as on the Burrow
// page, right here, each dressed the way the addon asked (its update_card).
function addonUpdates(me) {
  if (!Object.keys(AU.job).length) AU.list = me.addonUpdates || [];
  let el = document.querySelector(".home-upds");
  if (!el) {
    el = document.createElement("div");
    el.className = "home-upds";
    V.anchor().before(el);
    el.addEventListener("click", (e) => { const b = e.target.closest("[data-act]"); if (b) addonUpdClick(b, paintUpds, async () => { try { S.me = await api("/__gate/api/me"); } catch { /* restarting */ } }); });
  }
  paintUpds();
}
function paintUpds() {
  const el = document.querySelector(".home-upds");
  if (!el) return;
  const ids = [...new Set([...AU.list.map((u) => u.id), ...Object.keys(AU.job), ...Object.keys(AU.done)])];
  el.innerHTML = ids.map((id) => addonUpdCard(id, { whatsNew: "/__gate/tunnels#/addons" })).join("");
}

// before "cols" there was only "columns" (2 by default, so a stored 2 means "never picked"): 3 stays 3
const colsOf = (home) => home.cols ?? (home.columns === 3 ? 3 : "auto");

// Auto columns: as many tiles in a row as fit the whole width (250px each at least), then
// balanced so the last row isn't one lonely tile (5 tiles that fit 4 wide go 3 + 2)
function fitTiles() {
  const inner = document.querySelector(".home-in"), n = opts.querySelectorAll(".opt").length;
  inner.style.maxWidth = "";
  if (!opts.classList.contains("auto") || !n) { opts.style.removeProperty("--cols"); return; }
  const GAP = 14, [MIN] = V.tileSize(), room = inner.clientWidth || innerWidth - 32;
  let cols = Math.max(1, Math.min(n, Math.floor((room + GAP) / (MIN + GAP))));
  cols = Math.ceil(n / Math.ceil(n / cols));
  opts.style.setProperty("--cols", cols);
}
// Past the widgets: the way to every app, with the first few tiles' icons on it
function appsCta(box) {
  let a = $("#appsCta");
  if (!a) {
    a = document.createElement("a");
    a.id = "appsCta"; a.className = "apps-cta"; a.href = "/__gate/apps";
    a.innerHTML = `<span class="apps-cta-icons" aria-hidden="true"></span><span class="apps-cta-txt"><b>All your apps</b><em>Open them, add new ones from the App Store, find anything</em></span>
      <span class="apps-cta-go">Open Apps <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg></span>`;
    box.after(a);
  }
  const icons = [...opts.querySelectorAll(".opt .ico")].slice(0, 6).map((i) => i.cloneNode(true));
  a.querySelector(".apps-cta-icons").replaceChildren(...icons);
  a.hidden = box.hidden;
}
P.on(window, "resize", fitTiles);

async function render() {
  if (!P.alive()) return;
  let me;
  try { me = S.me = await api("/__gate/api/me"); } catch (e) { opts.innerHTML = `<p class="muted">${h(e.message)}</p>`; return; }
  const home = me.home || {};
  V.greet(home.greeting || "Unlocked");
  // the widgets: started once per visit to Home (on the full-width page they measure), told about new settings after that
  document.body.classList.add("full");
  const wbox = widgetBox();
  if (S.wgBox !== wbox) { S.wgBox = wbox; WG.start({ box: wbox, me, alive: P.alive }); } else if (!S.draft) WG.setPrefs(home.widgets || null, me);
  $("#tagline").textContent = home.tagline || "Where to?";
  document.body.dataset.bg = home.background || "nature";
  if (!document.querySelector(".upd-banner")) updateBanner(me, V.anchor());
  addonUpdates(me);
  notices(me);
  if (!document.querySelector(".ds")) dashSwitch(me);
  if (!S.freshAsked) { S.freshAsked = true; freshUpdate(me, V.anchor()); }
  // the same fresh look the Burrow page takes (anything not checked in 15 minutes),
  // so an addon update shows here without going there first
  if (!S.addonsAsked) {
    S.addonsAsked = true;
    api("/__gate/api/addons/updates?fresh=1").then((r) => { if (!Object.keys(AU.job).length) { AU.list = r.updates || []; paintUpds(); } }).catch(() => {});
  }
  const tiles = arranged(me, home).filter((t) => !t.hidden);
  opts.innerHTML = tiles.length ? V.tiles(tiles)
    : `<div class="card lit empty-home"><p>Every tile is hidden. Use ${GEAR} to bring some back.</p></div>`;
  const cols = colsOf(home);
  opts.classList.toggle("three", cols === 3);
  opts.classList.toggle("auto", cols === "auto");
  document.querySelector(".home-in").classList.toggle("wide3", cols === 3);
  fitTiles();
  appsCta(wbox);
  // addons still starting (right after a restart): look again until they're up
  clearTimeout(S.again);
  if ((me.apps || []).some((a) => a.state === "starting" || a.state === "failed") && !S.draft) S.again = setTimeout(render, (me.apps || []).some((a) => a.state === "starting") ? 4000 : 30000);

  let html = "";
  if (!me.pack.decided) {
    html += `<a class="card banner pack-banner" href="/__gate/welcome"><img src="/__gate/logos/aegis-burrow.svg" alt="" width="38" height="38">
      <div class="grow"><b>Finish setting up</b><span>Install the full pack (Selkies Forge, Termix, Burrow), pick parts of it, or say no thanks.</span></div>${ICONS.arrow}</a>`;
  }
  if (home.showBanners !== false) {
    let later = false;
    try { later = localStorage.getItem("aegis-termix-later") === "1"; } catch { /* private mode */ }
    if (!me.termix && (!later || S.termixJob) && me.pack.decided) {
      let st = null;
      try { st = await api("/__gate/api/termix"); } catch { /* unknown */ }
      if (st?.configured) { S.termixJob = false; return render(); }
      html += termixOffer(st);
      if (st?.job?.state === "running") setTimeout(render, 2000); else S.termixJob = false;
    }
    if (me.modules.burrow && !me.domain) {
      html += `<a class="card banner" href="/__gate/settings#domain"><span class="ico" aria-hidden="true">${ICONS.globe}</span>
        <div class="grow"><b>Use your own domain</b><span>Burrow's tunnels get random trycloudflare.com names until you link one. It takes a minute: authorize Cloudflare, pick a name.</span></div>${ICONS.arrow}</a>`;
    }
  }
  extra.innerHTML = html;
  hooks.afterRender?.(me);
  P.ready();
}

// ------------------------------------------------------------------ customize
// Where the widgets go: the page's own box, or one put in before the tiles (a theme's Home may not have it)
function widgetBox() {
  let box = $("#widgets");
  if (!box) {
    box = document.createElement("section");
    box.id = "widgets";
    const before = $("#appsK") || opts;
    before.parentElement.insertBefore(box, before);
  }
  box.classList.add("widgets");
  return box;
}

function draft() {
  const me = S.me, home = me.home || {};
  const w = home.widgets || {};
  return {
    wOn: WG.WIDGETS.map(([id]) => id).filter((id) => !w.on || w.on.includes(id) || !(w.known || []).includes(id)), weather: w.weather || null, units: w.weather?.units || "c",
    greeting: home.greeting || "", tagline: home.tagline || "", cols: colsOf(home), background: home.background || "nature",
    showBanners: home.showBanners !== false, links: (home.links || []).map((l) => ({ ...l })),
    tiles: arranged(me, home).map((t) => ({ id: t.id, title: t.title, text: t.text, hidden: t.hidden, link: !!t.link,
                                            base: available(me).find((x) => x.id === t.id) })),
  };
}

function panel() {
  const d = S.draft;
  const row = (t, i) => {
    const l = t.link ? d.links.find((x) => x.id === t.id) : null;
    return `<div class="cz-row${t.hidden ? " off" : ""}" data-i="${i}">
      <div class="cz-move"><button type="button" class="iconbtn" data-cz="up" ${i ? "" : "disabled"} aria-label="Move up">${UP}</button>
        <button type="button" class="iconbtn" data-cz="down" ${i < d.tiles.length - 1 ? "" : "disabled"} aria-label="Move down">${DOWN}</button></div>
      ${iconOf(t.base || { link: true, icon: l?.icon })}
      <div class="cz-fields">
        <input class="input" data-f="title" value="${h(t.title)}" maxlength="60" aria-label="Title">
        <input class="input sm" data-f="text" value="${h(t.text || "")}" maxlength="160" placeholder="Description" aria-label="Description">
        ${l ? `<div class="row"><input class="input sm mono" data-f="url" value="${h(l.url)}" placeholder="https://…" aria-label="Address">
              <input class="input sm cz-icon" data-f="icon" value="${h(l.icon || "")}" placeholder="🔗 or image URL" aria-label="Icon"></div>` : ""}
      </div>
      <div class="cz-acts">
        <button type="button" class="iconbtn" data-cz="hide" title="${t.hidden ? "Show" : "Hide"}" aria-label="${t.hidden ? "Show" : "Hide"}">${t.hidden ? EYEOFF : EYE}</button>
        ${l ? `<button type="button" class="iconbtn danger" data-cz="del" title="Remove" aria-label="Remove">${TRASH}</button>` : ""}
      </div>
    </div>`;
  };
  const seg = segOf;
  return `<div class="cz-head"><span class="cz-gear">${GEAR}</span><div><h2>Customize the dashboard</h2><p>Only you see this. Saved for everyone who signs in here.</p></div></div>
    <div class="row flexwrap">
      <label class="field grow"><span>Greeting</span><input class="input" id="czGreet" value="${h(d.greeting)}" placeholder="Unlocked" maxlength="60"></label>
      <label class="field grow"><span>Tagline</span><input class="input" id="czTag" value="${h(d.tagline)}" placeholder="Where to?" maxlength="80"></label>
    </div>
    <div class="cz-opts">
      <div class="field"><span>Columns</span>${seg("cols", d.cols, [["auto", "Fit screen"], [2, "Two"], [3, "Three"]])}</div>
      ${V.bgField(d)}
      <label class="row cz-check"><span class="switch"><input type="checkbox" id="czBanners" ${d.showBanners ? "checked" : ""}><i></i></span><span>Suggestions under the tiles</span></label>
    </div>
    <div class="cz-k">Widgets <span class="faint">what Home shows above the tiles</span></div>
    <div class="cz-wg">${WG.WIDGETS.map(([id, name, text]) => `<label class="cz-wgo"><span class="switch"><input type="checkbox" data-wgon="${id}" ${d.wOn.includes(id) ? "checked" : ""}><i></i></span>
      <span><b>${h(name)}</b><span class="faint small">${h(text)}</span></span></label>`).join("")}</div>
    <div class="row flexwrap cz-wgx"><div class="field"><span>Temperature</span>${segOf("units", d.units, [["c", "°C"], ["f", "°F"]])}</div>
      <p class="muted small">${d.weather ? `Weather for <b>${h(d.weather.name)}</b>. Change the place on the weather widget.` : "Pick the weather's place on the widget itself."}</p></div>
    <div class="cz-k">Tiles <span class="faint">order, names, what shows</span></div>
    <div class="cz-list">${d.tiles.map(row).join("")}</div>
    <button type="button" class="btn sm" data-cz="add">${LINK} Add a link tile</button>
    <div class="modal-actions cz-foot">
      <a class="btn ghost sm" href="/__gate/settings">All settings</a><span class="grow"></span>
      <button type="button" class="btn ghost" data-cz="reset">Reset</button>
      <button type="button" class="btn ghost" data-act="close">Cancel</button>
      <button type="button" class="btn primary" data-cz="save">Save</button>
    </div>`;
}

function openPanel() {
  S.draft = draft();
  const scrim = document.createElement("div");
  scrim.className = "scrim";
  scrim.innerHTML = `<div class="card lit modal cz" role="dialog" aria-modal="true" aria-label="Customize the dashboard">${panel()}</div>`;
  scrim.addEventListener("mousedown", (e) => { if (e.target === scrim) closePanel(); });
  document.body.append(scrim);
  S.scrim = scrim;
}
function closePanel() { S.scrim?.remove(); S.scrim = null; S.draft = null; }
function repaint() { readInputs(); S.scrim.querySelector(".cz").innerHTML = panel(); }

function readInputs() {
  const d = S.draft, m = S.scrim;
  if (!d || !m) return;
  d.greeting = m.querySelector("#czGreet")?.value ?? d.greeting;
  d.tagline = m.querySelector("#czTag")?.value ?? d.tagline;
  d.showBanners = m.querySelector("#czBanners")?.checked ?? d.showBanners;
  if (m.querySelector("[data-wgon]")) d.wOn = WG.WIDGETS.map(([id]) => id).filter((id) => m.querySelector(`[data-wgon="${id}"]`)?.checked);
  m.querySelectorAll(".cz-row").forEach((r) => {
    const t = d.tiles[Number(r.dataset.i)];
    const v = (f) => r.querySelector(`[data-f="${f}"]`)?.value;
    t.title = v("title") ?? t.title; t.text = v("text") ?? t.text;
    if (t.link) { const l = d.links.find((x) => x.id === t.id); if (l) { l.url = v("url") ?? l.url; l.icon = v("icon") ?? l.icon; l.title = t.title; l.text = t.text; } }
  });
}

async function save() {
  readInputs();
  const d = S.draft;
  const titles = {}, texts = {};
  for (const t of d.tiles) {
    if (t.link) continue;
    if (t.base && t.title && t.title !== t.base.title) titles[t.id] = t.title;
    if (t.base && t.text !== t.base.text) texts[t.id] = t.text || " ";
  }
  const bad = d.links.find((l) => !/^(https?:\/\/\S+|\/\S*)$/.test(l.url || ""));
  if (bad) { toast(`"${bad.title}" needs an address (https://… or /path)`); return; }
  const home = { greeting: d.greeting, tagline: d.tagline, cols: d.cols, background: d.background, showBanners: d.showBanners,
                 widgets: { on: d.wOn, weather: d.weather ? { ...d.weather, units: d.units } : null, saving: true },
                 order: d.tiles.map((t) => t.id), hidden: d.tiles.filter((t) => t.hidden).map((t) => t.id), titles, texts, links: d.links };
  try { await post("/__gate/api/prefs", { home }); if (S.me) S.me.home = { ...(S.me.home || {}), ...home }; closePanel(); toast("Dashboard saved"); render(); }
  catch (e) { toast(e.message); }
}

P.on(document, "input", (e) => { if (e.target.closest(".cz")) readInputs(); });
P.on(document, "click", async (e) => {
  const seg = e.target.closest("[data-seg] button");
  if (seg && S.draft) { const k = seg.parentElement.dataset.seg; S.draft[k] = k === "cols" && seg.dataset.v !== "auto" ? Number(seg.dataset.v) : seg.dataset.v; repaint(); return; }
  const cz = e.target.closest("[data-cz]");
  if (cz && S.draft) {
    readInputs();
    const d = S.draft, i = Number(cz.closest(".cz-row")?.dataset.i);
    const act = cz.dataset.cz;
    if (act === "bg") { window.WeftHost?.pickBackground?.(); return; }      // the core host's picture picker
    if (act === "up" && i > 0) [d.tiles[i - 1], d.tiles[i]] = [d.tiles[i], d.tiles[i - 1]];
    else if (act === "down" && i < d.tiles.length - 1) [d.tiles[i + 1], d.tiles[i]] = [d.tiles[i], d.tiles[i + 1]];
    else if (act === "hide") d.tiles[i].hidden = !d.tiles[i].hidden;
    else if (act === "del") { const id = d.tiles[i].id; d.tiles.splice(i, 1); d.links = d.links.filter((l) => l.id !== id); }
    else if (act === "add") {
      const id = "link:" + Math.random().toString(36).slice(2, 10);
      d.links.push({ id, title: "New link", text: "", url: "https://", icon: "🔗" });
      d.tiles.push({ id, title: "New link", text: "", hidden: false, link: true });
    } else if (act === "reset") {
      if (!confirm("Put the dashboard back the way it came? Your link tiles are removed.")) return;
      await post("/__gate/api/prefs", { home: null }); closePanel(); toast("Dashboard reset"); render(); return;
    } else if (act === "save") { save(); return; }
    repaint();
    return;
  }
  const el = e.target.closest("[data-act]");
  if (!el) return;
  try {
    if (el.dataset.act === "close") closePanel();
    else if (el.dataset.act === "termix-install") { el.disabled = true; await post("/__gate/api/termix/install"); S.termixJob = true; toast("Installing Termix…"); render(); }
    else if (el.dataset.act === "termix-later") {
      try { localStorage.setItem("aegis-termix-later", "1"); } catch { /* private mode */ }
      $("#termixOffer")?.remove(); toast("You can add it later under Settings");
    }
  } catch (ex) { toast(ex.message); el.disabled = false; }
});
// A tile for an app that also runs on a linked machine asks which one first.
P.on(document, "click", (e) => {
  const a = e.target.closest("a.opt[data-app]");
  if (!a || e.metaKey || e.ctrlKey || e.shiftKey || e.button) return;
  const href = a.getAttribute("href");
  const asked = askWhere(S.me, a.dataset.app, a.querySelector("h2")?.textContent || "it", href, (p) => {
    if (p.self) location.href = href; else window.open(p.url, "_blank", "noopener");
  });
  if (asked) e.preventDefault();
});
P.on(document, "keydown", (e) => { if (e.key === "Escape" && S.scrim) closePanel(); });

// ------------------------------------------------------------------ the theme's extension, then off we go
const K = { V, S, hooks, P, get opts() { return opts; }, get extra() { return extra; }, $, h, api, post, toast, ICONS, render, tile0, available, arranged,
            iconOf, colsOf, fitTiles, openPanel, closePanel, repaint, segOf, AU, addonUpdCard, addonUpdClick, updateBanner, freshUpdate, notices, dashSwitch, askWhere };
applyExt("home", await loadExt("home"), K);

// a theme's router brings Home back: its new elements, painted fresh
P.onLeave(() => { clearTimeout(S.again); closePanel(); WG.stop(); S.wgBox = null; for (const f of hooks.leave) f(); });
P.mount(() => {
  opts = $("#opts"); extra = $("#extra"); S.freshAsked = false;
  for (const f of hooks.mount) f();
  render();
});
render().then(() => {
  // Settings → Customize the home page lands here
  if (new URLSearchParams(location.search).has("customize")) { history.replaceState(null, "", "/"); openPanel(); }
});
