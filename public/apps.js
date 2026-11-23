// Apps: everything on this machine you can open, in one place, and the App Store: homelab apps
// (Jellyfin, Immich, Home Assistant, Vaultwarden…) installed as Docker Compose projects, each
// with its own address behind your Aegis login (aegis/appstore.mjs). No inline handlers (strict
// CSP): everything goes through data-act and one delegated listener.
import { $, h, api, post, toast, chrome, setLive } from "./common.js";
import { page } from "./core/pages.js";
import { loadExt, applyExt } from "./core/ext.js";

let app = $("#app");                  // a theme's router puts a new one in when Apps comes back (P.mount)
const P = page("apps");
const S = { store: null, me: null, usage: {}, err: null, q: "", cat: "", modal: null, plan: null, planT: null, job: null, jobT: null, timer: null, lb: null };
const hooks = { mount: [], leave: [] };

const ICON = {
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/></svg>',
  ext: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
  bag: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M5 8h14l-1.2 11.2a2 2 0 0 1-2 1.8H8.2a2 2 0 0 1-2-1.8L5 8Z"/><path d="M9 8V6a3 3 0 0 1 6 0v2"/></svg>',
  back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 12H5M11 18l-6-6 6-6"/></svg>',
  dl: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11M7 10l5 5 5-5M5 20h14"/></svg>',
};
const STATE = { running: ["ok", "running"], starting: ["warn", "starting"], stopped: ["idle", "stopped"], exited: ["err", "stopped"], partial: ["warn", "partly running"],
                missing: ["err", "missing"], error: ["err", "error"], unknown: ["idle", "–"] };
const fmtMem = (b) => b == null ? "" : b < 2 ** 30 ? `${Math.round(b / 2 ** 20)} MB` : `${(b / 2 ** 30).toFixed(1)} GB`;

// an app's icon: its own logo (fetched by the gate from the app's site), else its letter on its colour
const appIcon = (a, cls = "") => a.logo
  ? `<span class="ap-ico logo ${cls}" style="--c:${h(a.icon?.color || "#7aa7ff")}"><img src="${h(a.logo)}" alt="" loading="lazy" decoding="async" data-letter="${h(a.icon?.letter || (a.name || "?")[0])}"></span>`
  : `<span class="ap-ico ${cls}" style="--c:${h(a.icon?.color || "#7aa7ff")}"><b>${h(a.icon?.letter || (a.name || "?")[0])}</b></span>`;
// its screenshots, from its own site or docs: a strip to scroll, each opens full size
const shots = (a) => (a.shots || []).length ? `<div class="ap-shots" role="list">${a.shots.map((s, i) => `<button type="button" class="ap-shot" role="listitem" data-act="shot" data-id="${h(a.id)}" data-i="${i}" title="${h(s.caption || a.name)}">
    <img src="${h(s.src)}" alt="${h(s.caption || `${a.name} screenshot`)}" loading="lazy" decoding="async"${s.w && s.h ? ` width="${s.w}" height="${s.h}"` : ""}>
    ${s.caption ? `<span>${h(s.caption)}</span>` : ""}</button>`).join("")}</div>
  <p class="ap-credit faint">Screenshots from ${h([...new Set(a.shots.map((s) => s.from).filter(Boolean))].join(", ") || "its makers")}</p>` : "";
function lightbox(a, i) {
  S.lb?.remove();
  const list = a.shots || [];
  const lb = document.createElement("div");
  lb.className = "ap-lb"; lb.setAttribute("role", "dialog"); lb.setAttribute("aria-modal", "true"); lb.setAttribute("aria-label", `${a.name} screenshots`);
  const paint = () => {
    const s = list[i];
    lb.innerHTML = `<figure><img src="${h(s.src)}" alt="${h(s.caption || a.name)}"><figcaption><b>${h(a.name)}</b>${s.caption ? ` · ${h(s.caption)}` : ""}<span class="faint">${list.length > 1 ? `${i + 1} of ${list.length}` : ""}${s.from ? ` · from ${h(s.from)}` : ""}</span></figcaption></figure>
      ${list.length > 1 ? `<button type="button" class="ap-lb-go prev" data-lb="-1" aria-label="Previous">${ICON.back}</button><button type="button" class="ap-lb-go next" data-lb="1" aria-label="Next">${ICON.back}</button>` : ""}
      <button type="button" class="ap-lb-x" data-lb="x" aria-label="Close">✕</button>`;
  };
  paint();
  lb.addEventListener("click", (e) => {
    const b = e.target.closest("[data-lb]");
    if (b && b.dataset.lb !== "x") { i = (i + Number(b.dataset.lb) + list.length) % list.length; paint(); return; }
    if (b || !e.target.closest("img")) { lb.remove(); S.lb = null; }
  });
  document.body.append(lb); S.lb = lb;
}

// ------------------------------------------------------------------ data
async function load() {
  if (!P.alive()) return;
  try { S.store = await api("/__gate/api/appstore"); S.err = null; setLive(true, S.store.docker?.ok ? "live" : "no docker"); } catch (e) { S.err = e.message; setLive(false, "offline"); }
  if (S.store?.installed?.length) api("/__gate/api/appstore/usage").then((u) => { S.usage = u.usage || {}; render(); }).catch(() => {});
  render();
  P.ready();
}
const installedOf = (id) => (S.store?.installed || []).find((x) => x.id === id) || null;

// ------------------------------------------------------------------ the page
function installedCard(x) {
  const a = (S.store.apps || []).find((y) => y.id === x.id) || x, st = x.status?.state || "unknown", [cls, word] = STATE[st] || ["idle", st];
  const u = S.usage[x.id], open = x.address || x.local;
  return `<div class="ap-inst" data-id="${h(x.id)}">
    ${appIcon(a)}
    <div class="ap-ib"><b>${h(a.name)}</b><span class="ap-st ${cls}"><i class="dot ${cls}"></i>${h(word)}${u ? ` · ${u.cpu != null ? `${u.cpu.toFixed(1)}% CPU · ` : ""}${fmtMem(u.mem)}` : ""}</span>
      <span class="mono faint">${h((x.address || x.local || "").replace(/^https?:\/\//, "").replace(/\/$/, ""))}${x.publish?.on ? ` <span class="ap-lock">${ICON.lock}login</span>` : ""}</span></div>
    <div class="ap-acts">
      ${open ? `<a class="btn sm primary" href="${h(open)}" target="_blank" rel="noopener">${ICON.ext} Open</a>` : ""}
      ${st === "running" ? `<button class="btn sm" data-act="op" data-op="stop" data-id="${h(x.id)}">Stop</button>` : `<button class="btn sm" data-act="op" data-op="start" data-id="${h(x.id)}">Start</button>`}
      <button class="btn sm ghost" data-act="manage" data-id="${h(x.id)}">More</button>
    </div>
  </div>`;
}
// the other apps you can open here: Termix, addons' own apps, connected apps (the same list Home has)
function otherApps() {
  const me = S.me || {}, out = [];
  if (me.termix) out.push({ name: "Termix", href: "/__gate/open/termix", img: "/__gate/logos/termix.svg", text: "SSH terminals, files and hosts" });
  const away = (u) => /^https?:\/\//.test(String(u || "")) && !String(u).startsWith(location.origin);
  for (const a of me.apps || []) out.push({ name: a.name, href: a.href, img: a.logo, text: a.text, ext: away(a.href) });
  for (const i of me.integrations || []) {
    const mount = me.mounts?.[i.kind] || me.mounts?.[i.id];
    out.push({ name: i.name, href: mount ? String(mount).replace(/\/?$/, "/") : i.dashboard || `/__gate/tunnels#/i/${encodeURIComponent(i.id)}`, img: i.logo, text: i.full ? "Desktops in your browser" : "Its dashboard", ext: !mount && i.dashboard && !String(i.dashboard).startsWith("/") });
  }
  return out;
}
function storeCard(a) {
  const inst = installedOf(a.id);
  return `<button type="button" class="ap-card${a.supported === false ? " nopi" : ""}" data-act="app" data-id="${h(a.id)}">
    ${appIcon(a, "big")}
    <span class="ap-cb"><b>${h(a.name)}</b><span>${h(a.tagline || "")}</span></span>
    <span class="ap-tags"><em>${h(a.category)}</em>${inst ? '<em class="ok">installed</em>' : ""}${a.supported === false ? `<em class="warn" title="Its images aren't built for ${h(S.store.arch)}">no ${h(S.store.arch)} build</em>` : ""}</span>
  </button>`;
}
const tile = (o) => `<a class="ap-tile" href="${h(o.href)}"${o.ext ? ' target="_blank" rel="noopener"' : ""} title="${h(o.host || o.text || o.name)}">
    <span class="ap-tile-ico">${o.img ? `<img src="${h(o.img)}" alt="" width="40" height="40" data-fallback="${h((o.name || "?")[0].toUpperCase())}">` : `<b>${h((o.name || "?")[0].toUpperCase())}</b>`}</span>
    <span class="ap-tile-t"><b>${h(o.name)}</b><span>${h(o.text || "")}</span></span>
    ${o.state ? `<i class="dot ${o.state[0]}" title="${h(o.state[1])}"></i>` : ""}${o.ext ? `<span class="ap-tile-go">${ICON.ext}</span>` : ""}
  </a>`;
const isStore = () => /^#\/store\b/.test(location.hash);
function search() {
  return `<label class="ap-search">${ICON.search}<input class="input" id="apQ" type="search" placeholder="${isStore() ? "Find an app to add…" : "Find one of your apps…"}" value="${h(S.q)}" autocomplete="off" spellcheck="false" aria-label="Find an app"></label>`;
}
// Your apps: everything you can open here. The App Store is a page of its own (#/store).
function mine() {
  const st = S.store, q = S.q.trim().toLowerCase(), has = (t) => !q || t.toLowerCase().includes(q);
  const others = otherApps().filter((o) => has(`${o.name} ${o.text}`));
  const inst = (st?.installed || []).filter((x) => has(`${((st.apps || []).find((y) => y.id === x.id) || x).name} ${x.id}`));
  const count = (st?.apps || []).length;
  const none = !others.length && !inst.length;
  return `<div class="head"><div><h1>Apps</h1><p>Everything you can open here, in one place.</p></div><div class="spacer"></div>${search()}
      <a class="btn primary ap-storebtn" href="#/store">${ICON.bag}<span>App Store</span>${count ? `<em>${count}</em>` : ""}</a></div>
    ${others.length ? `<section class="ap-sec"><h2>Your apps <span class="faint">${others.length}</span></h2><div class="ap-tiles">${others.map(tile).join("")}</div></section>` : ""}
    ${inst.length ? `<section class="ap-sec"><h2>From the App Store <span class="faint">${inst.length}</span></h2><div class="ap-insts">${inst.map(installedCard).join("")}</div></section>` : ""}
    ${none ? `<div class="card panel ap-none">${q ? `<p class="muted">None of your apps is called that.</p><a class="btn sm" href="#/store">Look in the App Store</a>`
      : !S.store || !S.me ? '<span class="spin"></span> <span class="muted">Loading…</span>' : `<p>Nothing here yet.</p><p class="muted">Jellyfin, Immich, Home Assistant and ${Math.max(0, count - 3)} more are a click away.</p><a class="btn primary" href="#/store">${ICON.bag} Open the App Store</a>`}</div>` : ""}`;
}
function store() {
  const st = S.store;
  const head = (sub) => `<div class="head"><div><a class="ap-back" href="#/">${ICON.back} Your apps</a><h1>App Store</h1><p>${sub}</p></div><div class="spacer"></div>${search()}</div>`;
  if (!st) return head("Homelab apps, installed in a click.") + `<div class="card panel">${S.err ? `<span class="err-msg">${h(S.err)}</span>` : '<span class="spin"></span> <span class="muted">Loading…</span>'}</div>`;
  const q = S.q.trim().toLowerCase(), hit = (a) => !q || `${a.name} ${a.tagline} ${a.category} ${a.description}`.toLowerCase().includes(q);
  const list = st.apps.filter((a) => (!S.cat || a.category === S.cat) && hit(a));
  return head(`${st.apps.length} homelab apps, each installed in a click with its own address behind your login.`) + `
    ${st.docker?.ok ? "" : `<div class="card panel ap-docker"><b>Docker isn't ready, so the App Store can't install yet.</b><p class="muted">${h(st.docker?.why || "")}</p>${st.docker?.fix ? `<pre class="mono">${h(st.docker.fix)}</pre>` : ""}</div>`}
    <section class="ap-sec">
      <div class="ap-cats"><button class="${!S.cat ? "on" : ""}" data-act="cat" data-v="">All <span class="faint">${st.apps.length}</span></button>${st.categories.map((c) => `<button class="${S.cat === c ? "on" : ""}" data-act="cat" data-v="${h(c)}">${h(c)}</button>`).join("")}</div>
      ${list.length ? `<div class="ap-grid">${list.map(storeCard).join("")}</div>` : `<p class="muted">Nothing by that name${S.cat ? ` in ${h(S.cat)}` : ""}.</p>`}
    </section>`;
}
function render0() {
  if (!P.alive()) return;
  if (S.modal) return;                                  // never under an open form
  const typing = document.activeElement?.id === "apQ" ? { a: document.activeElement.selectionStart } : null;
  app.innerHTML = isStore() ? store() : mine();
  if (typing) { const i = $("#apQ"); i.focus(); try { i.setSelectionRange(typing.a, typing.a); } catch { /* */ } }
}
const V = { render: render0, storeCard, installedCard, tile, mine, store };
const render = () => V.render();

// ------------------------------------------------------------------ one app: its page, then the install
function closeModal() { S.modal?.remove(); S.modal = null; clearTimeout(S.planT); clearTimeout(S.jobT); render(); }
function modal(html, ready) {
  S.modal?.remove();
  const sc = document.createElement("div");
  sc.className = "scrim";
  sc.innerHTML = `<div class="card lit modal wide ap-modal" role="dialog" aria-modal="true">${html}</div>`;
  sc.addEventListener("mousedown", (e) => { if (e.target === sc && !S.job) closeModal(); });
  document.body.append(sc); S.modal = sc; ready?.(sc);
}
const optVal = (o) => o.default ?? "";
function opts(a) {
  return (a.options || []).map((o) => `<label class="field"><span>${h(o.label)}</span>
    ${o.type === "select" ? `<select class="input" data-opt="${h(o.key)}">${(o.choices || []).map((c) => `<option value="${h(c.value ?? c)}">${h(c.label ?? c)}</option>`).join("")}</select>`
      : `<input class="input${o.type === "path" ? " mono" : ""}" data-opt="${h(o.key)}" value="${h(optVal(o))}" ${o.type === "password" ? 'type="password"' : ""} spellcheck="false">`}
    ${o.help ? `<small class="faint">${h(o.help)}</small>` : ""}</label>`).join("");
}
async function openApp(id) {
  const a = (S.store.apps || []).find((x) => x.id === id); if (!a) return;
  const inst = installedOf(id);
  if (inst) return manage(id);
  S.plan = null;
  modal(`<div class="ap-mh">${appIcon(a, "big")}<div><h2>${h(a.name)}</h2><p class="muted">${h(a.tagline || "")}</p></div>${a.homepage ? `<a class="btn sm ghost" href="${h(a.homepage)}" target="_blank" rel="noopener noreferrer">${ICON.ext} Its site</a>` : ""}</div>
    <p>${h(a.description || "")}</p>
    ${shots(a)}
    ${a.notes ? `<p class="note-warn small">${h(a.notes)}</p>` : ""}
    ${a.login?.note ? `<p class="muted small">${h(a.login.note)}</p>` : ""}
    <form id="apF" autocomplete="off">
      ${opts(a)}
      <div class="row flexwrap ap-where">
        <label class="field grow"><span>Address</span><input class="input mono" id="apSub" value="${h(a.id)}" maxlength="40" spellcheck="false" autocapitalize="none"></label>
        <label class="row ap-sw"><span class="switch"><input type="checkbox" id="apPub" checked><i></i></span><span>Its own address, behind my login</span></label>
        <label class="row ap-sw"><span class="switch"><input type="checkbox" id="apLan"><i></i></span><span>Also on my home network</span></label>
      </div>
      <div class="ap-plan" id="apPlan"><span class="spin"></span> <span class="muted">Working out where it goes…</span></div>
      <div class="err-msg" id="apE"></div>
      <div class="modal-actions"><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn primary" id="apGo" disabled>${ICON.dl} Install ${h(a.name)}</button></div>
    </form>`, (sc) => {
    const m = sc.querySelector(".modal");
    const values = () => { const o = {}; for (const el of m.querySelectorAll("[data-opt]")) o[el.dataset.opt] = el.value.trim(); return o; };
    const params = () => ({ ...values(), sub: m.querySelector("#apSub").value.trim().toLowerCase(), publish: m.querySelector("#apPub").checked ? "1" : "0", lan: m.querySelector("#apLan").checked ? "1" : "0" });
    const plan = async () => {
      try {
        const p = S.plan = await api(`/__gate/api/appstore/${encodeURIComponent(id)}/plan?${new URLSearchParams(params())}`);
        m.querySelector("#apPlan").innerHTML = `<div class="ap-pl"><span>Answers at</span><b class="mono">${h(p.address || p.local)}</b>${p.address ? `<em>${ICON.lock} behind your Aegis login</em>` : ""}</div>
          <div class="ap-pl"><span>On this machine</span><b class="mono">${h(p.local)}</b><em>port ${h(p.port)}${p.lan ? " · your network too" : ""}</em></div>
          <div class="ap-pl"><span>Its files</span><b class="mono">${h(p.dataDir)}</b></div>
          ${(p.warnings || []).map((w) => `<p class="note-warn small">${h(w)}</p>`).join("")}${(p.blockers || []).map((w) => `<p class="err-msg">${h(w)}</p>`).join("")}
          <details class="ap-compose"><summary>The Compose file it will run</summary><pre class="mono">${h(p.compose)}</pre></details>`;
        m.querySelector("#apGo").disabled = !!(p.blockers || []).length || S.store.docker?.ok === false;
      } catch (e) { m.querySelector("#apPlan").innerHTML = `<p class="err-msg">${h(e.message)}</p>`; m.querySelector("#apGo").disabled = true; }
    };
    m.addEventListener("input", () => { clearTimeout(S.planT); S.planT = setTimeout(plan, 450); });
    m.addEventListener("change", () => { clearTimeout(S.planT); S.planT = setTimeout(plan, 100); });
    plan();
    m.querySelector("#apF").addEventListener("submit", async (e) => {
      e.preventDefault();
      const b = m.querySelector("#apGo"); b.disabled = true;
      const pr = params();
      try {
        const r = await post(`/__gate/api/appstore/${encodeURIComponent(id)}/install`, { options: { ...values(), sub: pr.sub, publish: pr.publish === "1", lan: pr.lan === "1" } });
        follow(r.job, a);
      } catch (ex) { m.querySelector("#apE").textContent = ex.message; b.disabled = false; }
    });
  });
}
// a job (install, update, start…): its phase, a bar, what Docker says, then what's next
function follow(job, a) {
  const id = job.id || job;
  S.job = { id, lines: [], since: 0 };
  modal(`<div class="ap-mh">${appIcon(a, "big")}<div><h2 id="jbT">${h(job.label || `Working on ${a.name}`)}</h2><p class="muted" id="jbP">Starting…</p></div></div>
    <div class="ap-bar"><i id="jbB" style="width:4%"></i></div>
    <pre class="mono ap-log" id="jbL"></pre>
    <div id="jbDone"></div>
    <div class="modal-actions"><button class="btn ghost" id="jbX">Run in the background</button></div>`, (sc) => {
    sc.querySelector("#jbX").addEventListener("click", () => { S.job = null; closeModal(); load(); });
  });
  const tick = async () => {
    if (!S.job || S.job.id !== id) return;
    let j;
    try { j = await api(`/__gate/api/appstore/jobs/${encodeURIComponent(id)}?since=${S.job.since}`); } catch (e) { S.jobT = setTimeout(tick, 2000); return; }
    const m = S.modal; if (!m) return;
    if (j.lines?.length) { const L = m.querySelector("#jbL"); L.textContent += j.lines.map((l) => (typeof l === "string" ? l : l.line || l.text || "")).join("\n") + "\n"; L.scrollTop = L.scrollHeight; }
    S.job.since = j.next ?? S.job.since;
    m.querySelector("#jbP").textContent = j.phase || (j.state === "running" ? "Working…" : "");
    const pct = j.progress == null ? 0 : j.progress <= 1 ? j.progress * 100 : j.progress;          // the engine says 0..1
    m.querySelector("#jbB").style.width = `${Math.max(4, Math.min(100, j.state === "done" ? 100 : pct))}%`;
    if (j.state === "running") { S.jobT = setTimeout(tick, 1000); return; }
    S.job = null;
    const res = j.result || {};
    if (j.state === "done") {
      m.querySelector("#jbT").textContent = `${a.name} is ready`;
      let cred = null;
      if (a.login && j.kind === "install") { try { cred = await api(`/__gate/api/appstore/${encodeURIComponent(a.id)}/credentials`); } catch { /* none */ } }
      const open = res.address || res.local;
      m.querySelector("#jbDone").innerHTML = `${res.publish?.ok === false ? `<p class="note-warn small">Its own address didn't happen: ${h(res.publish.why || "")}. It still answers on this machine.</p>` : ""}
        ${cred?.user || cred?.password ? `<div class="ap-cred"><b>Its first sign-in</b><span>User <span class="mono">${h(cred.user || "–")}</span> · password <span class="mono">${h(cred.password || "–")}</span></span>${cred.note ? `<em>${h(cred.note)}</em>` : ""}</div>` : ""}`;
      m.querySelector(".modal-actions").innerHTML = `<button class="btn ghost" data-act="close">Close</button>${open ? `<a class="btn primary" href="${h(open)}" target="_blank" rel="noopener">${ICON.ext} Open ${h(a.name)}</a>` : ""}`;
    } else {
      m.querySelector("#jbT").textContent = j.state === "cancelled" ? "Stopped" : `${a.name}: that didn't work`;
      m.querySelector("#jbDone").innerHTML = `<p class="err-msg">${h(j.error || "")}</p>`;
      m.querySelector(".modal-actions").innerHTML = '<button class="btn" data-act="close">Close</button>';
    }
    load();
  };
  tick();
}
// an installed app: start, stop, restart, update, its address, its logs, remove
async function manage(id) {
  const x = installedOf(id), a = (S.store.apps || []).find((y) => y.id === id) || x;
  if (!x) return;
  const st = x.status?.state || "unknown", [cls, word] = STATE[st] || ["idle", st];
  modal(`<div class="ap-mh">${appIcon(a, "big")}<div><h2>${h(a.name)}</h2><p class="ap-st ${cls}"><i class="dot ${cls}"></i>${h(word)}</p></div>
      ${x.address || x.local ? `<a class="btn sm primary" href="${h(x.address || x.local)}" target="_blank" rel="noopener">${ICON.ext} Open</a>` : ""}</div>
    <div class="ap-pl"><span>Address</span><b class="mono">${h(x.address || "–")}</b></div><div class="ap-pl"><span>On this machine</span><b class="mono">${h(x.local || "–")}</b></div>
    <div class="ap-ops"><button class="btn sm" data-act="op" data-op="restart" data-id="${h(id)}">Restart</button><button class="btn sm" data-act="op" data-op="update" data-id="${h(id)}">Update</button>
      ${st === "running" ? `<button class="btn sm" data-act="op" data-op="stop" data-id="${h(id)}">Stop</button>` : `<button class="btn sm" data-act="op" data-op="start" data-id="${h(id)}">Start</button>`}
      <button class="btn sm" data-act="logs" data-id="${h(id)}">Logs</button><span class="spacer"></span><button class="btn sm danger ghost" data-act="remove" data-id="${h(id)}">Remove</button></div>
    <pre class="mono ap-log" id="mgL" hidden></pre>
    <div class="modal-actions"><button class="btn ghost" data-act="close">Close</button></div>`);
}

// ------------------------------------------------------------------ clicks and typing
P.on(document, "click", async (e) => {
  const el = e.target.closest("[data-act]"); if (!el) return;
  const act = el.dataset.act, id = el.dataset.id;
  try {
    if (act === "close") { S.job = null; closeModal(); }
    else if (act === "cat") { S.cat = el.dataset.v; render(); }
    else if (act === "app") openApp(id);
    else if (act === "shot") { const a = (S.store.apps || []).find((x) => x.id === id); if (a) lightbox(a, Number(el.dataset.i) || 0); }
    else if (act === "manage") manage(id);
    else if (act === "op") {
      const a = (S.store.apps || []).find((y) => y.id === id) || { id, name: id, icon: {} };
      const r = await post(`/__gate/api/appstore/${encodeURIComponent(id)}/${el.dataset.op}`);
      follow(r.job, a);
    }
    else if (act === "logs") {
      const L = S.modal?.querySelector("#mgL"); if (!L) return;
      L.hidden = false; L.textContent = "…";
      const r = await api(`/__gate/api/appstore/${encodeURIComponent(id)}/logs?lines=200`);
      L.textContent = (Array.isArray(r.logs) ? r.logs.join("\n") : r.logs) || "(nothing yet)"; L.scrollTop = L.scrollHeight;
    }
    else if (act === "remove") {
      const a = (S.store.apps || []).find((y) => y.id === id) || { id, name: id, icon: {} };
      if (!confirm(`Remove ${a.name}? Its containers go.`)) return;
      const keepData = confirm(`Keep ${a.name}'s files (its data, settings, library) so a reinstall picks them up?\n\nOK keeps them, Cancel deletes them too.`);
      const r = await post(`/__gate/api/appstore/${encodeURIComponent(id)}/uninstall`, { keepData });
      follow(r.job, a);
    }
  } catch (ex) { toast(ex.message); }
});
P.on(document, "input", (e) => { if (e.target.id === "apQ") { S.q = e.target.value; render(); } });
P.on(window, "hashchange", () => { S.q = ""; S.cat = ""; render(); scrollTo({ top: 0 }); });
// an icon that fails to load shows its letter instead
addEventListener("error", (e) => {
  const i = e.target; if (i?.tagName !== "IMG") return;
  if (i.dataset.fallback && i.closest(".ap-tile-ico")) { const b = document.createElement("b"); b.textContent = i.dataset.fallback; i.replaceWith(b); }
  else if (i.dataset.letter && i.parentElement?.classList.contains("logo")) { const b = document.createElement("b"); b.textContent = i.dataset.letter; i.parentElement.classList.remove("logo"); i.replaceWith(b); }
  else if (i.closest(".ap-shot")) i.closest(".ap-shot").remove();
}, true);
P.on(document, "keydown", (e) => {
  if (S.lb) {
    if (e.key === "Escape") { S.lb.remove(); S.lb = null; return; }
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") { S.lb.querySelector(`[data-lb="${e.key === "ArrowLeft" ? -1 : 1}"]`)?.click(); return; }
  }
  if (e.key === "Escape" && S.modal && !S.job) closeModal();
  if (e.key === "/" && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || "")) { e.preventDefault(); $("#apQ")?.focus(); }
});

// ------------------------------------------------------------------ the theme's extension, then off we go
const K = { V, S, hooks, P, get app() { return app; }, $, h, api, post, toast, render, load, appIcon, shots, lightbox, openApp, manage, follow, installedOf, ICON };
applyExt("apps", await loadExt("apps"), K);

P.onLeave(() => { clearInterval(S.timer); clearTimeout(S.jobT); clearTimeout(S.planT); S.modal?.remove(); S.modal = null; S.lb?.remove(); S.lb = null; for (const f of hooks.leave) f(); });
P.mount(() => { app = $("#app"); for (const f of hooks.mount) f(); chrome("apps").then((me) => { S.me = me; render(); }); load(); clearInterval(S.timer); S.timer = setInterval(load, 15000); });
chrome("apps").then((me) => { S.me = me; render(); });
load();
S.timer = setInterval(load, 15000);
