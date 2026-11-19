// First run, after the login exists: Burrow is built in (and can go), and
// the full pack (Selkies Forge, Termix with its own login, Burrow) is offered,
// each part optional, or not at all. Selkies Forge is never ticked for you:
// it is a big install, and only goes on when someone asks for it. Bulwark is
// recommended (ticked): it guards every request from the first minute. A domain
// (Cloudflare, with the subdomain you pick) can be linked here too.
import { $, h, api, post, toast } from "./common.js";

const app = $("#app");
const S = { pick: { forge: false, termix: true, burrow: true, bulwark: true }, status: null, poll: null,
            cf: null, cfPoll: null, label: null, linking: false,
            step: 1, me: null, title: null, greeting: null, bg: null };
// The first run, as steps: make it yours, how you'll reach it, your apps, then it installs and you're in.
const STEPS = [["yours", "Make it yours"], ["reach", "How you'll reach it"], ["apps", "Your apps"]];

const ICON = {
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
  x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M7 7l10 10M17 7 7 17"/></svg>',
  arrow: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>',
};

const PARTS = [
  { id: "forge", logo: "/__gate/logos/forge.svg", name: "Selkies Forge", text: "Linux desktops in your browser: 150+ to pick from, started in Docker, opened from here." },
  { id: "termix", logo: "/__gate/logos/termix.svg", name: "Termix", text: "SSH terminals, a file manager and saved hosts in the browser. One Docker container, only reachable through this gate." },
  { id: "burrow", logo: "/__gate/logos/burrow.svg", name: "Burrow", text: "Publish any port on its own HTTPS address, behind this login, with live traffic. Comes with Aegis.", builtin: true },
  { id: "bulwark", logo: "/__gate/logos/bulwark.svg", name: "Bulwark", recommended: true,
    text: "Guards every request from the first minute: blocks scanners and attackers, bans repeat offenders, and shows each attack live. Nothing to set up." },
];

function stepper() {
  return `<ol class="ob-steps">${STEPS.map(([id, label], i) => `<li class="${S.step === i + 1 ? "on" : S.step > i + 1 ? "done" : ""}"><b>${S.step > i + 1 ? ICON.check : i + 1}</b><span>${h(label)}</span></li>`).join("")}</ol>`;
}
const nav = (next = "Next", back = true) => `<div class="pk-actions ob-nav">${back ? '<button type="button" class="btn ghost" data-ob="back">Back</button>' : ""}<span class="spacer"></span><button type="button" class="btn primary big" data-ob="next">${next} ${ICON.arrow}</button></div>`;
const BGS = [["nature", "Landscape", "A mountain lake under an aurora"], ["grid", "Grid", "A faint grid, light from the top"], ["plain", "Plain", "Just black"]];
// Step 1: the dashboard's name, the greeting on Home, and what's behind every page
function yours() {
  const me = S.me || {}, home = me.home || {};
  const title = S.title ?? me.title ?? "Aegis", greet = S.greeting ?? home.greeting ?? "", bg = S.bg ?? home.background ?? "nature";
  document.body.dataset.bg = bg;
  app.innerHTML = `${head("Welcome")}${stepper()}
    <div class="pk-head"><h1>Make it yours</h1><p>A name for this dashboard (the sign-in page and every tab say it), how Home greets you, and what's behind every page. All of it changes later in Settings.</p></div>
    <section class="card lit ob-card">
      <div class="row flexwrap">
        <label class="field grow"><span>Dashboard name</span><input class="input" id="obTitle" maxlength="40" value="${h(title)}" placeholder="Aegis"></label>
        <label class="field grow"><span>Home says</span><input class="input" id="obGreet" maxlength="60" value="${h(greet)}" placeholder="Unlocked"></label>
      </div>
      <div class="ob-k">Background</div>
      <div class="ob-bgs">${BGS.map(([id, name, text]) => `<button type="button" class="ob-bg${bg === id ? " on" : ""}" data-bg="${id}"><i class="ob-sw sw-${id}"></i><b>${h(name)}</b><span>${h(text)}</span></button>`).join("")}</div>
    </section>
    ${nav("Next", false)}`;
}
// Step 2: the dashboard's own address (optional): the same card as before, with a way to say later
function reach() {
  app.innerHTML = `${head("Welcome")}${stepper()}
    <div class="pk-head"><h1>How you'll reach it</h1><p>Right now it answers on this machine. Link a domain and the dashboard gets its own address, and every tunnel one under it, from anywhere. Or leave it for later: Settings → Domain, any time (any DNS provider, or your own VPS).</p></div>
    <section class="card lit dom-card" id="dom"></section>
    ${nav(S.cf?.domain ? "Next" : "Next: maybe later")}`;
  domain();
}

function head(sub) {
  return `<div class="hello"><img class="hello-logo" src="/__gate/logos/aegis-burrow.svg" alt="" width="40" height="40">
    <div><b>You're in</b><span>${h(sub)}</span></div><a class="btn ghost sm" href="/">Skip to the dashboard</a></div>`;
}

function picker() {
  const st = S.status || {};
  const card = (p) => {
    const found = p.id === "termix" && !st.termix && st.found && st.found.termix;
    const have = p.id === "forge" ? st.forge : p.id === "termix" ? st.termix : p.id === "bulwark" ? st.bulwark : false;
    const on = S.pick[p.id];
    return `<button type="button" class="card pk${on ? " on" : ""}" data-pick="${p.id}" aria-pressed="${on}">
      <span class="pk-tick" aria-hidden="true">${ICON.check}</span>
      <img class="pk-logo" src="${p.logo}" alt="" width="52" height="52">
      <b>${h(p.name)}${p.builtin ? ' <span class="pill">built in</span>' : ""}${p.recommended && !have ? ' <span class="pill rec">recommended</span>' : ""}${have ? (p.id === "forge" && st.found?.forge?.port ? ` <span class="pill ok">running on port ${st.found.forge.port}</span>` : ' <span class="pill ok">installed</span>') : ""}${found ? ` <span class="pill ok">found on port ${found.port}</span>` : ""}</b>
      <span>${found ? "Already running here: it will be linked, not installed again. Use your own Termix account."
        : p.id === "burrow" && st.found?.oldBurrow ? `An older standalone Burrow${st.found.oldBurrow.version ? " " + h(st.found.oldBurrow.version) : ""} is also here (${h(st.found.oldBurrow.home)}). This one replaces it; its tunnels aren't moved over. Remove it when you're ready: ${h(st.found.oldBurrow.cli)} uninstall`
        : h(p.text)}</span>
    </button>`;
  };
  app.innerHTML = `${head("Welcome")}${stepper()}
    <section class="card lit note-card">
      <img src="/__gate/logos/burrow.svg" alt="" width="44" height="44">
      <div><b>Burrow comes with Aegis</b>
      <p>It gives any port its own HTTPS address behind this login. It's on by default; untick it below to remove it, or switch it off later under <span class="mono">Settings → Modules</span>.</p></div>
    </section>
    <div class="pk-head"><h1>Install the full pack?</h1><p>Everything you need on one machine, behind one post-quantum login. Untick what you don't want.</p></div>
    <div class="pk-grid">${PARTS.map(card).join("")}</div>
    <form class="card lit pk-termix${S.pick.termix && !st.termix && !(st.found && st.found.termix) ? "" : " gone"}" id="tx" autocomplete="off">
      <img src="/__gate/logos/termix.svg" alt="" width="36" height="36">
      <div class="grow"><b>Your Termix login</b><p>Termix has its own accounts. This one is created for you and becomes Termix's admin.</p>
        <div class="row flexwrap">
          <label class="field grow"><span>Username</span><input class="input" id="txUser" autocomplete="off" spellcheck="false" autocapitalize="none" value="${h(S.txUser || "")}"></label>
          <label class="field grow"><span>Password <span class="faint">(8+)</span></span><input class="input" id="txPass" type="password" autocomplete="new-password"></label>
        </div></div>
    </form>
    <p class="muted small ob-more">More apps (Jellyfin, Immich, Home Assistant, Vaultwarden and the rest) are a click away in the App Store once you're in.</p>
    <div class="err-msg" id="pkErr"></div>
    <div class="pk-actions">
      <button type="button" class="btn ghost" data-ob="back">Back</button><span class="spacer"></span>
      <button class="btn ghost" id="pkSkip">Not now</button>
      <button class="btn primary big" id="pkGo">Install the pack</button>
    </div>`;
  const go = $("#pkGo");
  const none = !S.pick.forge && !(S.pick.termix && !st.termix) && !(S.pick.bulwark && !st.bulwark);
  go.textContent = none ? "Continue" : "Install the pack";
}

function progress() {
  const j = S.status.job;
  const row = (s) => `<div class="card pr ${s.state}">
      <span class="pr-ic">${s.state === "done" ? ICON.check : s.state === "error" ? ICON.x : s.state === "running" ? '<i class="spin"></i>' : ""}</span>
      <div class="grow"><b>${h(s.label)}</b>${s.error ? `<span class="err-msg">${h(s.error)}</span>` : ""}
        ${s.lines.length ? `<pre class="log">${h(s.lines.join("\n"))}</pre>` : ""}</div></div>`;
  const done = j.state !== "running";
  app.innerHTML = `${head(done ? "All set" : "Setting things up")}
    <div class="pk-head"><h1>${done ? (j.state === "done" ? "Your pack is ready" : "Mostly done") : "Installing your pack…"}</h1>
      <p>${done ? "Everything below can be changed later in Settings." : "This page follows along; you can also leave and come back."}</p></div>
    <div class="pr-list">${j.steps.map(row).join("")}</div>
    ${done ? `<section class="card lit dom-card" id="dom"></section><div class="pk-actions"><a class="btn primary big" href="/">Go to the dashboard ${ICON.arrow}</a></div>` : ""}`;
  if (done) domain();
}

// ------------------------------------------------------------------ your own address
// The same three steps as Settings → Domain: authorize Cloudflare, pick the
// dashboard's subdomain (any name: aegis, home, private-termix…), link.
function domainHtml() {
  const cf = S.cf;
  const top = `<img src="/__gate/logos/aegis-burrow.svg" alt="" width="40" height="40"><div class="grow"><b>Your own address <span class="faint">(optional)</span></b>`;
  if (!cf) return `${top}<p class="muted">Loading…</p></div>`;
  if (cf.domain) return `${top}<p>The dashboard lives at <a class="link mono" href="https://${h(cf.domain.mainHost)}" target="_blank" rel="noopener">https://${h(cf.domain.mainHost)}</a>, and every tunnel under <span class="mono">${h(cf.domain.zone)}</span>. Rename it any time in Settings → Domain.</p></div><span class="pill ok">linked</span>`;
  if (!cf.cloudflared) return `${top}<p class="muted">Needs cloudflared: run <span class="mono">aegis doctor --fix</span> on this machine, then link a domain in Settings → Domain.</p></div>`;
  if (cf.cert) {
    const zone = (cf.cert.zone && cf.cert.zone.name) || "your-zone";
    const v = (S.label ?? "aegis");
    return `${top}<p>Cloudflare is authorized for <span class="mono">${h(zone)}</span>. Pick the dashboard's name: anything you like.</p>
      <form id="domForm" class="dom-form" autocomplete="off">
        <div class="addr"><input class="input mono" id="domLabel" value="${h(v)}" maxlength="40" spellcheck="false" autocapitalize="none" placeholder="aegis" aria-label="Subdomain"><span class="mono zone">.${h(zone)}</span></div>
        <button class="btn primary" id="domGo"${S.linking ? " disabled" : ""}>${S.linking ? '<i class="spin"></i> Linking…' : "Link"}</button>
      </form>
      <div class="preview" id="domPv"></div><div class="err-msg" id="domErr"></div></div>`;
  }
  const l = cf.login;
  if (l && (l.url || l.waiting)) return `${top}<p>Open the link, sign in to Cloudflare and pick your domain. This card moves on by itself.</p>
      <div class="row"><a class="btn primary" href="${h(l.url)}" target="_blank" rel="noopener">Open the Cloudflare authorization</a><span class="muted small"><i class="spin"></i> waiting…</span></div></div>`;
  return `${top}<p>Right now the dashboard answers on this machine (and its serveo link). Link a domain on your Cloudflare account and it gets <span class="mono"><i>name</i>.your-domain</span>, with the name you pick; tunnels get addresses under it too.</p>
    ${l && l.error ? `<p class="err-msg">${h(l.error)}</p>` : ""}
    <div class="row"><button type="button" class="btn" id="domLogin">Connect Cloudflare</button></div></div>`;
}
async function domain() {
  clearTimeout(S.cfPoll);
  const el = $("#dom");
  if (!el) return;
  try { S.cf = await api("/__gate/api/cf"); } catch { /* shown as loading */ }
  const typing = document.activeElement && document.activeElement.id === "domLabel";
  if (!typing && !S.linking) {
    el.innerHTML = domainHtml();
    const inp = $("#domLabel");
    if (inp) {
      const zone = S.cf.cert.zone?.name || "your-zone";
      const pv = () => { S.label = inp.value; $("#domPv").innerHTML = `https://<b>${h(inp.value.trim().toLowerCase() || "aegis")}</b>.${h(zone)}`; };
      inp.addEventListener("input", pv); pv();
    }
  }
  if (!S.cf?.domain) S.cfPoll = setTimeout(domain, S.cf?.login?.waiting ? 2000 : 8000);
}

async function load() {
  try { S.status = await api("/__gate/api/pack"); } catch (e) { toast(e.message); return; }
  if (S.status.job) { progress(); if (S.status.job.state === "running") { clearTimeout(S.poll); S.poll = setTimeout(load, 1500); } return; }
  if (S.status.decided && !new URLSearchParams(location.search).has("again")) { location.replace("/"); return; }
  if (!S.me) { try { S.me = await api("/__gate/api/me"); } catch { S.me = {}; } }
  paintStep();
}
function paintStep() {
  clearTimeout(S.cfPoll);
  if (S.step === 1) yours(); else if (S.step === 2) reach(); else { picker(); }
  window.scrollTo({ top: 0, behavior: "smooth" });
}
// step 1's choices are saved as you go on
async function saveYours() {
  S.title = $("#obTitle")?.value.trim() ?? S.title; S.greeting = $("#obGreet")?.value.trim() ?? S.greeting;
  const home = { ...(S.me?.home || {}), greeting: S.greeting || "", background: S.bg || S.me?.home?.background || "nature" };
  try { S.me = await post("/__gate/api/prefs", { title: S.title || "Aegis", home }); } catch (ex) { toast(ex.message); }
}

document.addEventListener("submit", async (e) => {
  if (e.target.id !== "domForm") return;
  e.preventDefault();
  const label = $("#domLabel").value.trim().toLowerCase();
  S.linking = true; $("#domGo").disabled = true; $("#domGo").innerHTML = '<i class="spin"></i> Linking…';
  try { S.cf = await post("/__gate/api/cf/link", { label }); S.label = null; toast(`Linked: https://${S.cf.domain.mainHost}`); }
  catch (ex) { S.linking = false; $("#domErr").textContent = ex.message; $("#domGo").disabled = false; $("#domGo").textContent = "Link"; return; }
  S.linking = false; domain();
});

document.addEventListener("click", async (e) => {
  const ob = e.target.closest("[data-ob]");
  if (ob) {
    if (S.step === 1) await saveYours();
    S.step = Math.max(1, Math.min(3, S.step + (ob.dataset.ob === "next" ? 1 : -1)));
    paintStep(); if (S.step === 3) domain();
    return;
  }
  const bgb = e.target.closest("[data-bg]");
  if (bgb && S.step === 1) { S.title = $("#obTitle").value; S.greeting = $("#obGreet").value; S.bg = bgb.dataset.bg; yours(); return; }
  const p = e.target.closest("[data-pick]");
  if (p) { S.txUser = $("#txUser")?.value; S.pick[p.dataset.pick] = !S.pick[p.dataset.pick]; picker(); return; }
  if (e.target.closest("#domLogin")) {
    const b = e.target.closest("#domLogin"); b.disabled = true; b.innerHTML = '<i class="spin"></i> Asking Cloudflare…';
    try { const r = await post("/__gate/api/cf/login"); window.open(r.url, "_blank", "noopener"); } catch (ex) { toast(ex.message); }
    domain();
    return;
  }
  if (e.target.closest("#pkSkip")) {
    await post("/__gate/api/pack", { skip: true }).catch((ex) => toast(ex.message));
    location.replace("/");
    return;
  }
  const go = e.target.closest("#pkGo");
  if (!go) return;
  const err = $("#pkErr"); err.textContent = "";
  const st = S.status || {};
  const choice = { burrow: S.pick.burrow, forge: S.pick.forge && !st.forge, termix: null, bulwark: S.pick.bulwark };
  if (S.pick.termix && !st.termix && st.found && st.found.termix) choice.termix = { link: true };
  else if (S.pick.termix && !st.termix) {
    const username = $("#txUser").value.trim(), password = $("#txPass").value;
    if (!/^[A-Za-z0-9._@-]{2,64}$/.test(username)) { err.textContent = "Termix username: 2-64 letters, digits, . _ @ -"; return; }
    if (password.length < 8) { err.textContent = "Termix password: at least 8 characters."; return; }
    choice.termix = { username, password };
  }
  go.disabled = true; go.innerHTML = '<i class="spin"></i> Starting…';
  try {
    if (!window.AegisSeal) throw new Error("The sealing code did not load. Reload the page.");
    // the Termix password travels sealed, like the gate's own login
    await api("/__gate/api/pack", { method: "POST", body: JSON.stringify(await window.AegisSeal(choice)) });
    load();
  } catch (ex) { err.textContent = ex.message; go.disabled = false; go.textContent = "Install the pack"; }
});

load();
