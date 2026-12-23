// The windows that make and change a tunnel: new, edit, its password, opening it to
// everyone, deleting it, and the TCP/UDP form. tunnels.js lends the page's bits (X) and a
// theme gets the same windows. While someone types, the gate is asked whether the address
// is free and what answers at the target, so a mistake shows before Save and not after.
// Their styles come along with this file: a theme can switch pages without a full load, and
// then the page's own <link> to them is never read. Under the theme's layer, as on the page.
if (typeof document !== "undefined" && !document.querySelector('link[href*="tunnel-edit.css"]')) {
  const l = Object.assign(document.createElement("link"), { rel: "stylesheet", href: import.meta.url.replace("tunnel-edit.js", "tunnel-edit.css") });
  const base = document.querySelector('link[rel="stylesheet"][href*="ui.css"]');
  base ? base.after(l) : document.head.append(l);
}
const h = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const svg = (d, w = 1.8) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
const I = {
  x: svg('<path d="M6 6l12 12M18 6 6 18"/>', 2), chev: svg('<path d="m7 10 5 5 5-5"/>', 2), check: svg('<path d="m5 12.5 4.5 4.5L19 7.5"/>', 2.2), back: svg('<path d="M19 12H5M11 6l-6 6 6 6"/>', 2),
  search: svg('<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/>', 2), right: svg('<path d="m9 6 6 6-6 6"/>', 2),
  lock: svg('<rect x="5" y="11" width="14" height="9.5" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>'), key: svg('<circle cx="8" cy="15.5" r="4"/><path d="m10.9 12.6 8.6-8.6M16.5 7l3 3"/>'),
  globe: svg('<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c3.2 3.2 3.2 13.8 0 17M12 3.5c-3.2 3.2-3.2 13.8 0 17"/>'), eye: svg('<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="2.8"/>'),
  link: svg('<path d="M10 14a4.2 4.2 0 0 0 6 0l3-3a4.2 4.2 0 0 0-6-6l-1 1"/><path d="M14 10a4.2 4.2 0 0 0-6 0l-3 3a4.2 4.2 0 0 0 6 6l1-1"/>'), plug: svg('<path d="M9 7V3M15 7V3M6 7h12v4a6 6 0 0 1-12 0zM12 17v4"/>'),
  page: svg('<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>'), copy: svg('<rect x="9" y="9" width="11" height="11" rx="2.5"/><path d="M5 15V6.5A2.5 2.5 0 0 1 7.5 4H15"/>'), port: svg('<rect x="3.5" y="5" width="17" height="12" rx="2.5"/><path d="M8 20.5h8M12 17v3.5"/>'),
  trash: svg('<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>'),
};
const PROVIDER = { github: "GitHub Pages", gitlab: "GitLab Pages" };
const WHO = [
  ["login", "Only you", "Your Aegis sign-in, the same as this dashboard.", I.lock],
  ["password", "Anyone with the password", "A password just for this tunnel. Good for family and friends.", I.key],
  ["public", "Everyone with the link", "No sign-in. For things meant to be seen, like a website.", I.globe],
];
// what usually lives on a port, for apps that don't say
export const KNOWN = { 8096: "Jellyfin", 8920: "Jellyfin", 32400: "Plex", 8123: "Home Assistant", 2283: "Immich", 8384: "Syncthing", 8989: "Sonarr", 7878: "Radarr",
  9696: "Prowlarr", 8686: "Lidarr", 6767: "Bazarr", 5055: "Jellyseerr", 3001: "Uptime Kuma", 4533: "Navidrome", 13378: "Audiobookshelf", 9000: "Portainer",
  9443: "Portainer", 8443: "code-server", 19999: "Netdata", 8086: "InfluxDB", 1880: "Node-RED", 6052: "ESPHome", 8888: "Jupyter", 5678: "n8n", 8200: "Duplicati" };
const LANG = [[/^(MainThread|node|nodejs|bun|deno)$/i, "Node.js app"], [/^(python|gunicorn|uvicorn)[\d.]*$/i, "Python app"], [/^(java)$/i, "Java app"], [/^(nginx|apache2|httpd|caddy|lighttpd)$/i, "Web server"], [/^php/i, "PHP app"]];
const NAMES = { hass: "Home Assistant", jellyfin: "Jellyfin", immich: "Immich", syncthing: "Syncthing", portainer: "Portainer", navidrome: "Navidrome" };
const appName = (p) => {
  const proc = String(p.app || p.process || "").replace(/\s*\(\d+\)$/, "");
  if (p.app) return p.app;
  if (NAMES[proc.toLowerCase()]) return NAMES[proc.toLowerCase()];
  const lang = LANG.find(([re]) => re.test(proc))?.[1];
  if (lang) return KNOWN[p.port] || lang;
  return proc && proc !== "docker-proxy" ? proc[0].toUpperCase() + proc.slice(1) : KNOWN[p.port] || `Port ${p.port}`;
};
const slug = (v) => String(v || "").toLowerCase().normalize("NFKD").replace(/[̀-ͯ'’]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 30).replace(/-+$/, "");
const plain = (name) => !name || /^(Port \d+|.* app|Web server)$/.test(name);
// four words and a number: easy to say on the phone, hard to guess
const WORDS = "amber anchor apple arrow autumn basil beacon birch bison breeze brook cactus camel candle canyon cedar cherry cliff clover cobalt comet copper coral cricket dawn delta desert dune eagle ember falcon fern fiddle finch flint forest fossil fox garden ginger glacier granite grove harbor hazel heron honey indigo island ivory jasmine juniper kettle lagoon lantern lemon lilac linen lotus lunar maple marble meadow melon mint mosaic moss nectar nickel nutmeg oak oasis ocean olive onyx orbit orchid otter owl papaya pebble pepper pine planet plum pollen poplar prairie quartz quill rain raven reef ribbon river robin saffron sage salmon sandal shell silver sparrow spruce stone summit sunset swan tango thistle timber topaz tulip tundra velvet violet walnut willow winter wren zephyr zinnia".split(" ");
function newPassword() {
  const n = new Uint32Array(5); crypto.getRandomValues(n);
  return [...n.slice(0, 4)].map((x) => WORDS[x % WORDS.length]).join("-") + "-" + (10 + (n[4] % 90));
}
export function siteGuess(v) {
  v = String(v || "").trim().replace(/^https?:\/\//i, "").replace(/^www\./i, "");
  let m = /^(github|gitlab)\.com\/([^/]+)(?:\/(.*))?$/i.exec(v);
  if (m) {
    const host = `${m[2].toLowerCase()}.${m[1].toLowerCase()}.io`;
    let rest = (m[3] || "").split(m[1].toLowerCase() === "github" ? /\/(?:tree|blob)\// : /\/-\//)[0].replace(/\.git$/i, "").replace(/\/+$/, "");
    if (m[1].toLowerCase() === "github") rest = rest.split("/")[0];
    return { provider: m[1].toLowerCase(), url: `${host}/${rest && rest.toLowerCase() !== host ? rest + "/" : ""}` };
  }
  m = /^([a-z0-9-]+\.(github|gitlab)\.io)(\/.*)?$/i.exec(v);
  if (m) return { provider: m[2].toLowerCase(), url: `${m[1].toLowerCase()}${(m[3] || "/").replace(/\/*$/, "/")}` };
  return null;
}
// "8096", "192.168.1.20:8096", "http://nas:5000/x", "[::1]:80" -> {host, port, scheme}
export function parseTarget(v) {
  v = String(v || "").trim();
  const scheme = /^(https?):\/\//i.exec(v)?.[1].toLowerCase() || null;
  const t = v.replace(/^https?:\/\//i, "").replace(/[/?#].*$/, "");
  let m = /^(\d{1,5})$/.exec(t);
  if (m) return ok("127.0.0.1", m[1]);
  m = /^(\[[0-9a-f:]+\]|[a-z0-9_][a-z0-9._-]*):(\d{1,5})$/i.exec(t);
  if (m) return ok(m[1].replace(/^\[|\]$/g, ""), m[2]);
  return scheme && /^[a-z0-9_][a-z0-9._-]*$/i.test(t) ? ok(t, scheme === "https" ? 443 : 80) : null;
  function ok(host, port) { port = Number(port); return port >= 1 && port <= 65535 ? { host, port, scheme } : null; }
}

export function tunnelWindows(X) {
  const { S, api, seal, toast } = X;
  const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body) });
  const titleOf = (t) => X.displayName(t);
  const at = (host, port) => `${String(host).includes(":") ? `[${host}]` : host}:${port}`;

  // ---------------------------------------------------------------- the window
  // open(html, {cls, guard}) -> its element. guard() false = something would be lost: it asks first.
  // only when it says something else: a button redrawn between press and release never gets its click
  const write = (el, html) => { if (el._html !== html) el.innerHTML = el._html = html; };

  function open(html, { cls = "", label = "", guard = null } = {}) {
    const from = document.activeElement;
    let el;
    X.openModal(`<div class="te ${cls}">${html}</div>`, (sc) => {
      sc.classList.add("te-scrim"); sc.querySelector(".modal").className = "modal te-modal";
      if (label) sc.querySelector(".modal").setAttribute("aria-label", label);
      sc._guard = guard; el = sc.querySelector(".te");
      sc._after = () => { if (from?.isConnected) from.focus?.({ preventScroll: true }); };
      sc.addEventListener("keydown", (e) => {                    // Tab stays inside
        if (e.key !== "Tab") return;
        const f = [...sc.querySelectorAll("a[href],button,input,textarea,[tabindex='0']")].filter((x) => !x.disabled && x.offsetParent);
        if (!f.length) return;
        const first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      });
      sc.addEventListener("click", (e) => { if (!e.target.closest(".te-pick")) shut(); });
    });
    return el;
  }
  const tile = (inner, cls = "") => `<span class="te-tile ${cls}">${inner}</span>`;
  const face = (t) => t.favicon ? tile(`<img src="${h(t.favicon)}" alt="" data-fallback="${h(titleOf(t)[0]?.toUpperCase() || "T")}">`) : tile(h((titleOf(t)[0] || "T").toUpperCase()));
  const head = (icon, title, sub, back) => `<header class="te-head">${back ? `<button type="button" class="te-round" data-t="back" aria-label="Back">${I.back}</button>` : icon}<div><h2>${title}</h2><p>${sub}</p></div><button type="button" class="te-round" data-act="close" aria-label="Close">${I.x}</button></header>`;
  const sw = (k, on, title, sub) => `<label class="te-row te-sw"><span><b>${title}</b><small>${sub}</small></span><input type="checkbox" data-k="${k}" ${on ? "checked" : ""}><i></i></label>`;
  const line = (state, html) => `<p class="te-note ${state}">${state === "wait" ? '<i class="te-spin"></i>' : state ? '<i class="te-dot"></i>' : ""}<span>${html}</span></p>`;

  // a menu under its button: choices = [{v, label, sub, on}]
  let menu = null;
  function shut() { if (!menu) return; menu.btn.setAttribute("aria-expanded", "false"); menu.el.remove(); menu = null; }
  function choose(btn, choices, onPick, { empty = "Nothing here" } = {}) {
    if (menu?.btn === btn) return shut();
    shut();
    const el = document.createElement("div");
    el.className = "te-menu"; el.setAttribute("role", "listbox");
    el.innerHTML = choices.length ? choices.map((c, i) => `<button type="button" role="option" aria-selected="${!!c.on}" data-i="${i}"><span><b>${h(c.label)}</b>${c.sub ? `<small>${h(c.sub)}</small>` : ""}</span>${c.on ? I.check : ""}</button>`).join("") : `<p>${h(empty)}</p>`;
    btn.closest(".te-pick").append(el); btn.setAttribute("aria-expanded", "true");
    menu = { el, btn };
    const box = el.getBoundingClientRect(), room = el.closest(".te-body")?.getBoundingClientRect();
    if (room && box.bottom > room.bottom - 8 && box.top - box.height - btn.offsetHeight - 12 > room.top) el.classList.add("up");
    el.addEventListener("click", (e) => { const b = e.target.closest("[data-i]"); if (!b) return; e.stopPropagation(); shut(); btn.focus(); onPick(choices[Number(b.dataset.i)]); });
    el.addEventListener("keydown", (e) => {
      const l = [...el.querySelectorAll("button")], i = l.indexOf(document.activeElement);
      if (e.key === "ArrowDown") { e.preventDefault(); l[Math.min(l.length - 1, i + 1)]?.focus(); }
      if (e.key === "ArrowUp") { e.preventDefault(); l[Math.max(0, i - 1)]?.focus(); }
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); shut(); btn.focus(); }
    });
    (el.querySelector('[aria-selected="true"]') || el.querySelector("button"))?.focus({ preventScroll: true });
  }

  async function basics() {
    if (S.pattern && S.domains) return;
    try { const r = await api("/__gate/api/tunnels"); S.mode = r.mode; S.pattern = r.pattern; S.domains = r.domains || []; S.list = r.tunnels; } catch { /* the window still works */ }
  }
  // what this dashboard calls an app that is online already
  const onlineAs = (p) => { const t = p.tunnel && (S.list || []).find((x) => x.port === p.tunnel.port); return p.tunnel ? (t && titleOf(t)) || p.tunnel.name || "" : ""; };
  const linked = () => S.mode === "domain";
  const mainZone = () => (S.domains || []).find((d) => d.main)?.zone || X.zoneName() || "your-domain";
  const zones = () => (S.domains?.length ? S.domains : [{ zone: mainZone(), main: true }]).map((d) => ({ v: d.main ? "" : d.zone, zone: d.zone }));
  const zoneOf = (v) => v || mainZone();
  const addressOf = (sub, port, dom) => !linked() ? null : sub ? `${sub}.${zoneOf(dom)}` : dom || X.wildNaming() ? `${port || "port"}.${zoneOf(dom)}` : S.pattern.replace("PORT", port || "PORT");

  // ---------------------------------------------------------------- what goes online (the first step of a new one)
  async function create() {
    await basics();
    let found = S.ports || null, q = "";
    const other = [["l4", I.plug, "Something that isn't a website", "A game server or any other TCP or UDP port"], ["clone", I.link, "A link from another Aegis", "Give it an address of yours too"],
                   ...(X.pagesOn() ? [["site", I.page, "A GitHub or GitLab page", "Behind your sign-in or a password"]] : [])];
    const el = open(`${head(tile(I.port, "ic"), "New tunnel", "What should go online?")}
      <div class="te-body te-find">
        <label class="te-search">${I.search}<input id="teQ" placeholder="Search, or type a port like 8096 or 192.168.1.20:8096" spellcheck="false" autocapitalize="none" autocomplete="off" aria-label="Search, or type a port or a machine and port"></label>
        <div class="te-list" id="teList"></div>
        <h3>Something else</h3>
        <div class="te-list">${other.map(([k, ic, t, s]) => `<button type="button" class="te-item" data-t="other" data-v="${k}">${tile(ic, "ic")}<span><b>${t}</b><small>${s}</small></span>${I.right}</button>`).join("")}</div>
      </div>`, { cls: "te-new", label: "New tunnel" });
    const items = () => {
      const site = X.pagesOn() && siteGuess(q);
      if (site) return [{ site: q, name: site.url.replace(/\/$/, ""), sub: PROVIDER[site.provider], typed: true }];
      const typed = parseTarget(q), out = [], l = (found || []).filter((p) => !q || `${p.port} ${appName(p)} ${p.process || ""} ${p.tunnel?.name || ""} ${p.tunnel?.host || ""}`.toLowerCase().includes(q.toLowerCase()));
      if (typed && !(typed.host === "127.0.0.1" && l.some((p) => p.port === typed.port))) {
        out.push({ host: typed.host, port: typed.port, scheme: typed.scheme, name: typed.host === "127.0.0.1" ? `Port ${typed.port}` : at(typed.host, typed.port), sub: typed.host === "127.0.0.1" ? "On this machine" : "On another machine", typed: true });
      }
      for (const p of l) {
        const bind = p.addrs?.find((a) => a !== "0.0.0.0" && a !== "::" && a !== "*" && !a.startsWith("127.") && a !== "::1");
        const t = p.tunnel && (S.list || []).find((x) => x.port === p.tunnel.port);
        out.push({ host: p.local ? "127.0.0.1" : bind || "127.0.0.1", port: p.port, name: onlineAs(p) || appName(p), sub: p.tunnel ? `Online at ${p.tunnel.host || "its own address"}. Pick it to add a second one` : "", used: !!p.tunnel, icon: t && face(t) });
      }
      return out.sort((a, b) => (!!b.typed - !!a.typed) || (!!a.used - !!b.used));         // what isn't online yet comes first
    };
    const paint = () => {
      const l = items();
      el.querySelector("#teList").innerHTML = !found && !l.length ? line("wait", "Looking at what runs here") : l.length
        ? l.map((x, i) => `<button type="button" class="te-item${x.used ? " used" : ""}" data-t="pick" data-i="${i}">${x.icon || tile(h(x.typed ? "+" : x.name[0].toUpperCase()))}<span><b>${h(x.name)}</b>${x.sub ? `<small>${h(x.sub)}</small>` : ""}</span><em>${x.typed ? "" : x.port}</em>${I.right}</button>`).join("")
        : line("", q ? "Nothing here matches. Type a port, or a machine and its port." : "Nothing that Burrow could publish is running on this machine. Type a port, or a machine and its port.");
    };
    const raw = async () => { await X.loadL4(true); if (X.L4.data?.vps) return rawForm(null, { back: true }); X.closeModal(); X.go("l4"); };       // without a VPS that page says what's needed
    const pick = (x) => x.site ? form(null, { mode: "site", link: x.site, back: true }) : form(null, { host: x.host, port: x.port, scheme: x.scheme || "auto", name: plain(x.name) || x.typed || x.used ? "" : x.name, back: true });
    el.addEventListener("click", (e) => {
      const b = e.target.closest("[data-t]"); if (!b) return;
      if (b.dataset.t === "pick") pick(items()[Number(b.dataset.i)]);
      if (b.dataset.t === "other") { if (b.dataset.v === "l4") raw(); else form(null, { mode: b.dataset.v, back: true }); }
    });
    const inp = el.querySelector("#teQ");
    inp.addEventListener("input", () => { q = inp.value.trim(); paint(); });
    inp.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { const x = items()[0]; if (x && q) { e.preventDefault(); pick(x); } }
      if (e.key === "ArrowDown") { e.preventDefault(); el.querySelector(".te-item")?.focus(); }
    });
    el.querySelector("#teList").addEventListener("keydown", (e) => {
      const l = [...el.querySelectorAll(".te-item")], i = l.indexOf(document.activeElement);
      if (e.key === "ArrowDown") { e.preventDefault(); l[i + 1]?.focus(); }
      if (e.key === "ArrowUp") { e.preventDefault(); (l[i - 1] || inp).focus(); }
    });
    paint(); if (matchMedia("(hover: hover)").matches) inp.focus();
    api("/__gate/api/ports").then(({ ports }) => { S.ports = found = ports.filter((p) => p.port <= 65535); if (el.isConnected) paint(); }).catch(() => { found ||= []; if (el.isConnected) paint(); });
  }

  // ---------------------------------------------------------------- new (step two) and edit: one window
  // t: the tunnel to change, or null. o: {mode, host, port, scheme, name, back}
  async function form(t, o = {}) {
    await basics();
    const edit = !!t, mode = edit ? (t.kind === "site" || t.kind === "clone" ? t.kind : "port") : o.mode || "port";
    const child = edit && t.parent != null, managed = edit && !!t.app && mode === "port";
    const was = {
      sub: t?.sub || "", domain: t?.home || "", host: edit ? t.targetHost : o.host || "127.0.0.1", port: String((edit ? t.targetPort : o.port) || ""),
      scheme: edit ? (t.autoScheme ? "auto" : t.scheme) : o.scheme || "auto", access: t?.access || "login", name: edit ? t.name || "" : o.name || "",
      preserveHost: !!t?.preserveHost, ipChecks: t?.ipChecks !== false, domains: [...(t?.domains || [])].sort(), link: t?.site?.url || t?.clone?.url || o.link || "", pw: "", srcPw: "",
    };
    const st = { ...was, domains: [...was.domains], picked: false, showPw: false, newPw: !t?.locked, sure: "", busy: false, err: "", subTouched: edit };
    const name = { state: "", note: "" }, target = { state: "", note: "", title: "", up: null };
    let probe = mode === "clone" && edit ? { host: t.clone.host, access: t.clone.access, name: t.clone.name } : null;
    const lost = t?.clone?.lost;
    // an address to start from, never one that's in use here
    if (!edit && mode === "port") {
      const free = (v) => v && !(S.list || []).some((x) => x.sub === v);
      const base = slug(st.name) || slug(KNOWN[st.port]) || "";
      st.sub = was.sub = free(base) ? base : base && free(`${base}-2`) ? `${base}-2` : "";
    }
    const noPublic = () => mode === "site" || (mode === "clone" && (probe?.access === "password"));

    // what this window would change: the fields, as the gate takes them
    const changes = () => {
      const c = {};
      if (!child && st.sub !== was.sub) c.sub = st.sub || null;
      if (!child && st.domain !== was.domain) c.domain = st.domain;
      if (mode === "port" && !managed) {
        if (st.host.trim() !== was.host) c.targetHost = st.host.trim() || "127.0.0.1";
        if (st.port !== was.port) c.targetPort = st.port;
        if (st.scheme !== was.scheme) c.scheme = st.scheme;
        if (st.preserveHost !== was.preserveHost) c.preserveHost = st.preserveHost;
      }
      if (mode === "site" && st.link.trim() !== was.link) c.site = st.link.trim();
      if (st.access !== was.access) c.access = st.access;
      if (st.access === "password" && st.pw) c.password = st.pw;
      if (mode === "clone" && st.srcPw) c.sourcePassword = st.srcPw;
      if (st.name.trim() !== was.name) c.name = st.name.trim();
      if (st.ipChecks !== was.ipChecks) c.ipChecks = st.ipChecks;
      if (JSON.stringify([...st.domains].sort()) !== JSON.stringify(was.domains)) c.domains = st.domains;
      return c;
    };
    const count = () => Object.keys(changes()).filter((k) => !(k === "password" && "access" in changes())).length;
    const dirty = () => edit ? count() > 0 : !!(st.pw || st.link || st.name.trim() !== was.name || st.sub !== was.sub);

    const addressRow = child
      ? `<div class="te-fixed"><b>${h(t.host || "")}</b><small>It's a port on another tunnel's address, so its name follows that one.</small></div>`
      : `<div class="te-addr"><span class="te-pre">https://</span><input id="teSub" maxlength="120" value="${h(st.sub)}" spellcheck="false" autocapitalize="none" autocomplete="off" aria-label="Address">
          ${linked() ? (zones().length > 1 ? `<span class="te-pick"><button type="button" class="te-zone" data-t="zone" aria-haspopup="listbox" aria-expanded="false"><span></span>${I.chev}</button></span>` : `<span class="te-zone fix">.${h(mainZone())}</span>`) : '<span class="te-zone fix">.your-domain</span>'}</div><div id="teName"></div>`;
    const appRow = managed ? `<div class="te-fixed"><b>${h(at(t.targetHost, t.targetPort))}</b><small>An addon made this tunnel and looks after where it points.</small></div>`
      : mode === "port" ? `<div class="te-target"><label class="te-f"><span>Machine</span><input id="teHost" value="${h(st.host)}" placeholder="127.0.0.1" spellcheck="false" autocapitalize="none" autocomplete="off"></label>
            <label class="te-f te-port"><span>Port</span><input id="tePort" value="${h(st.port)}" inputmode="numeric" maxlength="5" placeholder="8096" autocomplete="off"></label>
            <span class="te-pick"><button type="button" class="te-btn" data-t="running" aria-haspopup="listbox" aria-expanded="false">Running here${I.chev}</button></span></div>
          <div id="teTarget"></div>
          <div class="te-row"><span><b>It speaks</b><small id="teSpeaks"></small></span><div class="te-seg" data-seg="scheme">${[["auto", "Find out"], ["http", "HTTP"], ["https", "HTTPS"]].map(([v, l]) => `<button type="button" data-v="${v}">${l}</button>`).join("")}</div></div>`
      : mode === "site" ? `<label class="te-f"><span>The site</span><input id="teLink" value="${h(st.link)}" placeholder="github.com/bob/portfolio or bob.github.io" spellcheck="false" autocapitalize="none" autocomplete="off"></label><div id="teTarget"></div>`
      : `<label class="te-f"><span>The link</span><input id="teLink" value="${h(st.link)}" placeholder="https://films.example.com" spellcheck="false" autocapitalize="none" autocomplete="off" ${edit ? "readonly" : ""}></label><div id="teTarget"></div><div id="teSrc"></div>`;
    const also = edit ? (t.pickable || []).filter((z) => z !== t.home) : [];
    const el = open(`${edit ? head(face(t), `Edit ${h(titleOf(t))}`, t.host ? h(t.host) : "Its address is on the way")
        : head("", mode === "port" ? h(st.name || (st.host === "127.0.0.1" ? `Port ${st.port}` : at(st.host, st.port))) : mode === "site" ? "A GitHub or GitLab page" : "A link from another Aegis",
               mode === "port" ? "Its address, and who can open it" : mode === "site" ? "On your address, behind a sign-in" : "Give it an address of yours too", !!o.back)}
      <form class="te-form" autocomplete="off" novalidate><div class="te-body">
        ${mode === "port" ? "" : `<section><h3>${mode === "site" ? "Site" : "Link"}</h3>${appRow}</section>`}
        <section><h3>Address</h3>${addressRow}</section>
        ${mode === "port" ? `<section><h3>App</h3>${appRow}</section>` : ""}
        <section><h3>Who can open it</h3><div id="teWho"></div></section>
        <section><h3>Details</h3>
          <label class="te-f"><span>Name</span><input id="teLabel" maxlength="60" value="${h(st.name)}"></label>
          ${mode === "port" && !managed ? sw("preserveHost", st.preserveHost, "Tell the app its public address", "Some apps need it to build links. Leave it off if everything works.") : ""}
          ${also.map((z) => `<label class="te-row te-sw"><span><b>Also at ${h(st.sub || t.port)}.${h(z)}</b><small>One of your other domains.</small></span><input type="checkbox" data-zone="${h(z)}" ${st.domains.includes(z) ? "checked" : ""}><i></i></label>`).join("")}</section>
        ${edit ? `<section class="te-del"><div class="te-row"><span><b>Delete this tunnel</b><small>${mode === "port" ? "The app itself keeps running." : mode === "site" ? "The site itself isn't touched." : "The original isn't touched."}</small></span><button type="button" class="te-btn bad" data-t="delete">Delete</button></div></section>` : ""}
      </div><footer class="te-foot" id="teFoot" aria-live="polite"></footer></form>`,
      { label: edit ? `Edit ${titleOf(t)}` : "New tunnel", guard: () => { if (st.busy) return false; if (!dirty() || st.sure === "leave") return true; st.sure = "leave"; paintFoot(); return false; } });
    const $ = (s) => el.querySelector(s);

    // ---- the parts that change while you type
    const paintName = () => {
      const box = $("#teName"); if (!box) return;
      const full = addressOf(st.sub, st.port || t?.port, st.domain);
      const pre = $("#teSub"); pre.placeholder = linked() ? (mode === "port" ? (addressOf("", edit ? t.port : st.port, st.domain) || "").split(".")[0] : mode === "site" ? "docs" : "films") : "films";
      pre.closest(".te-addr").classList.toggle("bad", name.state === "bad");
      const z = el.querySelector('[data-t="zone"] span'); if (z) z.textContent = `.${zoneOf(st.domain)}`;
      if (!linked()) { box.innerHTML = line("", `Until a domain is linked it gets a random trycloudflare.com address. <a href="/__gate/settings#domain">Link a domain</a>`); return; }
      const moved = edit && !child && (st.sub !== was.sub || st.domain !== was.domain);
      box.innerHTML = name.state === "bad" ? line("bad", h(name.note)) : name.state === "need" ? line("", h(name.note)) : name.state === "wait" ? line("wait", "Checking that it's free")
        : name.state === "ok" && moved ? line("warn", `Free. <b>${h(t.host)}</b> stops working once you save.`)
        : name.state === "ok" && !edit ? line("ok", st.sub ? "It's free" : `Leave it empty for <b>${h(full)}</b>`) : "";
    };
    const paintTarget = () => {
      const box = $("#teTarget"); if (!box) return;
      box.innerHTML = target.state ? line(target.state, target.note) : "";
      const sp = $("#teSpeaks"); if (sp) sp.textContent = st.scheme === "auto" ? (target.scheme ? `${target.scheme.toUpperCase()} right now` : "Found out as soon as it answers") : target.scheme && target.scheme !== st.scheme ? `It answered with ${target.scheme.toUpperCase()}, so this may not work` : `Always ${st.scheme.toUpperCase()}`;
      el.querySelectorAll('[data-seg="scheme"] button').forEach((b) => { b.classList.toggle("on", b.dataset.v === st.scheme); b.setAttribute("aria-pressed", b.dataset.v === st.scheme); });
      const lab = $("#teLabel"); lab.placeholder = target.title || t?.title || (mode === "site" ? "The site's name" : mode === "clone" ? probe?.name || "The link's name" : "The page's title, unless you give it one");
      const src = $("#teSrc");
      if (src && !src.firstChild && (probe?.access === "password")) {
        src.innerHTML = `<label class="te-f"><span>${edit ? "The original's password, if it changed" : "The link's password"}</span><input id="teSrcPw" type="password" autocomplete="off"></label>`;
        $("#teSrcPw").addEventListener("input", (e) => { st.srcPw = e.target.value; paintWho(); paintFoot(); });
      } else if (src && probe?.access !== "password") { src.innerHTML = ""; st.srcPw = ""; }
    };
    const samePw = () => !edit && mode === "clone" && probe?.access === "password";       // a clone may keep the original's password
    const paintWho = () => {
      if (noPublic() && st.access === "public") st.access = "login";
      const had = document.activeElement?.id === "tePw";
      $("#teWho").innerHTML = `<div class="te-who" role="radiogroup" aria-label="Who can open it">${WHO.filter(([v]) => !(v === "public" && noPublic())).map(([v, title, sub, ic]) => `
        <div class="te-opt${st.access === v ? " on" : ""}"><button type="button" role="radio" aria-checked="${st.access === v}" data-t="who" data-v="${v}">${tile(ic, "ic")}<span><b>${title}</b><small>${sub}</small></span><i class="te-tick">${I.check}</i></button>
        ${st.access !== v ? "" : v === "password" ? `<div class="te-more">${st.newPw ? `<div class="te-pw"><input id="tePw" type="${st.showPw ? "text" : "password"}" value="${h(st.pw)}" autocomplete="new-password" spellcheck="false" placeholder="${samePw() ? "The link's own, unless you type another" : t?.locked ? "The new password" : "A password"}" aria-label="Password">
              <button type="button" class="te-round" data-t="eye" aria-label="${st.showPw ? "Hide" : "Show"} the password" aria-pressed="${st.showPw}">${I.eye}</button></div><button type="button" class="te-btn" data-t="suggest">Make one for me</button>
              ${t?.locked && st.pw ? '<p class="te-note warn"><i class="te-dot"></i><span>Whoever has the old password has to type the new one.</span></p>' : ""}`
              : `<p class="te-note"><span>Password set ${h(X.ago(t.lockSet))}</span></p><button type="button" class="te-btn" data-t="newpw">Change it</button>`}</div>`
          : v === "public" ? `<div class="te-more wide">${sw("ipChecks", st.ipChecks, "Turn away known bad addresses", "Attacks are stopped either way. Switch it off if a real visitor gets blocked.")}</div>` : ""}</div>`).join("")}</div>`;
      if (had) { const i = $("#tePw"); i?.focus(); i?.setSelectionRange(i.value.length, i.value.length); }
    };
    const paintFoot = () => {
      const n = count(), f = $("#teFoot");
      const btn = (t2, l, c = "") => `<button type="button" class="te-btn ${c}" data-t="${t2}">${l}</button>`;
      f.className = `te-foot${st.sure ? " sure" : ""}`;
      write(f, st.sure === "delete" ? `<span><b>Delete ${h(titleOf(t))}?</b> ${h(t.host || "Its address")} stops working right away.</span>${btn("keep", "Keep it")}${btn("delete-yes", st.busy ? "Deleting" : "Delete", "bad full")}`
        : st.sure === "leave" ? `<span><b>${edit ? `Throw away ${n === 1 ? "this change" : `${n} changes`}?` : "Leave without making it?"}</b></span>${btn("keep", "Keep editing")}${btn("leave-yes", edit ? "Throw away" : "Leave", "bad full")}`
        : `<span class="${st.err ? "err" : ""}">${st.err ? h(st.err) : edit ? (n ? `${n} change${n === 1 ? "" : "s"} not saved yet` : "Nothing changed yet") : ""}</span>${edit && n && !st.busy ? btn("undo", "Undo", "quiet") : `<button type="button" class="te-btn quiet" data-act="close">Cancel</button>`}<button type="submit" class="te-btn main" ${st.busy || (edit && !n) || /^(bad|need)$/.test(name.state) || target.bad ? "disabled" : ""}>${st.busy ? (edit ? "Saving" : "Creating") : edit ? "Save" : "Create tunnel"}</button>`);
      f.querySelectorAll("button").forEach((b) => { if (st.busy) b.disabled = true; });
    };
    const paint = () => { paintName(); paintTarget(); paintWho(); paintFoot(); };

    // ---- asked while typing
    let nT, nN = 0, tT, tN = 0;
    const checkName = (wait = 350) => {
      clearTimeout(nT); const me = ++nN;
      if (!linked() || child) return;
      if (edit && st.sub === was.sub && st.domain === was.domain) { name.state = ""; paintName(); return paintFoot(); }
      if (!st.sub && !edit && !st.port && mode === "port") { name.state = ""; return paintName(); }
      if (!st.sub && !edit && mode !== "port") { name.state = ""; paintName(); return paintFoot(); }
      name.state = "wait"; paintName(); paintFoot();
      nT = setTimeout(async () => {
        let r; try { r = await post("/__gate/api/tunnels/check-name", { port: t?.port ?? null, sub: st.sub, domain: st.domain, targetPort: st.port, kind: mode === "port" ? undefined : mode }); } catch { r = null; }
        if (me !== nN || !el.isConnected) return;
        name.state = !r ? "" : r.ok ? "ok" : st.sub ? "bad" : "need"; name.note = r?.why || "";       // no answer: the gate has the last word on Save
        paintName(); paintFoot();
      }, wait);
    };
    const checkTarget = (wait = 450) => {
      clearTimeout(tT); const me = ++tN;
      Object.assign(target, { bad: false, title: "", scheme: null });
      if (managed) return;
      if (mode === "site") {
        const g = siteGuess(st.link), v = st.link.trim();
        Object.assign(target, !v ? { state: "", bad: false } : g ? { state: "ok", note: `${h(PROVIDER[g.provider])}, <b>${h(g.url)}</b>` } : { state: "bad", bad: true, note: "That isn't a GitHub or GitLab Pages address." });
        if (g && !st.subTouched) { st.sub = slug(g.url.split("/")[1] || g.url.split(".")[0]); $("#teSub").value = st.sub; checkName(0); }
        paintTarget(); return paintFoot();
      }
      if (mode === "clone") {
        if (edit) { Object.assign(target, lost ? { state: "warn", note: lost.why === "login" ? "The original is behind its owner's sign-in now, so visitors here see a “cut off” page." : "The original has a new password. Type it below to bring this back." } : { state: "ok", note: `Opens <b>${h(t.clone.host)}</b>` }); return paintTarget(); }
        if (!st.link.trim()) { probe = null; target.state = ""; paintTarget(); return paintFoot(); }
      } else if (!st.port) { Object.assign(target, { state: "", bad: true }); paintTarget(); return paintFoot(); }
      Object.assign(target, { state: "wait", note: mode === "clone" ? "Asking the link" : "Knocking" }); paintTarget(); paintFoot();
      tT = setTimeout(async () => {
        let r;
        try { r = mode === "clone" ? await post("/__gate/api/tunnels/clone-check", { url: st.link.trim() }) : await post("/__gate/api/tunnels/check-target", { host: st.host, port: st.port }); }
        catch (e) { r = mode === "clone" ? { error: e.message } : null; }
        if (me !== tN || !el.isConnected) return;
        if (mode === "clone") {
          probe = r.error ? null : r;
          Object.assign(target, r.error ? { state: "bad", bad: true, note: h(r.error) } : r.access === "login" ? { state: "bad", bad: true, note: `<b>${h(r.name || r.host)}</b> is behind its owner's sign-in, so it can't be cloned.` }
            : { state: "ok", note: `<b>${h(r.name || r.host)}</b>, ${r.access === "public" ? "open to everyone" : "with a password of its own"}` });
          if (probe && probe.access !== "login" && !st.picked) st.access = probe.access;
          if (probe && !st.subTouched) { st.sub = slug(probe.name || probe.host.split(".")[0]); $("#teSub").value = st.sub; checkName(0); }
          paintWho();
        } else if (!r) Object.assign(target, { state: "", note: "" });
        else if (!r.ok) Object.assign(target, { state: "bad", bad: true, note: h(r.why) });
        else {
          Object.assign(target, { title: r.title, scheme: r.scheme, state: r.up ? (r.answers === false ? "warn" : "ok") : "warn",
            note: !r.up ? `Nothing answers at <b>${h(at(r.host, r.port))}</b> right now. You can still save it: visitors see a page that says so until the app is up.`
              : r.answers === false ? `Something is there, but it doesn't answer like a website. For a game server or another raw port, use TCP &amp; UDP.`
              : `<b>${h(r.title || "The app")}</b> answers${r.ms >= 1 ? ` in ${h(X.fmtMs(r.ms))}` : ""}` });
          if (!edit && r.tunnel && !st.sub) checkName(0);
        }
        paintTarget(); paintFoot();
      }, wait);
    };

    // ---- what you do
    const fix = () => { st.sure = ""; st.err = ""; paintFoot(); };
    el.addEventListener("input", (e) => {
      const i = e.target;
      if (i.id === "teSub") {
        // a whole address pasted in: its name goes here, its domain into the list
        let v = i.value.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[/?#].*$/, "");
        const z = zones().sort((a, b) => b.zone.length - a.zone.length).find((x) => v.endsWith("." + x.zone));
        if (z) { v = v.slice(0, -z.zone.length - 1); st.domain = z.v; }
        st.sub = v; st.subTouched = true; if (i.value !== v && (z || i.value.trim().length !== i.value.length)) i.value = v;
        checkName();
      }
      if (i.id === "teHost") {
        const p = /:\d+$|^https?:/i.test(i.value.trim()) && !/^[0-9a-f:]+$/i.test(i.value.trim()) ? parseTarget(i.value) : null;       // "192.168.1.20:8096" pasted
        if (p) { i.value = p.host; $("#tePort").value = st.port = String(p.port); }
        st.host = i.value; checkTarget();
      }
      if (i.id === "tePort") { i.value = i.value.replace(/\D/g, ""); st.port = i.value; checkTarget(); if (!edit && !st.sub) checkName(); }
      if (i.id === "teLink") { st.link = i.value; checkTarget(); }
      if (i.id === "teLabel") st.name = i.value;
      if (i.id === "tePw") st.pw = i.value;
      fix();
    });
    el.addEventListener("change", (e) => {
      const i = e.target; if (i.type !== "checkbox") return;
      if (i.dataset.k) st[i.dataset.k] = i.checked;
      if (i.dataset.zone) st.domains = i.checked ? [...st.domains, i.dataset.zone] : st.domains.filter((z) => z !== i.dataset.zone);
      fix();
    });
    el.addEventListener("click", async (e) => {
      const seg = e.target.closest("[data-seg] button");
      if (seg) { st.scheme = seg.dataset.v; paintTarget(); return fix(); }
      const b = e.target.closest("[data-t]"); if (!b) return;
      const a = b.dataset.t;
      if (a === "back") { if (!st.busy) create(); }
      if (a === "zone") { e.stopPropagation(); choose(b, zones().map((z) => ({ v: z.v, label: z.zone, on: z.v === st.domain, sub: z.v ? "" : "Your main domain" })), (c) => { st.domain = c.v; checkName(0); fix(); }); }
      if (a === "running") {
        e.stopPropagation();
        const go = (ports) => choose(b, [...ports].sort((x, y) => !!x.tunnel - !!y.tunnel).map((p) => ({ p, label: onlineAs(p) || appName(p), sub: `Port ${p.port}${p.tunnel && p.tunnel.port !== t?.port ? `, online at ${p.tunnel.host}` : ""}`, on: st.host === "127.0.0.1" && String(p.port) === st.port })), ({ p }) => {
          st.host = p.local ? "127.0.0.1" : p.addrs.find((x) => !/^(0\.0\.0\.0|::1?|\*|127\..*)$/.test(x)) || "127.0.0.1"; st.port = String(p.port); $("#teHost").value = st.host; $("#tePort").value = st.port; checkTarget(0); if (!edit) checkName(0); fix();
        }, { empty: "Nothing that Burrow could publish is running on this machine." });
        if (S.ports) return go(S.ports);
        b.disabled = true; try { S.ports = (await api("/__gate/api/ports")).ports.filter((p) => p.port <= 65535); } catch { S.ports = null; } b.disabled = false;
        go(S.ports || []);
      }
      if (a === "who") { st.access = b.dataset.v; st.picked = true; paintWho(); fix(); el.querySelector(`[data-t="who"][data-v="${st.access}"]`)?.focus(); if (st.access === "password" && st.newPw && !samePw()) $("#tePw")?.focus(); el.querySelector(".te-opt.on")?.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
      if (a === "eye") { st.showPw = !st.showPw; paintWho(); $("#tePw").focus(); }
      if (a === "newpw") { st.newPw = true; paintWho(); $("#tePw").focus(); }
      if (a === "suggest") { st.pw = newPassword(); st.showPw = true; paintWho(); fix(); navigator.clipboard?.writeText(st.pw).then(() => toast("Password copied"), () => {}); }
      if (a === "undo") return form(t, o);
      if (a === "keep") { if (!st.busy) fix(); }
      if (a === "leave-yes") X.closeModal();
      if (a === "delete") { st.sure = "delete"; st.err = ""; paintFoot(); $('[data-t="keep"]').focus(); }
      if (a === "delete-yes") {
        st.busy = true; paintFoot();
        try { await api(`/__gate/api/tunnels/${t.port}`, { method: "DELETE" }); st.sure = "leave"; X.closeModal(); toast(`${titleOf(t)} deleted`); X.go("list"); }
        catch (ex) { st.busy = false; st.sure = ""; st.err = ex.message; paintFoot(); }
      }
    });
    $("form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (st.busy) return;
      st.err = "";
      const bad = (msg, sel) => { st.err = msg; paintFoot(); $(sel)?.focus(); };
      if (mode === "port" && !managed && !/^\d+$/.test(st.port)) return bad("Which port is the app on?", "#tePort");
      if (mode === "site" && !st.link.trim()) return bad("Which site?", "#teLink");
      if (mode === "clone" && !edit && !st.link.trim()) return bad("Paste the link first.", "#teLink");
      if (mode !== "port" && linked() && !st.sub) return bad("Give it an address of its own.", "#teSub");
      if (samePw() && !st.srcPw) return bad("Type the link's password.", "#teSrcPw");
      if (st.access === "password" && !st.pw && !(t?.locked) && !samePw()) return bad("Type a password, or let me make one.", "#tePw");
      if (edit && !count()) return;
      const body = edit ? changes() : { name: st.name.trim(), access: st.access, sub: st.sub || null, ...(st.domain ? { domain: st.domain } : {}), ...(st.access === "public" && !st.ipChecks ? { ipChecks: false } : {}),
        ...(mode === "port" ? { port: Number(st.port), targetPort: Number(st.port), targetHost: st.host.trim() || "127.0.0.1", preserveHost: st.preserveHost, ...(st.scheme === "auto" ? {} : { scheme: st.scheme }) } : mode === "site" ? { site: st.link.trim() } : { clone: st.link.trim() }) };
      st.busy = true; paintFoot();
      try {
        delete body.password; delete body.sourcePassword;
        if (st.access === "password" && st.pw) body.sealedPassword = await seal({ password: st.pw });
        if (mode === "clone" && st.srcPw) body.sealedSourcePassword = await seal({ password: st.srcPw });
        const r = edit ? await X.patch(t.port, body) : await post("/__gate/api/tunnels", body);
        S.ports = null; st.sure = "leave"; X.closeModal();
        toast(edit ? (r.host !== t.host && r.host ? `Now at ${r.host}` : "Saved") : r.host ? `${r.host} is online` : "It's online, its address is on the way");
        X.go("detail", r.port);
      } catch (ex) { st.busy = false; st.err = ex.message; if (el.isConnected) paintFoot(); }
    });
    paint(); checkName(0); checkTarget(0);
    if (!edit && matchMedia("(hover: hover)").matches) $(mode === "port" ? "#teSub" : "#teLink")?.focus();
  }

  // ---------------------------------------------------------------- small ones
  // {title, text, yes, no, bad, icon} -> on yes: run() (its error is shown, the window stays)
  function ask({ icon, title, text, yes, busy, bad = false, extra = "", ready, run }) {
    const el = open(`<div class="te-ask">${tile(icon, `ic big${bad ? " bad" : ""}`)}<h2>${title}</h2><p>${text}</p><form autocomplete="off" novalidate>${extra}<p class="te-err" role="alert"></p><div class="te-ask-b"><button type="button" class="te-btn" data-act="close">Cancel</button><button class="te-btn ${bad ? "bad full" : "main"}" data-yes>${yes}</button></div></form></div>`, { cls: "te-small", label: title });
    const b = el.querySelector("[data-yes]"), err = el.querySelector(".te-err");
    el.querySelector("form").addEventListener("submit", async (e) => {
      e.preventDefault(); if (b.disabled) return;
      err.textContent = ""; b.disabled = true; b.textContent = busy || yes;
      try { await run(el); } catch (ex) { err.textContent = ex.message; b.disabled = false; b.textContent = yes; }
    });
    if (ready) ready(el); else b.focus();
    return el;
  }
  const remove = (t) => ask({ icon: I.trash, bad: true, title: `Delete ${h(titleOf(t))}?`, yes: "Delete", busy: "Deleting",
    text: `<b>${h(t.host || "Its address")}</b> stops working right away. ${t.kind === "site" ? "The site itself isn't touched." : t.kind === "clone" ? "The original isn't touched." : "The app itself keeps running."}`,
    run: async () => { await api(`/__gate/api/tunnels/${t.port}`, { method: "DELETE" }); X.closeModal(); toast(`${titleOf(t)} deleted`); X.go("list"); } });
  const openUp = (t) => ask({ icon: I.globe, title: `Open ${h(titleOf(t))} to everyone?`, yes: "Open it", busy: "Opening",
    text: `Anyone with <b>${h(t.host || "the link")}</b> gets in, without a sign-in.`,
    run: async () => { await X.patch(t.port, { access: "public" }); X.closeModal(); toast("Everyone with the link can open it"); X.refresh(); } });
  const password = (t) => {
    let show = false;
    ask({ icon: I.key, title: t.locked ? "A new password" : "Set a password", yes: t.locked ? "Change it" : "Set it", busy: "Saving",
      text: `<b>${h(t.host || titleOf(t))}</b> opens with it. Your own sign-in keeps working there too.${t.locked ? " Whoever has the old one has to type the new one." : ""}`,
      extra: `<div class="te-pw"><input id="tePw" type="password" autocomplete="new-password" spellcheck="false" placeholder="A password" aria-label="Password"><button type="button" class="te-round" data-eye aria-label="Show the password">${I.eye}</button></div><button type="button" class="te-btn" data-make>Make one for me</button>`,
      ready: (el) => {
        const i = el.querySelector("#tePw"), see = (v) => { show = v; i.type = v ? "text" : "password"; };
        i.focus();
        el.querySelector("[data-eye]").addEventListener("click", () => { see(!show); i.focus(); });
        el.querySelector("[data-make]").addEventListener("click", () => { i.value = newPassword(); see(true); navigator.clipboard?.writeText(i.value).then(() => toast("Password copied"), () => {}); });
      },
      run: async (el) => {
        const v = el.querySelector("#tePw").value;
        if (!v) { el.querySelector("#tePw").focus(); throw new Error("Type a password, or let me make one."); }
        await X.patch(t.port, { access: "password", sealedPassword: await seal({ password: v }) });
        X.closeModal(); toast("It opens with its password now"); X.refresh();
      } });
  };

  // ---------------------------------------------------------------- raw TCP and UDP
  function rawForm(t, o = {}) {
    const edit = !!t, d = X.L4.data?.defaults || {};
    const was = { kind: t?.kind || "tcp", publicPort: String(t?.publicPort || ""), host: t?.targetHost || "127.0.0.1", port: String(t?.targetPort || ""), name: t?.name || "", access: t?.access || "public", allow: (t?.allow || []).join("\n") };
    const st = { ...was, busy: false, err: "", sure: "" };
    const list = (v) => v.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    const dirty = () => Object.keys(was).some((k) => st[k] !== was[k]);
    const seg = (k, l) => `<div class="te-seg" data-seg="${k}">${l.map(([v, x]) => `<button type="button" data-v="${v}">${x}</button>`).join("")}</div>`;
    const el = open(`${head(edit ? tile(I.plug, "ic") : o.back ? "" : tile(I.plug, "ic"), edit ? `Edit ${h(t.name || `port ${t.publicPort}`)}` : "Not a website", edit ? h(t.named || t.address || `Port ${t.publicPort}`) : "A game server or another raw port, through your VPS", !!o.back)}
      <form class="te-form" autocomplete="off" novalidate><div class="te-body">
        <section><h3>Port</h3>
          ${edit ? `<div class="te-fixed"><b>${h(t.kind.toUpperCase())} ${h(t.publicPort)}</b><small>The port on your VPS stays. For another one, make a new tunnel.</small></div>` : `<div class="te-row"><span><b>Kind</b><small>Most things use TCP. Some games and voice chat use UDP.</small></span>${seg("kind", [["tcp", "TCP"], ["udp", "UDP"]])}</div>
          <label class="te-f"><span>Port on your VPS, the one people connect to</span><input data-k="publicPort" inputmode="numeric" maxlength="5" placeholder="25565"></label>`}
          <div class="te-target two"><label class="te-f"><span>Machine at home</span><input data-k="host" spellcheck="false" autocapitalize="none"></label><label class="te-f te-port"><span>Its port</span><input data-k="port" inputmode="numeric" maxlength="5" placeholder="same"></label></div>
          <label class="te-f"><span>Name</span><input data-k="name" maxlength="60" placeholder="Minecraft"></label></section>
        <section><h3>Who can connect</h3><p class="te-lead">A raw port has no sign-in page, so it's open to everyone or to the addresses you list.</p>
          <div class="te-row"><span><b>Let in</b></span>${seg("access", [["public", "Everyone"], ["allowlist", "Only my list"]])}</div>
          <label class="te-f" id="teAllow"><span>Addresses, one per line</span><textarea data-k="allow" rows="4" spellcheck="false" placeholder="203.0.113.7&#10;203.0.113.0/24"></textarea></label>
          <p class="te-lead" id="teLimits"></p></section>
        ${edit ? `<section class="te-del"><div class="te-row"><span><b>Delete this tunnel</b><small>Your VPS stops listening on ${h(t.publicPort)}.</small></span><button type="button" class="te-btn bad" data-t="delete">Delete</button></div></section>` : ""}
      </div><footer class="te-foot" id="teFoot"></footer></form>`, { label: edit ? "Edit" : "New TCP or UDP tunnel", guard: () => { if (st.busy) return false; if (!dirty() || st.sure === "leave") return true; st.sure = "leave"; foot(); return false; } });
    const $ = (s) => el.querySelector(s);
    el.querySelectorAll("[data-k]").forEach((i) => { i.value = st[i.dataset.k]; });
    const paint = () => {
      el.querySelectorAll("[data-seg]").forEach((g) => g.querySelectorAll("button").forEach((b) => { b.classList.toggle("on", b.dataset.v === st[g.dataset.seg]); b.setAttribute("aria-pressed", b.dataset.v === st[g.dataset.seg]); }));
      $("#teAllow").hidden = st.access !== "allowlist";
      $("#teLimits").textContent = d.maxSessions ? `Up to ${d.maxSessions} connections at once, ${d.perIp} from one address${st.kind === "udp" ? `, ${d.pps} packets a second` : ""}.` : "";
      foot();
    };
    function foot() {
      const btn = (a, l, c = "") => `<button type="button" class="te-btn ${c}" data-t="${a}">${l}</button>`;
      write($("#teFoot"), st.sure === "delete" ? `<span><b>Delete it?</b> Everyone connected is cut off.</span>${btn("keep", "Keep it")}${btn("delete-yes", "Delete", "bad full")}`
        : st.sure === "leave" ? `<span><b>Throw this away?</b></span>${btn("keep", "Keep editing")}${btn("leave-yes", "Throw away", "bad full")}`
        : `<span class="${st.err ? "err" : ""}">${h(st.err)}</span><button type="button" class="te-btn quiet" data-act="close">Cancel</button><button type="submit" class="te-btn main" ${st.busy || (edit && !dirty()) ? "disabled" : ""}>${st.busy ? "Saving" : edit ? "Save" : "Create tunnel"}</button>`);
    }
    el.addEventListener("input", (e) => { const k = e.target.dataset.k; if (!k) return; if (/ort$/.test(k)) e.target.value = e.target.value.replace(/\D/g, ""); st[k] = e.target.value; st.err = st.sure = ""; foot(); });
    el.addEventListener("click", async (e) => {
      const s = e.target.closest("[data-seg] button");
      if (s) { st[s.parentElement.dataset.seg] = s.dataset.v; st.err = st.sure = ""; paint(); if (st.access === "allowlist" && !st.allow) $("textarea").focus(); return; }
      const a = e.target.closest("[data-t]")?.dataset.t; if (!a) return;
      if (a === "back") create();
      if (a === "keep") { st.sure = ""; foot(); }
      if (a === "leave-yes") X.closeModal();
      if (a === "delete") { st.sure = "delete"; foot(); }
      if (a === "delete-yes") { try { await api(`/__gate/api/tunnels/${t.port}`, { method: "DELETE" }); st.sure = "leave"; X.closeModal(); toast("Deleted"); X.loadL4(true); } catch (ex) { st.sure = ""; st.err = ex.message; foot(); } }
    });
    $("form").addEventListener("submit", async (e) => {
      e.preventDefault(); if (st.busy) return;
      const bad = (m, k) => { st.err = m; foot(); el.querySelector(`[data-k="${k}"]`)?.focus(); };
      if (!edit && !st.publicPort) return bad("Which port should your VPS listen on?", "publicPort");
      if (st.access === "allowlist" && !list(st.allow).length) return bad("List at least one address.", "allow");
      const body = { name: st.name.trim(), targetHost: st.host.trim() || "127.0.0.1", access: st.access, allow: st.access === "allowlist" ? list(st.allow) : [] };
      if (st.port) body.targetPort = Number(st.port); else if (edit) body.targetPort = Number(t.publicPort);
      if (!edit) { body.kind = st.kind; body.publicPort = Number(st.publicPort); }
      st.busy = true; st.err = ""; foot();
      try {
        const r = await api(edit ? `/__gate/api/tunnels/${t.port}` : "/__gate/api/tunnels", { method: edit ? "PATCH" : "POST", body: JSON.stringify(body) });
        st.busy = false; st.sure = "leave"; X.closeModal(); toast(edit ? "Saved" : `Listening at ${r.named || r.address || "your VPS"}`); if (S.view !== "l4") X.go("l4"); X.loadL4(true);
      } catch (ex) { st.busy = false; st.err = ex.message; foot(); }
    });
    paint(); if (!edit && matchMedia("(hover: hover)").matches) $('[data-k="publicPort"]').focus();
  }

  return { create, form, password, remove, openUp, rawForm };
}
