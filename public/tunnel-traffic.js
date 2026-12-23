// Who visits a tunnel and what they ask for: two lists side by side on a tunnel's page. A visitor
// opens in place (what's known about the address, and what can be done about it) and the requests
// beside them become only theirs. tunnels.js lends the page's bits (X); a theme draws the same two.
if (typeof document !== "undefined" && !document.querySelector('link[href*="tunnel-traffic.css"]')) {
  const l = Object.assign(document.createElement("link"), { rel: "stylesheet", href: import.meta.url.replace("tunnel-traffic.js", "tunnel-traffic.css") });
  const base = document.querySelector('link[rel="stylesheet"][href*="ui.css"]');
  base ? base.after(l) : document.head.append(l);
}
const svg = (d) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
const I = { search: svg('<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/>'), pause: svg('<path d="M9 6v12M15 6v12"/>'), play: svg('<path d="M8 5.5v13l10-6.5z"/>'),
  x: svg('<path d="M6 6l12 12M18 6 6 18"/>'), chev: svg('<path d="m9 6 6 6-6 6"/>'), globe: svg('<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c3.2 3.2 3.2 13.8 0 17M12 3.5c-3.2 3.2-3.2 13.8 0 17"/>') };

// the same thing asked for again right away is one line with a count
export function runs(list) {
  const out = [];
  for (const r of list) {
    const b = out.at(-1);
    if (b && b.path === r.path && b.method === r.method && b.status === r.status && b.ip === r.ip && b.error === r.error) { b.n++; b.bytes += r.bytes || 0; b.ms = Math.max(b.ms || 0, r.ms || 0); b.from = r.t; }
    else out.push({ ...r, bytes: r.bytes || 0, n: 1, from: r.t });
  }
  return out;
}
export const isProblem = (r) => !r.status || r.status >= 400;
export function pick(list, { q = "", bad = false, ip = null } = {}) {
  q = q.trim().toLowerCase();
  return list.filter((r) => (!bad || isProblem(r)) && (!ip || r.ip === ip) && (!q || `${r.method} ${r.path} ${r.status || r.error || ""} ${r.ip}`.toLowerCase().includes(q)));
}

export function traffic(X) {
  const { S, P, h, fmtN, fmtB, fmtMs, ago, clock, flag, shieldBadge, intelBadge, intelDetails, render } = X;
  const T = { port: null, ip: null, q: "", bad: false, held: null, auto: false, last: null };
  const fresh = (d) => { if (T.port !== d.port) Object.assign(T, { port: d.port, ip: null, q: "", bad: false, held: null, auto: false, last: null }); };
  // reading further down: new ones wait until the list is back at its top, instead of pushing it away
  const settle = (d) => { const y = document.querySelector('[data-tr-keep="r"]')?.scrollTop || 0; if (!T.held && y > 8 && T.last) Object.assign(T, { held: T.last, auto: true }); else if (T.auto && y <= 8) Object.assign(T, { held: null, auto: false }); T.last = d.recent; };
  const when = (t) => (new Date(t).toDateString() === new Date().toDateString() ? clock(t) : new Date(t).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }));

  const near = (c) => c.active > 0 || Date.now() - c.last < 60000;
  function visitor(c, blocked) {
    const open = T.ip === c.ip, off = blocked.has(c.ip), here = c.active > 0, sh = c.shield, ban = sh?.banned, seen = S.intel[c.ip];
    const badge = off ? '<span class="pill err">blocked</span>' : (seen && !seen.loading && !seen.error ? intelBadge(c.ip) : "") || shieldBadge(sh);
    return `<div class="tr-v${open ? " on" : ""}${off || ban ? " off" : ""}" data-key="${h(c.ip)}">
      <button type="button" class="tr-vb" data-tr="who" data-ip="${h(c.ip)}" aria-expanded="${open}">
        <span class="tr-flag">${flag(c.country) || I.globe}${near(c) ? "<i></i>" : ""}</span>
        <span class="tr-id"><b>${h(c.ip)}</b><small>${h([c.agent || "Unknown browser", here ? `${c.active} open` : near(c) ? "here now" : ago(c.last)].join(" · "))}</small></span>
        <span class="tr-badge">${badge.replace(/<button type="button"([^>]*?)data-act="intel-open"([^>]*)>/, "<span$1$2>").replace(/<\/button>/, "</span>")}</span>
        <span class="tr-n"><b>${fmtN(c.requests)}</b><small>${fmtB(c.bytesOut)}</small></span>${I.chev}
      </button>
      ${open ? `<div class="tr-more">
        <p>${h(c.country ? place(c.country) + " · " : "")}first came ${ago(c.first)}${near(c) ? "" : `, last ${ago(c.last)}`}${ban ? ` · banned: ${h(ban.reason)}` : ""}</p>
        ${seen?.error ? `<p class="tr-bad">The check failed: ${h(seen.error)}</p>` : intelDetails(c.ip)}
        <div class="tr-do">
          ${seen && !seen.error ? (seen.loading ? '<span class="btn sm" aria-disabled="true"><i class="spin"></i> Checking</span>' : "") : `<button class="btn sm" data-act="check-ip" data-ip="${h(c.ip)}">Check this address</button>`}
          ${here ? `<button class="btn sm" data-act="kick" data-ip="${h(c.ip)}">Disconnect</button>` : ""}
          ${off ? `<button class="btn sm" data-act="unblock" data-ip="${h(c.ip)}">Unblock</button>` : `<button class="btn sm danger" data-act="block" data-ip="${h(c.ip)}">Block here</button>`}
          ${sh ? ban ? `<button class="btn sm" data-act="sh-unban" data-ip="${h(c.ip)}">Lift the ban</button>` : `<button class="btn sm danger" data-act="sh-ban" data-ip="${h(c.ip)}" title="From every tunnel and this dashboard">Ban everywhere</button>` : ""}
        </div></div>` : ""}
    </div>`;
  }
  const names = typeof Intl.DisplayNames === "function" ? new Intl.DisplayNames(undefined, { type: "region" }) : null;
  const place = (cc) => { try { return /^[A-Z]{2}$/.test(cc) && cc !== "XX" ? names?.of(cc) || cc : cc === "T1" ? "Tor" : ""; } catch { return cc; } };

  function request(r) {
    const [path, ...qs] = String(r.path || "/").split("?"), k = r.status ? String(r.status)[0] : "5";
    return `<div class="tr-r"><span class="tr-s s${k}">${r.status || "failed"}</span>
      <span class="tr-p" title="${h(`${r.method} ${r.path}${r.error ? "\n" + r.error : ""}`)}">${r.method === "GET" ? "" : `<em>${h(r.method)}</em>`}<bdi>${h(path)}${qs.length ? `<i>?${h(qs.join("?"))}</i>` : ""}</bdi>${r.n > 1 ? `<u>×${r.n}</u>` : ""}</span>
      <span class="tr-m${r.ms > 1500 ? " slow" : ""}">${fmtMs(r.ms)}</span><span class="tr-b">${fmtB(r.bytes)}</span>
      <button type="button" class="tr-w" data-tr="who" data-ip="${h(r.ip)}" title="${h(r.ip)}: show only their requests">${flag(r.country)} <span>${h(r.ip)}</span></button>
      <time title="${h(new Date(r.t).toLocaleString())}">${when(r.t)}</time></div>`;
  }

  function html(d) {
    fresh(d); settle(d);
    // whoever is here first, then who asks the most: rows don't trade places at every request
    const blocked = new Set(d.blocked || []), all = [...d.clientList].sort((a, b) => near(b) - near(a) || b.requests - a.requests), here = all.filter(near).length;
    const gone = [...blocked].filter((ip) => !all.some((c) => c.ip === ip));
    const src = T.held || d.recent, list = pick(src, T), bad = pick(src, { ...T, bad: true }).length;
    const fresher = T.held ? d.recent.findIndex((r) => r.t <= (T.held[0]?.t || 0)) : 0, more = fresher < 0 ? d.recent.length : fresher;
    return `<div class="tr">
      <section class="card panel tr-c"><header><div><h3>Visitors</h3><p>${all.length ? `${fmtN(d.clients)} seen${here ? `, ${here} here now` : ""}` : "Nobody yet"}</p></div>
        ${all.length ? `<button class="btn sm" data-act="scan-clients" title="Look every address up on public blocklists" ${S.scanning ? "disabled" : ""}>${S.scanning ? '<i class="spin"></i> Checking' : "Check all"}</button>` : ""}</header>
        <div class="tr-list" data-tr-keep="v">${all.map((c) => visitor(c, blocked)).join("")}
          ${gone.map((ip) => `<div class="tr-v off"><div class="tr-vb"><span class="tr-flag">${I.globe}</span><span class="tr-id"><b>${h(ip)}</b><small>Blocked on this tunnel</small></span><button class="btn sm" data-act="unblock" data-ip="${h(ip)}">Unblock</button></div></div>`).join("")}
          ${all.length || gone.length ? "" : '<p class="tr-none">Whoever opens the link shows up here.</p>'}</div></section>
      <section class="card panel tr-c"><header><div><h3>Requests</h3><p>${T.held ? `Paused${more ? ` · ${more}${more >= 100 ? "+" : ""} new` : ""}` : d.recent.length ? `The last ${d.recent.length}, live` : "None yet"}</p></div>
        <div class="seg tr-seg" role="group" aria-label="Which requests"><button data-tr="all" class="${T.bad ? "" : "on"}">All</button><button data-tr="bad" class="${T.bad ? "on" : ""}">Problems${bad ? ` <span>${bad}</span>` : ""}</button></div>
        <button class="btn sm icon" data-tr="hold" title="${T.held ? "Go on" : "Pause the list"}" aria-label="${T.held ? "Go on" : "Pause the list"}">${T.held ? I.play : I.pause}</button></header>
        <div class="tr-find">${I.search}${T.ip ? `<button type="button" class="tr-chip" data-tr="who" data-ip="${h(T.ip)}" title="Show everybody's again">${h(T.ip)}${I.x}</button>` : ""}<input id="trQ" type="search" placeholder="Find a path or a status code" aria-label="Find a request" autocomplete="off" spellcheck="false" value="${h(T.q)}"></div>
        <div class="tr-list" data-tr-keep="r">${list.length ? runs(list).map(request).join("") : `<p class="tr-none">${src.length ? "None like that among the last ones." : "Open the link and they arrive here live."}</p>`}</div></section>
    </div>`;
  }

  // a page that puts its markup in whole (no morph) loses where the lists were and what's being typed
  function keep(paint) {
    const at = [...document.querySelectorAll("[data-tr-keep]")].map((e) => [e.dataset.trKeep, e.scrollTop]), i = document.activeElement?.id === "trQ" ? document.activeElement : null, sel = i && [i.selectionStart, i.selectionEnd];
    paint();
    for (const [k, y] of at) { const e = document.querySelector(`[data-tr-keep="${k}"]`); if (e && e.scrollTop !== y) e.scrollTop = y; }
    const now = sel && document.getElementById("trQ");
    if (now && now !== document.activeElement) { now.focus({ preventScroll: true }); try { now.setSelectionRange(...sel); } catch { /* */ } }
  }

  const top = () => { const l = document.querySelector('[data-tr-keep="r"]'); if (l) l.scrollTop = 0; };      // another choice reads from the top
  P.on(document, "click", (e) => {
    const el = e.target.closest?.("[data-tr]"); if (!el || !S.detail) return;
    const a = el.dataset.tr;
    if (a === "who") { T.ip = T.ip === el.dataset.ip ? null : el.dataset.ip; }
    else if (a === "all" || a === "bad") T.bad = a === "bad";
    else if (a === "hold") { Object.assign(T, { held: T.held ? null : S.detail.recent, auto: false, last: S.detail.recent }); const l = !T.held && document.querySelector('[data-tr-keep="r"]'); if (l) l.scrollTop = 0; }
    if (a !== "hold") top();
    render();
    if (a === "who" && T.ip) document.querySelector(`.tr-v[data-key="${CSS.escape(T.ip)}"]`)?.scrollIntoView({ block: "nearest" });
  });
  P.on(document, "input", (e) => { if (e.target.id === "trQ") { T.q = e.target.value; top(); render(); } });
  return { html, keep };
}
