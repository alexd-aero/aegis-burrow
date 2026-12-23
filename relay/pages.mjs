// The page a visitor gets when something is in the way: what happened, where on
// the way it stopped (their device, the relay, the gate, the app), what to do, and
// the facts to pass on. One file, no imports, nothing to load: the relay agent on
// the VPS carries it too (burrow/relaylink.mjs agentCode inlines it) and shows it
// when home can't be reached at all.
//
// Who sees what: a visitor learns which part isn't answering and since when, never
// an address or port inside your network. Those are in `owner`, which the gate
// only fills in for a signed-in owner.

const pgEsc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// A visit's own ID, "K7M2-9XQ4-TDHW": 60 random bits in letters and digits that can't be
// mistaken for each other. bytes: 8 random ones.
const PG_ABC = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const TRACE_RE = /^[0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){2}$/;
export function traceId(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = "";
  for (let i = 0; i < 12; i++) { out += PG_ABC[Number(n & 31n)]; n >>= 5n; if (i === 3 || i === 7) out += "-"; }
  return out;
}

const PG_ICON = {
  device: '<rect x="3" y="4.5" width="18" height="12" rx="2.2"/><path d="M8.5 20h7M12 16.5V20"/>',
  phone: '<rect x="7" y="2.8" width="10" height="18.4" rx="2.6"/><path d="M11 18.3h2"/>',
  relay: '<rect x="3.5" y="4" width="17" height="6.6" rx="2"/><rect x="3.5" y="13.4" width="17" height="6.6" rx="2"/><path d="M7.2 7.3h.01M7.2 16.7h.01M11 7.3h6M11 16.7h6"/>',
  cloud: '<path d="M7 18.5h10a4.2 4.2 0 0 0 .7-8.34A6 6 0 0 0 6.2 9.3 4.65 4.65 0 0 0 7 18.5Z"/>',
  gate: '<path d="M12 3 5 5.6v5.6c0 4.4 3 8.1 7 9.4 4-1.3 7-5 7-9.4V5.6L12 3Z"/><path d="M9.4 15.2v-3a2.6 2.6 0 0 1 5.2 0v3"/>',
  home: '<path d="m3.8 11 8.2-7 8.2 7M6 9.4V20h12V9.4"/><path d="M10 20v-5.4h4V20"/>',
  app: '<rect x="3.5" y="4.5" width="17" height="15" rx="2.6"/><path d="M3.5 9h17M6.6 6.8h.01M9.2 6.8h.01"/>',
  ok: '<path d="m6.5 12.4 3.7 3.6 7.3-7.7"/>',
  bad: '<path d="m7.6 7.6 8.8 8.8m0-8.8-8.8 8.8"/>',
  copy: '<rect x="8.5" y="8.5" width="11.5" height="11.5" rx="2.6"/><path d="M15.5 5.6A2.1 2.1 0 0 0 13.6 4H6.4A2.4 2.4 0 0 0 4 6.4v7.2a2.1 2.1 0 0 0 1.6 1.9"/>',
  again: '<path d="M20 11.5A8 8 0 1 0 18 17M20 5.5v6h-6"/>',
};
const pgIcon = (n) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${PG_ICON[n] || PG_ICON.app}</svg>`;

// "Chrome on Windows": what the visitor knows their own device as
export function deviceName(ua) {
  ua = String(ua || "");
  const b = /SamsungBrowser/.test(ua) ? "Samsung Internet" : /Edg[A-Za-z]*\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox|FxiOS/.test(ua) ? "Firefox"
    : /Chrome|CriOS/.test(ua) ? "Chrome" : /Safari/.test(ua) ? "Safari" : "";
  const s = /Android/.test(ua) ? "Android" : /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Windows/.test(ua) ? "Windows" : /CrOS/.test(ua) ? "ChromeOS"
    : /Mac OS X|Macintosh/.test(ua) ? "Mac" : /Linux/.test(ua) ? "Linux" : "";
  return b && s ? `${b} on ${s}` : b || s || "Your browser";
}
export const isPhone = (ua) => /Android.*Mobile|iPhone/.test(String(ua || ""));

const PG_CSS = `:root{color-scheme:dark;--page:#131416;--side:#0e0f11;--card:#1a1b1e;--up:#27282c;--line:rgba(236,240,250,.07);--line2:rgba(236,240,250,.13);--t:#f2f3f5;--t2:#b9bcc3;--t3:#888c95;--ok:#67cc8c;--warn:#e6b262;--bad:#f47d70;--metal:linear-gradient(#fbfbfd,#a4a8b2);--ink:#101114;--ease:cubic-bezier(.22,1,.36,1)}
@media (prefers-color-scheme:light){:root{color-scheme:light;--page:#f5f6f7;--side:#f5f6f7;--card:#fff;--up:#eceef1;--line:rgba(16,18,24,.085);--line2:rgba(16,18,24,.16);--t:#121317;--t2:#4b4e57;--t3:#696d76;--ok:#1d8a4c;--warn:#94620c;--bad:#c8392b;--metal:linear-gradient(#3f424b,#0a0b0e);--ink:#fff}}
@font-face{font-family:"Inter Gate";src:local("Inter Variable"),local("Inter")PG_FONT;font-weight:100 900;font-display:swap}
*{box-sizing:border-box;margin:0}body{min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:24px;background:var(--page);color:var(--t);font:15px/1.55 "Inter Gate",Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
svg{width:20px;height:20px;display:block;flex:none}a{color:inherit;text-underline-offset:3px;text-decoration-color:var(--t3)}
.c{width:100%;max-width:940px;display:grid;grid-template-columns:minmax(0,1fr) 372px;grid-template-rows:auto 1fr;border:1px solid var(--line2);border-radius:26px;background:var(--card);overflow:hidden}
.m{padding:40px 40px 0;min-width:0}.f{padding:0 40px 30px;display:flex;flex-direction:column;justify-content:end;min-width:0}
.host{font-size:13.5px;color:var(--t3);overflow-wrap:anywhere;margin-bottom:22px}
h1{font-size:31px;line-height:1.16;letter-spacing:-.026em;font-weight:600;text-wrap:balance;margin-bottom:12px}
.lead{color:var(--t2);font-size:15.5px;text-wrap:pretty}.lead code,.own code{font:13px ui-monospace,"JetBrains Mono",Menlo,Consolas,monospace;color:var(--t);background:var(--up);padding:2px 6px;border-radius:6px;overflow-wrap:anywhere}
.lead+.lead{margin-top:8px}
.act{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin:26px 0 30px}
.b{height:42px;padding:0 20px;border-radius:99px;border:1px solid var(--line2);background:none;color:var(--t);font-family:inherit;font-size:14.5px;font-weight:560;line-height:1;display:inline-flex;align-items:center;gap:8px;cursor:pointer;text-decoration:none;white-space:nowrap;transition:transform .15s var(--ease),background .15s}
.b svg{width:17px;height:17px}.b:active{transform:scale(.97)}.b:hover{background:var(--up)}.b.p{border:0;background:var(--metal);color:var(--ink)}.b.p:hover{filter:brightness(1.06)}
.b:focus-visible,a:focus-visible{outline:2px solid var(--t);outline-offset:3px}
.id{font:560 13px ui-monospace,"JetBrains Mono",Menlo,Consolas,monospace;color:var(--t);letter-spacing:.02em}
.solo{grid-template-columns:1fr;max-width:600px}
.next{font-size:13.5px;color:var(--t3);font-variant-numeric:tabular-nums;width:100%}
dl{border-top:1px solid var(--line);display:grid;grid-template-columns:auto 1fr;font-size:13.5px}
dt,dd{padding:9px 0;border-bottom:1px solid var(--line);margin:0}dt{color:var(--t3);padding-right:24px}dd{color:var(--t2);text-align:right;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}dl>:nth-last-child(-n+2){border-bottom:0;padding-bottom:0}
.w{grid-area:1/2/3/3;background:var(--side);border-left:1px solid var(--line);padding:40px 30px;display:flex;flex-direction:column;justify-content:center}
.w ol{list-style:none;padding:0}.s{position:relative;display:grid;grid-template-columns:46px 1fr;gap:16px;padding-bottom:34px}.s:last-child{padding-bottom:0}
.s i{position:relative;z-index:1;width:46px;height:46px;border-radius:14px;display:grid;place-items:center;background:var(--card);border:1px solid var(--line2);color:var(--t)}
.s:not(:last-child)::before{content:"";position:absolute;left:22px;top:46px;bottom:0;width:2px;background:var(--ok);opacity:.75}
.s.cut:not(:last-child)::before,.s.wait:not(:last-child)::before,.s.bad:not(:last-child)::before,.s.off:not(:last-child)::before{background:repeating-linear-gradient(var(--line2) 0 4px,transparent 4px 9px);opacity:1}
.s u{position:absolute;right:-6px;bottom:-6px;width:20px;height:20px;border-radius:50%;display:grid;place-items:center;border:3px solid var(--side);background:var(--ok);color:var(--side);box-sizing:content-box;text-decoration:none}.s u svg{width:15px;height:15px;stroke-width:2.6}
.s.bad i{border-color:var(--bad);color:var(--bad)}.s.bad u{background:var(--bad)}.s.wait i{border-color:var(--warn);color:var(--warn)}.s.off i{color:var(--t3);background:none;border-style:dashed}.s.off b,.s.off span{color:var(--t3)}
.s.wait u{background:var(--side)}.s.wait u::after{content:"";width:18px;height:18px;border-radius:50%;border:2.4px solid var(--line2);border-top-color:var(--warn);animation:r .8s linear infinite;box-sizing:border-box}
@keyframes r{to{transform:rotate(1turn)}}
.s b{display:block;font-weight:580;font-size:14.5px;line-height:1.35;padding-top:3px;overflow-wrap:anywhere}.s span{display:block;font-size:13.2px;line-height:1.4;color:var(--t3);margin-top:1px}.s.bad span{color:var(--bad)}.s.wait span{color:var(--warn)}
.own{grid-column:1/-1;border-top:1px solid var(--line2);padding:26px 40px 30px;display:grid;grid-template-columns:minmax(0,1fr) 312px;gap:8px 60px;align-items:start}.own h2{font-size:15.5px;font-weight:600;letter-spacing:-.01em}.own .y{font-size:13px;color:var(--t3);margin-bottom:12px}
.own p{color:var(--t2);font-size:14.5px}.own ul{padding-left:18px;margin-top:10px;color:var(--t2);font-size:14.5px}.own li{padding:3px 0}.own li::marker{color:var(--t3)}.own .side{display:flex;flex-wrap:wrap;gap:8px;align-content:start}
.mine{font-size:13.5px;color:var(--t3);margin-top:16px}
body.back .s.bad i{border-color:var(--ok);color:var(--ok)}
@media (max-width:860px){.c{grid-template-columns:1fr;grid-template-rows:none;max-width:560px}.w{grid-area:auto;order:2;border-left:0;border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:28px}.f{order:3;padding:12px 28px 22px}.f dl{border-top:0}.own{order:4;grid-template-columns:1fr;padding:24px 28px 26px;gap:16px}.m{padding:30px 28px 0}.act{margin-bottom:26px}.s{padding-bottom:22px}h1{font-size:27px}}
@media (max-width:480px){body{padding:0;place-items:start stretch;background:var(--card)}.c{border:0;border-radius:0;min-height:100vh;min-height:100dvh;align-content:start}.m{padding:30px 22px 0}.f{padding:12px 22px 22px}.w,.own{padding:26px 22px}.act .b{flex:1;justify-content:center}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}`;

// Local times, "Copy the details", and a quiet check that reloads the page once it's
// back (a HEAD of the same address: this page marks itself with X-Aegis-Page).
const PG_JS = `(()=>{const $=(s)=>document.querySelector(s),d=document.body.dataset;
const day=(t)=>new Date(t).toDateString()===new Date().toDateString();
const say=(t)=>new Intl.DateTimeFormat(undefined,day(t)?{hour:"numeric",minute:"2-digit"}:{month:"short",day:"numeric",hour:"numeric",minute:"2-digit"}).format(t);
const ago=(ms)=>{const m=Math.round(ms/6e4);return m<1?"less than a minute":m<60?m+" min":m<2880?Math.floor(m/60)+" h "+m%60+" min":Math.round(m/1440)+" days"};
const times=()=>document.querySelectorAll("time").forEach((e)=>{const t=+e.dataset.t;e.textContent=e.dataset.ago?say(t)+" ("+ago(Date.now()-t)+")":e.dataset.full?new Intl.DateTimeFormat(undefined,{dateStyle:"medium",timeStyle:"long"}).format(t):say(t)});
times();setInterval(times,3e4);
const cp=$("#copy");if(cp)cp.onclick=async()=>{const x=[$("h1").textContent].concat($(".host")?["Address: "+$(".host").textContent]:[],[...document.querySelectorAll("dl dt")].map((k)=>k.textContent+": "+k.nextElementSibling.textContent)).join("\\n");let ok=true;
try{await navigator.clipboard.writeText(x)}catch{const a=document.createElement("textarea");a.value=x;document.body.append(a);a.select();ok=document.execCommand("copy");a.remove()}
const l=cp.querySelector("em"),o=l.textContent;l.textContent=ok?"Copied":"Couldn't copy";setTimeout(()=>l.textContent=o,1800)};
const go=$("#go");if(go)go.onclick=()=>location.reload();
if(!d.auto)return;const n=$("#next");let left=+d.auto,step=left,busy=false;
const check=async()=>{busy=true;n.textContent="Checking…";try{const r=await fetch(location.href,{method:"HEAD",cache:"no-store",redirect:"manual"});
if(!r.headers.get("x-aegis-page")&&(r.type==="opaqueredirect"||r.status<500)){document.body.classList.add("back");n.textContent="It's back. Opening it…";setTimeout(()=>location.reload(),500);return}
if((r.headers.get("x-aegis-page")||d.code)!==d.code){location.reload();return}}catch{}
step=Math.min(30,Math.round(step*1.4));left=step;busy=false;draw()};
const draw=()=>{n.textContent=navigator.onLine===false?"Your device is offline. This page goes on by itself once it's connected.":"This page checks by itself. Next try in "+left+" s."};
draw();setInterval(()=>{if(busy||document.hidden)return;if(navigator.onLine===false)return draw();if(--left<=0)check();else draw()},1e3);
document.addEventListener("visibilitychange",()=>{if(!document.hidden&&!busy){left=1}})})()`;

// The policy these pages go out with: nothing from outside, and only the one script
// above (by its hash: pagePolicy(sha256 of PAGE_JS in base64), worked out by whoever sends it).
export const PAGE_JS = PG_JS;
export const pagePolicy = (hash) => `default-src 'none'; script-src 'sha256-${hash}'; style-src 'unsafe-inline'; font-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'self'; base-uri 'none'`;

// for a page of its own made of the same parts (the relay's password form)
export const pageCss = (font) => PG_CSS.replace("PG_FONT", font ? ',url("/__gate/fonts/inter.woff2") format("woff2")' : "");
export const PAGE_CSS = pageCss(false);

const pgTime = (t, how = "") => `<time data-t="${Number(t)}"${how ? ` data-${how}="1"` : ""}>${pgEsc(new Date(Number(t)).toISOString().slice(0, 16).replace("T", " "))} UTC</time>`;

export { pgEsc as pageEsc, pgTime as pageTime, pgIcon as pageIcon };
// the way from the visitor to the app: [{icon, name, sub, state: ok | bad | wait | off, since}]
export function wayHtml(way) {
  const broken = way.findIndex((s) => s.state === "bad" || s.state === "wait" || s.state === "off");
  return way.map((s, i) => `<li class="s ${s.state || "ok"}${broken > 0 && i === broken - 1 ? " cut" : ""}"><i>${pgIcon(s.icon)}${s.state === "off" ? "" : `<u>${s.state === "wait" ? "" : pgIcon(s.state === "bad" ? "bad" : "ok")}</u>`}</i>`
    + `<div><b>${pgEsc(s.name)}</b><span>${pgEsc(s.sub)}${s.since ? ` ${pgTime(s.since)}` : ""}</span></div></li>`).join("");
}

// code     "APP-STOPPED": what to tell the owner, and what the page's own check compares
// title, text (one or several plain sentences), host
// way      [{icon, name, sub, state: ok | bad | wait | off, since}] from the visitor to the app
// trace    this visit's ID (traceId)
// html     text is HTML already
// auto     seconds until the page checks by itself (none: it doesn't)
// again    false: no "Try again" button; link {label, href}: the main button instead
// facts    [[name, value]] under it (value {t} is a time), before the time and the code
// owner    {text, todo: [], links: [{label, href}]}: a signed-in owner's part. html: true lets text and todo carry <code>
// font     the gate serves the font itself; the relay can't, so it goes without
// signIn   where the owner can sign in to see that part
export function errorPage({ code, title, text, host = "", way = [], html = false, trace = "", auto = 0, again = true, link = null, facts = [], owner = null, signIn = "", font = false, now = Date.now() }) {
  const lead = [].concat(text).filter(Boolean).map((t) => `<p class="lead">${html ? t : pgEsc(t)}</p>`).join("");
  const val = (v) => (v?.id ? `<span class="id">${pgEsc(v.id)}</span>` : v && typeof v === "object" ? pgTime(v.t, v.ago ? "ago" : v.full ? "full" : "") : pgEsc(v));
  const rows = [...facts, ["Time", { t: now, full: true }], ["Code", code], ...(trace ? [["Trace ID", { id: trace }]] : [])].map(([k, v]) => `<dt>${pgEsc(k)}</dt><dd>${val(v)}</dd>`).join("");
  const steps = wayHtml(way);
  const own = owner ? `<section class="own"><div><h2>For you, the owner</h2><p class="y">Visitors don't see this part.</p><p>${owner.html ? owner.text : pgEsc(owner.text)}</p>${owner.todo?.length ? `<ul>${owner.todo.map((x) => `<li>${owner.html ? x : pgEsc(x)}</li>`).join("")}</ul>` : ""}</div>`
    + `<div class="side">${(owner.links || []).map((l) => `<a class="b" href="${pgEsc(l.href)}">${pgEsc(l.label)}</a>`).join("")}</div></section>` : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><link rel="icon" href="data:,">${auto ? `<noscript><meta http-equiv="refresh" content="${Number(auto)}"></noscript>` : ""}<title>${pgEsc(title)}</title><style>${pageCss(font)}</style></head>
<body data-code="${pgEsc(code)}"${auto ? ` data-auto="${Number(auto)}"` : ""}><main class="c${steps ? "" : " solo"}"><div class="m">${host ? `<p class="host">${pgEsc(host)}</p>` : ""}<h1>${pgEsc(title)}</h1>${lead}
<div class="act">${link ? `<a class="b p" href="${pgEsc(link.href)}">${pgEsc(link.label)}</a>` : again ? `<button class="b p" id="go" type="button">${pgIcon("again")}Try again</button>` : ""}<button class="b" id="copy" type="button">${pgIcon("copy")}<em style="font-style:normal">Copy the details</em></button>${auto ? '<p class="next" id="next" role="status"></p>' : ""}</div></div><div class="f"><dl>${rows}</dl>${signIn && !owner ? `<p class="mine">Is this yours? <a href="${pgEsc(signIn)}">Sign in</a> to see the cause.</p>` : ""}</div>
${steps ? `<aside class="w" aria-label="Where it stopped"><ol>${steps}</ol></aside>` : ""}${own}</main><script>${PG_JS}</script></body></html>`;
}
