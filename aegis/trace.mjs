// Trace IDs: every visit gets one (K7M2-9XQ4-TDHW). It's on every page of ours that
// says something went wrong, and in the X-Aegis-Trace header of every answer. Someone
// sends you the ID; /__gate/trace (or `aegis trace ID`) says who it was, where it
// stopped and why.
//
// A visit through your VPS gets its ID there, and the same one follows it home
// inside the signed link, so it can be looked up on either side: also for the ones
// that never got home because home was offline (the relay keeps those).
//
// Kept: the last 4000 visits in memory, and the last 1500 that failed in
// data/traces.json for a week (written at most every ten minutes). Never what comes
// after the "?" of an address, never headers or cookies.

import { readFileSync, writeFileSync, renameSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { traceId, TRACE_RE, PAGE_JS, pageCss, pageEsc as esc, pageTime, wayHtml, deviceName } from "../relay/pages.mjs";

export const newTrace = () => traceId(randomBytes(8));
// what people paste: with or without dashes, any case, O for 0
export function cleanTrace(v) {
  const s = String(v || "").toUpperCase().replace(/[^0-9A-Z]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1").replace(/U/g, "V");
  const id = s.length === 12 ? s.match(/.{4}/g).join("-") : "";
  return TRACE_RE.test(id) ? id : null;
}

const RECENT = 4000, KEPT = 1500, WEEK = 7 * 864e5, SAVE_MS = 10 * 60e3;

export class Traces {
  constructor({ file, log = () => {} }) {
    this.file = file; this.log = log; this.recent = new Map(); this.kept = new Map(); this.timer = null;
    try { for (const r of JSON.parse(readFileSync(file, "utf8"))) if (r?.id && Date.now() - r.t < WEEK) this.kept.set(r.id, r); } catch { /* none yet */ }
  }
  // r: {id, t, ip, host, method, path, status, ms, via, code?, why?, stop?, app?}
  add(r) {
    this.push(this.recent, r, RECENT);
    // a failure worth keeping: a page of ours that said so, or the app's own 5xx
    if (r.code || r.status >= 500) { this.push(this.kept, r, KEPT); this.later(); }
  }
  push(map, r, max) { map.set(r.id, r); if (map.size > max) map.delete(map.keys().next().value); }
  get(id) { return this.recent.get(id) || this.kept.get(id) || null; }
  failures(n = 30) { return [...this.kept.values()].filter((r) => Date.now() - r.t < WEEK).slice(-n).reverse(); }
  later() { this.timer ??= setTimeout(() => this.save(), SAVE_MS).unref(); }
  save() {
    clearTimeout(this.timer); this.timer = null;
    try { writeFileSync(this.file + ".tmp", JSON.stringify([...this.kept.values()].filter((r) => Date.now() - r.t < WEEK)), { mode: 0o600 }); renameSync(this.file + ".tmp", this.file); }
    catch (e) { this.log("traces: not saved:", e.message); }
  }
  stop() { if (this.timer) this.save(); }
}

// ---------- /__gate/trace: for the owner ----------
const VIA = { relay: "your public relay", cloudflare: "Cloudflare", serveo: "Serveo", direct: "a direct connection" };
// what each code means, for the owner: [the headline, what to do about it]. %: the app's name
const MEANS = {
  "APP-STOPPED": ["% wasn't running", "Nothing was listening on its port. Start the app, or check that its container is up."],
  "APP-SLOW": ["% took too long", "It accepted the visit but didn't answer in time. It may be busy or stuck: a restart usually helps."],
  "APP-UNREACHABLE": ["% couldn't be reached", "The machine it runs on didn't answer. Check that it's on and on the same network."],
  "APP-NOT-FOUND": ["%'s address wasn't found", "The name in this tunnel's settings doesn't lead to a machine."],
  "APP-MISMATCH": ["% didn't answer like a website", "Something else is listening on that port, or it speaks HTTPS while the tunnel uses HTTP."],
  "APP-CERTIFICATE": ["%'s certificate was refused", "It's expired, or made for another name."],
  "APP-HUNG-UP": ["% hung up halfway", "It took the visit and closed the connection without an answer. Its own log should say why."],
  "APP-FAILED": ["% didn't answer properly", "Its own log should say why."],
  PAUSED: ["This address was switched off", "You paused the tunnel. Switch it back on under Burrow."],
  "NO-SUCH-ADDRESS": ["Nothing lives at that address", "No tunnel has this name. A typo, an old link, or someone guessing names."],
  BLOCKED: ["This visitor is blocked", "Their address is on a block list: the shield's, or the tunnel's own."],
  CHECKING: ["A new visitor, being checked", "The shield looked their address up first. The page lets them in by itself a moment later."],
  EXPIRED: ["Their sign-in link was too old", "Those links work once, for a minute. Opening the address again gives a new one."],
  "GATE-ERROR": ["The gate itself stumbled", "That's a bug. The same ID is in the gate's log with the details."],
  "HOME-OFFLINE": ["Home wasn't connected", "The relay had no link to this machine: it was off, offline or restarting."],
  "HOME-NOT-ANSWERING": ["Home didn't answer", "The link was up, but nothing answered on this side. Most likely the gate was restarting."],
  "HOME-SLOW": ["Home took too long", "The relay reached this machine but got no answer in time."],
};
const STOPPED = { relay: "Stopped at the relay", gate: "Stopped at the gate", app: "Reached the app, which failed" };
// the way this visit took, from what was written down about it
function wayOf(r, { title, step, doors }) {
  const code = r.code || "", s = r.stop, app = r.app || "The site", bad = (sub) => ({ sub, state: "bad" }), ok = (sub) => ({ sub, state: "ok" }), off = { sub: "Not reached", state: "off" };
  if (s === "relay") {
    const home = code.startsWith("HOME-");
    return [step(r.ua), { icon: "relay", name: "Public relay", ...(home ? ok("Passed it on") : bad("Turned it away")) }, { icon: "home", name: "Home server", ...(home ? bad({ "HOME-OFFLINE": "Not connected", "HOME-SLOW": "No answer in time" }[code] || "No answer") : off) }, { icon: "app", name: app, ...off }];
  }
  const said = `Answered ${r.status}`, dash = !code && String(r.path).startsWith("/__gate/");
  return [step(r.ua), ...doors(r.via), { icon: "gate", name: title, ...(code && s !== "app" ? bad(code === "CHECKING" ? "Asked it to wait" : "Stopped it here") : dash ? (r.status >= 400 ? bad(said) : ok(said)) : ok("Passed it on")) },
    ...(dash ? [] : [{ icon: "app", name: app, ...(code ? (s === "app" ? bad("No usable answer") : off) : r.status >= 500 ? bad(said) : ok(said)) }])];
}
export function tracePage({ title, q = "", r = null, list = [], step, doors }) {
  const id = cleanTrace(q), miss = q && !r;
  const m = MEANS[r?.code]?.map((x) => x.replace("%", r.app || "The app"));
  const head = r ? m?.[0] || (r.code ? STOPPED[r.stop] || "Stopped" : r.status >= 500 ? "The app answered with an error" : r.left ? "They left before it finished" : "This visit went through") : miss ? (id ? "No visit with that ID" : "That isn't a trace ID") : "Look up a visit";
  const lead = r ? m?.[1] || (r.code ? "" : r.status >= 500 ? `The error is the app's own (${r.status}). Its log should say why.` : `Answered in ${r.ms} ms, with nothing in the way.`)
    : miss ? (id ? "It may be too old. Visits that went fine are kept until about 4,000 newer ones came, failed ones for a week." : "It's twelve letters and digits, like K7M2-9XQ4-TDHW.")
    : "Every error page shows a trace ID. Paste one here to see who it was, where they were stopped and why.";
  const row = (k, v) => (v === undefined || v === "" || v === null ? "" : `<dt>${k}</dt><dd>${v}</dd>`);
  const facts = !r ? "" : `<dl>${row("When", pageTime(r.t, "full"))}${row("Address", esc(`${r.host}${r.path}`))}${row("From", `${esc(r.ip)}`)}${row("Browser", esc(deviceName(r.ua)))}${row("Came through", esc(VIA[r.via] || r.via))}${row("Answer", `${esc(r.method)} ${esc(r.status)}${r.ms !== undefined ? `, ${esc(r.ms)} ms` : ""}`)}${row("Code", esc(r.code || ""))}${row("Cause", r.why ? esc(r.why) : "")}${row("Trace ID", `<span class="id">${esc(r.id)}</span>`)}</dl>`;
  const rows = list.map((x) => `<li><a href="/__gate/trace?id=${esc(x.id)}"${r?.id === x.id ? ' aria-current="true"' : ""}><b>${esc(x.host)}<i>${esc(x.path)}</i></b><span>${esc(x.code || `Answered ${x.status}`)}</span><span class="t">${pageTime(x.t)}</span><span class="id">${esc(x.id)}</span></a></li>`).join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(r ? r.id : "Trace")} · ${esc(title)}</title><style>${pageCss(true)}
body{place-items:start center;padding-top:clamp(24px,7vh,72px)}.wrap{width:100%;max-width:940px;display:grid;gap:18px}.bar{display:flex;align-items:center;gap:12px;font-size:14px;color:var(--t3)}.bar img{width:26px;height:26px}.bar a{text-decoration:none;color:var(--t);font-weight:580}
.q{display:flex;gap:10px;margin:24px 0 30px}.q input{flex:1;min-width:0;height:44px;padding:0 18px;border-radius:99px;border:1px solid var(--line2);background:var(--side);color:var(--t);font:560 14.5px ui-monospace,"JetBrains Mono",Menlo,Consolas,monospace;letter-spacing:.03em;text-transform:uppercase;outline:0}.q input::placeholder{color:var(--t3);font-weight:450}.q input:focus{border-color:var(--t2)}.q .b{height:44px}
.list{border:1px solid var(--line2);border-radius:26px;background:var(--card);padding:26px 14px 14px}.list h2{font-size:15.5px;font-weight:600;letter-spacing:-.01em;padding:0 16px 12px}.list p{padding:0 16px 14px;color:var(--t3);font-size:14px}.list ul{list-style:none;padding:0}
.list a{display:grid;grid-template-columns:minmax(0,1fr) 176px 108px 150px;gap:16px;align-items:center;padding:11px 16px;border-radius:14px;text-decoration:none;font-size:13.5px;color:var(--t3);transition:background .15s}.list a:hover,.list a[aria-current]{background:var(--up)}.list a:focus-visible{outline-offset:-2px}.list b{font-weight:540;font-size:14px;color:var(--t);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.list i{font-style:normal;font-weight:400;color:var(--t3)}.list .t{font-variant-numeric:tabular-nums}.list .id{text-align:right;color:var(--t2)}
.w{justify-content:start}.c.solo{max-width:none}.solo .f{padding-bottom:10px}.solo .q{max-width:560px;margin-bottom:20px}
@media (max-width:860px){.wrap{max-width:560px}.list a{grid-template-columns:minmax(0,1fr) auto;gap:3px 12px}.list a .id{text-align:left;grid-area:2/1}.list a .t{grid-area:2/2;text-align:right}.list a>span:nth-child(2){grid-area:1/2;font-size:12.5px}}
@media (max-width:480px){.wrap{gap:0}.bar{padding:20px 22px 4px}.c{min-height:0}.m{padding-top:18px}.list{border:0;border-radius:0;padding:26px 6px}}</style></head>
<body data-code="TRACE"><div class="wrap"><div class="bar"><img src="/__gate/logos/aegis-burrow.svg" alt=""><a href="/">${esc(title)}</a></div>
<main class="c${r ? "" : " solo"}"><div class="m"><h1>${esc(head)}</h1>${lead ? `<p class="lead">${esc(lead)}</p>` : ""}
<form class="q" action="/__gate/trace" method="get"><input name="id" value="${esc(id || q)}" placeholder="K7M2-9XQ4-TDHW" aria-label="Trace ID" autocomplete="off" spellcheck="false" maxlength="40"${r ? "" : " autofocus"}><button class="b${r ? "" : " p"}" type="submit">Look up</button></form></div>
<div class="f">${facts}</div>${r ? `<aside class="w" aria-label="The way it took"><ol>${wayHtml(wayOf(r, { title, step, doors }))}</ol></aside>` : ""}</main>
<section class="list"><h2>Recent problems</h2>${rows ? `<ul>${rows}</ul>` : "<p>None in the last week.</p>"}</section></div><script>${PAGE_JS}</script></body></html>`;
}
