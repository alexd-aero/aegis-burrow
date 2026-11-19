// bin/cli.mjs: the data side of bin/aegis. It talks to the running server over
// data/control.sock (mode 600: this user only) and draws what bash shouldn't:
// the status block, menus' rows, live progress for the pack, the domain and
// updates. bin/aegis stays in charge of questions and menus (bin/ui.sh).
//
//   node cli.mjs call METHOD PATH [JSON]    the raw API; prints the JSON body
//   node cli.mjs status                     the status block
//   node cli.mjs vars                       shell variables for the home menu
//   node cli.mjs get KEY < json             one value (a.b.c) from JSON on stdin
//   node cli.mjs tunnels | ports            menu rows: value<TAB>label<TAB>hint
//   node cli.mjs pack-wait                  follow the pack until it is done
//   node cli.mjs cf-wait                    wait for the Cloudflare authorization
//   node cli.mjs update-wait VERSION        wait for the new version to answer
//   node cli.mjs addons                     the addons, and which have an update
//   node cli.mjs addon OP ID [--action A] [--purge] [--password-stdin] [JSON]
//                                           install|update|uninstall|action|check one, following its job
//                                           (--password-stdin: the sudo password on stdin, for a root one)
//   node cli.mjs addon-root ID OP [ACTION]  does OP need root: none|passwordless|password|nosudo, \x1f-separated with
//                                           the name, the reason, why not, the hint and the homepage (bin/aegis asks)
//   node cli.mjs domains [list|add|set|remove|tunnel] …   other domains (aegis domains)
//   node cli.mjs keys [list|create|set|enable|disable|roll|revoke|on|off|log] …   developer API keys (aegis keys)
//   node cli.mjs sso [list|password on|off|link|enable ID|disable ID]   single sign-on (aegis sso)
//   node cli.mjs backups [list|run|files|verify|restore] …   backups (aegis backups)
//   node cli.mjs backups-swap DIR           a staged gate in place of this one's data (the gate stopped)
//   node cli.mjs backups-extract FILE       a backup file's gate unpacked, no gate needed (passphrase on stdin)
//   node cli.mjs addon-here OP ID [--action A] [--purge]
//                                           a root one run in this terminal (burrow/terminal.mjs): sudo asks here
//
// AEGIS_HOME says where data/control.sock is.
import { request } from "node:http";
import { realpathSync } from "node:fs";
import { join } from "node:path";
import { runHere } from "../burrow/terminal.mjs";

const HOME = process.env.AEGIS_HOME || join(process.env.HOME, ".local/share/aegis");
const SOCK = join(HOME, "data", "control.sock");
const C = process.env.AEGIS_COLOR === "1";
const c = (code, s) => (C ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const dim = (s) => c("2", s), bold = (s) => c("1;38;5;255", s), mint = (s) => c("1;38;5;122", s);
const green = (s) => c("38;5;79", s), yellow = (s) => c("38;5;221", s), red = (s) => c("38;5;203", s), violet = (s) => c("38;5;141", s);
const out = (s = "") => process.stdout.write(s + "\n");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function call(method, path, body, timeout = 120000) {
  return new Promise((resolve, reject) => {
    let sock;
    try { sock = realpathSync(SOCK); } catch { return reject(Object.assign(new Error("Aegis × Burrow isn't running (no control socket). Start it: aegis start"), { code: "DOWN" })); }
    const r = request({ socketPath: sock, method, path, timeout,
                        headers: { "Content-Type": "application/json", "X-Burrow-Client": "cli" } }, (res) => {
      let d = "";
      res.on("data", (x) => (d += x));
      res.on("end", () => {
        let j = {};
        try { j = JSON.parse(d || "{}"); } catch { /* not JSON */ }
        if (res.statusCode >= 400) reject(Object.assign(new Error(j.error || `HTTP ${res.statusCode}`), { status: res.statusCode, json: j }));
        else resolve(j);
      });
    });
    r.on("timeout", () => r.destroy(new Error("Aegis took too long to answer")));
    r.on("error", (e) => reject(Object.assign(new Error(e.code === "ECONNREFUSED" || e.code === "ENOENT" ? "Aegis × Burrow isn't running. Start it: aegis start" : e.message), { code: "DOWN" })));
    r.end(body ? (typeof body === "string" ? body : JSON.stringify(body)) : undefined);
  });
}

const dur = (ms) => {
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m` : s < 86400 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
};
const ago = (t) => (t ? `${dur(Date.now() - t)} ago` : "never");
const row = (k, dot, text) => out(`  ${dim(k.padEnd(9))} ${dot}  ${text}`);
const short = (u) => String(u || "").replace(/^https?:\/\//, "").replace(/\/$/, "");
const ON = () => green("●"), OFF = () => dim("○"), WARN = () => yellow("!");

async function status() {
  let o;
  try { o = await call("GET", "/overview", null, 8000); }
  catch (e) {
    out(); out("  " + bold("Status")); out("  " + dim("─".repeat(64)));
    row("Gate", OFF(), e.code === "DOWN" ? "not running" : red(e.message));
    out("  " + dim("─".repeat(64)));
    return 3;
  }
  out(); out("  " + bold("Status")); out("  " + dim("─".repeat(64)));
  row("Gate", ON(), `running at ${mint(o.mainHost ? "https://" + o.mainHost : o.local)}  ${dim("· v" + o.version + " · up " + dur(Date.now() - o.started))}`);
  if (o.setup) row("Login", WARN(), yellow(o.setupOpen ? "not created yet: aegis setup (or the setup link)" : "not created yet: aegis setup"));
  else row("Login", ON(), `${o.user}  ${dim("· one login for the dashboard, Termix and tunnels")}`);
  if (o.mainHost) row("Local", dim("·"), short(o.local));
  if (o.domain) row("Domain", ON(), `${o.domain.mainHost}  ${dim(o.domain.managed ? "· Aegis runs its cloudflared" : "· through your own cloudflared")}`);
  else row("Domain", OFF(), `none yet ${dim("· aegis domain link")}`);
  const sv = o.serveo || {};
  if (sv.url) row("Serveo", ON(), `${short(sv.url)}${o.mainHost ? dim("  · forwards to the domain") : ""}`);
  else if (sv.on) row("Serveo", WARN(), sv.error ? yellow(String(sv.error).slice(0, 60)) : "connecting…");
  const b = o.burrow || {};
  if (b.on) row("Burrow", b.enabled ? ON() : OFF(), `${b.tunnels} tunnel${b.tunnels === 1 ? "" : "s"} (${b.enabled} live) ${dim("· " + (b.mode === "domain" ? "on " + (o.domain?.zone || "your domain") : "random trycloudflare.com names"))}`);
  else row("Burrow", OFF(), `switched off ${dim("· aegis burrow on")}`);
  if (o.termix) row("Termix", ON(), `${short(o.termix.upstream)} ${dim(o.termix.container ? "· container " + o.termix.container : "· linked")}`);
  if (o.forge) row("Forge", o.forge.linked ? ON() : OFF(), `Selkies Forge ${o.forge.version}${o.forge.linked ? dim(" · linked as addons both ways") : dim(" · on this machine, not linked")}`);
  const u = o.update || {};
  if (u.available) row("Update", violet("✦"), `${mint("v" + u.latest)} is available ${dim("· aegis update")}${u.auto ? dim(" · installs by itself") : ""}`);
  else if (u.checked) row("Update", ON(), `up to date ${dim("· checked " + ago(u.checked) + (u.auto ? " · auto-update on" : ""))}`);
  out("  " + dim("─".repeat(64)));
  return 0;
}

// shell variables for the home menu (values are quoted, single quotes dropped)
async function vars() {
  const q = (v) => `'${String(v ?? "").replace(/'/g, "")}'`;
  let o;
  try { o = await call("GET", "/overview", null, 8000); } catch { out("UP=0"); return; }
  const lines = {
    UP: 1, SETUP: o.setup ? 1 : 0, USER_NAME: o.user || "", DASH: o.mainHost ? `https://${o.mainHost}/` : o.local, LOCAL: o.local,
    SERVEO: o.serveo?.url ? o.serveo.url + "/" : "", SERVEO_ON: o.serveo?.wanted ? 1 : 0,
    DOMAIN: o.domain?.mainHost || "", DOMAIN_MANAGED: o.domain?.managed ? 1 : 0, BURROW_ON: o.burrow?.on ? 1 : 0, TUNNELS: o.burrow?.tunnels || 0,
    TERMIX: o.termix ? 1 : 0, FORGE: o.forge ? 1 : 0, UPD: o.update?.available ? 1 : 0, UPD_TO: o.update?.latest || "", AUTO_UPD: o.update?.auto ? 1 : 0,
    PACK_DECIDED: o.pack?.decided ? 1 : 0, VERSION: o.version,
  };
  for (const [k, v] of Object.entries(lines)) out(`${k}=${q(v)}`);
}

async function tunnels() {
  const j = await call("GET", "/tunnels");
  for (const t of j.tunnels) {
    const state = !t.enabled ? "paused" : t.health?.up === false ? "target down" : "live";
    const label = t.kind === "site" ? `site  ${t.name || short(t.site.url)}` : t.kind === "clone" ? `clone  ${t.name || t.clone.host}${t.clone.lost ? " (cut off)" : ""}`
      : `${t.port}  ${t.name || t.title || "tunnel-" + t.port}`;
    out(`${t.port}\t${label}\t${state} · ${t.access} · ${short(t.url) || "address on its way"}`);
  }
}
async function ports() {
  const j = await call("GET", "/ports");
  for (const p of j.ports.filter((x) => !x.tunneled).slice(0, 40)) {
    const bind = p.addrs.find((a) => !["0.0.0.0", "::", "*", "::1"].includes(a) && !a.startsWith("127."));
    out(`${p.port}:${p.local ? "127.0.0.1" : bind || "127.0.0.1"}\t${p.port}\t${p.process || "listening"}${p.local ? "" : " · on " + bind}`);
  }
}

// follow the pack: one line per step, its last log line under it
async function packWait() {
  let shown = 0, last = "";
  for (;;) {
    let s;
    try { s = await call("GET", "/pack", null, 30000); } catch (e) { out(red("  ✘ " + e.message)); return 1; }
    const j = s.job;
    if (!j) return 0;
    const lines = j.steps.map((st) => {
      const ic = st.state === "done" ? green("✔") : st.state === "error" ? red("✘") : st.state === "running" ? mint("◌") : dim("○");
      const tail = st.error || st.lines[st.lines.length - 1] || "";
      return `  ${ic} ${st.state === "waiting" ? dim(st.label) : st.label}${tail ? "\n      " + dim(String(tail).slice(0, 90)) : ""}`;
    }).join("\n");
    if (lines !== last) {
      if (shown && process.stdout.isTTY) process.stdout.write(`\x1b[${shown}A\x1b[J`);
      out(lines);
      shown = lines.split("\n").length;
      last = lines;
    }
    if (j.state !== "running") return j.state === "done" ? 0 : 1;
    await sleep(1200);
  }
}

async function cfWait() {
  const t0 = Date.now();
  for (;;) {
    let s;
    try { s = await call("GET", "/cf", null, 15000); } catch (e) { out(e.message); return 1; }
    if (s.cert || s.domain) { out(s.cert?.zone?.name || s.domain?.zone || ""); return 0; }
    if (s.login && !s.login.waiting && s.login.error) { process.stderr.write(s.login.error + "\n"); return 1; }
    if (!s.login) { process.stderr.write("Cancelled.\n"); return 1; }
    if (Date.now() - t0 > 15 * 60000) { process.stderr.write("No authorization after 15 minutes.\n"); return 1; }
    await sleep(2000);
  }
}

// after an update the server restarts: wait until the socket answers with the new version
async function updateWait(want, from) {
  const t0 = Date.now();
  await sleep(1500);
  for (;;) {
    try { const s = await call("GET", "/status", null, 3000); if (s.version === want || (from && s.version && s.version !== from)) return 0; } catch { /* restarting */ }
    if (Date.now() - t0 > 120000) return 1;
    await sleep(1000);
  }
}

// the update waiting, release by release (from GET /update)
async function whatsNew() {
  const u = await call("GET", "/update", null, 8000);
  for (const e of (u.entries || []).slice(0, 8)) {
    out(`    ${green("●")} ${e.version ? mint(("v" + e.version).padEnd(8)) : dim(e.short.padEnd(8))} ${e.title}`);
  }
  if (!(u.entries || []).length) out(`    ${dim("(no release notes; see " + u.repo + "/commits)")}`);
  out(`    ${dim("○")} ${dim(("v" + u.current).padEnd(8))} ${dim("the version you have")}`);
  return 0;
}

function get(key) {
  let d = "";
  process.stdin.on("data", (x) => (d += x));
  process.stdin.on("end", () => {
    let v;
    try { v = JSON.parse(d || "{}"); } catch { v = {}; }
    for (const k of key.split(".")) v = v == null ? undefined : v[k];
    process.stdout.write(v == null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v));
  });
}

// ---------- addons ----------
async function addonsList() {
  const fresh = await call("POST", "/addons/check", "{}").catch(() => null);
  const { addons } = await call("GET", "/addons");
  const ups = new Map(((fresh || await call("GET", "/addons/updates")).updates || []).map((u) => [u.id, u]));
  if (!addons.length) { out(dim("  no addons yet")); return 0; }
  for (const a of addons) {
    const u = ups.get(a.id), v = a.version || a.manifest?.version || "";
    const state = a.installed ? (a.status?.state === "running" || a.status?.state === "installed" ? green("●") : yellow("●")) : dim("○");
    out(`  ${state} ${bold((a.name || a.manifest?.name || a.id).padEnd(22))} ${dim(String(v).padEnd(9))} ${a.installed ? "" : dim("not installed  ")}${u ? mint(`update: ${u.latest || u.version || "available"}  (aegis addons update ${a.id})`) : ""}`);
  }
  return 0;
}
// [--action A] [--purge] [--password-stdin] [JSON] -> {body, pwStdin}
function addonArgs(rest) {
  const o = { body: {}, pwStdin: false };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--action") o.body.action = rest[++i];
    else if (a === "--purge") o.body.keep_data = false;
    else if (a === "--password-stdin") o.pwStdin = true;
    else if (a) Object.assign(o.body, JSON.parse(a));
  }
  return o;
}
async function addonOp(op, id, ...rest) {
  if (!op || !id) { out("aegis addons [add LINK | install|update|uninstall|check|versions|rollback ID | action ID ACTION] [--here]"); return 2; }
  if (op === "check") { const r = await call("POST", `/addons/${id}/check`, "{}"); out(JSON.stringify(r)); return 0; }
  // the versions kept before its updates: aegis addons rollback ID ['{"version":"1.2.0"}'] puts one back
  if (op === "versions") {
    const v = await call("GET", `/addons/${id}/versions`);
    out(`  ${green("●")} ${bold(v.name)} ${v.current}  ${dim("running now")}`);
    for (const k of v.kept) out(`  ${dim("○")} ${String(k.version).padEnd(10)} ${dim(`kept ${new Date(k.at).toISOString().slice(0, 16).replace("T", " ")}`)}`);
    if (!v.kept.length) out(dim("  nothing kept yet: the version before is kept at each update from now on"));
    if (v.hold) out(dim(`  rolled back from ${v.hold.version}`));
    return 0;
  }
  if (op === "add") { const r = await call("POST", "/addons/add", JSON.stringify({ source: id })); out(green(`  ✓ added ${r.addon?.id || ""}: install it with aegis addons install ${r.addon?.id || "ID"}`)); return 0; }
  const a = addonArgs(rest);
  // the sudo password, from bin/aegis (ask_secret) on stdin: never on a command line
  if (a.pwStdin) {
    let pw = "";
    for await (const x of process.stdin) pw += x;
    a.body.password = pw.replace(/\r?\n$/, "");
    pw = "";
  }
  const json = JSON.stringify(a.body);
  let r;
  try { r = await call("POST", `/addons/${id}/${op}`, json || "{}"); }
  catch (e) {
    if (!e.json?.needsRoot) throw e;
    out(red(`  ✗ ${e.message}`));
    if (e.status === 428) out(dim(`    run it as: aegis addons ${op} ${id}${a.body.action ? " " + a.body.action : ""}  (it asks for the password)`));
    if (e.json.noSudo) out(dim(`    run it in this terminal: aegis addons ${op} ${id}${a.body.action ? " " + a.body.action : ""} --here`));
    return e.json.badPassword ? 4 : e.json.noSudo ? 6 : 5;
  }
  const job = r.job?.id;
  if (!job) { out(JSON.stringify(r)); return 0; }
  let seen = 0;
  for (;;) {
    const j = await call("GET", `/addons/jobs/${job}`);
    const lines = j.log || j.lines || [];
    for (const l of lines.slice(seen)) out(`  ${dim("│")} ${typeof l === "string" ? l : l.text || l.line || JSON.stringify(l)}`);
    seen = lines.length;
    if (["done", "error", "failed", "cancelled"].includes(j.state)) { out(j.state === "done" ? green(`  ✓ ${op} done`) : red(`  ✗ ${j.error || j.state}`)); return j.state === "done" ? 0 : 1; }
    await sleep(800);
  }
}

// Does OP need root? One line for bin/aegis to read (fields split by \x1f, never empty-collapsed).
async function addonRoot(id, op, action) {
  let r;
  try { r = await call("GET", `/addons/${id}/root`); } catch (e) { out(e.message); return e.code === "DOWN" ? 3 : 2; }
  const need = op === "action" ? (r.needs?.actions || []).includes(action) : !!r.needs?.[op];
  const kind = !need ? "none" : r.sudo === false ? "nosudo" : r.passwordless ? "passwordless" : "password";
  out([kind, r.name, r.reason, r.why, r.hint, r.homepage].map((x) => String(x ?? "").replace(/[\x1f\r\n]+/g, " ")).join("\x1f"));
  return 0;
}

// A root job run in this terminal: Aegis hands over its script, sudo asks here.
async function addonHere(op, id, ...rest) {
  if (!["install", "update", "uninstall", "action"].includes(op) || !id) { out("aegis addons install|update|uninstall ID --here | action ID ACTION --here"); return 2; }
  const { body } = addonArgs(rest);
  let r;
  try { r = await runHere({ call, op, id, body, c: { dim, yellow, red, green } }); }
  catch (e) { out(red(`  ✗ ${e.message}`)); return e.code === "DOWN" ? 3 : 1; }
  const j = r.job;
  if (j.state === "done") { out(green(`  ✓ ${op} done${r.ran ? "" : " (nothing needed running here)"}`)); if (j.result?.open_url) out(dim(`    open: ${j.result.open_url}`)); return 0; }
  out(red(`  ✗ ${j.error || j.state}`));
  return 1;
}

// aegis domains: other domains, the way Settings → Domain adds them
//   list | add ZONE [--cert FILE | --token-stdin | --manual] [--tunnels all|picked|none] [--route vps|cloudflare] [--label NAME]
//   set ZONE [--tunnels …] [--route …] [--label NAME] | check ZONE | remove ZONE | tunnel PORT [ZONE…]
//   --manual: DNS at another provider; Aegis shows the records to make, `check` finds them
async function domains(op = "list", ...rest) {
  const flags = {}, pos = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--token-stdin") flags.tokenStdin = true;
    else if (a === "--manual") flags.manual = true;
    else if (/^--(cert|tunnels|route|label)$/.test(a)) flags[a.slice(2)] = rest[++i] ?? "";
    else if (a === "--wildcard" || a === "--drop-sub") (flags[a === "--wildcard" ? "wild" : "drop"] ||= []).push(String(rest[++i] ?? "").toLowerCase());
    else if (a.startsWith("--")) { out(red(`  ✗ unknown option ${a}`)); return 2; }
    else pos.push(a);
  }
  const spec = () => Object.fromEntries(["label", "tunnels", "route"].filter((k) => k in flags).map((k) => [k, flags[k]]));
  const show = (v) => {
    if (!v.domains.length) out(dim("  no other domains" + (v.main ? ` (main: ${v.main})` : "")));
    for (const d of v.domains) {
      out(`  ${bold(d.zone)}  tunnels: ${d.tunnels}${d.tunnels === "none" ? "" : ` through ${d.route}`}${d.dashboard ? `, dashboard ${d.dashboard}` : ""}`);
      for (const x of d.subs || []) out(dim(`    subdomain: ${x.host}${x.wildcard ? "" : ` → port ${x.port}`}`));
      if (d.cert) out(dim(`    certificate: ${d.cert.error ? red(d.cert.error) : d.cert.issuing ? "being issued" : d.cert.notAfter ? "until " + new Date(d.cert.notAfter).toISOString().slice(0, 10) : "none yet"}`));
      if (d.manual) {
        out(d.manual.live ? green("    DNS by hand: live (a certificate per name, on demand)") : yellow(`    DNS by hand: make these records at your DNS provider, then: aegis domains check ${d.zone}`));
        for (const r of d.manual.records) out(`    ${r.ok ? green("✓") : r.error ? red("✗") : dim("·")} ${r.type.padEnd(4)} ${r.name.padEnd(30)} ${r.value || "(your VPS's address)"}${r.error ? dim("  " + r.error) : ""}`);
      }
    }
    if (v.pending) out(yellow(`  ready to add: ${v.pending.zone} (with ${v.pending.via})`));
  };
  try {
    if (op === "list") { show(await call("GET", "/domains", null, 20000)); return 0; }
    if (op === "add") {
      const zone = String(pos[0] || "").toLowerCase();
      if (!zone) { out(red("  ✗ aegis domains add ZONE [--cert FILE | --token-stdin | --manual] [--tunnels all|picked|none] [--route vps|cloudflare] [--label NAME]")); return 2; }
      if (flags.manual) { show(await call("POST", "/domains", JSON.stringify({ manual: true, zone, ...spec() }), 60000)); return 0; }
      let v;
      if (flags.cert) {
        const { readFileSync } = await import("node:fs");
        v = await call("POST", "/domains/cert", JSON.stringify({ pem: readFileSync(flags.cert, "utf8") }), 60000);
      } else if (flags.tokenStdin) {
        let token = ""; for await (const x of process.stdin) token += x;
        v = await call("POST", "/domains/token", JSON.stringify({ zone, token: token.trim() }), 60000);
      } else v = await call("POST", "/domains/check", JSON.stringify({ zone }), 60000);
      if (v.pending?.zone !== zone) {
        if (v.pending?.zone) await call("POST", "/domains/forget", "{}", 10000);
        out(red(v.pending?.zone ? `  ✗ that certificate is for ${v.pending.zone}, not ${zone}` : `  ✗ nothing Aegis holds can edit ${zone}'s DNS: add --cert FILE (cloudflared tunnel login) or --token-stdin`));
        return 1;
      }
      out(dim(`  ${zone}: reached with ${v.pending.via}; adding (a certificate may take a minute or two)…`));
      show(await call("POST", "/domains", JSON.stringify(spec()), 600000));
      return 0;
    }
    if (op === "set") {
      const zone = String(pos[0] || "").toLowerCase(), body = spec();
      // --wildcard NAME: *.NAME.<zone> carries its tunnels too; --drop-sub NAME takes a subdomain away
      if (flags.wild || flags.drop) {
        const cur = (await call("GET", "/domains", null, 20000)).domains.find((d) => d.zone === zone);
        if (!cur) { out(red(`  ✗ ${zone || "that"} isn't one of your other domains (aegis domains list)`)); return 2; }
        const subs = (cur.subs || []).map(({ name, wildcard, port }) => (wildcard ? { name, wildcard: true } : { name, wildcard: false, port }))
          .filter((x) => !(flags.drop || []).includes(x.name));
        for (const w of flags.wild || []) if (!subs.some((x) => x.name === w)) subs.push({ name: w, wildcard: true });
        body.subs = subs;
      }
      show(await call("PATCH", `/domains/${encodeURIComponent(zone)}`, JSON.stringify(body), 600000)); return 0;
    }
    if (op === "check") { show(await call("POST", `/domains/${encodeURIComponent(String(pos[0] || "").toLowerCase())}/check`, "{}", 120000)); return 0; }
    if (op === "remove") { show(await call("DELETE", `/domains/${encodeURIComponent(pos[0] || "")}`, null, 120000)); return 0; }
    if (op === "tunnel") {
      const port = Number(pos[0]);
      if (!Number.isInteger(port)) { out(red("  ✗ aegis domains tunnel PORT [ZONE…]   (no zones: only its main address)")); return 2; }
      const t = await call("PATCH", `/tunnels/${port}`, JSON.stringify({ domains: pos.slice(1).map((z) => z.toLowerCase()) }), 60000);
      out(green(`  ✓ tunnel ${port}: ${t.url || "(its main address is on its way)"}`));
      for (const x of t.also || []) out(x.hidden ? yellow(`    ${x.host}: not used (${x.hidden})`) : `    also ${x.url}`);
      const missed = pos.slice(1).filter((z) => !(t.domains || []).includes(z.toLowerCase()));
      if (missed.length) { out(red(`  ✗ not a picked-tunnels domain here: ${missed.join(" ")}`)); return 1; }
      return 0;
    }
  } catch (e) { out(red(`  ✗ ${e.message}`)); return e.code === "DOWN" ? 3 : 1; }
  out(red("  ✗ aegis domains list | add | set | check | remove | tunnel"));
  return 2;
}

// aegis keys: developer API keys (Settings → Developer). A new or rolled key is printed
// once, on its own line last, so `aegis keys create … | tail -1` hands it to a script.
async function keys(op = "list", ...rest) {
  const flags = {}, pos = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (/^--(scopes|apps|expires|ips|rate|note|name)$/.test(a)) flags[a.slice(2)] = rest[++i] ?? "";
    else if (a === "--full" || a === "--read") flags.scopes = a.slice(2);
    else if (a.startsWith("--")) { out(red(`  ✗ unknown option ${a}`)); return 2; }
    else pos.push(a);
  }
  const spec = () => {
    const b = {};
    if ("name" in flags) b.name = flags.name;
    if ("scopes" in flags) b.scopes = flags.scopes.split(",").map((x) => x.trim()).filter(Boolean);
    if ("apps" in flags) b.apps = flags.apps === "all" ? "all" : flags.apps.split(",").map((x) => x.trim()).filter(Boolean).map((x) => (/^\d+$/.test(x) ? `tunnel:${x}` : x.includes(":") ? x : `app:${x}`));
    if ("expires" in flags) b.expires = /^(never|none|0)$/.test(flags.expires) ? null : /^\d+$/.test(flags.expires) ? `${flags.expires}d` : flags.expires;
    if ("ips" in flags) b.ips = flags.ips;
    if ("rate" in flags) b.rate = Number(flags.rate);
    if ("note" in flags) b.note = flags.note;
    return b;
  };
  const find = async (q) => {
    const v = await call("GET", "/keys", null, 10000);
    const k = v.keys.find((x) => x.id === q) || v.keys.find((x) => x.name.toLowerCase() === String(q || "").toLowerCase());
    if (!k) throw new Error(`no key "${q}" (aegis keys list)`);
    return k;
  };
  const line = (k) => {
    const st = k.status === "on" ? ON() : k.status === "expired" ? WARN() : OFF();
    out(`  ${st}  ${bold(k.name)}  ${dim(k.id)}  ${violet(k.scopes.join(","))}${k.apps === "all" || !(k.scopes.includes("full") || k.scopes.includes("apps")) ? "" : dim(`  apps: ${k.apps.join(" ")}`)}`);
    out(dim(`       ${k.status === "expired" ? "expired" : k.expires ? `expires ${new Date(k.expires).toISOString().slice(0, 10)}` : "never expires"} · ${k.rate ? `${k.rate}/min` : "no rate limit"}${k.ips.length ? ` · only from ${k.ips.join(" ")}` : ""} · used ${k.uses}× · last ${k.last ? `${ago(k.last.at)} from ${k.last.ip}` : "never"}`));
  };
  try {
    if (op === "list" || op === "ls") {
      const v = await call("GET", "/keys", null, 10000);
      out(`  API ${v.enabled ? green("on") : dim("off")}${v.enabled ? "" : dim("  (aegis keys on)")}`);
      if (!v.keys.length) out(dim("  no keys yet: aegis keys create NAME [--full | --scopes read,tunnels,…]"));
      v.keys.forEach(line);
      return 0;
    }
    if (op === "on" || op === "off") { const v = await call("POST", "/keys/enabled", JSON.stringify({ on: op === "on" }), 10000); out(green(`  ✓ the API is ${v.enabled ? "on" : "off"}`)); return 0; }
    if (op === "create" || op === "new") {
      const b = { scopes: ["full"], ...spec() };
      b.name = b.name || pos.join(" ");
      if (!b.name) { out(red("  ✗ aegis keys create NAME [--full | --read | --scopes a,b] [--apps all|PORT,app,…] [--expires DAYS|never] [--ips CIDR,…] [--rate N]")); return 2; }
      const k = await call("POST", "/keys", JSON.stringify(b), 10000);
      line(k);
      out(yellow("  Copy it now: it is never shown again."));
      out(k.key);
      return 0;
    }
    if (op === "roll") {
      const k = await call("POST", `/keys/${(await find(pos[0])).id}/roll`, "{}", 10000);
      out(yellow(`  ${k.name}: the old key stopped working. The new one (shown once):`));
      out(k.key);
      return 0;
    }
    if (op === "set") { line(await call("PATCH", `/keys/${(await find(pos[0])).id}`, JSON.stringify(spec()), 10000)); return 0; }
    if (op === "enable" || op === "disable") { line(await call("PATCH", `/keys/${(await find(pos[0])).id}`, JSON.stringify({ disabled: op === "disable" }), 10000)); return 0; }
    if (op === "revoke" || op === "rm" || op === "remove") {
      if (pos[0] === "--all" || pos[0] === "all") { await call("POST", "/keys/revoke-all", "{}", 10000); out(green("  ✓ every key revoked")); return 0; }
      const k = await find(pos[0]); await call("DELETE", `/keys/${k.id}`, null, 10000); out(green(`  ✓ ${k.name} revoked`)); return 0;
    }
    if (op === "log") {
      const v = await call("GET", "/keys", null, 10000);
      for (const e of v.log.slice(0, 40)) out(`  ${dim(new Date(e.t).toISOString().replace("T", " ").slice(0, 19))}  ${bold(e.name)}  ${e.event}${e.ip ? dim(`  ${e.ip}`) : ""}${e.status ? (e.status >= 400 ? red(`  ${e.status}`) : dim(`  ${e.status}`)) : ""}${e.by ? dim(`  by ${e.by}`) : ""}`);
      return 0;
    }
  } catch (e) { out(red(`  ✗ ${e.message}`)); return e.code === "DOWN" ? 3 : 1; }
  out(red("  ✗ aegis keys list | create NAME … | set KEY … | enable|disable KEY | roll KEY | revoke KEY|--all | on | off | log"));
  return 2;
}

// aegis sso: the sign-in providers (Settings → Sign-in), and the way back to the
// password when the sign-in page is SSO only: `password on`, or a one-time `link`.
// `aegis apps`: the App Store from the terminal (aegis/appstore.mjs)
async function appsCmd(op = "list", ...rest) {
  const flags = {}, pos = [];
  for (let i = 0; i < rest.length; i++) { const a = rest[i]; if (/^--(sub|media|port)$/.test(a)) flags[a.slice(2)] = rest[++i] ?? ""; else if (/^--(lan|public|no-publish|keep-data|json)$/.test(a)) flags[a.slice(2)] = true; else pos.push(a); }
  const follow = async (job, label) => {
    let since = 0;
    out(`  ${violet("…")} ${label}`);
    for (;;) {
      const j = await call("GET", `/appstore/jobs/${job.id}?since=${since}`, null, 15000);
      for (const l of j.lines || []) out(dim(`    ${l.line ?? l}`));
      since = j.next ?? since;
      if (j.state !== "running") {
        if (j.state === "done") { out(green(`  ✓ ${label}: done`)); if (j.result?.address || j.result?.local) out(`    ${bold(j.result.address || j.result.local)}`); return 0; }
        out(red(`  ✗ ${label}: ${j.error || j.state}`)); return 1;
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
  };
  try {
    const st = await call("GET", "/appstore", null, 20000);
    if (flags.json && (op === "list" || op === "store")) { out(JSON.stringify(op === "store" ? st.apps : st.installed)); return 0; }
    if (op === "list" || op === "ls") {
      if (!st.docker?.ok) out(yellow(`  ! Docker isn't ready: ${st.docker?.why || ""}`) + (st.docker?.fix ? dim(`\n    ${st.docker.fix}`) : ""));
      if (!st.installed.length) out(dim(`  nothing from the App Store yet: aegis apps store   (${st.apps.length} apps)`));
      for (const x of st.installed) {
        const s2 = x.status?.state || "?";
        out(`  ${s2 === "running" ? ON() : s2 === "stopped" || s2 === "exited" ? OFF() : WARN()}  ${bold(x.name || x.id)}  ${dim(x.id)}  ${s2}  ${x.address || x.local || ""}`);
      }
      return 0;
    }
    if (op === "store" || op === "catalog") {
      const cat = pos[0] ? String(pos[0]).toLowerCase() : "";
      for (const c of st.categories) {
        const list = st.apps.filter((a) => a.category === c && (!cat || c.toLowerCase().startsWith(cat)));
        if (!list.length) continue;
        out(`  ${bold(c)}`);
        for (const a of list) out(`    ${a.installed ? green("✓") : " "} ${a.id.padEnd(18)} ${a.tagline || ""}${a.supported === false ? yellow(`  (no ${st.arch} build)`) : ""}`);
      }
      out(dim("  install one: aegis apps install ID [--sub NAME] [--media PATH] [--lan] [--no-publish]"));
      return 0;
    }
    const id = pos[0];
    if (!id) { out(red("  ✗ which app? (aegis apps store)")); return 2; }
    const a = st.apps.find((x) => x.id === id) || st.installed.find((x) => x.id === id);
    if (!a) { out(red(`  ✗ no app "${id}" (aegis apps store)`)); return 2; }
    if (op === "install") {
      const options = {}; if (flags.sub) options.sub = flags.sub; if (flags.media) options.MEDIA_DIR = flags.media; if (flags.port) options.port = Number(flags.port);
      if (flags.lan) options.lan = true; if (flags["no-publish"]) options.publish = false;
      const r = await call("POST", `/appstore/${id}/install`, JSON.stringify({ options }), 30000);
      return follow(r.job, `installing ${a.name}`);
    }
    if (["start", "stop", "restart", "update"].includes(op)) { const r = await call("POST", `/appstore/${id}/${op}`, "{}", 30000); return follow(r.job, `${op} ${a.name}`); }
    if (op === "remove" || op === "uninstall") { const r = await call("POST", `/appstore/${id}/uninstall`, JSON.stringify({ keepData: !!flags["keep-data"] }), 30000); return follow(r.job, `removing ${a.name}${flags["keep-data"] ? " (its files stay)" : ""}`); }
    if (op === "logs") { const r = await call("GET", `/appstore/${id}/logs?lines=200`, null, 30000); out(Array.isArray(r.logs) ? r.logs.join("\n") : String(r.logs || "")); return 0; }
    out(red(`  ✗ aegis apps [list | store [CATEGORY] | install ID | start|stop|restart|update|remove|logs ID]`)); return 2;
  } catch (e) { out(red(`  ✗ ${e.message}`)); return e.code === "DOWN" ? 3 : 1; }
}

// `aegis uptime`: what Burrow is watching (aegis/uptime.mjs)
async function uptimeCmd(op = "list", ...rest) {
  const pct = (x) => (x == null ? "  –  " : `${x >= 99.995 ? "100" : x.toFixed(2)}%`);
  try {
    if (op === "list" || op === "ls") {
      const v = await call("GET", "/uptime", null, 15000);
      if (rest.includes("--json")) { out(JSON.stringify(v.monitors)); return 0; }
      const s2 = v.summary;
      out(`  ${s2.down ? red(`${s2.down} down`) : green("all up")}  ${dim(`${s2.up} up · ${s2.degraded} slow · ${s2.paused} paused · ${s2.total} watched`)}`);
      for (const m of v.monitors) {
        const dot = !m.enabled ? OFF() : m.state === "up" ? ON() : m.state === "down" ? red("●") : WARN();
        out(`  ${dot}  ${bold(m.name)}  ${dim(m.id)}  ${m.state}${m.cause && m.state === "down" ? red(` · ${m.cause}`) : ""}  ${dim(`${m.ms ?? "–"} ms · ${pct(m.uptime?.["24h"])} today`)}`);
      }
      return 0;
    }
    if (op === "add") {
      const target = rest[0]; if (!target) { out(red("  ✗ aegis uptime add https://site | host:port [--name NAME]")); return 2; }
      const i = rest.indexOf("--name");
      const r = await call("POST", "/uptime", JSON.stringify({ target, ...(i > 0 ? { name: rest[i + 1] } : {}) }), 15000);
      out(green(`  ✓ watching ${r.monitor.name}  ${dim(r.monitor.id)}`)); return 0;
    }
    const id = rest[0];
    if (op === "check" && id) { const r = await call("POST", `/uptime/${id}/check`, "{}", 70000); out(`  ${r.monitor.name}: ${r.monitor.state}${r.monitor.ms != null ? ` · ${r.monitor.ms} ms` : ""}`); return 0; }
    if ((op === "remove" || op === "rm") && id) { await call("DELETE", `/uptime/${id}`, null, 15000); out(green("  ✓ removed")); return 0; }
    if ((op === "pause" || op === "resume") && id) { await call("PATCH", `/uptime/${id}`, JSON.stringify({ enabled: op === "resume" }), 15000); out(green(`  ✓ ${op}d`)); return 0; }
    out(red("  ✗ aegis uptime [list | add URL|HOST:PORT [--name N] | check|pause|resume|remove ID]")); return 2;
  } catch (e) { out(red(`  ✗ ${e.message}`)); return e.code === "DOWN" ? 3 : 1; }
}

// `aegis backups`: where backups go, the last and next run, and running, checking
// and restoring them (aegis/backups.mjs). Putting the gate's own data back is
// bin/aegis's job (it stops the gate): `restore` here only unpacks it beside
// it, and with --emit-staged says where on stdout (the progress goes to stderr).
async function backupsCmd(op = "list", ...rest) {
  const flags = {}, pos = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--app") flags.app = rest[++i] ?? "";
    else if (/^--(json|folders|emit-staged|fresh)$/.test(a)) flags[a.slice(2)] = true;
    else pos.push(a);
  }
  const say = flags["emit-staged"] ? (s = "") => process.stderr.write(s + "\n") : out;
  const when = (t) => (t ? new Date(t).toLocaleString() : "–");
  const size = (n) => { const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0, v = Number(n) || 0; while (v >= 1000 && i < 4) { v /= 1000; i++; } return `${i ? v.toFixed(v < 10 ? 1 : 0) : v} ${u[i]}`; };
  const follow = async (job, label) => {
    let since = 0;
    say(`  ${violet("…")} ${label}`);
    for (;;) {
      const j = await call("GET", `/backups/jobs/${job.id}?since=${since}`, null, 15000);
      for (const l of j.lines || []) say(dim(`    ${l.line ?? l}`));
      since = j.next ?? since;
      if (j.state !== "running") {
        if (j.state === "done") { say(green(`  ✓ ${label}: done`)); return j; }
        say(red(`  ✗ ${label}: ${j.error || j.state}`));
        return null;
      }
      await sleep(1000);
    }
  };
  try {
    const v = await call("GET", `/backups${flags.fresh ? "?fresh=1" : ""}`, null, 60000);
    const pick = (x) => {
      const t = v.targets.find((t2) => t2.id === x) || v.targets.find((t2) => t2.name.toLowerCase() === String(x || "").toLowerCase());
      if (!t) throw new Error(`no target "${x}" (aegis backups lists them)`);
      return t;
    };
    const where = (t) => (t.kind === "local" ? t.path : t.kind === "ssh" ? `${t.machineName}:${t.path}` : `${t.bucket}/${t.prefix} (${t.endpoint.replace(/^https?:\/\//, "")})`);
    if (op === "list" || op === "ls" || op === "status") {
      if (flags.json) { out(JSON.stringify(v)); return 0; }
      out(`  passphrase  ${v.passphrase.set ? green("set") : yellow("not set yet: backups need one (Settings, or PUT /backups)")}`);
      const apps = v.sources.apps.filter((a) => a.include).map((a) => a.id);
      out(`  backs up    ${[v.sources.gate ? "this gate" : null, apps.length ? `${apps.length} app${apps.length === 1 ? "" : "s"} (${apps.join(", ")})` : null, ...v.sources.folders].filter(Boolean).join(", ") || dim("nothing")}`);
      if (!v.targets.length) out(dim("  no targets yet: a disk, a linked machine or S3 (Settings, or PUT /backups)"));
      for (const t of v.targets) {
        const l = t.last;
        out(`  ${!t.enabled ? OFF() : !l ? dim("○") : l.ok ? ON() : red("●")}  ${bold(t.name)}  ${dim(t.id)}  ${violet(t.kind)}  ${where(t)}`);
        out(dim(`       last: ${l ? `${when(l.at)} ${l.ok ? `${size(l.size)}` : red(l.error)}` : "never"} · next: ${t.schedule.every === "manual" ? "when asked" : when(t.next)} · keeps ${t.keep.last}${t.backups ? ` · ${t.backups.length} there` : ""}`));
      }
      if (v.running) out(yellow(`  running: ${v.running.label} (${Math.round(v.running.progress * 100)}%)`));
      return 0;
    }
    if (op === "run") {
      const t = pos[0] ? pick(pos[0]) : null;
      const r = await call("POST", "/backups/run", JSON.stringify(t ? { target: t.id } : {}), 30000);
      const j = await follow(r.job, t ? `backing up to ${t.name}` : "backing up");
      for (const x of j?.result?.results || []) out(x.ok ? `    ${green("✓")} ${x.name}: ${x.file} (${size(x.size)})` : `    ${red("✗")} ${x.name}: ${x.error}`);
      return j ? 0 : 1;
    }
    if (op === "files" || op === "backups") {
      const t = pick(pos[0]);
      const r = await call("GET", `/backups/targets/${t.id}/backups`, null, 120000);
      if (flags.json) { out(JSON.stringify(r.backups)); return 0; }
      if (!r.backups.length) out(dim(`  nothing on ${t.name} yet`));
      for (const b of r.backups) {
        const m = b.manifest;
        out(`  ${b.own ? " " : dim("·")} ${bold(b.name)}  ${dim(`${size(b.size)} · ${when(b.time)}`)}${m?.error ? red(`  ${m.error}`) : m ? dim(`  ${m.host} v${m.version}${m.apps.length ? ` · apps: ${m.apps.join(", ")}` : ""}`) : ""}`);
      }
      return 0;
    }
    if (op === "verify" || op === "check") {
      const t = pick(pos[0]), name = pos[1];
      if (!name) { out(red("  ✗ aegis backups verify TARGET NAME   (aegis backups files TARGET lists them)")); return 2; }
      const r = await call("POST", "/backups/verify", JSON.stringify({ target: t.id, name }), 30000);
      const j = await follow(r.job, `checking ${name}`);
      if (j) out(`    ${j.result.chunks} chunks, ${j.result.files} files, ${size(j.result.bytes)}: all intact`);
      return j ? 0 : 1;
    }
    if (op === "restore") {
      const t = pick(pos[0]), name = pos[1];
      if (!name) { out(red("  ✗ aegis backups restore TARGET NAME [--app ID | --folders]")); return 2; }
      const what = flags.app ? `app:${flags.app}` : flags.folders ? "folders" : "gate";
      const r = await call("POST", "/backups/restore", JSON.stringify({ target: t.id, name, what }), 30000);
      const j = await follow(r.job, flags.app ? `restoring ${flags.app}` : `unpacking ${what === "gate" ? "the gate" : "the folders"}`);
      if (!j) return 1;
      if (flags["emit-staged"]) { out(j.result.staged); return 0; }
      if (j.result.staged) out(`    ${bold(j.result.staged)}${what === "gate" ? dim("\n    to put it in place: aegis backups restore --staged " + j.result.staged) : ""}`);
      if (j.result.app) out(`    ${j.result.app} is back${j.result.started ? " and running" : yellow(", but didn't start: see Apps")}`);
      return 0;
    }
  } catch (e) { say(red(`  ✗ ${e.message}`)); return e.code === "DOWN" ? 3 : 1; }
  out(red("  ✗ aegis backups [list | run [TARGET] | files TARGET | verify TARGET NAME | restore TARGET NAME [--app ID | --folders]]"));
  return 2;
}

// With the gate stopped (bin/aegis checks): a staged gate in place of AEGIS_HOME's data.
async function backupsSwap(staged) {
  if (!staged) { out("cli.mjs backups-swap DIR"); return 2; }
  try { await call("GET", "/status", null, 3000); out("The gate is still running: stop it first (aegis stop)."); return 2; } catch (e) { if (e.code !== "DOWN") { out(e.message); return 2; } }
  const { swapGate } = await import("../aegis/backups.mjs");
  try { const r = swapGate({ home: HOME, staged }); out(`in place; what was there is in ${r.kept}`); return 0; } catch (e) { out(e.message); return 1; }
}
// A backup file on this machine, no gate needed: its gate part unpacked into
// AEGIS_HOME/restores/…, the passphrase on stdin. Prints where.
async function backupsExtract(file) {
  if (!file) { out("cli.mjs backups-extract FILE < passphrase"); return 2; }
  let pass = "";
  for await (const x of process.stdin) pass += x;
  const { stageFromFile } = await import("../aegis/backups.mjs");
  try { const r = await stageFromFile({ file, home: HOME, passphrase: pass.replace(/\r?\n$/, "") }); out(r.staged); return 0; }
  catch (e) { out(e.message); return 1; }
}

async function sso(op = "list", ...rest) {
  try {
    if (op === "list" || op === "ls" || op === "status") {
      const v = await call("GET", "/sso", null, 10000);
      out(`  sign-in address  ${v.base ? bold(v.base) : dim("none yet: link a domain, or set it in Settings → Sign-in")}`);
      out(`  password form    ${v.only ? yellow("hidden (SSO only)") + dim("   aegis sso password on  brings it back") : green("shown")}`);
      if (!v.providers.length) out(dim("  no providers yet: add one in Settings → Sign-in"));
      for (const p of v.providers) {
        const n = ["emails", "domains", "subjects", "groups"].reduce((a, k) => a + (p.allow?.[k]?.length || 0), 0);
        out(`  ${p.enabled ? ON() : OFF()}  ${bold(p.name)}  ${dim(p.id)}  ${violet(p.kind)}  ${n ? dim(`${n} allowed`) : yellow("nobody allowed yet")}`);
      }
      return 0;
    }
    if (op === "password" && (rest[0] === "on" || rest[0] === "off")) {
      await call("POST", "/sso/only", JSON.stringify({ on: rest[0] === "off" }), 10000);
      out(green(rest[0] === "on" ? "  ✓ the password form is back on the sign-in page" : "  ✓ SSO only: the sign-in page hides the password form (aegis sso password on brings it back)"));
      return 0;
    }
    if (op === "link" || op === "break-glass") {
      const v = await call("POST", "/sso/link", "{}", 10000);
      out(yellow("  A one-time link to the password form, even with SSO only (15 minutes):"));
      for (const u of v.urls) out(u);
      return 0;
    }
    if ((op === "enable" || op === "disable") && rest[0]) {
      const v = await call("PATCH", `/sso/providers/${encodeURIComponent(rest[0])}`, JSON.stringify({ enabled: op === "enable" }), 10000);
      out(green(`  ✓ ${rest[0]} ${op === "enable" ? "on" : "off"}`) + (v.only && !v.onlyActive ? dim("  (SSO only is off: no provider is on)") : ""));
      return 0;
    }
  } catch (e) { out(red(`  ✗ ${e.message}`)); return e.code === "DOWN" ? 3 : 1; }
  out(red("  ✗ aegis sso list | password on|off | link | enable ID | disable ID"));
  return 2;
}

const [cmd, ...args] = process.argv.slice(2);
const run = {
  // on failure the message goes to stdout too: bash reads it with out="$(…)" || die "$out"
  // JSON "-" is read from stdin, so passwords never show up in `ps`
  call: async () => {
    let body = args[2] || null;
    if (body === "-") { body = ""; for await (const x of process.stdin) body += x; }
    try { out(JSON.stringify(await call(args[0], args[1], body))); return 0; } catch (e) { out(e.message); return e.code === "DOWN" ? 3 : 2; }
  },
  "whats-new": whatsNew,
  status, vars: async () => { await vars(); return 0; },
  tunnels: async () => { await tunnels(); return 0; }, ports: async () => { await ports(); return 0; },
  "pack-wait": packWait, "cf-wait": cfWait, "update-wait": () => updateWait(args[0], args[1]),
  get: () => { get(args[0]); return null; },
  addons: addonsList, addon: () => addonOp(...args), "addon-root": () => addonRoot(args[0], args[1], args[2]),
  "addon-here": () => addonHere(...args),
  domains: () => domains(...args),
  keys: () => keys(...args),
  sso: () => sso(...args),
  apps: () => appsCmd(...args),
  uptime: () => uptimeCmd(...args),
  backups: () => backupsCmd(...args),
  "backups-swap": () => backupsSwap(args[0]),
  "backups-extract": () => backupsExtract(args[0]),
}[cmd];
if (!run) { process.stderr.write("cli.mjs: unknown command\n"); process.exit(2); }
Promise.resolve(run()).then((code) => { if (code != null) process.exit(code); },
  (e) => { process.stderr.write((e && e.message) + "\n"); process.exit(e && e.code === "DOWN" ? 3 : 2); });
