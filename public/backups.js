// Settings → Backups: what gets saved (this dashboard, the App Store's apps, folders of yours),
// where (a disk, a linked machine, S3-compatible storage like Backblaze B2 or Wasabi), when, and
// how many are kept; then back up now, see what's there, verify, restore (aegis/backups.mjs).
// Everything is encrypted with a passphrase only you know: without it nobody, Aegis included,
// can open a backup.
import { $, h, api, toast } from "./common.js";

const B = { data: null, err: null, at: 0, job: null, jobT: null, adding: null, list: {}, busy: false };
const KIND = { local: ["Disk", "A folder or a disk on this machine"], ssh: ["Machine", "One of your linked machines, over SSH"], s3: ["Cloud", "S3-compatible: Backblaze B2, Wasabi, AWS, MinIO"] };
const fmtB = (n) => n == null ? "–" : n < 1024 ? `${n} B` : n < 2 ** 20 ? `${(n / 1024).toFixed(0)} KB` : n < 2 ** 30 ? `${(n / 2 ** 20).toFixed(1)} MB` : `${(n / 2 ** 30).toFixed(2)} GB`;
const when = (t) => (t ? new Date(t).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "–");

export async function refreshBackups(force) {
  if (!force && Date.now() - B.at < 5000) return;
  try { B.data = await api("/__gate/api/backups"); B.err = null; } catch (e) { B.err = e.message; }
  B.at = Date.now();
}
const save = (patch) => api("/__gate/api/backups", { method: "PUT", body: JSON.stringify(patch) });

function targetLabel(t) {
  if (t.kind === "local") return t.path;
  if (t.kind === "ssh") return `${t.machineName || t.machine}:${t.path}`;
  return `${t.bucket}/${t.prefix || ""} · ${(t.endpoint || "").replace(/^https?:\/\//, "")}`;
}
function targetCard(t) {
  const last = t.last, s = t.schedule || {};
  const list = B.list[t.id];
  return `<div class="bk-t" data-tid="${h(t.id)}">
    <div class="bk-th"><span class="bk-kind ${h(t.kind)}">${h(KIND[t.kind]?.[0] || t.kind)}</span>
      <div class="bk-tn"><b>${h(t.name)}</b><span class="mono">${h(targetLabel(t))}</span></div>
      <span class="bk-when">${s.every === "manual" ? "by hand" : `${h(s.every)} at ${h(s.at || "03:30")}`}${t.next ? `<em>next ${h(when(t.next))}</em>` : ""}</span>
      <span class="bk-last ${last ? (last.ok ? "ok" : "bad") : ""}">${last ? `${last.ok ? "✓" : "✗"} ${h(when(last.at || last.finished))}${last.size ? ` · ${fmtB(last.size)}` : ""}${last.ok ? "" : `<em>${h(last.error || "")}</em>`}` : "never yet"}</span></div>
    <div class="bk-acts"><button type="button" class="btn sm primary" data-bk="run" data-id="${h(t.id)}"${B.job ? " disabled" : ""}>Back up now</button>
      <button type="button" class="btn sm" data-bk="list" data-id="${h(t.id)}">What's there</button><button type="button" class="btn sm ghost" data-bk="test" data-id="${h(t.id)}">Test</button>
      <span class="spacer"></span><button type="button" class="btn sm danger ghost" data-bk="rm" data-id="${h(t.id)}">Remove</button></div>
    ${list ? `<div class="bk-list">${list.error ? `<p class="err-msg small">${h(list.error)}</p>` : list.items?.length ? list.items.map((b) => `<div class="bk-b"><span class="mono">${h(b.name)}</span><span>${fmtB(b.size)}</span><span class="faint">${h(when(b.manifest?.created || b.time))}${b.manifest?.apps?.length ? ` · ${b.manifest.apps.length} app${b.manifest.apps.length === 1 ? "" : "s"}` : ""}</span>
        <span class="bk-bacts"><button type="button" class="btn sm ghost" data-bk="verify" data-id="${h(t.id)}" data-name="${h(b.name)}">Verify</button><button type="button" class="btn sm" data-bk="restore" data-id="${h(t.id)}" data-name="${h(b.name)}">Restore…</button></span></div>`).join("") : '<p class="muted small">No backups there yet.</p>'}</div>` : ""}
  </div>`;
}
function addForm() {
  const a = B.adding; if (!a) return "";
  const machines = B.data?.machines || [];
  return `<div class="bk-add">
    <div class="seg" data-bkseg="kind">${Object.entries(KIND).map(([k, [l]]) => `<button type="button" data-v="${k}" class="${a.kind === k ? "on" : ""}">${l}</button>`).join("")}</div>
    <p class="faint small">${h(KIND[a.kind][1])}</p>
    ${a.kind === "local" ? `<label class="field"><span>Folder <span class="faint">(an external disk is best: a backup on the same disk doesn't survive it)</span></span><input class="input mono" id="bkPath" placeholder="/media/you/backup-disk/aegis" spellcheck="false"></label>` : ""}
    ${a.kind === "ssh" ? (machines.length ? `<div class="row flexwrap"><label class="field grow"><span>Machine</span><select class="input" id="bkMachine">${machines.map((m) => `<option value="${h(m.id)}">${h(m.name || m.id)}</option>`).join("")}</select></label>
        <label class="field grow"><span>Folder there</span><input class="input mono" id="bkPath" value="~/aegis-backups" spellcheck="false"></label></div>` : '<p class="note-warn small">Link a machine first (Burrow → Machines): backups go there over SSH with its key.</p>') : ""}
    ${a.kind === "s3" ? `<label class="field"><span>Endpoint</span><input class="input mono" id="bkEp" placeholder="https://s3.us-west-004.backblazeb2.com" spellcheck="false"></label>
      <div class="row flexwrap"><label class="field grow"><span>Bucket</span><input class="input mono" id="bkBucket" spellcheck="false"></label><label class="field grow"><span>Folder in it</span><input class="input mono" id="bkPrefix" value="aegis/" spellcheck="false"></label></div>
      <div class="row flexwrap"><label class="field grow"><span>Access key id</span><input class="input mono" id="bkAk" spellcheck="false" autocomplete="off"></label><label class="field grow"><span>Secret key</span><input class="input mono" id="bkSk" type="password" autocomplete="off"></label></div>` : ""}
    <div class="row flexwrap"><label class="field"><span>When</span><select class="input" id="bkEvery"><option value="daily">Every day</option><option value="weekly">Every week</option><option value="manual">Only when I say</option></select></label>
      <label class="field"><span>At</span><input class="input" id="bkAt" type="time" value="03:30"></label>
      <label class="field"><span>Keep the last</span><input class="input" id="bkKeep" type="number" min="1" max="365" value="7"></label></div>
    <div class="row end"><button type="button" class="btn ghost" data-bk="add-cancel">Cancel</button><button type="button" class="btn primary" data-bk="add-save">Add it</button></div>
  </div>`;
}
export function backupsBody() {
  const d = B.data;
  if (!d) return `<p class="muted small">${B.err ? h(B.err) : '<span class="spin"></span> Loading…'}</p>`;
  const pass = d.passphrase || {}, src = d.sources || {};
  const job = B.job;
  return `<div class="bk">
    ${job ? `<div class="bk-job"><b>${h(job.label || "Backing up…")}</b><div class="ap-bar"><i style="width:${Math.max(4, Math.round((job.progress || 0) * (job.progress <= 1 ? 100 : 1)))}%"></i></div><span class="faint small">${h(job.phase || "")}</span>
      ${job.state && job.state !== "running" ? `<p class="${job.state === "done" ? "note-ok" : "note-err"} small">${job.state === "done" ? "Done." : h(job.error || job.state)}</p>` : ""}</div>` : ""}
    <div class="bk-k">The passphrase</div>
    ${pass.set ? `<p class="small">Set${pass.since ? ` since ${h(when(pass.since))}` : ""}. Every backup is encrypted with it; keep it somewhere safe outside this machine (a password manager): without it, nobody can open a backup.
        <button type="button" class="lnk" data-bk="pass-change">Change it</button></p>` : ""}
    ${!pass.set || B.passEdit ? `<div class="row flexwrap bk-pass"><input class="input" id="bkPass" type="password" autocomplete="new-password" placeholder="A long passphrase (12+ characters)"><input class="input" id="bkPass2" type="password" autocomplete="new-password" placeholder="Again"><button type="button" class="btn primary" data-bk="pass-save">Save the passphrase</button></div>
      <p class="faint small">Aegis can't recover it for you. That's the point.</p>` : ""}
    <div class="bk-k">What</div>
    <label class="row bk-src"><span class="switch"><input type="checkbox" data-bksrc="gate" ${src.gate !== false ? "checked" : ""}><i></i></span><span><b>This dashboard</b> <span class="faint small">its login, settings, tunnels, domain, keys: everything to rebuild it</span></span></label>
    ${(src.apps || []).map((a) => `<label class="row bk-src"><span class="switch"><input type="checkbox" data-bkapp="${h(a.id)}" ${a.include ? "checked" : ""}><i></i></span><span><b>${h(a.name)}</b> <span class="faint small">${a.stop ? "stopped for a moment while it's copied" : "copied while it runs"}</span></span></label>`).join("")}
    ${(src.folders || []).map((f) => `<div class="row bk-src"><span class="mono">${h(f)}</span><button type="button" class="lnk" data-bk="folder-rm" data-v="${h(f)}">remove</button></div>`).join("")}
    <div class="row bk-folder"><input class="input mono" id="bkFolder" placeholder="/mnt/photos (a folder of yours to back up too)" spellcheck="false"><button type="button" class="btn sm" data-bk="folder-add">Add folder</button></div>
    <div class="bk-k">Where</div>
    ${(d.targets || []).map(targetCard).join("") || '<p class="muted small">Nowhere yet. Add a disk, another machine, or cloud storage.</p>'}
    ${B.adding ? addForm() : `<button type="button" class="btn" data-bk="add">+ Add a place</button>`}
    ${(d.history || []).length ? `<div class="bk-k">Lately</div><div class="bk-hist">${d.history.slice(0, 6).map((r) => `<div><span class="${r.ok ? "ok" : "bad"}">${r.ok ? "✓" : "✗"}</span><span>${h(r.kind === "verify" ? `Verified on ${r.targetName || "a place"}` : r.kind === "restore" ? `Restored from ${r.targetName || "a place"}` : `Backed up to ${r.targetName || "a place"}`)}</span><span class="faint">${h(when(r.t || r.at))}</span><span class="faint">${r.size ? fmtB(r.size) : h(r.error || "")}</span></div>`).join("")}</div>` : ""}
  </div>`;
}

async function follow(job, render) {
  B.job = { id: job.id || job, label: job.label, state: "running", progress: 0 };
  let since = 0;
  const tick = async () => {
    try {
      const j = await api(`/__gate/api/backups/jobs/${encodeURIComponent(B.job.id)}?since=${since}`);
      since = j.next ?? since;
      B.job = { ...B.job, ...j };
      render();
      if (j.state === "running") { B.jobT = setTimeout(tick, 1200); return; }
      toast(j.state === "done" ? `${j.label || "Backup"}: done` : `${j.label || "Backup"}: ${j.error || j.state}`);
      setTimeout(() => { B.job = null; refreshBackups(true).then(render); }, 4000);
    } catch { B.jobT = setTimeout(tick, 2500); }
  };
  tick();
}

export function wireBackups(render) {
  const box = document.getElementById("backups");
  if (!box || box.dataset.wired) return;
  box.dataset.wired = "1";
  box.addEventListener("change", async (e) => {
    const s = e.target.closest("[data-bksrc]"), a = e.target.closest("[data-bkapp]");
    if (!s && !a) return;
    const src = B.data.sources;
    const patch = { sources: { gate: s ? e.target.checked : src.gate, folders: src.folders, apps: Object.fromEntries((src.apps || []).map((x) => [x.id, { include: a && a.dataset.bkapp === x.id ? e.target.checked : x.include, stop: x.stop }])) } };
    try { B.data = await save(patch); render(); } catch (ex) { toast(ex.message); }
  });
  box.addEventListener("click", async (e) => {
    const sg = e.target.closest("[data-bkseg] button");
    if (sg && B.adding) { B.adding.kind = sg.dataset.v; render(); return; }
    const b = e.target.closest("[data-bk]"); if (!b) return;
    const act = b.dataset.bk, id = b.dataset.id;
    try {
      if (act === "pass-change") { B.passEdit = true; render(); }
      else if (act === "pass-save") {
        const p = $("#bkPass").value, p2 = $("#bkPass2").value;
        if (p.length < 12) return toast("At least 12 characters: it's the only key there is");
        if (p !== p2) return toast("The two differ");
        B.data = await save({ passphrase: p }); B.passEdit = false; toast("Saved. Keep it somewhere safe."); render();
      }
      else if (act === "folder-add") { const f = $("#bkFolder").value.trim(); if (!f) return; B.data = await save({ sources: { ...B.data.sources, apps: undefined, folders: [...(B.data.sources.folders || []), f] } }); render(); }
      else if (act === "folder-rm") { B.data = await save({ sources: { ...B.data.sources, apps: undefined, folders: (B.data.sources.folders || []).filter((x) => x !== b.dataset.v) } }); render(); }
      else if (act === "add") { B.adding = { kind: "local" }; render(); }
      else if (act === "add-cancel") { B.adding = null; render(); }
      else if (act === "add-save") {
        const k = B.adding.kind, v = (sel) => document.querySelector(sel)?.value?.trim();
        const t = { kind: k, schedule: { every: v("#bkEvery"), at: v("#bkAt") || "03:30" }, keep: { last: Number(v("#bkKeep")) || 7 } };
        if (k === "local") t.path = v("#bkPath");
        if (k === "ssh") { t.machine = v("#bkMachine"); t.path = v("#bkPath"); }
        if (k === "s3") Object.assign(t, { endpoint: v("#bkEp"), bucket: v("#bkBucket"), prefix: v("#bkPrefix"), accessKeyId: v("#bkAk"), secretAccessKey: document.querySelector("#bkSk")?.value });
        B.data = await save({ targets: [...(B.data.targets || []), t] }); B.adding = null; toast("Added"); render();
      }
      else if (act === "rm") { if (!confirm("Remove this place? The backups already there stay where they are.")) return; B.data = await save({ targets: (B.data.targets || []).filter((t) => t.id !== id) }); render(); }
      else if (act === "test") { b.disabled = true; const r = await api(`/__gate/api/backups/targets/${encodeURIComponent(id)}/test`, { method: "POST", body: "{}" }); toast(r.ok === false ? `No: ${r.error || "it didn't work"}` : "It works: Aegis can write there"); b.disabled = false; }
      else if (act === "run") { if (!B.data.passphrase?.set) return toast("Set the passphrase first"); const r = await api("/__gate/api/backups/run", { method: "POST", body: JSON.stringify({ target: id }) }); follow(r.job, render); render(); }
      else if (act === "list") {
        if (B.list[id]) { delete B.list[id]; render(); return; }
        B.list[id] = { items: null }; render();
        try { const r = await api(`/__gate/api/backups/targets/${encodeURIComponent(id)}/backups`); B.list[id] = { items: r.backups || [] }; } catch (ex) { B.list[id] = { error: ex.message }; }
        render();
      }
      else if (act === "verify") { const r = await api("/__gate/api/backups/verify", { method: "POST", body: JSON.stringify({ target: id, name: b.dataset.name }) }); if (r.job) follow(r.job, render); else toast(r.ok ? "It opens, every byte checks out" : `No: ${r.error}`); }
      else if (act === "restore") {
        const what = prompt("Restore what? Type: gate (this dashboard), folders, or app:<id> (one app, like app:jellyfin)", "gate");
        if (!what) return;
        const r = await api("/__gate/api/backups/restore", { method: "POST", body: JSON.stringify({ target: id, name: b.dataset.name, what: what.trim() }) });
        if (r.job) follow(r.job, render);
        if (r.command) alert(`Unpacked beside the live one. To swap it in (Aegis stops for a moment), run on this machine:\n\n${r.command}`);
      }
    } catch (ex) { toast(ex.message); b.disabled = false; }
  });
}
