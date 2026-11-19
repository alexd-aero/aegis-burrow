// "Do it for me" for a VPS: instead of pasting the relay's install command into your VPS's
// terminal yourself, Aegis signs in over SSH with the password (or private key) you type once
// and runs it there. The password and key are used for this one run and never stored: they
// live in a private temporary folder that's deleted when the run ends, success or not.
//
// How the password gets to ssh without a terminal: SSH_ASKPASS with SSH_ASKPASS_REQUIRE=force
// (OpenSSH 8.4+) points ssh at a tiny script that prints it from this process's environment.
// For a user who isn't root, the script runs under `sudo -S`, which reads the same password on
// stdin: the install script is downloaded to a file first, so stdin is free for that.
// The VPS's host key is accepted on first contact (it's the first time this machine talks to it);
// the relay link pins it from then on.
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EventEmitter } from "node:events";
import { isIP } from "node:net";

const HOST = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const USER = /^[a-z_][a-z0-9_.-]{0,31}$/i;

export function checkTarget({ host, port = 22, user = "root" } = {}) {
  host = String(host || "").trim(); user = String(user || "root").trim(); port = Number(port || 22);
  if (!isIP(host) && !HOST.test(host)) throw new Error("The VPS's address: an IP like 203.0.113.7 or a host name.");
  if (!USER.test(user)) throw new Error("The user: letters, digits, _ . - (usually root).");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("The SSH port: 1-65535 (usually 22).");
  return { host, port, user };
}

// The remote command: fetch the script, run it as root (sudo -S when we aren't), clean up.
export function remoteCommand(url, user) {
  if (!/^https:\/\/[^\s'"]+$/.test(url)) throw new Error("bad script address");
  const run = user === "root" ? 'bash "$t"' : `sudo -S -p '' bash "$t"`;
  return `t=$(mktemp) && curl -fsSL '${url}' -o "$t" && ${run}; r=$?; rm -f "$t"; exit $r`;
}

// -> a job: emits "line" ({t, line}); .done is a promise of {ok, code}
export function runOnVps({ host, port, user, password = "", key = "", command, ssh = "ssh", timeoutMs = 15 * 60e3 }) {
  ({ host, port, user } = checkTarget({ host, port, user }));
  if (!password && !key) throw new Error("Type the VPS's password, or paste a private key that opens it.");
  const job = new EventEmitter();
  job.lines = [];
  const say = (line) => { for (const l of String(line).split(/\r?\n/)) { if (!l.trim()) continue; const e = { t: Date.now(), line: l.slice(0, 2000) }; job.lines.push(e); if (job.lines.length > 2000) job.lines.shift(); job.emit("line", e); } };
  const dir = mkdtempSync(join(tmpdir(), "aegis-vps-"));
  const clean = () => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* gone */ } };
  const args = ["-p", String(port), "-o", "StrictHostKeyChecking=accept-new", "-o", `UserKnownHostsFile=${join(dir, "known_hosts")}`,
                "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=20", "-o", "NumberOfPasswordPrompts=1", "-o", "LogLevel=ERROR"];
  const env = { ...process.env, LC_ALL: "C" };
  if (key) {
    const kp = join(dir, "key");
    writeFileSync(kp, String(key).replace(/\r\n/g, "\n").trim() + "\n", { mode: 0o600 });
    args.push("-i", kp, "-o", "IdentitiesOnly=yes");
  }
  if (password) {
    const ap = join(dir, "askpass");
    writeFileSync(ap, '#!/bin/sh\nprintf "%s\\n" "$AEGIS_VPS_PW"\n', { mode: 0o700 });
    Object.assign(env, { SSH_ASKPASS: ap, SSH_ASKPASS_REQUIRE: "force", DISPLAY: env.DISPLAY || ":0", AEGIS_VPS_PW: password });
    args.push("-o", `PreferredAuthentications=${key ? "publickey," : ""}password,keyboard-interactive`);
  } else args.push("-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey");
  args.push(`${user}@${host}`, command);
  say(`Signing in to ${user}@${host}${port === 22 ? "" : `:${port}`}…`);
  const p = spawn(ssh, args, { env, stdio: ["pipe", "pipe", "pipe"] });
  // sudo -S reads the password from here (and nothing else does: the script came by file)
  if (password && user !== "root") p.stdin.write(password + "\n");
  p.stdin.end();
  p.stdout.on("data", (b) => say(b.toString("utf8")));
  p.stderr.on("data", (b) => say(b.toString("utf8")));
  const timer = setTimeout(() => { say("It took too long: stopped."); p.kill("SIGTERM"); }, timeoutMs);
  job.cancel = () => p.kill("SIGTERM");
  job.done = new Promise((resolve) => {
    p.on("error", (e) => { clearTimeout(timer); clean(); say(e.code === "ENOENT" ? "ssh isn't installed on this machine." : e.message); resolve({ ok: false, code: -1 }); });
    p.on("close", (code) => {
      clearTimeout(timer); clean();
      if (code === 255) say("Couldn't sign in: check the address, the user and the password (or key), and that SSH answers on that port.");
      resolve({ ok: code === 0, code });
    });
  });
  return job;
}
