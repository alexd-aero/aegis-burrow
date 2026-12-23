// The sign-in and first-run pages. Bundled by esbuild into public/login.js.
//
// The credentials never leave the browser in the clear, even on plain HTTP:
//
//   ss       = X-Wing shared secret (ML-KEM-768 + X25519), server key is single-use
//   K_inner  = HKDF-SHA384(ss, salt = challenge id, "aegis/v1/inner")
//   K_outer  = HKDF-SHA384(ss, salt = challenge id, "aegis/v1/outer")
//   payload  = AES-256-GCM(K_outer, AES-256-GCM(K_inner, credentials))
//
// Everything here is pure JavaScript (noble), not WebCrypto, so it also works
// on a LAN or Tailscale address where the browser hides crypto.subtle.
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";

const enc = new TextEncoder();
const b64u = (u8) => btoa(String.fromCharCode(...u8)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const key = (ss, id, label) => hkdf(sha384, ss, enc.encode(id), enc.encode(label), 32);

// A request to the gate -> its JSON, or throws {code, message, left, retryIn}: UNREACHABLE
// (nothing came back), or whatever the gate or the relay in front of it said
async function ask(url, body) {
  let r;
  try { r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" }, body: body ? JSON.stringify(body) : undefined }); }
  catch { throw Object.assign(new Error("Nothing came back."), { code: navigator.onLine === false ? "OFFLINE" : "UNREACHABLE" }); }
  const j = await r.json().catch(() => null);
  if (r.ok && j) return j;
  throw Object.assign(new Error(j?.error || `The server answered with an error (${r.status}).`), { ...j, code: j?.code || (r.status >= 500 ? "SERVER" : "REFUSED"), status: r.status });
}

async function seal(fields) {
  const ch = await ask("/__gate/challenge");
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(unb64u(ch.pk));
  const kInner = key(sharedSecret, ch.id, "aegis/v1/inner");
  const kOuter = key(sharedSecret, ch.id, "aegis/v1/outer");
  sharedSecret.fill(0);
  const iv1 = rand(12);
  const inner = gcm(kInner, iv1, enc.encode("inner|" + ch.id)).encrypt(enc.encode(JSON.stringify(fields)));
  const innerMsg = new Uint8Array(12 + inner.length);
  innerMsg.set(iv1); innerMsg.set(inner, 12);
  const iv2 = rand(12);
  const outer = gcm(kOuter, iv2, enc.encode("outer|" + ch.id)).encrypt(innerMsg);
  kInner.fill(0); kOuter.fill(0);
  return { id: ch.id, ct: b64u(cipherText), iv: b64u(iv2), c: b64u(outer) };
}

// The settings page reuses the same sealing for a password change.
window.AegisSeal = seal;

// (only on the three pages of ours: the dashboard loads this file for the sealing alone)
const MODE = document.body?.dataset.mode;
const form = MODE && document.getElementById("f");
if (form) wire();

function wire() {
  const $ = (id) => document.getElementById(id);
  const msg = $("msg"), btn = $("go"), pw = $("password"), pw2 = $("password2"), user = $("username"), peek = $("peek"), caps = $("caps"), label = btn.querySelector(".label");
  const setup = MODE === "setup", unlock = MODE === "unlock";      // unlock: a tunnel's own password, no username
  const name = document.querySelector("#s-gate b").textContent, NAME = "aegis-name";
  const rest = (ms) => new Promise((r) => setTimeout(r, ms));
  let timer = null;

  // ---- the way in, on the right: a step is off, now, on or bad
  const steps = ["you", "seal", "gate", "dest"].map((id) => $("s-" + id));
  const first = steps.map((s) => s.querySelector("span").textContent);
  const step = (i, state, sub) => {
    steps[i].className = "s" + (state ? " " + state : "");
    if (i && state) steps[i - 1].classList.toggle("through", state === "on");
    steps[i].querySelector("span").textContent = sub || first[i];
  };
  const reset = () => { for (const i of [1, 2, 3]) step(i, ""); for (const s of steps) s.classList.remove("through"); };
  first[0] = device(navigator.userAgent);
  step(0, "on");

  // ---- what went wrong: a title and what to do now
  const ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 7.6v5.2M12 16.3h.01"/></svg>';
  function say(state, title = "", text = "", fields = []) {
    if (state === "err") { document.body.dataset.state = "idle"; void document.body.offsetWidth; }     // the nudge, again
    document.body.dataset.state = state;
    msg.textContent = "";
    for (const f of [user, pw, pw2]) if (f) f.setAttribute("aria-invalid", String(fields.includes(f)));
    if (!title) return;
    msg.innerHTML = ICON + "<b></b>" + (text ? "<span></span>" : "");
    msg.querySelector("b").textContent = title;
    if (text) msg.querySelector("span").textContent = text;
  }
  const clock = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  function wait(seconds) {
    clearInterval(timer);
    const end = Date.now() + seconds * 1000;
    say("wait", "Too many wrong tries", " ");
    btn.disabled = true;
    const tick = () => {
      const s = Math.ceil((end - Date.now()) / 1000);
      if (s > 0) { msg.querySelector("span").textContent = `You can try again in ${clock(s)}. Other people aren't affected.`; return; }
      clearInterval(timer); btn.disabled = false; reset(); say("idle"); pw.focus();
    };
    tick(); timer = setInterval(tick, 1000);
  }
  function failed(e) {
    btn.disabled = false;
    const left = Number(e.left), pause = e.minutes ? `${e.minutes} minute` : "short";
    switch (e.code) {
      case "WRONG":
        step(2, "bad", "Didn't match");
        say("err", unlock ? "Wrong password" : "Wrong username or password",
          left > 1 ? `${left} tries left before a ${pause} break.` : left === 1 ? `One try left before a ${pause} break.` : "", unlock ? [pw] : [user, pw]);
        return pw.select();
      case "LOCKED": step(2, "bad", "Taking a break"); return wait(Math.max(1, Number(e.retryIn) || 900));
      case "OFFLINE": step(0, "bad", "No connection"); return say("err", "Your device is offline", "Nothing was sent. Connect to the internet and try again.");
      case "UNREACHABLE": step(2, "bad", "Not answering"); return say("err", `${name} isn't answering`, "The connection broke off. Wait a moment and try again.");
      case "HOME-OFFLINE": case "HOME-NOT-ANSWERING": case "HOME-SLOW": case "SERVER":
        step(2, "bad", "Not answering"); return say("err", `${name} isn't answering`, `${e.message} Try again in a minute.`);
      case "SEAL": step(1, "bad", "Expired"); return say("err", "The seal expired", "Reload the page and try again. If it keeps happening, something between you and the server changes what's sent.");
      default: step(2, "bad", "Turned away"); return say("err", setup ? "That didn't work" : "Not let in", e.message);
    }
  }

  // ---- the password box
  peek.addEventListener("click", () => {
    const show = pw.type === "password";
    pw.type = show ? "text" : "password";
    if (pw2) pw2.type = pw.type;
    peek.setAttribute("aria-pressed", String(show));
    peek.setAttribute("aria-label", show ? "Hide password" : "Show password");
    pw.focus();
  });
  for (const ev of ["keydown", "keyup"]) pw.addEventListener(ev, (e) => caps.classList.toggle("show", !!e.getModifierState?.("CapsLock")));
  pw.addEventListener("blur", () => caps.classList.remove("show"));

  // ---- signed in here before: the name is there already (kept in this browser only, never the password)
  const store = (v) => { try { v ? localStorage.setItem(NAME, v) : localStorage.removeItem(NAME); } catch { /* private window */ } };
  if (MODE === "login") {
    let known = ""; try { known = localStorage.getItem(NAME) || ""; } catch { /* private window */ }
    if (/^[A-Za-z0-9._@-]{2,64}$/.test(known)) {
      user.value = known; $("uf").hidden = true; $("who").hidden = false;
      $("who").querySelector("i").textContent = known[0]; $("who").querySelector("b").textContent = known;
      if (!document.body.hasAttribute("data-sso-only")) pw.focus();
    }
    $("notme").addEventListener("click", () => { store(""); user.value = ""; $("uf").hidden = false; $("who").hidden = true; say("idle"); user.focus(); });
  }

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (btn.disabled) return;
    const username = unlock ? "" : user.value.trim();
    if (!unlock && !username) { say("err", "Type your username", "", [user]); return user.focus(); }
    if (!pw.value) { say("err", "Type the password", "", [pw]); return pw.focus(); }
    if (setup) {
      if (!/^[A-Za-z0-9._@-]{2,64}$/.test(username)) return say("err", "That username won't work", "2 to 64 letters or digits; . _ @ and - are fine too.", [user]);
      if (pw.value.length < 10) return say("err", "Make it longer", `At least 10 characters; that's ${pw.value.length}.`, [pw]);
      if (pw.value !== pw2.value) return say("err", "The two passwords differ", "Type the same one twice.", [pw2]);
    }
    btn.disabled = true;
    reset(); say("busy");
    const q = new URLSearchParams(location.search);
    const fields = setup ? { username, password: pw.value, token: q.get("t") || "" } : { ...(unlock ? {} : { username }), password: pw.value, next: q.get("next") || "" };
    try {
      let j;
      for (let go = 0; ; go++) {
        step(1, "now", "Getting a one-time key");
        const [sealed] = await Promise.all([seal(fields), rest(180)]);
        step(1, "on", "ML-KEM-768 + X25519, AES-256 ×2");
        step(2, "now", setup ? "Saving" : "Checking");
        try { [j] = await Promise.all([ask(setup ? "/__gate/setup" : unlock ? "/__gate/unlock" : "/__gate/auth", sealed), rest(180)]); break; }
        catch (e) { if (e.code !== "SEAL" || go) throw e; }            // its key was gone (the gate restarted, or a slow line): a fresh one, once
      }
      step(2, "on", setup ? "Saved" : "It's you"); step(3, "on", "Opening");
      if (MODE === "login") store(username);
      document.body.dataset.state = "ok"; label.textContent = setup ? "Done" : "Welcome back";
      if (unlock) label.textContent = "Opening";
      setTimeout(() => location.replace(j.next || "/"), 480);
    } catch (e) { failed(e.code ? e : Object.assign(e, { code: "REFUSED" })); }
  });

  // back from the page behind it (the browser kept this one as it was)
  addEventListener("pageshow", (e) => { if (e.persisted) location.reload(); });
}

function device(ua) {
  const b = /SamsungBrowser/.test(ua) ? "Samsung Internet" : /Edg[A-Za-z]*\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox|FxiOS/.test(ua) ? "Firefox"
    : /Chrome|CriOS/.test(ua) ? "Chrome" : /Safari/.test(ua) ? "Safari" : "";
  const s = /Android/.test(ua) ? "Android" : /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Windows/.test(ua) ? "Windows" : /CrOS/.test(ua) ? "ChromeOS"
    : /Mac OS X|Macintosh/.test(ua) ? "Mac" : /Linux/.test(ua) ? "Linux" : "";
  return b && s ? `${b} on ${s}` : b || s || "Ready";
}
