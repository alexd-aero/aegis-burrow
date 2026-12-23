// A gate that moved to another machine (fleet-ops.mjs moveGate) stands down:
// no tunnels, no domain connector, no relay, no addons - only this notice on
// its old address, so whoever lands here learns where it went. `aegis
// resume-here` (bin/aegis) takes the mark off and it starts as a gate again.

import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { readFileSync } from "node:fs";
import { errorPage, pageEsc } from "../relay/pages.mjs";
import { visitorStep, pageHeaders } from "../burrow/relaylink.mjs";

export const page = (moved, ua = "") => errorPage({
  code: "MOVED", title: "This gate moved", html: true, again: false,
  text: [`Aegis × Burrow now runs on <code>${pageEsc(moved.to)}</code>. Its login, domain, tunnels and addons went with it.`, "To run it here again instead, run <code>aegis resume-here</code> on this machine."],
  facts: moved.at ? [["Moved", { t: new Date(moved.at).getTime(), full: true }]] : [],
  way: [visitorStep(ua), { icon: "gate", name: "This machine", sub: "Only shows this notice now", state: "bad" }, { icon: "home", name: moved.to, sub: "Where the gate runs now", state: "off" }],
});

export function serveMoved({ moved, listen, tls, tlsOptions, log }) {
  const handler = (req, res) => {
    if ((req.url || "").startsWith("/__gate/health")) {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      return res.end(JSON.stringify({ ok: false, app: "aegis-burrow", moved: { to: moved.to, at: moved.at } }));
    }
    res.writeHead(410, pageHeaders("MOVED"));
    res.end(page(moved, req.headers["user-agent"]));
  };
  const server = tls ? createHttpsServer(tlsOptions(), handler) : createHttpServer(handler);
  server.listen(listen.port, listen.host, () => log(`moved to ${moved.to}: standing down, only the notice on ${listen.host}:${listen.port}`));
  return server;
}
export { readFileSync };
