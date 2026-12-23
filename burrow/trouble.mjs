// What a failed connection to an app means, in plain words: for the visitor (which
// part isn't answering) and for the owner (what exactly happened, and what to try).
// The visitor's half never names an address or a port.

const h = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const FINE = "Nothing is wrong on your side.";

// error: what Node said ({code, message} or a string). app: {name, scheme, host, port, here, settings: "this tunnel's settings"}
// -> {code, title, text, sub, owner: {text, todo}} (owner's strings are HTML)
export function appTrouble(error, app = {}) {
  const c = String(error?.code || error?.message || error || "").trim(), m = String(error?.message || error || "");
  const at = `<code>${h(app.host)}:${h(app.port)}</code>`, raw = c && !/\s/.test(c) ? ` (<code>${h(c)}</code>)` : "", where = app.settings || "this tunnel's settings";
  const local = /^(127\.|localhost$|::1$|0\.0\.0\.0$)/.test(String(app.host || ""));
  if (c === "ECONNREFUSED") return { code: "APP-STOPPED", title: "This app isn't running", sub: "Not running",
    text: `You reached the server, but the app behind this address is switched off or restarting. ${FINE}`,
    owner: { text: `Nothing is listening on ${at}${raw}.`, todo: [local ? "Start the app, or check that its container is running." : `Start the app on <code>${h(app.host)}</code>. That machine is on: it turned the connection away itself.`, `If it moved to another port, change the port in ${where}.`] } };
  if (/^(timeout|ETIMEDOUT|ESOCKETTIMEDOUT)$/i.test(c)) return { code: "APP-SLOW", title: "The app took too long to answer", sub: "No answer",
    text: `The server is up and passed your request on, but the app didn't answer in time. ${FINE}`,
    owner: { text: `${at} didn't answer in time${raw}.`, todo: [local ? "The app may be stuck or overloaded: look at its log, then restart it." : `Check that <code>${h(app.host)}</code> is on and that no firewall drops port <code>${h(app.port)}</code>.`, "A page that really needs longer than 2 minutes should answer first and finish in the background."] } };
  if (/^(EHOSTUNREACH|ENETUNREACH|EHOSTDOWN|ENETDOWN|EADDRNOTAVAIL)$/.test(c)) return { code: "APP-UNREACHABLE", title: "The app's machine can't be reached", sub: "Its machine is off",
    text: `The server is up, but the machine that runs this app is off or not on the network. ${FINE}`,
    owner: { text: `This machine has no way to <code>${h(app.host)}</code>${raw}.`, todo: ["Check that the machine is on and connected.", `If its address changed, set the new one in ${where}.`] } };
  if (/^(ENOTFOUND|EAI_AGAIN|EAI_NODATA)$/.test(c)) return { code: "APP-NOT-FOUND", title: "The app can't be found", sub: "Can't be found",
    text: `The server is up, but it can't find the machine this app runs on. ${FINE}`,
    owner: { text: `The name <code>${h(app.host)}</code> doesn't lead anywhere${raw}.`, todo: [c === "EAI_AGAIN" ? "This machine's DNS didn't answer: check its own internet connection." : "Check the name for a typo.", `Or use the machine's IP address in ${where}.`] } };
  if (/^(EPROTO|ERR_SSL|ERR_TLS)/.test(c) || /wrong version number|packet length too long/i.test(m)) return { code: "APP-MISMATCH", title: "The app gave an answer nobody could read", sub: "Speaks another language",
    text: `The server is up, but it and the app aren't set up to talk to each other. ${FINE}`,
    owner: { text: `${at} didn't answer with HTTPS${raw}. The app most likely speaks plain HTTP.`, todo: [`Switch the app's address to <code>http</code> in ${where}.`] } };
  if (/^(CERT_|UNABLE_TO_|DEPTH_ZERO|SELF_SIGNED|ERR_TLS_CERT)/.test(c)) return { code: "APP-CERTIFICATE", title: "The app's certificate isn't valid", sub: "Certificate problem",
    text: `The server won't pass you on, because it can't be sure it reached the right app. ${FINE}`,
    owner: { text: `The certificate of ${at} was turned down${raw}.`, todo: ["Renew it, or give the app one for the name you connect to."] } };
  if (/^HPE_/.test(c)) return { code: "APP-MISMATCH", title: "The app gave an answer nobody could read", sub: "Not a website's answer",
    text: `The server is up, but what the app sent back isn't a web page. ${FINE}`,
    owner: { text: `${at} answered, but not with proper HTTP${raw}.`, todo: [`Is it the right port? Something else may be listening there.`, `If the app speaks HTTPS, switch its address to <code>https</code> in ${where}.`] } };
  if (/^(ECONNRESET|EPIPE|ECONNABORTED)$/.test(c) || /socket hang up/.test(m)) return { code: "APP-HUNG-UP", title: "The app hung up", sub: "Hung up without answering",
    text: `The app took your request and closed the connection without an answer. It may be restarting. ${FINE}`,
    owner: { text: `${at} accepted the connection and closed it${raw}.`, todo: ["Look at the app's log: a crash on this page looks just like this.", `If the app only speaks HTTPS, switch its address to <code>https</code> in ${where}.`] } };
  return { code: "APP-FAILED", title: "The app isn't answering", sub: "Not answering",
    text: `You reached the server, but the app behind this address didn't answer. ${FINE}`,
    owner: { text: `The connection to ${at} failed: <code>${h(m || "unknown")}</code>.`, todo: ["Look at the app's log, and check that it's running."] } };
}
