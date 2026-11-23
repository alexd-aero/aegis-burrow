// The app store (aegis/appstore.mjs): the catalog, plans, installs and the
// rest of an app's life, all with a fake Docker. Nothing here runs docker:
// every command goes to an injected runner that records its argv and answers
// like Docker would.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AppStore, AppStoreError, appstoreRoute, checkEntry, loadCatalog, CATALOG_FILE, CATEGORIES, BUILTIN_VARS, render, templateVars,
         secretNames, readEnv, bindSources, parseProcNet, parseComposePs, parseDockerPs, parseLabels, parseStats, parseSize, summarize,
         mapUsage, fromCasaOS, defaultRunner, parseYaml, toYaml, YamlError } from "../aegis/appstore.mjs";
import { scopeFor } from "../aegis/apikeys.mjs";

const tmp = () => mkdtempSync(join(tmpdir(), "appstore-test-"));
const mode = (f) => statSync(f).mode & 0o777;

// ---------------------------------------------------------------- fakes

// Docker as the runner sees it: a handler may answer first; anything it
// leaves alone gets a plain, successful answer.
function fakeDocker(handler = () => undefined) {
  const calls = [];
  const run = async (argv, opts = {}) => {
    calls.push([...argv]);
    let r = await handler(argv, opts);
    if (r === undefined) r = answer(argv);
    if (r instanceof Error) throw r;
    const out = { code: 0, stdout: "", stderr: "", ...r };
    if (opts.onLine) for (const l of `${out.stdout}\n${out.stderr}`.split("\n")) if (l.trim()) opts.onLine(l);
    return out;
  };
  return { run, calls };
}
function answer(argv) {
  const s = argv.join(" ");
  if (/^docker version /.test(s)) return { stdout: "27.3.1\n" };
  if (/^docker compose version/.test(s)) return { stdout: "2.29.7\n" };
  if (argv.at(-1) === "pull") return { stderr: " app Pulling \n app Pulled \n" };
  if (argv.includes("up")) return { stderr: " Container started\n" };
  if (argv.includes("logs")) return { stdout: "2026-11-19T10:00:00Z app  | ready\n" };
  return {};
}
const ENOENT = () => Object.assign(new Error("spawn docker ENOENT"), { code: "ENOENT" });

function fakeTunnels({ failCreate = null } = {}) {
  const list = [], removed = [], specs = [];
  return {
    list: () => list.map((t) => ({ ...t })),
    async create(spec) {
      specs.push(spec);
      if (failCreate) throw new Error(failCreate);
      const t = { port: spec.port, targetPort: spec.targetPort, targetHost: spec.targetHost, access: spec.access, sub: spec.sub || null,
                  name: spec.name, app: spec.app || null, meta: spec.meta || null, parent: null,
                  host: `${spec.sub}.apps.example.com`, url: `https://${spec.sub}.apps.example.com` };
      list.push(t);
      return t;
    },
    async remove(port) { removed.push(port); const i = list.findIndex((t) => t.port === port); if (i >= 0) list.splice(i, 1); },
    removed, specs,
  };
}

function makeStore(o = {}) {
  const root = tmp(), home = join(root, "home");
  mkdirSync(home);
  const docker = o.docker || fakeDocker(o.handler);
  const tunnels = o.tunnels === undefined ? fakeTunnels() : o.tunnels;
  const logs = [];
  const store = new AppStore({
    dataDir: join(root, "data"), home, run: docker.run, tunnels, uid: 1000, gid: 1000, tz: "Europe/Berlin", arch: o.arch || "arm64",
    memory: o.memory ?? 8 * 1024 ** 3, ports: o.ports || (() => [4310, 443]), listening: o.listening || (() => ({ tcp: new Set(), udp: new Set() })),
    appHost: o.appHost === undefined ? (sub) => `${sub}.apps.example.com` : o.appHost, log: (...a) => logs.push(a.join(" ")),
    ...(o.catalogFile ? { catalogFile: o.catalogFile } : {}),
  });
  return { store, docker, tunnels, root, home, logs, data: join(root, "data") };
}
const composeCalls = (docker) => docker.calls.filter((a) => a[1] === "compose" && a[2] === "--project-name");
const sub = (a) => a.slice(a.indexOf("--env-file") + 2);           // what follows the global flags: ["pull"], ["up", "-d", …]

// ---------------------------------------------------------------- the catalog

test("the catalog: 30+ apps, every entry valid, unique ids, categories from the list", () => {
  const raw = JSON.parse(readFileSync(CATALOG_FILE, "utf8"));
  assert.ok(raw.apps.length >= 30, `only ${raw.apps.length} apps`);
  const ids = raw.apps.map((a) => a.id);
  assert.equal(new Set(ids).size, ids.length, "ids are unique");
  for (const a of raw.apps) {
    assert.deepEqual(checkEntry(a), [], `${a.id}: ${checkEntry(a).join("; ")}`);
    assert.ok(CATEGORIES.includes(a.category), a.id);
    assert.ok(Number.isInteger(a.web.port) && a.web.service, `${a.id} has a web port and service`);
    assert.ok(a.icon && a.icon.letter && /^#[0-9a-f]{6}$/i.test(a.icon.color), `${a.id}: letter + colour icon`);
    assert.ok(!/https?:/.test(JSON.stringify(a.icon)), `${a.id}: no remote icon`);
    assert.ok(a.description.length <= 400 && !/[<>]/.test(a.description), `${a.id}: a plain description`);
    assert.ok(a.arch.includes("amd64"), `${a.id} runs on amd64`);
  }
  // the requested ones are there
  for (const id of ["jellyfin", "immich", "nextcloud", "home-assistant", "vaultwarden", "adguard-home", "paperless-ngx", "sonarr", "radarr",
                    "prowlarr", "uptime-kuma", "syncthing", "pihole", "navidrome", "audiobookshelf", "mealie", "homebox", "freshrss", "gitea",
                    "code-server", "portainer", "grafana"]) assert.ok(ids.includes(id), `${id} is in the catalog`);
  // every category is used, and something is marked as having no arm64 image (the Pi 5 warns)
  for (const c of CATEGORIES) assert.ok(raw.apps.some((a) => a.category === c), `something in ${c}`);
  assert.ok(raw.apps.some((a) => !a.arch.includes("arm64")), "an amd64-only app is marked");
  assert.equal(loadCatalog().size, raw.apps.length, "the loader keeps them all");
});

test("the catalog: every entry plans to Compose YAML with every variable filled in (secrets left for .env)", async () => {
  const { store } = makeStore();
  for (const e of store.catalog()) {
    const p = await store.plan(e.id, {});
    const left = [...templateVars(p.compose)];
    assert.ok(left.every((v) => /^SECRET_[A-Z0-9_]+$/.test(v)), `${e.id} left ${left.join(", ")}`);
    assert.deepEqual(p.secrets, left.sort(), `${e.id}: the secrets it lists are the ones it uses`);
    assert.ok(!p.compose.replace(/\$\{SECRET_[A-Z0-9_]+\}/g, "").replace(/\$\$/g, "").includes("$"), `${e.id}: no stray $`);
    const doc = parseYaml(p.compose);
    assert.ok(doc.services[e.web.service], `${e.id}: the web service`);
    for (const [name, s] of Object.entries(doc.services)) {
      assert.match(s.image, /^[a-z0-9./_-]+(:[A-Za-z0-9._-]+)?$/, `${e.id}/${name} image`);
      assert.ok(!s.container_name, `${e.id}/${name}: no fixed container name`);
    }
    if (e.network === "host") assert.equal(p.port, e.web.port);
    else {
      assert.ok(p.port >= 20000 && p.port <= 29999, `${e.id} port ${p.port}`);
      assert.ok(doc.services[e.web.service].ports.includes(`127.0.0.1:${p.port}:${e.web.port}`), `${e.id}: web port bound to loopback`);
    }
    // every app folder sits under the app's own data dir; the user's folders are the options
    for (const b of bindSources(doc)) {
      const mine = b.source.startsWith(p.dataDir + "/") || Object.values(p.options).includes(b.source);
      const system = ["/etc/localtime", "/etc/os-release", "/var/run/docker.sock", "/run/dbus"].includes(b.source);
      assert.ok(mine || system, `${e.id} mounts ${b.source}`);
    }
    assert.equal(p.address?.startsWith(`https://${e.id}.apps.example.com`), true, `${e.id} address`);
  }
});

test("templates: render fills ours, keeps secrets, refuses the unknown", () => {
  assert.equal(render("a ${PORT} ${SECRET_DB} $$x", { PORT: 1 }), "a 1 ${SECRET_DB} $$x");
  assert.throws(() => render("${NOPE}", {}), AppStoreError);
  assert.deepEqual(secretNames("${SECRET_B} ${SECRET_A} ${PORT} ${SECRET_A}"), ["SECRET_A", "SECRET_B"]);
  assert.ok(BUILTIN_VARS.includes("APP_DATA") && BUILTIN_VARS.includes("PORT"));
  // checkEntry catches what a careless entry would do
  const base = JSON.parse(readFileSync(CATALOG_FILE, "utf8")).apps.find((a) => a.id === "memos");
  assert.deepEqual(checkEntry(base), []);
  const broken = (patch) => checkEntry({ ...base, ...patch });
  assert.ok(broken({ id: "Bad_Id" }).length);
  assert.ok(broken({ id: "jobs" }).length, "a route name isn't an id");
  assert.ok(broken({ category: "Games" }).length);
  assert.ok(broken({ icon: "https://example.com/i.png" }).length, "no remote icons");
  assert.ok(broken({ compose: base.compose.map((l) => l.replace("${BIND}:${PORT}:5230", "5230:5230")) }).length, "the web port has to be ours");
  assert.ok(broken({ compose: [...base.compose, "    container_name: memos"] }).length);
  assert.ok(broken({ compose: base.compose.map((l) => l.replace("${APP_DATA}", "${HOME}")) }).length, "unknown variables");
  assert.ok(broken({ compose: base.compose.map((l) => l.replace("unless-stopped", "$restart")) }).length, "a stray $");
  assert.ok(broken({ compose: ["services:", "  memos:", "    image: x", "   bad: indent"] }).length, "YAML that doesn't parse");
  assert.ok(broken({ arch: ["arm64", "riscv"] }).length);
});

// ---------------------------------------------------------------- YAML

test("yaml: the subset Compose files use, read and written back", () => {
  const src = [
    "# a comment", "name: demo", "services:", "  web:", "    image: nginx:alpine # trailing comment", "    ports:",
    "      - \"${BIND}:${PORT}:80\"", "      - target: 443", "        published: \"8443\"", "    environment:",
    "      A: 'it''s'", "      B: \"tab\\there\"", "      C: plain text", "    command: [\"nginx\", \"-g\", 'daemon off;']",
    "    healthcheck:", "      test: curl -f http://localhost || exit 1", "    labels: {a: 1, b: \"x y\"}",
    "    volumes:", "    - /a:/b:ro", "x-meta:", "  text: |", "    line one", "      indented", "  folded: >-", "    one", "    two", "",
    "    three", "  n: 12", "  f: 1.5", "  t: true", "  nothing: ~", "  empty:",
  ].join("\n");
  const v = parseYaml(src);
  assert.equal(v.services.web.image, "nginx:alpine");
  assert.deepEqual(v.services.web.ports, ["${BIND}:${PORT}:80", { target: 443, published: "8443" }]);
  assert.deepEqual(v.services.web.environment, { A: "it's", B: "tab\there", C: "plain text" });
  assert.deepEqual(v.services.web.command, ["nginx", "-g", "daemon off;"]);
  assert.equal(v.services.web.healthcheck.test, "curl -f http://localhost || exit 1");
  assert.deepEqual(v.services.web.labels, { a: 1, b: "x y" });
  assert.deepEqual(v.services.web.volumes, ["/a:/b:ro"]);
  assert.equal(v["x-meta"].text, "line one\n  indented\n");
  assert.equal(v["x-meta"].folded, "one two\nthree");
  assert.deepEqual([v["x-meta"].n, v["x-meta"].f, v["x-meta"].t, v["x-meta"].nothing, v["x-meta"].empty], [12, 1.5, true, null, null]);
  // written back, read back: the same
  assert.deepEqual(parseYaml(toYaml(v)), v);
  // strings that look like something else stay strings
  const tricky = { a: "true", b: "8080", c: "8080:80", d: "a: b", e: "#x", f: "", g: "- x", h: "${PORT}", i: "multi\nline", "8": "k" };
  assert.deepEqual(parseYaml(toYaml(tricky)), tricky);
  // what isn't supported is said, not guessed
  for (const bad of ["a: &x 1\nb: *x", "a: !!str 1", "a:\n\t- b", "a: 1\na: 2", "? a\n: b", "a: 1\n---\nb: 2", "a: \"open"]) {
    assert.throws(() => parseYaml(bad), YamlError, JSON.stringify(bad));
  }
});

// ---------------------------------------------------------------- ports

test("ports: a free one from 20000 up, never one in use, a tunnel's or another app's", async () => {
  const { store } = makeStore({ ports: () => [20000, 20001, 4310], listening: () => ({ tcp: new Set([20002]), udp: new Set([20003]) }) });
  assert.equal(store.pickPort(), 20003, "UDP doesn't hold a TCP port");
  mkdirSync(store.appDir("memos"), { recursive: true });
  writeFileSync(join(store.appDir("memos"), "app.json"), JSON.stringify({ id: "memos", state: "installed", port: 20003 }));
  assert.equal(store.pickPort(), 20004, "an installed app keeps its port, running or not");
  assert.equal(store.pickPort(20010), 20010, "a free preferred port is used");
  assert.equal(store.pickPort(20001), 20004, "a taken preferred port isn't");
  await assert.rejects(store.plan("linkding", { port: 20002 }), /taken/);
  await assert.rejects(store.plan("linkding", { port: 80 }), /1024 to 65535/);
  assert.equal((await store.plan("linkding", { port: 23456 })).port, 23456);
  const full = makeStore({ listening: () => ({ tcp: new Set(Array.from({ length: 10000 }, (_, i) => 20000 + i)), udp: new Set() }) });
  assert.throws(() => full.store.pickPort(), /No free port/);
});

test("ports: what /proc/net says is listening", () => {
  const tcp = [
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
    "   0: 0100007F:10E6 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0000000000000000 100 0 0 10 0",
    "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0",
    "   2: 0100007F:B3E2 0100007F:10E6 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 0000000000000000 20 4 30 10 -1",
  ].join("\n");
  assert.deepEqual([...parseProcNet(tcp, "tcp")].sort((a, b) => a - b), [22, 4326]);
  const udp = ["  sl  local_address rem_address   st", "  1: 00000000:0035 00000000:0000 07 0", "  2: 0100007F:9C40 0100007F:0035 01 0"].join("\n");
  assert.deepEqual([...parseProcNet(udp, "udp")], [53]);
});

// ---------------------------------------------------------------- install

test("install: files with the right modes, secrets only in .env, Compose argv, a login tunnel, lines as they come", async () => {
  const { store, docker, tunnels, home } = makeStore();
  const lines = [];
  store.on("line", (e) => lines.push(e.line));
  const job = await store.install("nextcloud", {});
  await job.done;
  assert.equal(job.state, "done", job.error);
  assert.equal(job.progress, 1);
  const dir = store.appDir("nextcloud");
  assert.equal(mode(join(dir, ".env")), 0o600);
  assert.equal(mode(join(dir, "compose.yml")), 0o600);
  assert.equal(mode(join(dir, "app.json")), 0o600);
  assert.equal(mode(dir), 0o700);
  const env = readEnv(join(dir, ".env"));
  assert.deepEqual(Object.keys(env).sort(), ["SECRET_ADMIN", "SECRET_DB", "SECRET_DBROOT"]);
  for (const v of Object.values(env)) assert.match(v, /^[A-Za-z0-9]{32}$/);
  assert.notEqual(env.SECRET_DB, env.SECRET_ADMIN);
  const compose = readFileSync(join(dir, "compose.yml"), "utf8");
  for (const v of Object.values(env)) assert.ok(!compose.includes(v), "no secret in compose.yml");
  assert.ok(compose.includes('MYSQL_PASSWORD: "${SECRET_DB}"'));
  assert.ok(compose.includes(`"127.0.0.1:20000:80"`));
  assert.ok(compose.includes("NEXTCLOUD_TRUSTED_DOMAINS: \"nextcloud.apps.example.com localhost 127.0.0.1\""));
  assert.ok(existsSync(join(dir, "data", "html")) && existsSync(join(dir, "data", "db")), "its folders, made as this user");
  // docker compose, with the app's own project, file and .env, as argv
  const cc = composeCalls(docker);
  assert.deepEqual(cc[0].slice(0, 11), ["docker", "compose", "--project-name", "aegis-nextcloud", "--project-directory", dir,
                                        "--file", join(dir, "compose.yml"), "--env-file", join(dir, ".env"), "pull"]);
  assert.deepEqual(cc.map(sub), [["pull"], ["up", "-d", "--remove-orphans"]]);
  // the tunnel: login, named after the app, marked as the app store's
  assert.equal(tunnels.specs.length, 1);
  assert.deepEqual(tunnels.specs[0], { port: 20000, targetPort: 20000, targetHost: "127.0.0.1", scheme: "http", name: "Nextcloud",
                                       access: "login", sub: "nextcloud", app: "appstore", meta: { appId: "nextcloud" } });
  assert.equal(job.result.publish.url, "https://nextcloud.apps.example.com");
  const rec = store.record("nextcloud");
  assert.equal(rec.state, "installed");
  assert.deepEqual(rec.tunnel, { port: 20000, url: "https://nextcloud.apps.example.com", host: "nextcloud.apps.example.com", mine: true });
  assert.equal(store.installed()[0].address, "https://nextcloud.apps.example.com/");
  // the address is the live tunnel's: removed by hand on the Tunnels page, it's gone here too
  await tunnels.remove(20000);
  assert.equal(store.installed()[0].address, null);
  assert.equal(store.installed()[0].tunnel, null);
  tunnels.removed.length = 0;
  await tunnels.create(tunnels.specs[0]);
  tunnels.specs.pop();
  // progress lines came through the emitter while it ran
  assert.ok(lines.some((l) => l.includes("app Pulled")) && lines.some((l) => l.includes("Starting")), lines.join(" | "));
  const v = job.view(0);
  assert.ok(v.lines.length >= 4 && v.next === v.lines.length);
  assert.equal(job.view(v.next).lines.length, 0, "since= skips what was seen");
  // a second install of the same app is refused; credentials come from .env
  await assert.rejects(store.install("nextcloud"), /installed already/);
  assert.deepEqual(store.credentials("nextcloud"), { id: "nextcloud", user: "admin", password: env.SECRET_ADMIN, generated: true, note: null });
  assert.equal(existsSync(join(home, "Media")), false, "no folder made that the app doesn't use");
});

test("install: the user's folders are made, options land only in the files, never on a command line", async () => {
  const { store, docker, home } = makeStore();
  const media = join(home, "My Media", "Фильмы");
  const job = await store.install("jellyfin", { MEDIA_DIR: media, sub: "films", lan: true, tz: "America/New_York" });
  await job.done;
  assert.equal(job.state, "done", job.error);
  assert.ok(existsSync(media));
  const compose = readFileSync(join(store.appDir("jellyfin"), "compose.yml"), "utf8");
  assert.ok(compose.includes(`"${media}:/media"`));
  assert.ok(compose.includes('"0.0.0.0:20000:8096"'), "lan: on every address");
  assert.ok(compose.includes('TZ: "America/New_York"'));
  assert.ok(compose.includes('JELLYFIN_PublishedServerUrl: "https://films.apps.example.com"'));
  assert.ok(job.view().lines.some((l) => /without the Aegis login/.test(l.line)), "the LAN warning");
  for (const argv of docker.calls) {
    for (const a of argv) {
      assert.ok(!a.includes("Media") && !a.includes("films") && !a.includes("New_York"), `user input on a command line: ${argv.join(" ")}`);
    }
  }
  // ~ is the home folder
  const p = await store.plan("navidrome", { MUSIC_DIR: "~/Music" });
  assert.equal(p.options.MUSIC_DIR, join(home, "Music"));
});

test("options: checked strictly before anything runs", async () => {
  const { store, docker } = makeStore();
  const bad = [
    ["jellyfin", { MEDIA_DIR: "/mnt/a:/etc" }, /can't have/],
    ["jellyfin", { MEDIA_DIR: "/mnt/$(whoami)" }, /can't have/],
    ["jellyfin", { MEDIA_DIR: '/mnt/a"b' }, /can't have/],
    ["jellyfin", { MEDIA_DIR: "/mnt/a\nb" }, /can't have/],
    ["jellyfin", { MEDIA_DIR: "/mnt/a #b" }, /can't have/],
    ["jellyfin", { MEDIA_DIR: "media" }, /full path/],
    ["jellyfin", { MEDIA_DIR: "/mnt/../etc" }, /\.\./],
    ["jellyfin", { MEDIA_DIR: "/" }, /system folder/],
    ["jellyfin", { MEDIA_DIR: "/etc/ssl" }, /system folder/],
    ["jellyfin", { MEDIA_DIR: "/proc" }, /system folder/],
    ["jellyfin", { MEDIA_DIR: "/var/lib/docker/volumes" }, /system folder/],
    ["jellyfin", { MEDIA_DIR: "" }, /pick a folder/],
    ["jellyfin", { NOPE: "x" }, /no option called NOPE/],
    ["jellyfin", { sub: "Has Spaces" }, /address name/],
    ["jellyfin", { sub: "12345" }, /address name/],
    ["jellyfin", { sub: "tunnel-80-x" }, /address name/],
    ["jellyfin", { port: "80; rm -rf /" }, /1024 to 65535/],
    ["jellyfin", { lan: "maybe" }, /true or false/],
    ["jellyfin", { tz: "Europe/Berlin; id" }, /time zone/],
    ["plex", { PLEX_CLAIM: "claim-ok$(id)" }, /letters, digits/],
    ["plex", { PLEX_CLAIM: "not-a-claim" }, /doesn't look right/],
  ];
  for (const [id, opts, re] of bad) {
    await assert.rejects(store.install(id, opts), (e) => e instanceof AppStoreError && e.status === 400 && re.test(e.message), `${id} ${JSON.stringify(opts)}`);
  }
  // inside Aegis's own data: refused; a folder that holds it: a warning
  await assert.rejects(store.plan("filebrowser", { FILES_DIR: join(store.dataDir, "x") }), /Aegis's own data/);
  const wide = await store.plan("filebrowser", { FILES_DIR: join(store.dataDir, "..") });
  assert.ok(wide.warnings.some((w) => /Aegis's own data/.test(w)));
  for (const id of ["../etc", "Jellyfin", "x", "a".repeat(41), "nope-not-here"]) await assert.rejects(store.install(id), AppStoreError, id);
  assert.equal(docker.calls.length, 0, "nothing ran");
  assert.equal(existsSync(join(store.dataDir, "apps")), false, "nothing written");
});

test("install: Docker missing, not allowed, or not running -> {ok: false, why, fix}, and nothing is written", async () => {
  const cases = [
    [() => ENOENT(), "missing", /isn't installed/, /get\.docker\.com/],
    [() => ({ code: 1, stderr: "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock" }), "permission", /isn't allowed/, /usermod -aG docker/],
    [() => ({ code: 1, stderr: "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" }), "daemon", /isn't running/, /systemctl enable --now docker/],
  ];
  for (const [reply, code, why, fix] of cases) {
    const { store, data } = makeStore({ handler: (a) => (a[1] === "version" ? reply() : undefined) });
    const d = await store.detect();
    assert.equal(d.ok, false);
    assert.equal(d.code, code);
    assert.match(d.why, why);
    assert.match(d.fix, fix);
    const r = await appstoreRoute(store, { method: "POST", path: "/memos/install", readJson: async () => ({}) });
    assert.equal(r.status, 409);
    assert.equal(r.json.ok, false);
    assert.match(r.json.why, why);
    assert.match(r.json.fix, fix);
    assert.equal(existsSync(join(data, "apps")), false);
  }
  // Compose: the plugin, else the old docker-compose, else a clear answer
  const legacy = makeStore({ handler: (a) => (a[1] === "compose" ? { code: 125, stderr: "docker: 'compose' is not a docker command." } : a[0] === "docker-compose" && a[1] === "version" ? { stdout: "1.29.2\n" } : undefined) });
  const d = await legacy.store.detect();
  assert.deepEqual([d.ok, d.compose.kind, d.compose.version], [true, "legacy", "1.29.2"]);
  await (await legacy.store.install("memos")).done;
  assert.ok(legacy.docker.calls.some((a) => a[0] === "docker-compose" && a[1] === "--project-name" && a.at(-1) === "pull"));
  const none = makeStore({ handler: (a) => (a[1] === "compose" ? { code: 125 } : a[0] === "docker-compose" ? ENOENT() : undefined) });
  assert.equal((await none.store.detect()).code, "compose-missing");
});

test("install: a failed pull leaves a failed app that can be installed again", async () => {
  let pulls = 0;
  const { store } = makeStore({ handler: (a) => (a.at(-1) === "pull" && pulls++ === 0 ? { code: 1, stderr: "Error response from daemon: manifest unknown" } : undefined) });
  const job = await store.install("memos");
  await job.done;
  assert.equal(job.state, "error");
  assert.match(job.error, /docker compose pull failed: Error response from daemon: manifest unknown/);
  assert.equal(store.record("memos").state, "failed");
  const again = await store.install("memos");
  await again.done;
  assert.equal(again.state, "done", again.error);
  assert.equal(store.record("memos").state, "installed");
  // an install cut short by a restart reads as failed, and can be tried again
  const rec = JSON.parse(readFileSync(join(store.appDir("memos"), "app.json"), "utf8"));
  writeFileSync(join(store.appDir("memos"), "app.json"), JSON.stringify({ ...rec, state: "installing" }));
  assert.equal(store.record("memos").state, "failed");
  assert.match(store.record("memos").error, /stopped before it finished/);
  await (await store.install("memos")).done;
  assert.equal(store.record("memos").state, "installed");
});

test("install: when the tunnel can't be made, the app is still installed and says why", async () => {
  const { store } = makeStore({ tunnels: fakeTunnels({ failCreate: "Burrow is switched off (Settings → Modules)" }) });
  const job = await store.install("uptime-kuma");
  await job.done;
  assert.equal(job.state, "done", job.error);
  assert.deepEqual(job.result.publish, { ok: false, why: "Burrow is switched off (Settings → Modules)" });
  assert.equal(store.record("uptime-kuma").state, "installed");
  assert.equal(store.record("uptime-kuma").tunnel, null);
  // publish: false makes none, and the app's own URL is local
  const two = makeStore();
  const j2 = await two.store.install("vaultwarden", { publish: false });
  await j2.done;
  assert.equal(two.tunnels.specs.length, 0);
  assert.equal(j2.result.publish, null);
  assert.ok(readFileSync(join(two.store.appDir("vaultwarden"), "compose.yml"), "utf8").includes('DOMAIN: "http://localhost:20000"'));
  // later, by hand, with a name of its own
  const r = await two.store.publish("vaultwarden", { on: true, sub: "vault" });
  assert.equal(r.publish.url, "https://vault.apps.example.com");
  assert.equal(two.tunnels.specs[0].sub, "vault");
  assert.match(r.note, /Update Vaultwarden/);
});

test("install: blockers (no image for this CPU, a port that's taken, another app on it) unless forced", async () => {
  const { store } = makeStore({ arch: "arm64" });
  const p = await store.plan("excalidraw");
  assert.equal(p.supported, false);
  assert.match(p.blockers[0], /no image for this machine's CPU \(arm64\)/);
  const j = await store.install("excalidraw");
  await j.done;
  assert.equal(j.state, "error");
  assert.match(j.error, /no image/);
  assert.equal(store.record("excalidraw"), null, "nothing written for a blocked install");
  const forced = await store.install("excalidraw", { force: true });
  await forced.done;
  assert.equal(forced.state, "done", forced.error);

  const dns = makeStore({ listening: () => ({ tcp: new Set(), udp: new Set([53]) }) });
  const ag = await dns.store.plan("adguard-home");
  assert.deepEqual(ag.blockers, ["Port 53/udp (DNS) is in use on this machine."]);
  assert.ok(ag.fixedPorts.length === 2);
  const free = makeStore();
  await (await free.store.install("adguard-home")).done;
  const ph = await free.store.plan("pihole");
  assert.ok(ph.blockers.some((b) => /AdGuard Home uses port 53\/tcp too/.test(b)));
  // memory and Docker's socket are warnings, not blockers
  const small = makeStore({ memory: 2 * 1024 ** 3 });
  const im = await small.store.plan("immich");
  assert.ok(im.warnings.some((w) => /4096 MB/.test(w)) && !im.blockers.length);
  assert.ok((await small.store.plan("portainer")).warnings.some((w) => /Docker's socket/.test(w)));
});

test("install: Home Assistant on the host network, with its config seeded once", async () => {
  const { store, tunnels } = makeStore();
  const job = await store.install("home-assistant");
  await job.done;
  assert.equal(job.state, "done", job.error);
  assert.equal(store.record("home-assistant").port, 8123);
  assert.equal(tunnels.specs[0].port, 8123);
  const cfg = join(store.appDir("home-assistant"), "data", "config", "configuration.yaml");
  assert.match(readFileSync(cfg, "utf8"), /trusted_proxies:\n\s+- 127\.0\.0\.1/);
  writeFileSync(cfg, "# mine now\n");
  await (await store.update("home-assistant")).done;
  assert.equal(readFileSync(cfg, "utf8"), "# mine now\n", "an update never overwrites it");
  assert.ok(existsSync(join(store.appDir("home-assistant"), "data", "config", "automations.yaml")));
});

// ---------------------------------------------------------------- the rest of an app's life

test("start, stop, restart, update and logs: Compose commands for that app only; secrets survive an update", async () => {
  const { store, docker } = makeStore();
  await (await store.install("paperless-ngx")).done;
  const env1 = readEnv(join(store.appDir("paperless-ngx"), ".env"));
  docker.calls.length = 0;
  for (const op of ["stop", "start", "restart"]) { const j = await store[op]("paperless-ngx"); await j.done; assert.equal(j.state, "done", j.error); }
  const u = await store.update("paperless-ngx");
  await u.done;
  assert.equal(u.state, "done", u.error);
  assert.deepEqual(composeCalls(docker).map(sub), [["stop"], ["up", "-d", "--remove-orphans"], ["restart"], ["pull"], ["up", "-d", "--remove-orphans"]]);
  assert.ok(composeCalls(docker).every((a) => a[3] === "aegis-paperless-ngx"));
  assert.deepEqual(readEnv(join(store.appDir("paperless-ngx"), ".env")), env1, "the same secrets");
  assert.equal(store.record("paperless-ngx").port, 20000, "the same port, even though its own container holds it now");
  const logs = await store.logs("paperless-ngx", 50);
  assert.match(logs, /ready/);
  assert.deepEqual(sub(composeCalls(docker).at(-1)), ["logs", "--no-color", "--timestamps", "--tail", "50"]);
  await store.logs("paperless-ngx", "99999; rm -rf /");
  assert.equal(composeCalls(docker).at(-1).at(-1), "200", "a silly line count falls back to a number");
  await assert.rejects(store.stop("memos"), /isn't installed/);
});

test("jobs: one at a time per app, a cancel stops the running command", async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const { store } = makeStore({
    handler: async (a, opts) => {
      if (a.at(-1) !== "pull") return undefined;
      await Promise.race([gate, new Promise((r) => opts.signal?.addEventListener("abort", r, { once: true }))]);
      return opts.signal?.aborted ? { code: 130, stderr: "canceled" } : undefined;
    },
  });
  const job = await store.install("memos");
  await assert.rejects(store.uninstall("memos"), (e) => e.status === 409 && /busy/.test(e.message));
  const view = (await appstoreRoute(store, { method: "GET", path: `/jobs/${job.id}`, query: new URLSearchParams("since=0") })).json;
  assert.equal(view.state, "running");
  assert.equal(view.phase, "Downloading images");
  const c = await appstoreRoute(store, { method: "POST", path: `/jobs/${job.id}/cancel` });
  assert.equal(c.status, 200);
  await job.done;
  assert.equal(job.state, "cancelled");
  assert.equal(store.record("memos").state, "failed");
  release();
  // another job can start now
  const again = await store.install("memos");
  await again.done;
  assert.equal(again.state, "done", again.error);
});

test("uninstall: keepData keeps data/ and .env (a reinstall reuses them); without it, everything goes", async () => {
  const { store, docker, tunnels } = makeStore();
  await (await store.install("immich")).done;
  const dir = store.appDir("immich");
  const env1 = readEnv(join(dir, ".env"));
  writeFileSync(join(dir, "data", "library", "photo.jpg"), "x");
  docker.calls.length = 0;
  const j = await store.uninstall("immich", { keepData: true });
  await j.done;
  assert.equal(j.state, "done", j.error);
  assert.deepEqual(composeCalls(docker).map(sub), [["down", "--remove-orphans"]], "no --volumes: the model cache stays");
  assert.deepEqual(tunnels.removed, [20000], "its own tunnel goes");
  assert.equal(existsSync(join(dir, "compose.yml")), false);
  assert.ok(existsSync(join(dir, "data", "library", "photo.jpg")) && existsSync(join(dir, ".env")));
  assert.equal(store.record("immich").state, "removed");
  assert.equal(store.installed().length, 0);
  // installing again picks the data and the database password up
  await (await store.install("immich")).done;
  assert.equal(readEnv(join(dir, ".env")).SECRET_DB, env1.SECRET_DB);
  assert.ok(existsSync(join(dir, "data", "library", "photo.jpg")));
  docker.calls.length = 0;
  const all = await store.uninstall("immich", { keepData: false });
  await all.done;
  assert.equal(all.state, "done", all.error);
  assert.deepEqual(composeCalls(docker).map(sub), [["down", "--remove-orphans", "--volumes"]]);
  assert.equal(existsSync(dir), false);
  assert.equal(store.record("immich"), null);
  // a tunnel that isn't the app store's is never removed
  const two = makeStore();
  two.tunnels.list = () => [{ port: 20000, targetPort: 20000, targetHost: "127.0.0.1", parent: null, app: null, url: "https://mine.example.com" }];
  await (await two.store.install("memos")).done;
  assert.equal(two.store.record("memos").tunnel.mine, false, "an existing tunnel to that port is adopted, not owned");
  await (await two.store.uninstall("memos")).done;
  assert.deepEqual(two.tunnels.removed, []);
});

// ---------------------------------------------------------------- status and usage

const PS_LINES = [
  JSON.stringify({ ID: "aaa111", Name: "aegis-immich-immich-server-1", Service: "immich-server", State: "running", Health: "healthy", ExitCode: 0, Status: "Up 2 hours (healthy)",
                   Image: "ghcr.io/immich-app/immich-server:release", Project: "aegis-immich",
                   Publishers: [{ URL: "127.0.0.1", TargetPort: 2283, PublishedPort: 20000, Protocol: "tcp" }, { URL: "", TargetPort: 3001, PublishedPort: 0, Protocol: "tcp" }] }),
  "WARN[0000] a warning Compose printed among the rows",
  JSON.stringify({ ID: "bbb222", Name: "aegis-immich-database-1", Service: "database", State: "running", Health: "", ExitCode: 0, Status: "Up 2 hours", Publishers: null }),
].join("\n");
const PS_ARRAY = JSON.stringify([
  { ID: "aaa111", Name: "aegis-immich-immich-server-1", Service: "immich-server", State: "running", Health: "starting", ExitCode: 0, Publishers: [] },
  { ID: "bbb222", Name: "aegis-immich-database-1", Service: "database", State: "exited", Health: "", ExitCode: 1, Publishers: [] },
]);

test("status: docker compose ps --format json, as JSON lines (Compose 2.21+) and as one array (before)", () => {
  const a = parseComposePs(PS_LINES);
  assert.equal(a.length, 2);
  assert.deepEqual(a[0].ports, [{ host: "127.0.0.1", port: 20000, target: 2283, proto: "tcp" }]);
  assert.equal(a[0].health, "healthy");
  assert.deepEqual(summarize(a), { state: "running", running: 2, total: 2, services: [
    { service: "immich-server", name: "aegis-immich-immich-server-1", state: "running", health: "healthy", status: "Up 2 hours (healthy)" },
    { service: "database", name: "aegis-immich-database-1", state: "running", health: null, status: "Up 2 hours" }] });
  const b = parseComposePs(PS_ARRAY);
  assert.deepEqual(b.map((r) => [r.service, r.state, r.exitCode]), [["immich-server", "running", 0], ["database", "exited", 1]]);
  assert.equal(summarize(b).state, "partial");
  assert.equal(summarize([]).state, "missing");
  assert.equal(summarize([{ state: "exited" }]).state, "stopped");
  assert.equal(summarize([{ state: "restarting" }]).state, "restarting");
  assert.equal(summarize([{ state: "running", health: "unhealthy" }]).state, "unhealthy");
  assert.equal(summarize([{ state: "running", health: "starting" }]).state, "starting");
  assert.deepEqual(parseComposePs(""), []);
  assert.deepEqual(parseComposePs("[]"), []);
});

const DOCKER_PS = [
  JSON.stringify({ ID: "1a2b3c4d5e6f", Names: "aegis-sonarr-sonarr-1", Image: "lscr.io/linuxserver/sonarr:latest", State: "running", Status: "Up 3 days (healthy)",
                   Labels: "com.docker.compose.project=aegis-sonarr,com.docker.compose.service=sonarr,com.docker.compose.depends_on=broker:service_started:false,database:service_started:false,com.docker.compose.oneoff=False" }),
  JSON.stringify({ ID: "9f8e7d6c5b4a", Names: "aegis-sonarr-x-sonarr-x-1", Image: "x", State: "exited", Status: "Exited (0) 1 hour ago",
                   Labels: "com.docker.compose.project=aegis-sonarr-x,com.docker.compose.service=sonarr-x" }),
  JSON.stringify({ ID: "0000aaaa1111", Names: "someone-else", Image: "y", State: "running", Status: "Up", Labels: "com.docker.compose.project=other" }),
].join("\n");

test("status: every app from one docker ps, by the project label", async () => {
  assert.deepEqual(parseLabels("a=1,b=x,y:z,c=3"), { a: "1", b: "x,y:z", c: "3" });
  const m = parseDockerPs(DOCKER_PS);
  assert.deepEqual([...m.keys()], ["aegis-sonarr", "aegis-sonarr-x", "other"]);
  assert.equal(m.get("aegis-sonarr")[0].health, "healthy");
  assert.equal(m.get("aegis-sonarr")[0].service, "sonarr");
  const { store } = makeStore({ handler: (a) => (a[1] === "ps" ? { stdout: DOCKER_PS } : a.includes("ps") && a.includes("json") ? { stdout: PS_ARRAY } : undefined) });
  await (await store.install("sonarr")).done;
  await (await store.install("immich")).done;
  const all = await store.statusAll();
  assert.equal(all.sonarr.state, "running");
  assert.equal(all.immich.state, "missing");
  const one = await store.status("immich");
  assert.equal(one.state, "partial");
  assert.equal(one.app, "installed");
  const r = await appstoreRoute(store, { method: "GET", path: "/" });
  assert.equal(r.json.installed.find((x) => x.id === "sonarr").status.state, "running");
});

const STATS = [
  JSON.stringify({ BlockIO: "1.2MB / 0B", CPUPerc: "1.25%", Container: "1a2b3c4d5e6f", ID: "1a2b3c4d5e6f", MemPerc: "2.10%", MemUsage: "162.5MiB / 7.75GiB", Name: "aegis-sonarr-sonarr-1", NetIO: "1.5kB / 2MB", PIDs: "31" }),
  JSON.stringify({ CPUPerc: "0.50%", ID: "abcabcabcabc", MemUsage: "1GiB / 7.75GiB", Name: "aegis-immich-database-1", NetIO: "0B / 0B", PIDs: "9" }),
  JSON.stringify({ CPUPerc: "3.00%", ID: "defdefdefdef", MemUsage: "512MiB / 7.75GiB", Name: "aegis-immich-immich-server-1", NetIO: "10kB / 5kB", PIDs: "20" }),
  JSON.stringify({ CPUPerc: "50%", ID: "0000aaaa1111", MemUsage: "1GiB / 7.75GiB", Name: "someone-else", NetIO: "0B / 0B", PIDs: "1" }),
].join("\n");

test("usage: docker stats mapped to apps (by container ID, else by name)", async () => {
  assert.equal(parseSize("162.5MiB"), Math.round(162.5 * 1024 ** 2));
  assert.equal(parseSize("1.5kB"), 1500);
  assert.equal(parseSize("7.75GiB"), Math.round(7.75 * 1024 ** 3));
  assert.equal(parseSize("0B"), 0);
  assert.equal(parseSize("nonsense"), 0);
  const rows = parseStats(STATS);
  assert.deepEqual(rows[0], { id: "1a2b3c4d5e6f", name: "aegis-sonarr-sonarr-1", cpu: 1.25, mem: Math.round(162.5 * 1024 ** 2),
                              memLimit: Math.round(7.75 * 1024 ** 3), netIn: 1500, netOut: 2e6, pids: 31 });
  const u = mapUsage(rows, ["sonarr", "immich", "sonarr-x"], parseDockerPs(DOCKER_PS));
  assert.deepEqual(Object.keys(u).sort(), ["immich", "sonarr"]);
  assert.equal(u.sonarr.containers, 1);
  assert.equal(u.immich.containers, 2);
  assert.equal(u.immich.cpu, 3.5);
  assert.equal(u.immich.mem, 1024 ** 3 + 512 * 1024 ** 2);
  // by name, the longest id wins: aegis-sonarr-x-… is sonarr-x's, not sonarr's
  const byName = mapUsage(parseStats(JSON.stringify({ CPUPerc: "1%", ID: "zzz", MemUsage: "1MiB / 1GiB", Name: "aegis-sonarr-x-web-1", NetIO: "0B / 0B" })), ["sonarr", "sonarr-x"]);
  assert.deepEqual(Object.keys(byName), ["sonarr-x"]);
  const { store } = makeStore({ handler: (a) => (a[1] === "stats" ? { stdout: STATS } : a[1] === "ps" ? { stdout: DOCKER_PS } : undefined) });
  await (await store.install("sonarr")).done;
  const r = await appstoreRoute(store, { method: "GET", path: "/usage" });
  assert.equal(r.json.usage.sonarr.cpu, 1.25);
  assert.equal(r.json.usage.immich, undefined, "not installed here");
});

// ---------------------------------------------------------------- CasaOS

const CASA = `
name: jellyfin
services:
  jellyfin:
    image: linuxserver/jellyfin:10.8.13
    deploy:
      resources:
        reservations:
          memory: 256M
    network_mode: bridge
    ports:
      - target: 8096
        published: "8097"
        protocol: tcp
      - "8920:8920/tcp"
    restart: unless-stopped
    environment:
      PGID: $PGID
      PUID: $PUID
      TZ: $TZ
      PRICE: "5 $"
    volumes:
      - type: bind
        source: /DATA/AppData/$AppID/config
        target: /config
      - type: bind
        source: /DATA/Media
        target: /Media
      - /DATA/Downloads/jellyfin:/downloads
    x-casaos:
      envs:
        - container: TZ
          description:
            en_us: TimeZone
    container_name: jellyfin
x-casaos:
  architectures:
    - amd64
    - arm
    - arm64
  main: jellyfin
  author: CasaOS Team
  category: Media
  description:
    en_us: >
      Jellyfin is the volunteer-built media solution that puts **you** in control of your media.
      Stream to any device from your own server, with no strings attached. Your media, your server, your way.
  icon: https://cdn.example.com/Apps/Jellyfin/icon.png
  tagline:
    en_us: The Free Software Media System
  title:
    en_us: Jellyfin
  tips:
    before_install:
      en_us: Create your account when you first open it.
  index: /
  port_map: "8097"
  scheme: http
  store_app_id: jellyfin-casa
`;

test("CasaOS: an app from its store becomes a catalog entry", async () => {
  const e = fromCasaOS(CASA);
  assert.equal(e.id, "jellyfin-casa");
  assert.equal(e.name, "Jellyfin");
  assert.equal(e.tagline, "The Free Software Media System");
  assert.equal(e.description, "Jellyfin is the volunteer-built media solution that puts you in control of your media. Stream to any device from your own server, with no strings attached.");
  assert.equal(e.category, "Media");
  assert.deepEqual(e.arch, ["amd64", "arm64"]);
  assert.equal(e.minRam, 256);
  assert.deepEqual(e.web, { service: "jellyfin", port: 8096, path: "/", scheme: "http" });
  assert.deepEqual(e.fixedPorts, [{ port: 8920, proto: "tcp", why: "jellyfin 8920/tcp" }]);
  assert.deepEqual(e.options.map((o) => o.key).sort(), ["DOWNLOADS_DIR", "MEDIA_DIR"]);
  assert.equal(e.icon.letter, "J");
  assert.ok(!JSON.stringify(e).includes("cdn.example.com"), "the remote icon is dropped");
  assert.equal(e.login.note, "Create your account when you first open it.");
  assert.deepEqual(checkEntry(e), []);
  const doc = parseYaml(e.compose);
  const s = doc.services.jellyfin;
  assert.equal(s.container_name, undefined);
  assert.equal(s["x-casaos"], undefined);
  assert.equal(s.network_mode, undefined);
  assert.deepEqual(s.ports, ["${BIND}:${PORT}:8096", "8920:8920/tcp"]);
  assert.deepEqual(s.environment, { PGID: "${PGID}", PUID: "${PUID}", TZ: "${TZ}", PRICE: "5 $$" });
  assert.deepEqual(s.volumes, [{ type: "bind", source: "${APP_DATA}/config", target: "/config" },
                               { type: "bind", source: "${MEDIA_DIR}", target: "/Media" }, "${DOWNLOADS_DIR}/jellyfin:/downloads"]);
  // and it installs like any other
  const { store, docker } = makeStore();
  store.addEntry(e);
  assert.throws(() => store.addEntry(e), /already/);
  const p = await store.plan("jellyfin-casa", { MEDIA_DIR: "~/Media" });
  assert.ok(parseYaml(p.compose).services.jellyfin.ports.includes(`127.0.0.1:${p.port}:8096`));
  const job = await store.install("jellyfin-casa");
  await job.done;
  assert.equal(job.state, "done", job.error);
  assert.ok(composeCalls(docker).some((a) => a[3] === "aegis-jellyfin-casa"));
  assert.ok(existsSync(join(store.appDir("jellyfin-casa"), "data", "config")));
});

test("CasaOS: host networking, ${WEBUI_PORT}, and what can't be converted", () => {
  const host = fromCasaOS(`
services:
  ha:
    image: ghcr.io/home-assistant/home-assistant:stable
    network_mode: host
    volumes:
      - /DATA/AppData/$AppID/config:/config
x-casaos:
  main: ha
  port_map: "8123"
  category: Home Automation
  title:
    en_us: Home Assistant
  architectures: [arm64]
`, { id: "ha" });
  assert.equal(host.network, "host");
  assert.equal(host.web.port, 8123);
  assert.equal(host.category, "Home");
  const webui = fromCasaOS(`
services:
  app:
    image: example/app:latest
    ports:
      - "\${WEBUI_PORT:-8080}:80"
    environment:
      URL: http://localhost:$WEBUI_PORT/
x-casaos:
  port_map: \${WEBUI_PORT:-8080}
  title:
    en_us: App
`, { id: "app" });
  assert.equal(webui.web.port, 80);
  assert.equal(parseYaml(webui.compose).services.app.environment.URL, "http://localhost:${PORT}/");
  assert.throws(() => fromCasaOS("services: {}\n"), /no services/);
  assert.throws(() => fromCasaOS("services:\n  a:\n    image: x\n    environment:\n      K: $SOMETHING_ELSE\n    ports: ['80:80']\n", { id: "demo" }), /\$SOMETHING_ELSE/);
  assert.throws(() => fromCasaOS("services:\n  a:\n    image: x\n", { id: "demo" }), /which port its web page/);
  assert.throws(() => fromCasaOS("services:\n  a:\n    image: x\n    ports: ['80:80']\n"), /no usable id/);
  assert.throws(() => fromCasaOS("services:\n  a: &x\n    image: x\n"), /Can't read/);
});

// ---------------------------------------------------------------- the routes

test("routes: the dashboard's API, end to end with a fake Docker", async () => {
  const { store } = makeStore();
  const audits = [];
  const call = (method, path, body = {}, query = "") => appstoreRoute(store, { method, path, query: new URLSearchParams(query), readJson: async () => body,
                                                                                audit: (event, extra) => audits.push([event, extra]) });
  let r = await call("GET", "/");
  assert.equal(r.status, 200);
  assert.equal(r.json.docker.ok, true);
  assert.equal(r.json.docker.compose.kind, "plugin");
  assert.equal(r.json.docker.compose.cmd, undefined, "no argv in the API");
  assert.ok(r.json.apps.length >= 30 && r.json.apps.every((a) => a.compose === undefined), "the listing leaves the templates out");
  assert.equal(r.json.apps.find((a) => a.id === "excalidraw").supported, false);
  assert.deepEqual(r.json.categories, CATEGORIES);
  r = await call("GET", "/jellyfin");
  assert.ok(r.json.compose.includes("jellyfin/jellyfin"));
  assert.equal(r.json.app, null);
  r = await call("GET", "/jellyfin/plan", {}, `MEDIA_DIR=${encodeURIComponent("~/Films")}&lan=0&sub=movies`);
  assert.equal(r.status, 200, r.json.error);
  assert.equal(r.json.address, "https://movies.apps.example.com/");
  assert.equal(r.json.port, 20000);
  r = await call("GET", "/jellyfin/plan", {}, "MEDIA_DIR=relative");
  assert.equal(r.status, 400);
  r = await call("POST", "/jellyfin/install", { options: { MEDIA_DIR: "~/Films" } });
  assert.equal(r.status, 200, r.json.error);
  const jid = r.json.job.id;
  await store.job(jid).done;
  r = await call("GET", `/jobs/${jid}`, {}, "since=2");
  assert.equal(r.json.state, "done");
  assert.ok(r.json.lines.length > 0 && r.json.next > 2);
  assert.equal(r.json.result.publish.url, "https://jellyfin.apps.example.com");
  r = await call("GET", "/");
  assert.equal(r.json.installed[0].id, "jellyfin");
  assert.equal(r.json.apps.find((a) => a.id === "jellyfin").installed, "installed");
  r = await call("POST", "/jellyfin/stop");
  await store.job(r.json.job.id).done;
  r = await call("GET", "/jellyfin/logs", {}, "lines=10");
  assert.match(r.json.logs, /ready/);
  r = await call("GET", "/jellyfin/status");
  assert.equal(r.json.state, "missing");
  r = await call("GET", "/jellyfin/credentials");
  assert.deepEqual(r.json, { id: "jellyfin", user: null, password: null, generated: false, note: "Make the first account when you open it." });
  r = await call("POST", "/jellyfin/publish", { on: false });
  assert.equal(r.json.app.tunnel, null);
  r = await call("POST", "/jellyfin/uninstall", { keepData: true });
  await store.job(r.json.job.id).done;
  assert.equal(store.record("jellyfin").state, "removed");
  // the wrong method, the wrong app, a job that isn't there
  assert.equal((await call("GET", "/jellyfin/install")).status, 405);
  assert.equal((await call("POST", "/jellyfin/logs")).status, 405);
  assert.equal((await call("POST", "/")).status, 405);
  assert.equal((await call("GET", "/nope-not-here")).status, 404);
  assert.equal((await call("POST", "/nope-not-here/install")).status, 404);
  assert.equal((await call("GET", "/jobs/0123456789ab")).status, 404);
  assert.equal((await call("GET", "/Bad/../x")).status, 404);
  assert.equal((await call("POST", "/memos/stop")).status, 404, "not installed");
  assert.equal((await call("POST", "/memos/install", { options: { evil: "x" } })).status, 400);
  assert.equal((await appstoreRoute(store, { method: "POST", path: "/memos/install", readJson: async () => { throw new SyntaxError("Unexpected token"); } })).status, 400);
  assert.deepEqual(audits.map((a) => a[0]), ["app store: install", "app store: stop", "app store: address off", "app store: uninstall"]);
  assert.equal(audits[3][1].keepData, true);
});

test("routes: API keys need the addons scope to change apps (and to read their passwords)", () => {
  assert.equal(scopeFor("GET", "/appstore"), "read");
  assert.equal(scopeFor("GET", "/appstore/jellyfin/plan"), "read");
  assert.equal(scopeFor("POST", "/appstore/jellyfin/install"), "addons");
  assert.equal(scopeFor("POST", "/appstore/jobs/0123456789ab/cancel"), "addons");
  assert.equal(scopeFor("GET", "/appstore/jellyfin/credentials"), "addons");
});

// ---------------------------------------------------------------- the real runner (node, never docker)

test("the default runner: argv without a shell, lines as they come, ENOENT, a cancel", async () => {
  const lines = [];
  const r = await defaultRunner([process.execPath, "-e", "console.log('one'); console.error('two'); console.log(process.argv[1])", "$(not a shell)"],
                                { onLine: (l, w) => lines.push(`${w}:${l}`) });
  assert.equal(r.code, 0);
  assert.equal(r.stdout, "one\n$(not a shell)\n");
  assert.deepEqual(lines.sort(), ["stderr:two", "stdout:$(not a shell)", "stdout:one"]);
  await assert.rejects(defaultRunner(["/nonexistent/docker-xyz", "version"]), (e) => e.code === "ENOENT");
  const ac = new AbortController();
  const p = defaultRunner([process.execPath, "-e", "setTimeout(() => {}, 60000)"], { signal: ac.signal });
  setTimeout(() => ac.abort(), 100);
  const killed = await p;
  assert.notEqual(killed.code, 0);
  const slow = await defaultRunner([process.execPath, "-e", "setTimeout(() => {}, 60000)"], { timeout: 150 });
  assert.equal(slow.timedOut, true);
});

test("a broken catalog file or an odd data path doesn't stop the gate; it only disables the store", async () => {
  const root = tmp();
  writeFileSync(join(root, "bad.json"), "{ nope");
  const logs = [];
  const s = new AppStore({ dataDir: join(root, "data"), catalogFile: join(root, "bad.json"), log: (...a) => logs.push(a.join(" ")), run: fakeDocker().run });
  assert.equal(s.catalog().length, 0);
  assert.ok(logs.some((l) => /didn't load/.test(l)));
  const odd = new AppStore({ dataDir: join(root, "da:ta"), run: fakeDocker().run, listening: () => ({ tcp: new Set(), udp: new Set() }) });
  await assert.rejects(odd.plan("memos"), /can't use/);
  await assert.rejects(odd.install("memos"), /can't use/);
});

// ---------------------------------------------------------------- pictures
test("pictures: a logo and screenshots from the catalog, fetched once by the gate, kept, typed by what they are", async () => {
  const root = tmp();
  const cat = JSON.parse(readFileSync(CATALOG_FILE, "utf8"));
  const e = structuredClone(cat.apps.find((a) => a.id === "jellyfin"));
  e.media = { logo: "https://jellyfin.example/logo.svg", shots: [{ url: "https://jellyfin.example/home.png", caption: "Home", w: 1920, h: 1080, source: "https://jellyfin.example/docs" },
                                                                  { url: "https://jellyfin.example/broken.png" }] };
  const f = join(root, "cat.json");
  writeFileSync(f, JSON.stringify({ ...cat, apps: [e] }));
  assert.deepEqual(checkEntry(e), []);
  assert.ok(checkEntry({ ...e, media: { logo: "http://plain.example/x.png" } }).some((p) => /media.logo/.test(p)), "https only");
  assert.ok(checkEntry({ ...e, media: { shots: Array(7).fill({ url: "https://a.example/x.png" }) } }).some((p) => /media.shots/.test(p)), "six at most");
  const asked = [];
  const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(64)]);
  const fetchImpl = async (url) => {
    asked.push(url);
    const body = url.endsWith(".svg") ? Buffer.from('<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>') : url.endsWith("home.png") ? png : Buffer.from("<html>not found</html>");
    // raw.githubusercontent.com serves an SVG as text/plain: what it is decides, not what it's called
    return { ok: true, status: 200, headers: new Map([["content-type", url.endsWith(".svg") ? "text/plain; charset=utf-8" : "text/html"]]), arrayBuffer: async () => body };
  };
  const { store, data } = makeStore({ catalogFile: f });
  store.fetchImpl = fetchImpl;
  const view = store.catalogView(store.entry("jellyfin"));
  assert.match(view.logo, /^\/__gate\/api\/appstore\/media\/jellyfin\/logo\?v=[0-9a-f]{10}$/);
  assert.equal(view.shots.length, 2);
  assert.deepEqual({ ...view.shots[0], src: undefined }, { src: undefined, caption: "Home", w: 1920, h: 1080, from: "jellyfin.example" });
  const logo = await store.appMedia("jellyfin", "logo");
  assert.equal(logo.type, "image/svg+xml");
  const shot = await store.appMedia("jellyfin", "0");
  assert.equal(shot.type, "image/png");
  assert.equal(shot.buf.length, png.length);
  // kept: asking again fetches nothing
  await store.appMedia("jellyfin", "0"); await store.appMedia("jellyfin", "logo");
  assert.deepEqual(asked, ["https://jellyfin.example/logo.svg", "https://jellyfin.example/home.png"]);
  assert.ok(existsSync(join(data, "media", "jellyfin")));
  // a page that isn't a picture is refused, and not asked for again for a while
  await assert.rejects(store.appMedia("jellyfin", "1"), (err) => err.status === 502);
  await assert.rejects(store.appMedia("jellyfin", "1"), (err) => err.status === 502);
  assert.equal(asked.filter((u) => u.endsWith("broken.png")).length, 1);
  // only what the catalog says: no other key, no other app
  await assert.rejects(store.appMedia("jellyfin", "5"), (err) => err.status === 404);
  await assert.rejects(store.appMedia("jellyfin", "../x"), (err) => err.status === 404);
  await assert.rejects(store.appMedia("nope", "logo"), (err) => err.status === 404);
});
