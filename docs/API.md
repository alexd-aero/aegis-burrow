# The Aegis × Burrow API

Everything the dashboard and the `aegis` command line do, over HTTPS, with an API key.
Make keys in **Settings → Developer** (or `aegis keys create` on the machine).

```
https://<your dashboard>/__gate/v1/…
Authorization: Bearer aegis_<id>_<secret>        (or  X-Aegis-Key: aegis_…)
```

- Bodies and answers are JSON. Errors come as `{"error": "…"}` with the status:
  `400` bad request · `401` no key, wrong key, expired · `403` switched off, wrong address, or
  missing scope (then `need` names it) · `404` no such call · `413` body over 64 MB · `429` rate limit (`Retry-After`).
- Keys go in a header, never in a link. Aegis keeps only a SHA-256 of the secret: a lost key can't be shown
  again, only rolled (a new secret) or revoked.
- No key can see or make keys, change the login or single sign-on (`/sso`, [docs/SSO.md](SSO.md)), or reach a root job's password prompt, whatever its scopes.
  So a leaked key never locks you out: revoke it in Settings → Developer.
- Every change a key makes lands in Settings → Activity (`aegis audit`) with the key's name, and in the key's
  own activity list (Settings → Developer → Activity, `aegis keys log`).
- Signed in to the dashboard, the same calls work from its own pages: that is the playground in Settings → Developer.

## Scopes

| Scope | What it may do |
|---|---|
| `full` | Everything below, and every app. Same as you signed in (but no keys, no login). |
| `read` | Every `GET`. Any writing scope can read too. |
| `tunnels` | `/tunnels…`, `/ports`, `/module` (Burrow on or off) |
| `addons` | `/addons…`, `/x/<addon>/…` (an addon's own API), `/bridge…`, `/integrations…`, `/appstore…` (and an app's `/credentials`, even to read) |
| `machines` | `/fleet…` (Machine management) |
| `network` | `/cf…`, `/domains…`, `/dns`, `/relay…`, `/serveo`, `/shield…`, `/ipintel/<ip>` |
| `system` | anything else: `/update…`, `/themes…`, `/backdrops…`, `/prefs`, `/termix…`, `/notices…`, `/pack`, `/uptime…`, `/backups…` |
| `apps` | open apps behind the login with the key (below); no API calls on its own |

A key can also have: an expiry, a list of addresses or ranges it works from (`203.0.113.7`, `10.0.0.0/8`,
`2001:db8::/32`), and a rate limit (requests a minute, default 600, `0` = none).

## Opening apps with a key

With `full` or `apps`, the same header opens:

- **tunnels set to "login"** (and "password" ones): `curl https://app.example.com/ -H "Authorization: Bearer $AEGIS_KEY"`
- **apps under the dashboard** (Bulwark, Termix or Selkies Forge under a path)
- **Termix at the dashboard's root**, when it lives there

A key can open every app, or only the ones you pick (`tunnel:<port>`, `app:<id>`). Aegis takes the key off the
request before the app sees it; an app's own `Authorization` (Basic, its own tokens) passes through untouched.
WebSockets work the same way.

## Calls

`GET /__gate/v1/` (or `/whoami`) says who you are and what the key may do.

### Status
| Call | |
|---|---|
| `GET /overview` | version, login, domain(s), Burrow, Termix, Forge, updates: the `aegis status` block |
| `GET /status` | Burrow's engine: on, mode, tunnel counts |
| `GET /me` | what the dashboard's pages read: modules, apps, notices, update |
| `GET /audit` | the audit log (sign-ins, changes, with addresses) |
| `GET /notices` · `POST /notices/read {ids \| all}` · `POST /notices/clear` | the bell |

### Tunnels (Burrow)
| Call | |
|---|---|
| `GET /tunnels` | every tunnel, with its address, access, traffic, the domains it can live on |
| `POST /tunnels` | publish: `{port, name?, sub?, access?: "login"\|"password"\|"public", password?, domain?, targetHost?, targetPort?, scheme?}` |
| `GET /tunnels/<port>` | one tunnel, with its clients |
| `POST /tunnels/check-name` | would that address do? `{port?, sub, domain?, targetPort?}` -> `{ok, host, same, why}` |
| `POST /tunnels/check-target` | what answers there? `{host, port}` -> `{ok, up, ms, scheme, title, why}` |
| `PATCH /tunnels/<port>` | change: `{name, sub, access, password, enabled, domains, targetHost, targetPort, scheme, ipChecks, preserveHost}`. All or nothing: a refused edit changes nothing. `scheme` is `"http"`, `"https"` or `"auto"` (found out from the app, again whenever it comes back up). |
| `DELETE /tunnels/<port>` | unpublish |
| `POST /tunnels/<port>/kick {ip?}` | drop its clients (or one address) |
| `POST /tunnels/<port>/scan` | run every client through the IP checks |
| `GET /tunnels/<port>/fallback` · `POST …` | what your VPS serves when this machine is down |
| `GET /ports` | listening ports on this machine, for picking one |
| `GET /tunnels/naming` · `PUT /tunnels/naming` | record per tunnel, or one wildcard; where visitors arrive |
| `POST /module {burrow: bool}` | Burrow on or off |

Raw TCP and UDP (game servers, SSH, WireGuard, Minecraft) go through your VPS (Settings → Domain →
Your VPS; its agent 1.9+), which answers on the tunnel's public port: `<vps>:<publicPort>`, and
`<sub>.<zone>:<publicPort>` while the wildcard points at the VPS. No login is possible for raw TCP or
UDP, so such a tunnel is `"public"` or an allow-list of addresses, checked on the VPS before anything
reaches this machine, with limits on how many connect and how fast. The same routes take them; the
`<port>` is the key the tunnel got (70001…), and `GET /tunnels` lists them under `l4`, apart from the websites.

| Call | |
|---|---|
| `POST /tunnels` | `{kind: "tcp"\|"udp", publicPort, targetHost?, targetPort?, name?, sub?, access: "public"\|"allowlist", allow?: ["203.0.113.0/24", …], limits?: {maxSessions, perIp, newPerMin, pps}}` |
| `PATCH /tunnels/<key>` | any of those but `kind`, and `{enabled, resetStats}` |
| `GET /tunnels/<key>` | one, with who connected (`clientList`) |
| `GET /tunnels/l4` | all of them, with the VPS, its agent and the stream home: `{tunnels, vps, agent, link, defaults, note}` |

Each comes with `address`, `listener` (on the VPS: `state`, `error`, `open`, `conns`, `refused`,
`limited`, `offline`, `dropped`, bytes) and `live` (here: `open`, `total`, `bytesIn`, `bytesOut`, `last`).
Ports 80, 443, the VPS's SSH and the relay's own are never a tunnel's; one below 1024 is taken only
once the VPS says it's free there.

### Addons
| Call | |
|---|---|
| `GET /addons` · `GET /addons/updates` · `POST /addons/check` | installed, with updates |
| `POST /addons/add {source}` | add one from a link or a folder |
| `POST /addons/<id>/install\|update\|uninstall\|rollback\|check` | returns `{job}`; follow `GET /addons/jobs/<job id>` |
| `POST /addons/<id>/action {action}` | run one of its actions |
| `POST /addons/<id>/autorestart {on}` | restart it if it stops |
| `GET\|POST… /x/<id>/…` | the addon's own API (Burrow Pages, Bulwark…) |

Addons that need root answer `428` with what to send (`password`); a key can supply it like the dashboard does.

### App store (Docker apps)
| Call | |
|---|---|
| `GET /appstore` | the catalog, what's installed (with its state) and whether Docker is ready: `{docker: {ok, why?, fix?}, apps, installed, categories, arch}` |
| `GET /appstore/<id>` · `GET /appstore/<id>/plan?MEDIA_DIR=…&port=…&sub=…&lan=1&publish=0` | one app; what an install would do (port, compose.yml, warnings, blockers) |
| `POST /appstore/<id>/install {options}` | returns `{job}`; follow `GET /appstore/jobs/<job id>?since=N` (`POST …/cancel` stops it) |
| `POST /appstore/<id>/start\|stop\|restart\|update` · `POST /appstore/<id>/uninstall {keepData}` | returns `{job}` |
| `POST /appstore/<id>/publish {on, sub}` | its tunnel (access "login") on or off, or a new name |
| `GET /appstore/<id>/status` · `GET /appstore/<id>/logs?lines=N` · `GET /appstore/usage` | containers, recent logs, CPU and memory per app |
| `GET /appstore/<id>/credentials` | the first sign-in, when the app has one (a generated password comes from its `.env`) |

When Docker isn't there, isn't running or this user may not use it, changes answer `409` with `{ok: false, why, fix}`.

### Machines (Fleet)
| Call | |
|---|---|
| `GET /fleet` | linked machines and the hub |
| `POST /fleet/invite` · `POST /fleet/add` | link a machine (a one-time command), or add one by SSH |
| `GET\|PATCH\|DELETE /fleet/<m-id>` | one machine |
| `POST /fleet/<m-id>/probe\|verify\|install\|standby\|movegate\|termix` | probe, check, install an app, keep a standby copy… |
| `POST /fleet/transfer {app, from, to, mode, confirm}` · `POST /fleet/swap` | move or copy an app and its data |
| `GET /fleet/jobs/<id>` | follow a Fleet job |

### Network
| Call | |
|---|---|
| `GET /cf` · `POST /cf/login\|cancel\|link\|rename\|unlink` | the main domain through Cloudflare |
| `GET /domains` · `POST /domains` · `PATCH\|DELETE /domains/<zone>` · `POST /domains/<zone>/check` | other domains |
| `GET /relay` · `POST /relay/setup\|check\|forget` · `GET\|POST /relay/doctor` | your VPS relay |
| `GET /serveo` · `POST /serveo {on}` | the serveo link |
| `GET /shield` · `PUT /shield` · `POST /shield/ban\|unban\|allow\|disallow {ip}` · `GET /ipintel/<ip>` | the built-in shield |
| `GET /dns` | the domain's DNS records |

### System
| Call | |
|---|---|
| `GET /update` · `POST /update/check` · `POST /update/apply` | updates |
| `GET /update/versions` · `POST /update/rollback {version}` · `POST /update/hold {version}` | versions kept here |
| `GET /themes` · `POST /themes/inspect\|apply\|use\|remove` | Weft themes |
| `POST /prefs {title, home, sessionDays, lockout, modules, autoUpdate, …}` | preferences |
| `GET /termix` · `POST /termix/install\|remove` | Termix |
| `GET /pack` · `POST /pack` | the full pack |

### Uptime
Checks and alerts: every tunnel is a monitor by itself (`tunnel-<port>`, reading Burrow's own health), plus your own
`http` and `tcp` monitors (`m-…`, 200 at most). Down means `confirm` (2) failed checks in a row.
| Call | |
|---|---|
| `GET /uptime` | every monitor: state (`up`, `down`, `degraded`, `paused`, `pending`), response time, uptime % for 24h/7d/30d/90d, the last 60 response times, certificate |
| `POST /uptime {target, kind?, name?, interval?, timeout?, expect?: {status, keyword}, method?, insecure?, slowMs?, confirm?, certWarnDays?, enabled?}` | a new monitor (`kind` is `http` for an http(s):// target, else `tcp` for host:port) |
| `GET /uptime/<id>` · `PATCH /uptime/<id>` · `DELETE /uptime/<id>` | its history, hourly rollups, days and incidents; change it; remove it (a tunnel's is switched off) |
| `POST /uptime/<id>/check` | check it now |
| `GET /uptime/alerts` · `PUT /uptime/alerts {channels, quiet, remindMinutes}` | where alerts go besides the bell: `webhook`, `ntfy`, `discord`, `slack` (addresses come back masked) |
| `POST /uptime/alerts/test {id}` or `{channel: {kind, url}}` | send a test |

### Backups
The gate's own data and every App Store app (each stopped while it's copied, unless it says it needn't be), plus any
folders you add, in one encrypted file, to a disk (`local`), a linked machine over SSH (`ssh`) or S3-compatible storage
(`s3`: AWS, Backblaze B2, Wasabi, MinIO, R2). Daily, weekly or when asked; each target keeps its last N.
Changes need `system`; every `GET` works with `read`. Secrets never come back: the passphrase is `{"set": true}`, S3
keys come back masked, and a masked value sent back means "unchanged" (so `PUT` what `GET` gave you, edited).
| Call | |
|---|---|
| `GET /backups` | the passphrase (set or not), sources, targets (last run, next run, what's on each), history; `?fresh=1` lists remote targets again |
| `PUT /backups {passphrase?, tz?, compression?, notify?, sources?, targets?}` | the settings; `targets` is the whole list (an `id` keeps a target and what it doesn't send) |
| `POST /backups/run {target?}` | back up now (one target, or every one switched on): `{job}`; follow `GET /backups/jobs/<id>?since=N`, `POST …/cancel` stops it |
| `GET /backups/targets/<id>/backups` | the backups there, newest first, each with its manifest (read from its first 64 KB only) |
| `POST /backups/targets/<id>/test` · `DELETE /backups/targets/<id>/backups/<name>` | can Aegis write there? · remove one backup |
| `POST /backups/verify {target, name, passphrase?}` | open every chunk, read the archive to its end, compare with its summary: `{job}` |
| `POST /backups/restore {target, name, what, passphrase?}` | `what`: `app:<id>` (unpacked beside it, then stopped, swapped in, started), `gate` or `folders` (unpacked into `AEGIS_HOME/restores/…`; the gate is put in place by `aegis backups restore`, which stops it first) |

```jsonc
// PUT /backups
{
  "passphrase": "a long one you keep somewhere safe",   // 10+ characters; changing it keeps the old one for older backups
  "tz": "Europe/Berlin",                                // schedules' clock (null: this machine's)
  "compression": 6,                                     // gzip 0-9 (1 suits photo and video libraries)
  "notify": { "success": false },                       // failures always ring the bell
  "sources": { "gate": true, "appsDefault": true,
               "apps": { "immich": { "stop": true }, "it-tools": { "include": false } },
               "folders": ["/mnt/photos"] },
  "targets": [
    { "kind": "local", "name": "USB disk", "path": "/media/bob/backup/aegis",
      "schedule": { "every": "daily", "at": "03:30" }, "keep": { "last": 7, "daily": 7, "weekly": 4 } },
    { "kind": "ssh", "name": "NAS", "machine": "m-0a1b2c3d4e", "path": "~/aegis-backups",
      "schedule": { "every": "weekly", "at": "04:00", "day": 0 }, "keep": { "last": 4 } },
    { "kind": "s3", "name": "B2", "endpoint": "https://s3.us-west-004.backblazeb2.com", "bucket": "my-backups",
      "prefix": "pi/", "accessKeyId": "004…", "secretAccessKey": "K004…", "schedule": { "every": "manual" } }
  ]
}
// GET /backups -> targets[i]
{ "id": "t-3f9a0c1d", "name": "B2", "kind": "s3", "enabled": true, "endpoint": "https://s3.us-west-004.backblazeb2.com",
  "region": "us-west-004", "bucket": "my-backups", "prefix": "pi/", "style": "path",
  "accessKeyId": "0041…9abc", "secretAccessKey": "…Here", "hasSecret": true,
  "schedule": { "every": "daily", "at": "03:30", "day": 0 }, "keep": { "last": 7, "daily": 0, "weekly": 0 },
  "last": { "at": 1795232400000, "ok": true, "name": "aegis-pi-20261119T023000Z-0a1b2c3d-7f3e.abk", "size": 52428800,
            "files": 1234, "bytes": 81234567, "ms": 41000, "skipped": 0, "removed": 1, "reason": "schedule" },
  "next": 1795318200000, "backups": [{ "name": "…", "size": 52428800, "time": 1795232400000, "own": true, "manifest": { … } }] }
// POST /backups/restore {"target": "t-3f9a0c1d", "name": "aegis-pi-…abk", "what": "gate"} -> job result
{ "staged": "/home/bob/.local/share/aegis/restores/20261119-101500-gate", "files": 412, "bytes": 3456789,
  "command": "aegis backups restore --staged /home/bob/.local/share/aegis/restores/20261119-101500-gate" }
```

What the gate's backup leaves out of `data/` (it's rebuilt by itself, or belongs to something else): `apps/` (each app is
a source of its own), `backups/`, `control.sock`, `runtime.json`, `update/`, `favicons/`, `shield/feeds/`,
`fleet/swap`, `fleet/clone-*`, `fleet/move-*`, `fleet/*.tgz`, `cf/quick-home`, `addons/*/versions`, and anywhere:
`*.tmp`, `*.tmp.<n>`, `*.part`, `*.sock`, `*.log.<n>`, sockets and pipes. `config.json` and `secret.key` are in.

The file (`*.abk`): a 68-byte header (`AEGISBAK`, format 1, scrypt N/r/p and salt, chunk size, a random file id, a key
check), then a gzip-compressed tar (`manifest.json` first, `gate/`, `apps/<id>/`, `folders/<name>/`, `summary.json`
last) cut into 64 KiB chunks, each sealed with AES-256-GCM (its key from the passphrase: scrypt, then HKDF with the file
id; the header is every chunk's AAD; the last chunk is marked in its nonce, so a file cut short doesn't open).
With nothing but the file and the passphrase, a new machine restores it: `aegis backups restore --file backup.abk`.

## Examples

Ready-made clients and scripts are in [`examples/api`](../examples/api): curl, a Node.js client
(`aegis-api.mjs`, no packages) and a Python one (`aegis_api.py`, standard library only).

```sh
export AEGIS_URL=https://aegis.example.com AEGIS_KEY=aegis_…
curl -s $AEGIS_URL/__gate/v1/tunnels -H "Authorization: Bearer $AEGIS_KEY"
curl -s -X POST $AEGIS_URL/__gate/v1/tunnels -H "Authorization: Bearer $AEGIS_KEY" \
  -d '{"port": 8080, "name": "My app", "sub": "app", "access": "login"}'
```

## Managing keys

Only a signed-in person, or the machine's own user:

```sh
aegis keys                                     # list
aegis keys create "deploy bot" --scopes read,tunnels --expires 90
aegis keys create "home assistant" --read --ips 192.168.1.0/24 --rate 120
aegis keys create "everything" --full --apps all
aegis keys set "deploy bot" --apps 8080,termix --rate 0
aegis keys disable "deploy bot" | enable | roll | revoke   (revoke --all)
aegis keys off | on                            # the whole API
aegis keys log
```
