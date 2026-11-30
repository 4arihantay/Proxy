# ATProxy — project memory

ATProxy is a Windows proxy gateway for routing client traffic out through
region-specific egress (the bundled PAC pins India to 192.168.10.2:8080 and
USA to 192.168.10.3:8080). It has two owned halves and no third-party
dependencies (no Go modules, no npm packages).

## Components

- `atproxy-engine.exe` (Go 1.23+, `engine/`): authenticated HTTP forward
  proxy, HTTPS `CONNECT` tunnels, SOCKS5 (auto-detected on the same listener),
  web filters, per-account client ACLs, egress interface/bind-IP selection and
  an optional upstream HTTP/SOCKS5 gateway. HTTP `Upgrade`/WebSocket is
  rejected with 501. Engine version constant is 4.3.0. Since 4.3: DNS cache
  with singleflight (`engine/dnscache.go`), named-adapter egress binding
  re-resolved live at dial time (`engine/ifaces.go`), egress-pool member
  failover, honoured `logLevel` (`engine/loglevel.go`), and
  `/admin/health` + `/admin/metrics` liveness/counter endpoints.
- `panel/` (Node 22.13+, `node:sqlite`): zero-dependency control panel and
  PWA. Listens on 127.0.0.1:8090 by default. SQLite is the source of truth;
  it atomically regenerates `engine.config.json` and controls the engine
  through the loopback Admin API at 127.0.0.1:18080.
- `installer/`: IExpress setup/portable build, SHA-256 payload manifests,
  protected ACLs, `NT AUTHORITY\SYSTEM` scheduled task, firewall rules,
  one-time initial password, and transaction rollback. Since 4.3 it also
  registers `<Task>-Watchdog` (per-minute SYSTEM supervisor running
  `installer/watchdog.ps1`; panel-liveness only, strikes persisted in
  `ProgramData\ATProxy\watchdog-state.json`).
- `Sites/`: bundled domain lists and `proxy.pac`
  (`Generate-ProxyPac.ps1` regenerates it).

## Defaults / ports

| Thing | Value |
| --- | --- |
| Panel | `127.0.0.1:8090` (`bind`/`port`) |
| HTTP proxy | `0.0.0.0:8080` |
| SOCKS5 | `0.0.0.0:1080` |
| Engine admin | `127.0.0.1:18080` (must stay loopback) |
| Data | SQLite + mutable state in `dataDir` (installed: `C:\ProgramData\ATProxy`) |
| Timeouts | dial 15s, header 30s, idle 300s |
| Connection cap | 8192 (panel default since 4.3; old installs at 2048 are auto-raised once) |

## Request pipeline

1. Authenticate: `Proxy-Authorization` Basic against PBKDF2 account, or the
   most specific matching passwordless IP/subnet account. Timing-safe dummy
   verify, per-client throttle, protocol (HTTP/SOCKS) and allowed-port gates.
2. Filter: global block list (`globalBlockList`; the panel derives it from the
   DB list named `Block`, so quick-block works even when an older
   panel.config.json has no `globalBlockList` key), then every linked filter's block side (always
   enforced, even for `route` mode), then allow-mode whitelists. Multiple
   filters compose as union; one allow filter cannot be bypassed by a
   sibling block filter. `autoLease` opens a short discovery burst on a
   primary-domain match, but learning is bounded: only hosts inside the
   filter's declared cache zones, or under the base domain (eTLD+1) of the
   primary that opened the burst, are leased for the sliding session. A link
   clicked during a burst can never authorize an unrelated site — undeclared
   hosts stay blocked (`filter_not_allowed`) even while the burst is open.
   Google Images works because its asset zones (`*.gstatic.com`,
   `*.googleusercontent.com`, `*.googleapis.com`) are declared as cache
   wildcards on the live `Allow` filter, and the CW hub on the `USA` filter
   declares `*.fonts.bunny.net`, `*.cookielaw.org`, `*.digitalsmiths.net`,
   `*.branch.io`; undeclared CDNs must be added there (Filters view /
   dependent-cache quick rule). Block lists always win. The verdict carries the one filter that decided it
   (`CheckHostFiltered`), not every filter linked to the account.
3. Route: account/filter `gatewayId`, `egressPoolId` (sticky or round-robin),
   `interfaceIndex` socket binding, `outgoingIP` bind address, or default.
4. Destination guard: private/reserved addresses rejected unless
   `allowPrivateIPs`; policy is re-checked in `Dialer.Control` after DNS. That
   second check is lease-aware: the allow side accepts a host only when a
   filter rule named it or the host arrived on a dependent-domain lease
   (`cache_lease`), so a leased CDN is not silently re-denied at connect time
   while a bare `autoLease` still grants nothing by itself.
5. Dial and stream. The activity ring keeps 1000 rows / **5 minutes**, and
   capture is portal-gated: the panel refreshes a 120s TTL via
   `POST /admin/activity/monitor` while any signed-in browser polls
   `/api/overview` or `/api/status`; the watchdog sends `ttlSeconds: 0` after
   2 minutes with no portal polling, which stops capture and clears the ring
   (tile counters in `/admin/status` keep running regardless). Pinned egress
   never silently falls back unless the gateway sets `failoverDirect`.

## Panel behavior

- Views: Dashboard, Filters, Accounts, Settings, plus Lists, Network
  (gateways/pools/adapters), Maintenance, Monitor, and an activity drawer.
- Activity rows (dashboard mini-list, View-all cards) use full-box verdict
  coloring (`k-allowed` green / `k-blocked` red / `k-failed` amber /
  `k-active` blue); the old status dot was removed — keep the `k-${kind}`
  classes in app.js and styles.css in sync. Dashboard tiles also carry a
  `.mini-filter` pill naming the single filter that decided the request; it is
  empty when no one filter owns the verdict (global block list, port rule, or
  an allow-list miss shared by several filters). The dashboard fills the
  window height (`main` becomes a flex column at >= 820px and
  `#view-dashboard` grows to fill it, no magic chrome-height constant) and the
  activity card scrolls inside itself with up to `ACTIVITY_MEMORY_MAX` (24)
  rows.
- Quick rules (dashboard ✓, traffic dialog Allow/Block, dependent cache) always
  open `#quickRuleModal` and post an explicit `filterId`; only "global" block
  rules post without one. With two or more allow-mode filters an untargeted
  allow is a 400 `filter_required` instead of a silent global write, and the
  summary names hosts a linked `blockLists` file still denies.
- Dashboard counters (Requests, Blocked, Download, Upload) are per calendar
  day: `getEngineStatus()` subtracts a persisted `counterWindow` baseline and
  rolls it over on the first status read after local midnight (or when the
  engine restarts mid-day, whose lifetime totals start again at zero). The
  tiles carry a tooltip with the window start; never show the raw lifetime
  totals in the UI.
- Engine watchdog is health-aware (15s authenticated `/admin/health` probe,
  2 strikes -> restart, exponential backoff capped at 5 min, audited);
  `watchdogState` is exposed via `/api/overview`, `/api/metrics`, `/api/status`.
  A maintenance pass (6h + 90s after boot) prunes audit (90d/50k rows),
  attempts (30d) and backup files (10 newest per target), passes
  `PRAGMA wal_checkpoint(PASSIVE)`, and a startup preflight (~8s after boot,
  re-runnable via POST `/api/preflight`) checks data dir, engine binary/version
  handshake, filter dir, listeners, and adapter bindings; warnings surface in
  the dashboard ops banner.
- Panel config supports `trustedProxies` (array of IPs; X-Forwarded-For is
  honored only from those). Login lockout keys on the resolved client IP.
- Account password hashes: PBKDF2-SHA256 at 600000 iterations (engine dummy
  hash uses the same cost); panel login hash: scrypt with pinned
  N=16384,r=8,p=1. Existing hashes keep verifying (iteration count is stored
  in the hash string; range 10000..2000000 accepted).
- Egress bindings store the adapter name alongside the index (`interface_name`
  columns on gateways/web_filters, `interfaceName` in pool-member JSON);
  gateway/filter/pool mutations derive the name from a cached adapter scan and
  emit `interfaceName` into engine.config.json — requires engine >= 4.3
  (strict config decoder rejects unknown fields on older engines).
- Sessions are `HttpOnly; SameSite=Strict` cookies; only SHA-256 token
  digests and opaque session IDs are stored. Login throttling and temporary
  lockout. Password change supports forced enrollment.
- Requests accept only allowlisted Host authorities and loopback origins;
  mutations also require a safe Origin and Fetch Metadata. `allowedOrigins`
  adds exact reverse-proxy origins; `allowInsecureRemote` is opt-in.
- Every mutation is audited, wrapped in `commitChecked` (DB rollback if
  engine validation fails), then hot-reloaded. Listener changes return 409
  `restart_required`.
- Backups snapshot SQLite, panel config and engine config; restore validates
  a temporary image before swapping and reconciles engine state.
- Settings include TLS cert/key, autostart, firewall, logout-all, backups,
  offline PWA service worker.

## Data model (SQLite)

`settings`, `lists`, `entries`, `adapters`, `sessions`, `audit`, `backups`,
`attempts`, `gateways`, `web_filters`, `egress_pools`, `accounts`,
`schema_meta` with forward-only migrations in `panel/lib/db.js`.

## Security posture

- Panel stays on loopback; remote management is meant to go through a
  TLS-terminating reverse proxy on the same host.
- Engine admin requires a non-empty bearer token when not loopback; process
  ownership is checked by executable path; engine operations are serialized.
- Validation fails closed: invalid IP ranges, egress addresses, listeners,
  missing lists, malformed rules, and duplicate list names are rejected.
- Account hashes are never returned by the API; engine config secrets stay
  out of the static allowlist.
- `routeManagement: "auto"` lets the engine add/remove high-metric
  per-interface default routes (needs admin); `off` makes it fully standalone.

## Build / test

```powershell
go test -C .\engine ./...        # passes (incl. integration test: HTTP+CONNECT+SOCKS5+admin)
node --check .\panel\server.js   # syntax check
npm --prefix .\panel test        # spawns child processes
powershell -File .\installer\build.ps1
powershell -File .\installer\tests\validate.ps1   # 159 assertions pass
powershell -File .\installer\tests\artifact.ps1
```

`go test -race` needs cgo (Linux CI job `engine-race` covers it); this Windows
sandbox has no gcc. Rebuild the root binary with
`go build -C .\engine -o ..\atproxy-engine.exe .` after engine changes —
`deploy.ps1` and the panel's native payload check use it.

`installer/tests/lifecycle.ps1` must only run on an elevated, disposable VM.

## Environment notes / gotchas

- This copy is not a git repository.
- README says "ATProxy 4.3" and package/engine are 4.3.0 (aligned since 4.3).
- In the DSH Windows sandbox, Node test files that spawn children (api,
  bootstrap, engine native check) and symlink tests fail with EPERM; that is
  a sandbox boundary, not an app defect. Run them in a normal shell.
- `go test` needs a writable GOCACHE (e.g. `$env:GOCACHE` inside the repo).
- `deploy.ps1` is transactional since 4.3: builds the installer payload first
  (`installer\build.ps1`; `-SkipBuild` reuses it), then preflight (node --check
  all panel JS + engine -check against installed config) -> snapshot every payload file
  + panel.config.json into `C:\ProgramData\ATProxy\deploy-backups\<utc-stamp>`
  -> stop owned processes -> copy -> start scheduled task `ATProxy-736f130b`
  -> health gate (panel `/api/ping` + engine `/admin/health` accepts 200/401)
  -> automatic restore + re-verify on failure. Keep the 10 newest snapshots.
- `.ccode/fix-vpn-access.js` is a one-off repair that appends
  `7.0.0.0/24` to every account in the installed DB and engine config, then
  hot-reloads. Do not rerun casually.
- Never hand-edit `engine.config.json`; the panel regenerates it.
