'use strict';

// ATProxy 4.0 web control panel and engine orchestrator. Zero npm dependencies.

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const os = require('os');
const net = require('net');
const crypto = require('crypto');
const { execFile } = require('child_process');

// IExpress payloads are flat; the repository keeps the same modules in lib/.
function loadModule(name) {
  const library = path.join(__dirname, 'lib', name + '.js');
  if (fs.existsSync(library)) return require(library);
  return require(path.join(__dirname, 'atproxy-' + name + '.js'));
}

const store = loadModule('db');
const engineModule = loadModule('engine');
const authModule = loadModule('auth');
const loggingModule = loadModule('logging');
const staticModule = loadModule('static');
const validation = loadModule('validation');
const pacModule = loadModule('pac');
const backupModule = loadModule('backup');
const configModule = loadModule('config');
const { normalizeBatch, normalizeEntry } = loadModule('normalize');

const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8'));
const VERSION = String(pkg.version || '4.3.0');
const PANEL_DIR = __dirname;
const EXPLICIT_CONFIG_PATH = process.env.ATP_CONFIG_PATH ? path.resolve(process.env.ATP_CONFIG_PATH) : '';
let CONFIG_PATH = EXPLICIT_CONFIG_PATH || path.join(PANEL_DIR, 'panel.config.json');
const COOKIE = 'atproxy_session';

let config = {};
let DATA_DIR = '';
let LOG_PATH = '';
let logger = null;
let engine = null;
let tlsActive = false;
let allowedManagementOrigins = new Set();
let allowedManagementHosts = new Set();
let restoredEngineConfig = false;
let migrationReady = false;
let adminPrivilege = null;
let preflightResult = null;
let enginePreflight = null;
let lastPortalPollAt = 0;
let watchdogState = { failures: 0, lastCheck: 0, lastAction: 'idle', lastActionAt: 0, restarts: 0, nextRetryAt: 0 };

function watchdogBackoffMs(failures) {
  // 30s, 60s, 120s ... capped at 5 minutes: a machine that cannot boot the
  // engine must not be hammered by a restart loop every 15 seconds.
  return Math.min(300000, 30000 * Math.pow(2, Math.max(0, failures - 1)));
}

// Best-effort Windows Application event log entry so "the service died and the
// watchdog revived it" is visible to RMM/Event Viewer even when nobody has the
// panel open. Never throws, never blocks the caller.
function writeEventLog(message, entryType) {
  if (process.platform !== 'win32') return;
  const type = entryType === 'Error' ? 'Error' : 'Warning';
  const safe = String(message).replace(/[\r\n]+/g, ' ').slice(0, 800).replace(/'/g, "''");
  const script = "try { if (-not [System.Diagnostics.EventLog]::SourceExists('ATProxy')) { New-EventLog -LogName Application -Source ATProxy -ErrorAction Stop }; Write-EventLog -LogName Application -Source ATProxy -EntryType " + type + " -EventId 1001 -Message '" + safe + "' } catch {}";
  try {
    run(powershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], 8000).catch(() => {});
  } catch (err) { /* event log unavailable */ }
}

function httpError(message, statusCode, code) {
  const err = new Error(message);
  err.statusCode = statusCode || 400;
  err.code = code || 'invalid_request';
  return err;
}

// Signed-in portal polling is what keeps engine activity capture alive: the
// engine records the traffic list only while someone is actually watching
// (5-minute window), and the watchdog clears it when the portal goes idle.
function notePortalActivity() {
  lastPortalPollAt = Date.now();
  engine.refreshActivityTTL(120).catch(() => {});
}

function readConfig() {
  return configModule.readConfig(CONFIG_PATH, PANEL_DIR);
}

function resolveDataDir(cfg) {
  const configured = process.env.ATP_DATA_DIR || cfg.dataDir || path.join(PANEL_DIR, 'data');
  return path.resolve(configured);
}

function activateInstalledRuntimeConfig(initial) {
  // Explicit paths are used by source/development launches and tests. Installed
  // services keep the application tree read-only and persist mutable settings
  // beside the protected SQLite state instead.
  if (EXPLICIT_CONFIG_PATH) return initial;
  const dataDir = resolveDataDir(initial.config);
  const runtimePath = path.join(dataDir, 'panel.config.json');
  if (path.resolve(runtimePath) === path.resolve(CONFIG_PATH)) return initial;
  const installed = fs.existsSync(path.join(PANEL_DIR, '.atproxy-owner.json'));
  if (!fs.existsSync(runtimePath)) {
    if (!installed) return initial;
    backupModule.atomicWrite(runtimePath, JSON.stringify(initial.config, null, 2) + '\r\n');
  }
  const runtime = configModule.readConfig(runtimePath, PANEL_DIR);
  if (path.resolve(resolveDataDir(runtime.config)) !== path.resolve(dataDir) && !backupModule.hasPendingRestore(dataDir)) {
    throw new Error('Runtime panel configuration dataDir does not match the installation state');
  }
  CONFIG_PATH = runtimePath;
  return runtime;
}

function validateRuntimeConfigDataDir(candidate, expectedDataDir) {
  if (path.resolve(resolveDataDir(candidate)) !== path.resolve(expectedDataDir)) {
    throw new Error('Restored panel configuration dataDir does not match the installation state');
  }
}

function saveConfig() {
  backupModule.atomicWrite(CONFIG_PATH, JSON.stringify(config, null, 2) + '\r\n');
}

// Route management is automatic: interface selection is the only user-facing
// control. Legacy stored values are migrated to auto during startup.
function routeManagementSetting() {
  return 'auto';
}

function writeRouteManagementSetting(value) {
  if (value !== undefined && value !== null) validation.validateRouteManagement(value);
  store.settingSet('routeManagement', 'auto');
  return 'auto';
}

function isLoopbackBind(host) {
  if (host.toLowerCase() === 'localhost') return true;
  const family = net.isIP(host);
  return family === 4 ? host.startsWith('127.') : family === 6 && (host.toLowerCase() === '::1');
}

function configureTls() {
  const cert = config.tlsCert && fs.existsSync(config.tlsCert);
  const key = config.tlsKey && fs.existsSync(config.tlsKey);
  if (!!cert !== !!key) throw new Error('Both tlsCert and tlsKey are required');
  if ((config.tlsCert || config.tlsKey) && !(cert && key)) throw new Error('Configured TLS certificate/key files do not exist');
  tlsActive = !!(cert && key);
  if (!isLoopbackBind(config.bind) && !tlsActive && config.allowInsecureRemote !== true) {
    throw new Error('Non-loopback panel bind requires TLS; set allowInsecureRemote: true only for an explicitly trusted network');
  }
  configureManagementOrigins();
}

function configureManagementOrigins() {
  const scheme = tlsActive ? 'https' : 'http';
  const origins = new Set();
  // Loopback names are always safe defaults, including when the service is
  // bound to a wildcard interface.
  for (const host of ['localhost', '127.0.0.1', '[::1]']) origins.add(scheme + '://' + host + ':' + config.port);
  const bindHost = (config.bind || '127.0.0.1').toLowerCase();
  const unspecified = bindHost === '0.0.0.0' || bindHost === '::';
  if (!unspecified) {
    const host = bindHost.includes(':') && !bindHost.startsWith('[') ? '[' + bindHost + ']' : bindHost;
    origins.add(scheme + '://' + host + ':' + config.port);
  }
  try {
    const hostInfo = localHostInfo();
    if (hostInfo && hostInfo.hostname) origins.add(scheme + '://' + hostInfo.hostname.toLowerCase() + ':' + config.port);
    for (const ip of (hostInfo && hostInfo.ips) || []) {
      const host = ip.includes(':') && !ip.startsWith('[') ? '[' + ip + ']' : ip;
      origins.add(scheme + '://' + host + ':' + config.port);
    }
  } catch (_) {}
  for (const origin of config.allowedOrigins || []) origins.add(new URL(origin).origin);
  allowedManagementOrigins = origins;
  allowedManagementHosts = new Set([...origins].map((origin) => new URL(origin).host.toLowerCase()));
}

async function bootstrapPassword() {
  const storedHash = config.passwordHash;
  const blankHash = storedHash === undefined || storedHash === null || (typeof storedHash === 'string' && !storedHash.trim());
  const legacyPassword = config.password;
  if (blankHash && (legacyPassword === undefined || legacyPassword === null || legacyPassword === '')) {
    const password = crypto.randomBytes(18).toString('base64url');
    config.passwordHash = await authModule.hashPassword(password);
    config.forcePasswordChange = true;
    delete config.password;
    saveConfig();
    // Deliberately bypass console/log mirroring: this credential is shown once.
    process.stdout.write('ATProxy initial panel password (shown once): ' + password + '\n');
    return;
  }
  if (blankHash) {
    if (typeof legacyPassword !== 'string' || legacyPassword.length < 1 || legacyPassword.length > authModule.MAX_PASSWORD_LENGTH) {
      throw new Error('Invalid legacy panel password');
    }
    config.passwordHash = await authModule.hashPassword(legacyPassword, 1);
    delete config.password;
    saveConfig();
  }
  if (typeof config.passwordHash !== 'string' || !/^scrypt\$[a-f0-9]{32,128}\$[a-f0-9]{128}$/i.test(config.passwordHash)) {
    throw new Error('Invalid panel password hash');
  }
  if (Object.prototype.hasOwnProperty.call(config, 'password')) {
    delete config.password;
    saveConfig();
  }
  config.forcePasswordChange = config.forcePasswordChange === true;
}

// ------------------------------------------------------------- paths & files

const installDir = () => PANEL_DIR;
const filterDirPath = () => path.resolve(config.filterDir || path.join(PANEL_DIR, 'Sites'));

function isSafeFileName(name) {
  return typeof name === 'string' && /^[A-Za-z0-9 ._()&+-]{1,80}$/.test(name) &&
    !name.includes('..') && name !== '.' && name !== '..' && !/[\\/]/.test(name);
}

function filePathFor(name) {
  const base = name.replace(/\.txt$/i, '') + '.txt';
  const full = path.resolve(filterDirPath(), base);
  if (path.dirname(full) !== path.resolve(filterDirPath()) || path.basename(full) !== base) return null;
  return full;
}

function listFilePath(list) {
  if (!list || path.basename(list.file) !== list.file || /[\\/]/.test(list.file)) return null;
  return path.join(filterDirPath(), list.file);
}

function readListFile(file) {
  try { return fs.readFileSync(file, 'latin1'); } catch (err) { return ''; }
}

function backupFile(file, reason) {
  try {
    if (!file || !fs.existsSync(file)) return null;
    const dir = path.join(DATA_DIR, 'backups');
    fs.mkdirSync(dir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const target = path.join(dir, path.basename(file) + '.' + stamp + '.bak');
    fs.copyFileSync(file, target);
    store.backupAdd(path.basename(target), path.basename(file), reason || 'file write', fs.statSync(target).size);
    return target;
  } catch (err) {
    return null;
  }
}

function writeListFile(list, reason) {
  const full = listFilePath(list);
  if (!full) throw new Error('Unsafe list file path');
  fs.mkdirSync(path.dirname(full), { recursive: true });
  backupFile(full, reason || 'list write');
  const rows = store.entriesAll(list.id);
  const text = rows.map((row) => row.value + ';\r\n').join('');
  const temp = full + '.tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
  try {
    fs.writeFileSync(temp, text, 'latin1');
    fs.renameSync(temp, full);
  } finally {
    try { fs.unlinkSync(temp); } catch (err) { /* already renamed */ }
  }
  store.settingSet('pendingRestart', true);
  return rows.length;
}

// ------------------------------------------------------------- list helpers

function importLists(force) {
  const dir = filterDirPath();
  let names = [];
  try { names = fs.readdirSync(dir).filter((name) => /\.txt$/i.test(name) && isSafeFileName(name)); } catch (err) {
    return { ok: false, imported: 0, lists: 0, duplicates: 0, skipped: 0, files: 0, error: 'Filter folder not found: ' + dir };
  }
  let lists = 0;
  let imported = 0;
  let duplicates = 0;
  let skipped = 0;
  try {
    store.transaction(() => {
      for (const file of names) {
        const name = file.replace(/\.txt$/i, '');
        let list = store.listByName(name);
        if (!list) {
          list = store.listCreate(name, file);
          lists += 1;
        } else if (!force && store.entriesCount(list.id) > 0) {
          continue;
        }
        const results = normalizeBatch(readListFile(path.join(dir, file)), { allowSingleLabel: true });
        for (const item of results) {
          if (!item.ok) { skipped += 1; continue; }
          duplicates += Number(item.duplicates) || 0;
          if (store.entryAdd(list.id, item.value, item.value, item.kind)) imported += 1;
          else duplicates += 1;
        }
      }
    });
  } catch (err) {
    return { ok: false, imported: 0, lists: 0, duplicates: 0, skipped: 0, files: names.length, error: err.message };
  }
  return { ok: true, imported, lists, duplicates, skipped, files: names.length };
}

function pendingRestart() {
  return store.settingGet('pendingRestart', false);
}

async function finishListChange(reason, restartRequested, remoteClient) {
  const log = [];
  if (/^(india-sites|usa-sites)$/i.test(reason || '') && store.settingGet('regeneratePac', true)) log.push(...(await regeneratePac(remoteClient)));
  const shouldReload = typeof restartRequested === 'boolean' ? restartRequested : store.settingGet('restartLists', true);
  if (!shouldReload) {
    log.push('List saved to SQLite. Press Hot Reload Engine or enable auto-reload to activate changes.');
    return { ok: true, log };
  }
  const result = await engine.reloadEngine();
  return { ...result, log: log.concat(result.log || []) };
}

function listPayload(name) {
  const list = store.listByName(name);
  if (!list) return null;
  return {
    id: list.id,
    name: list.name,
    file: list.file,
    path: listFilePath(list),
    entries: store.entriesCount(list.id),
    updated: list.updated_at
  };
}

function listMeta(name) {
  const payload = listPayload(name);
  const list = store.listByName(name);
  if (!payload || !list) return null;
  const refs = [];
  for (const filter of store.webFiltersAll()) {
    if ((filter.lists || []).some((file) => file.toLowerCase() === list.file.toLowerCase())) {
      refs.push({ filter: filter.name, kind: filter.mode === 'allow' ? 'allow' : filter.mode === 'route' ? 'route' : 'block' });
    }
    if ((filter.blockedLists || []).some((file) => file.toLowerCase() === list.file.toLowerCase())) {
      refs.push({ filter: filter.name, kind: 'block' });
    }
  }
  for (const gw of store.gatewaysAll()) {
    if ((gw.lists || []).some((file) => file.toLowerCase() === list.file.toLowerCase())) {
      refs.push({ filter: 'Gateway: ' + gw.name, kind: 'gateway-route' });
    }
  }
  if (/^(block|blocked|blacklist)(\.|-|_|\s|$)/i.test(list.name)) refs.push({ filter: 'Global Block List', kind: 'global-block' });
  return Object.assign(payload, { referencedBy: refs });
}

function filterReferences() {
  const refs = {};
  for (const filter of store.webFiltersAll()) {
    for (const file of filter.lists || []) {
      const base = file.toLowerCase();
      (refs[base] = refs[base] || []).push({ filter: filter.name, kind: filter.mode === 'allow' ? 'allow-list' : filter.mode === 'route' ? 'route-list' : 'block-list' });
    }
    for (const file of filter.blockedLists || []) {
      const base = file.toLowerCase();
      (refs[base] = refs[base] || []).push({ filter: filter.name, kind: 'block-list' });
    }
  }
  for (const gw of store.gatewaysAll()) {
    for (const file of gw.lists || []) {
      const base = file.toLowerCase();
      (refs[base] = refs[base] || []).push({ filter: 'Gateway: ' + gw.name, kind: 'gateway-route' });
    }
  }
  return refs;
}

// ------------------------------------------------------------- adapters & gateways

function powershellPath() {
  if (process.platform === 'win32' && process.env.SystemRoot) {
    const full = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    if (fs.existsSync(full)) return full;
  }
  return 'powershell.exe';
}

function netmaskToPrefix(mask) {
  if (!mask || !net.isIPv4(mask)) return 24;
  let bits = 0;
  for (const octet of mask.split('.').map(Number)) {
    let v = octet & 0xff;
    while (v & 0x80) {
      bits += 1;
      v = (v << 1) & 0xff;
    }
  }
  return bits || 24;
}

function nativeNodeAdapters() {
  const raw = os.networkInterfaces() || {};
  const out = [];
  for (const [name, addrs] of Object.entries(raw)) {
    const ips = [];
    let mac = '';
    for (const addr of addrs || []) {
      if (!addr || addr.internal) continue;
      if (!mac && addr.mac && addr.mac !== '00:00:00:00:00:00') mac = addr.mac.toUpperCase().replace(/:/g, '-');
      const isV4 = addr.family === 'IPv4' || addr.family === 4;
      if (isV4 && addr.address && !String(addr.address).startsWith('169.254.') && addr.address !== '127.0.0.1') {
        ips.push({ ip: String(addr.address), prefix: netmaskToPrefix(addr.netmask) });
      }
    }
    if (ips.length) {
      out.push({
        name: String(name),
        index: 0,
        description: 'Active OS Network Interface',
        status: 'Up',
        mac,
        speed: '',
        gateways: [],
        ips
      });
    }
  }
  return out;
}

async function listAdapters() {
  const fallback = nativeNodeAdapters();
  if (process.platform !== 'win32') return { adapters: fallback };

  // Use .NET NetworkInterface (Win32 GetAdaptersAddresses) instead of slow/fragile
  // WMI Get-NetAdapter CDXML modules so InterfaceIndex, IPv4s, and Default Gateways
  // resolve in ~50ms even when WMI StandardCimv2 is unavailable or restricted.
  const script = [
    "$ErrorActionPreference='Stop';",
    "$nics = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.NetworkInterfaceType -ne 'Loopback' };",
    "$out = foreach ($n in $nics) {",
    "  $p = $n.GetIPProperties();",
    "  $idx = 0; try { $v4 = $p.GetIPv4Properties(); if ($v4) { $idx = [int]$v4.Index } } catch {}",
    "  $ips = @($p.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | ForEach-Object {",
    "    $ipStr = $_.Address.IPAddressToString;",
    "    if ($ipStr -notlike '169.254.*' -and $ipStr -ne '127.0.0.1') {",
    "      $plen = 24; try { if ($_.PrefixLength) { $plen = [int]$_.PrefixLength } } catch {}",
    "      [pscustomobject]@{ ip=$ipStr; prefix=$plen }",
    "    }",
    "  });",
    "  $gws = @($p.GatewayAddresses | Where-Object { $_.Address -and $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address.IPAddressToString -ne '0.0.0.0' } | ForEach-Object { $_.Address.IPAddressToString });",
    "  $spd = if ($n.Speed -ge 1000000000) { ([math]::Round($n.Speed / 1000000000, 1)).ToString() + ' Gbps' } elseif ($n.Speed -ge 1000000) { ([math]::Round($n.Speed / 1000000, 0)).ToString() + ' Mbps' } else { '' };",
    "  $mac = ($n.GetPhysicalAddress().GetAddressBytes() | ForEach-Object { $_.ToString('X2') }) -join '-';",
    "  if ($ips.Count -gt 0 -or [string]$n.OperationalStatus -eq 'Up') {",
    "    [pscustomobject]@{ name=[string]$n.Name; index=$idx; description=[string]$n.Description; status=[string]$n.OperationalStatus; mac=$mac; speed=$spd; gateways=$gws; ips=$ips }",
    "  }",
    "};",
    "if ($out) { @($out) | ConvertTo-Json -Depth 5 -Compress } else { '[]' }"
  ].join(' ');

  const result = await run(powershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], 12000);
  let parsedList = [];
  try {
    const parsed = JSON.parse((result.stdout || '').trim() || '[]');
    parsedList = Array.isArray(parsed) ? parsed : [parsed];
  } catch (err) {
    return { adapters: fallback, error: fallback.length ? null : (result.stderr || 'Could not read network adapters').trim() };
  }

  const byName = new Map();
  for (const adapter of parsedList) {
    if (!adapter || !adapter.name) continue;
    const item = {
      name: String(adapter.name || ''),
      index: Number(adapter.index) || 0,
      description: String(adapter.description || ''),
      status: String(adapter.status || 'Unknown'),
      mac: String(adapter.mac || ''),
      speed: String(adapter.speed || ''),
      gateways: Array.isArray(adapter.gateways) ? adapter.gateways.filter(Boolean).map(String) : [],
      ips: (adapter.ips || []).filter(Boolean).map((ipItem) => ({ ip: String(ipItem.ip), prefix: Number(ipItem.prefix) || 24 }))
    };
    byName.set(item.name.toLowerCase(), item);
  }
  // Merge native os.networkInterfaces() so no active IPv4 NIC is ever missed
  for (const fb of fallback) {
    const key = fb.name.toLowerCase();
    if (!byName.has(key)) {
      byName.set(key, fb);
    } else {
      const existing = byName.get(key);
      if (!existing.ips.length && fb.ips.length) existing.ips = fb.ips;
      if (!existing.mac && fb.mac) existing.mac = fb.mac;
    }
  }
  const adapters = [...byName.values()];
  adapters.sort((a, b) => (a.status === 'Up' ? 0 : 1) - (b.status === 'Up' ? 0 : 1) || (b.ips.length - a.ips.length) || a.name.localeCompare(b.name));
  return { adapters };
}

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const validBindIP = (value) => !value || value === '0.0.0.0' || IPV4.test(value);

// Cached adapter snapshot. Mutations derive the durable adapter NAME for a
// selected interface index from this cache so the engine can re-resolve the
// live index at dial time even if Windows renumbers adapters after a VPN
// reconnect. Refresh is best-effort: a stale snapshot is better than none.
let adapterCache = { at: 0, adapters: [], snapshot: null, error: null };

async function cachedAdapterSnapshot(maxAgeMs = 60000) {
  if (!adapterCache.snapshot || Date.now() - adapterCache.at > maxAgeMs) {
    try {
      const { adapters, error } = await listAdapters();
      adapterCache = {
        at: Date.now(),
        adapters: adapters || [],
        snapshot: validation.buildAdapterSnapshot(adapters || []),
        error: error || null
      };
    } catch (err) {
      adapterCache = { ...adapterCache, at: Date.now() };
    }
  }
  return adapterCache.snapshot;
}

function nameForBinding(snapshot, member) {
  try { return (snapshot && validation.adapterNameFor(snapshot, member)) || ''; } catch (err) { return ''; }
}

function attachAdapterNames(kind, data, snapshot) {
  // Only ever ADD a resolved name; an unresolvable binding keeps whatever the
  // DB layer already decided (stale name on unchanged index, cleared on change).
  if (kind === 'gateway' || kind === 'filter') {
    if (Number(data.interfaceIndex) > 0 && !data.interfaceName) {
      const bindIP = kind === 'gateway' ? data.bindIp : data.outgoingIp;
      const name = nameForBinding(snapshot, { interfaceIndex: data.interfaceIndex, bindIP });
      if (name) data.interfaceName = name;
    }
    return data;
  }
  for (const member of (data.members || [])) {
    if (Number(member.interfaceIndex) > 0 && !member.interfaceName) {
      const name = nameForBinding(snapshot, member);
      if (name) member.interfaceName = name;
    }
  }
  return data;
}

function adapterSummary() {
  const filters = store.webFiltersAll();
  const accounts = store.accountsAll();
  const gateways = store.gatewaysAll();
  const mapping = store.mappingAll();
  return Promise.resolve(listAdapters()).then(({ adapters, error }) => ({
    host: localHostInfo(),
    adapters,
    error: error || null,
    gateways,
    defaultGatewayId: Number(config.defaultGatewayId) || 0,
    filters: filters.map((filter) => {
      const users = accounts.filter((account) => Number(account.webFilterId) === Number(filter.id)).map((account) => account.username);
      return {
        id: filter.id,
        section: 'Filter' + String(filter.id).padStart(3, '0'),
        index: Number(filter.id) - 1,
        name: filter.name,
        mode: filter.mode,
        outgoingIP: filter.outgoingIp || '0.0.0.0',
        gatewayId: filter.gatewayId || 0,
        adapter: (mapping.filters && mapping.filters['Filter' + String(filter.id).padStart(3, '0')]?.adapter) || '',
        users
      };
    }),
    accounts: accounts.map((account) => ({
      id: account.id,
      username: account.username,
      ipLow: account.ipLow,
      ipHigh: account.ipHigh,
      networks: account.networks || [],
      webFilterId: account.webFilterId,
      outgoingIP: account.outgoingIp,
      gatewayId: account.gatewayId || 0,
      enabled: account.enabled
    })),
    listenerBind: config.httpListen || '0.0.0.0:8080',
    defaultOutgoingIP: config.defaultOutgoingIP || '0.0.0.0',
    allowPrivateIPs: !!config.allowPrivateIPs
  }));
}

async function applyAdapterMapping(body, previewOnly) {
  const incoming = body.mapping || {};
  if (!incoming || typeof incoming !== 'object' || Array.isArray(incoming)) throw httpError('Invalid adapter mapping');
  const filters = store.webFiltersAll();
  const accounts = store.accountsAll();
  const changes = [];
  for (const [filterKey, value] of Object.entries(incoming.filters || {})) {
    const match = String(filterKey).match(/^Filter(\d+)$/i) || String(filterKey).match(/^(\d+)$/);
    const filterId = match ? Number(match[1]) : 0;
    const filter = filters.find((item) => Number(item.id) === filterId);
    if (!filter) throw httpError('Unknown filter mapping: ' + filterKey);
    const targetIp = String((value && value.ip) || '').trim();
    if (targetIp && !validBindIP(targetIp)) throw httpError('Invalid IPv4 for ' + filter.name + ': ' + targetIp);
    const currentIp = filter.outgoingIp || '0.0.0.0';
    if (currentIp === targetIp) continue;
    changes.push({
      filterId,
      section: 'Filter' + String(filterId).padStart(3, '0'),
      filter: filter.name,
      adapter: (value && value.adapter) || '',
      from: currentIp,
      to: targetIp || '0.0.0.0',
      users: accounts.filter((account) => Number(account.webFilterId) === filterId).map((account) => account.username)
    });
  }
  const listenerTo = String((incoming.listener && incoming.listener.ip) || '').trim();
  const listenerFrom = config.defaultOutgoingIP || '0.0.0.0';
  if (listenerTo && listenerTo !== listenerFrom && !validBindIP(listenerTo)) throw httpError('Invalid listener outgoing IP: ' + listenerTo);
  if (previewOnly) {
    return {
      ok: true,
      preview: true,
      mapping: incoming,
      diff: { changes, listener: { from: listenerFrom, to: listenerTo || listenerFrom } },
      changedUsers: changes.reduce((sum, change) => sum + change.users.length, 0)
    };
  }
  const log = [];
  const oldDefault = config.defaultOutgoingIP;
  try {
    store.transaction(() => {
      for (const change of changes) {
        // Update only the filter's outgoingIp so accounts without an explicit
        // account-level override cleanly inherit their assigned filter's egress.
        store.webFilterUpdate(change.filterId, { outgoingIp: change.to });
        log.push('[Filter "' + change.filter + '"] outgoing IP: ' + change.from + ' → ' + change.to);
        store.mappingSet(change.section, change.adapter || '', change.to, change.from);
      }
      if (listenerTo && listenerTo !== listenerFrom) {
        config.defaultOutgoingIP = listenerTo;
        saveConfig();
      }
    });
  } catch (err) {
    config.defaultOutgoingIP = oldDefault;
    throw err;
  }
  if (listenerTo && listenerTo !== listenerFrom) log.push('[Engine Default Outgoing IP] ' + listenerFrom + ' → ' + listenerTo);
  if (changes.length || (listenerTo && listenerTo !== listenerFrom)) {
    store.auditAdd('network.apply', 'SQLite', changes.length + ' web filter(s) remapped');
    const reloaded = await engine.reloadEngine();
    log.push(...(reloaded.log || []));
    return { ...reloaded, changedUsers: changes.reduce((sum, change) => sum + change.users.length, 0), diff: { changes }, log };
  }
  log.push('No web filters needed a new outgoing address');
  return { ok: true, changedUsers: 0, diff: { changes }, log };
}

async function clearMapping(filterKey) {
  const match = String(filterKey).match(/^Filter(\d+)$/i) || String(filterKey).match(/^(\d+)$/);
  const filterId = match ? Number(match[1]) : 0;
  const filter = store.webFilterById(filterId);
  if (!filter) return { ok: false, statusCode: 404, error: 'Unknown filter' };
  const section = 'Filter' + String(filterId).padStart(3, '0');
  const saved = store.mappingAll().filters[section];
  const restore = (saved && saved.previous) || '0.0.0.0';
  const changed = store.accountsAll().filter((a) => Number(a.webFilterId) === filterId).length;
  store.webFilterUpdate(filterId, { outgoingIp: restore });
  store.mappingClear(section);
  store.auditAdd('network.clear', section, 'restored ' + restore + ' for filter ' + filter.name);
  const reloaded = await engine.reloadEngine();
  return { ...reloaded, restored: restore, changedUsers: changed, log: reloaded.log || [] };
}

function testGatewayConnectivity(gw, rawTarget) {
  const started = Date.now();
  let targetHost = '1.1.1.1';
  let targetPort = 443;
  if (typeof rawTarget === 'string' && rawTarget.trim()) {
    const parsed = validation.parseUpstreamAddr(rawTarget.trim(), 'test target');
    targetHost = parsed.host;
    targetPort = parsed.port;
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (ok, detail) => {
      if (settled) return;
      settled = true;
      resolve({ ok, latencyMs: Date.now() - started, type: gw.type, detail });
    };

    if (gw.type === 'direct') {
      const opts = { host: targetHost, port: targetPort };
      if (gw.bindIp && gw.bindIp !== '0.0.0.0') opts.localAddress = gw.bindIp;
      const socket = net.connect(opts);
      socket.setTimeout(4500);
      socket.once('connect', () => {
        const local = socket.localAddress || gw.bindIp || 'system-default';
        socket.destroy();
        finish(true, 'Connected via local address ' + local + ' to ' + targetHost + ':' + targetPort);
      });
      socket.once('timeout', () => {
        socket.destroy();
        finish(false, 'Timed out connecting via ' + (gw.bindIp || 'interface #' + gw.interfaceIndex) + ' to ' + targetHost + ':' + targetPort);
      });
      socket.once('error', (err) => {
        socket.destroy();
        const hint = err && err.code === 'EADDRNOTAVAIL'
          ? ' (IP ' + gw.bindIp + ' is not assigned to a local NIC on this Windows server — if it is another router/proxy on the LAN, set Gateway Type to Upstream HTTP or SOCKS5 Proxy instead)'
          : '';
        finish(false, (err.message || 'Direct bind failed') + hint);
      });
      return;
    }

    const upstream = validation.parseUpstreamAddr(gw.upstreamAddr, 'gateway upstream');
    const opts = { host: upstream.host, port: upstream.port };
    if (gw.bindIp && gw.bindIp !== '0.0.0.0') opts.localAddress = gw.bindIp;
    const socket = net.connect(opts);
    socket.setTimeout(5000);

    socket.once('timeout', () => {
      socket.destroy();
      finish(false, 'Timed out waiting for upstream ' + gw.type.toUpperCase() + ' gateway ' + gw.upstreamAddr);
    });
    socket.once('error', (err) => {
      socket.destroy();
      finish(false, 'Upstream ' + gw.type.toUpperCase() + ' gateway ' + gw.upstreamAddr + ' unreachable: ' + err.message);
    });

    if (gw.type === 'http') {
      socket.once('connect', () => {
        if (!rawTarget) {
          socket.destroy();
          finish(true, 'TCP reachable at upstream HTTP proxy ' + gw.upstreamAddr);
          return;
        }
        const auth = gw.username
          ? 'Proxy-Authorization: Basic ' + Buffer.from(gw.username + ':' + (gw.password || '')).toString('base64') + '\r\n'
          : '';
        const authority = (net.isIP(targetHost) === 6 ? '[' + targetHost + ']' : targetHost) + ':' + targetPort;
        socket.write('CONNECT ' + authority + ' HTTP/1.1\r\nHost: ' + authority + '\r\n' + auth + '\r\n');
        socket.once('data', (chunk) => {
          const line = chunk.toString('latin1').split('\r\n')[0] || '';
          socket.destroy();
          if (/^HTTP\/1\.[01]\s+2\d\d\b/i.test(line)) finish(true, 'HTTP CONNECT succeeded via ' + gw.upstreamAddr + ' (' + line + ')');
          else finish(false, 'Upstream HTTP proxy replied: ' + (line || 'unexpected response'));
        });
      });
      return;
    }

    // SOCKS5 handshake
    socket.once('connect', () => {
      const useAuth = !!gw.username;
      socket.write(useAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
      socket.once('data', (reply) => {
        if (reply.length < 2 || reply[0] !== 0x05) {
          socket.destroy();
          return finish(false, 'Invalid SOCKS5 greeting from ' + gw.upstreamAddr);
        }
        if (reply[1] === 0xff) {
          socket.destroy();
          return finish(false, 'SOCKS5 gateway ' + gw.upstreamAddr + ' rejected authentication methods');
        }
        if (reply[1] === 0x02) {
          const u = Buffer.from(gw.username || '', 'utf8');
          const p = Buffer.from(gw.password || '', 'utf8');
          const authPkt = Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]);
          socket.write(authPkt);
          socket.once('data', (authRep) => {
            socket.destroy();
            if (authRep.length >= 2 && authRep[1] === 0x00) {
              finish(true, 'SOCKS5 handshake + RFC 1929 auth succeeded at ' + gw.upstreamAddr);
            } else {
              finish(false, 'SOCKS5 RFC 1929 authentication failed at ' + gw.upstreamAddr);
            }
          });
          return;
        }
        socket.destroy();
        finish(true, 'SOCKS5 handshake succeeded at ' + gw.upstreamAddr);
      });
    });
  });
}

// ------------------------------------------------------------- legacy INI import

function parseIni(text) {
  const sections = [];
  let current = null;
  for (const rawLine of String(text).split(/\r?\n/)) {
    const line = rawLine.replace(/\s+$/, '');
    const header = line.match(/^\s*\[([^\]]+)\]\s*$/);
    if (header) { current = { name: header[1].trim(), entries: [] }; sections.push(current); continue; }
    if (!current) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    current.entries.push({ key: line.slice(0, eq).trim(), value: line.slice(eq + 1).trim() });
  }
  return sections.filter((section) => section.name);
}

function getEntry(section, key) {
  if (!section) return '';
  const found = section.entries.find((entry) => entry.key && entry.key.toLowerCase() === key.toLowerCase());
  return found ? found.value : '';
}

function readIniValue(file, section, key) {
  try {
    const sections = parseIni(fs.readFileSync(file, 'latin1'));
    return getEntry(sections.find((item) => item.name.toLowerCase() === section.toLowerCase()), key);
  } catch (err) { return null; }
}

function ensureDefaults() {
  let seeded = false;
  if (!store.webFiltersAll().length) {
    const allowList = store.listByName('Allow') ||
      store.listByName('Allow -Youtube') ||
      store.listAll().find((l) => !/^(block|blocked|blacklist)(\.|-|_|\s|$)/i.test(l.name) && store.entriesCount(l.id) > 0);
    const lists = allowList && store.entriesCount(allowList.id) > 0 ? [allowList.file] : [];
    const domains = [
      'google.com',
      'www.google.com',
      'gstatic.com',
      'www.gstatic.com',
      'googleapis.com',
      'ajax.googleapis.com'
    ];
    const wildcards = [
      '*.google.com',
      '*.gstatic.com',
      '*.googleapis.com',
      '*.speedtest.net'
    ];
    store.webFilterCreate({
      name: 'Default Allow',
      mode: 'allow',
      lists,
      domains,
      wildcards,
      outgoingIp: '0.0.0.0'
    });
    store.auditAdd('filter.create', 'Default Allow', 'seeded default web filter');
    seeded = true;
  }
  if (!store.accountsAll().length) {
    const defFilter = store.webFiltersAll()[0];
    store.accountCreate({
      username: 'Default LAN',
      passwordHash: '',
      ipLow: '192.168.10.1',
      ipHigh: '192.168.10.254',
      networks: ['127.0.0.1', '::1', '192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12'],
      webFilterId: defFilter ? defFilter.id : 0,
      outgoingIp: '0.0.0.0',
      allowedPorts: [80, 443, 8080, 8443],
      allowHttp: 1,
      allowSocks: 1,
      enabled: 1
    });
    store.auditAdd('account.create', 'Default LAN', 'seeded default LAN account');
    seeded = true;
  }
  return seeded;
}

function migrateLegacyIniIfNeeded() {
  if (store.settingGet('legacyMigrationDone', false)) return;
  const accPath = path.join(installDir(), 'AccInfo.ini');
  const ccpPath = path.join(installDir(), 'CCProxy.ini');
  const oldConfig = fs.existsSync(CONFIG_PATH) ? fs.readFileSync(CONFIG_PATH) : null;
  const oldConfigValues = Object.assign({}, config);
  try {
    store.transaction(() => {
    if (fs.existsSync(accPath)) {
      backupFile(accPath, 'legacy migration');
      const sections = parseIni(fs.readFileSync(accPath, 'latin1'));
      const filterSecs = sections.filter((section) => /^filter\d+$/i.test(section.name));
      const userSecs = sections.filter((section) => /^user\d+$/i.test(section.name));
      for (let index = 0; index < filterSecs.length; index++) {
        const section = filterSecs[index];
        const name = getEntry(section, 'Name') || 'Filter ' + String(index + 1).padStart(3, '0');
        if (store.webFiltersAll().some((filter) => filter.name === name)) continue;
        const enableSite = getEntry(section, 'EnableSiteFilter') === '1' || !!getEntry(section, 'SiteFilter');
        const siteFiles = getEntry(section, 'SiteFilter').split(';').map((item) => path.basename(item.trim().replace(/["\\]/g, ''))).filter(Boolean);
        for (const file of siteFiles) if (!store.listByName(file.replace(/\.txt$/i, ''))) throw new Error('Legacy filter references missing list ' + file);
        if (enableSite && !siteFiles.length) throw new Error('Legacy allow filter "' + name + '" has an empty allow policy');
        store.webFilterCreate({ name, mode: enableSite ? 'allow' : 'block', lists: siteFiles, outgoingIp: '0.0.0.0' });
      }
      for (let index = 0; index < userSecs.length; index++) {
        const section = userSecs[index];
        const username = getEntry(section, 'UserName') || 'User ' + String(index + 1).padStart(3, '0');
        if (store.accountByUsername(username)) continue;
        const rawPass = getEntry(section, 'Password') || '';
        const hasPass = getEntry(section, 'EnableUserPassword') === '1' && !!rawPass;
        const passwordHash = hasPass ? engineModule.hashAccountPassword(rawPass) : '';
        const ipLow = getEntry(section, 'IPAddressLow') || '';
        const ipHigh = getEntry(section, 'IPAddressHigh') || '';
        const range = validation.validateIPRange(ipLow, ipHigh);
        if (!hasPass && !range.restricted) throw new Error('Legacy account "' + username + '" has neither a password nor an IP restriction');
        const wfName = getEntry(section, 'WebFilter');
        const matchedFilter = store.webFiltersAll().find((filter) => filter.name === wfName);
        if (wfName && !matchedFilter) throw new Error('Legacy account "' + username + '" references missing filter "' + wfName + '"');
        store.accountCreate({
          username,
          passwordHash,
          ipLow,
          ipHigh,
          webFilterId: matchedFilter ? matchedFilter.id : 0,
          outgoingIp: validation.validateEgressIP(getEntry(section, 'OutgoingIP') || '0.0.0.0', 'legacy account egress IP'),
          allowedPorts: validation.validatePorts([80, 443, 8080, 8443]),
          enabled: getEntry(section, 'Enable') !== '0'
        });
      }
      store.auditAdd('migrate.legacy', 'AccInfo.ini', 'Imported ' + filterSecs.length + ' filters and ' + userSecs.length + ' accounts');
    }
    if (fs.existsSync(ccpPath)) {
      backupFile(ccpPath, 'legacy migration');
      const httpPort = readIniValue(ccpPath, 'Port', 'HTTP');
      const socksPort = readIniValue(ccpPath, 'Port', 'SOCKS');
      const bindIp = readIniValue(ccpPath, 'Networks', 'ServerBindIPAddress');
      const idleMin = parseInt(readIniValue(ccpPath, 'System', 'SocketIdleTimeout'), 10);
      if (httpPort && /^\d+$/.test(httpPort)) config.httpListen = validation.validateListen((bindIp && bindIp !== '0.0.0.0' ? bindIp : '0.0.0.0') + ':' + httpPort, 'HTTP listener');
      if (socksPort && /^\d+$/.test(socksPort)) config.socksListen = validation.validateListen((bindIp && bindIp !== '0.0.0.0' ? bindIp : '0.0.0.0') + ':' + socksPort, 'SOCKS listener');
      if (idleMin > 0) config.engineIdleSeconds = idleMin * 60;
      const defOut = readIniValue(ccpPath, 'OutgoinIP', 'HTTP');
      if (defOut && validBindIP(defOut)) config.defaultOutgoingIP = defOut;
      saveConfig();
    }
    ensureDefaults();
    store.auditAdd('migrate.legacy', 'SQLite', 'Legacy migration completed');
    store.settingSet('legacyMigrationDone', true);
    if (!restoredEngineConfig) engine.writeEngineConfig();
    });
  } catch (err) {
    Object.assign(config, oldConfigValues);
    if (oldConfig) backupModule.atomicWrite(CONFIG_PATH, oldConfig);
    throw err;
  }
}

// ------------------------------------------------------------- autostart / pac / firewall

async function regeneratePac(remoteClient) {
  const sitesDir = filterDirPath();
  const india = store.listByName('india-sites');
  const usa = store.listByName('usa-sites');
  const pac = pacModule.generatePac({
    config,
    remoteClient: remoteClient !== false,
    lists: {
      usa: usa ? store.entriesAll(usa.id).map((row) => row.value) : [],
      india: india ? store.entriesAll(india.id).map((row) => row.value) : []
    }
  });
  fs.mkdirSync(sitesDir, { recursive: true });
  const target = path.join(sitesDir, 'proxy.pac');
  const temp = target + '.tmp-' + process.pid;
  try { fs.writeFileSync(temp, pac, 'utf8'); fs.renameSync(temp, target); } finally { try { fs.unlinkSync(temp); } catch (err) { /* ignore */ } }
  return ['Generated ' + target + ' using the native PAC generator'];
}

async function isWindowsAdmin() {
  if (process.platform !== 'win32') return false;
  if (adminPrivilege) return adminPrivilege;
  adminPrivilege = run(powershellPath(), ['-NoProfile', '-NonInteractive', '-Command',
    "if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { 'true' } else { 'false' }"], 15000)
    .then((result) => result.ok && result.stdout.trim().toLowerCase() === 'true')
    .catch(() => false);
  return adminPrivilege;
}

async function requireAdmin() {
  if (!(await isWindowsAdmin())) throw httpError('Windows administrator privilege is required for this operation', 403, 'administrator_required');
}

async function autostartStatus() {
  const result = await run('schtasks.exe', ['/Query', '/TN', config.autostartTask, '/FO', 'LIST'], 12000);
  return { installed: result.ok, task: config.autostartTask };
}

async function setAutostart(enabled) {
  await requireAdmin();
  if (!enabled) {
    const result = await run('schtasks.exe', ['/Delete', '/TN', config.autostartTask, '/F'], 15000);
    if (!result.ok && !/not found|does not exist/i.test(result.stderr + result.stdout)) return { ok: false, error: 'Could not remove startup task: ' + (result.stderr || result.stdout).trim() };
    store.auditAdd('autostart.remove', config.autostartTask, result.ok ? 'removed' : 'not installed');
    return { ok: true, installed: false, log: [result.ok ? 'Startup task removed' : 'No startup task was installed'] };
  }
  const command = process.execPath;
  const args = '"' + path.join(PANEL_DIR, 'server.js') + '"';
  const userSid = config.autostartUserSid || 'S-1-5-18';
  const esc = (value) => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const xml = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>ATProxy</Author><Description>ATProxy panel and engine startup task.</Description></RegistrationInfo>
  <Triggers><BootTrigger><Enabled>true</Enabled><Delay>PT15S</Delay></BootTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>${userSid}</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>${esc(command)}</Command><Arguments>${esc(args)}</Arguments><WorkingDirectory>${esc(PANEL_DIR)}</WorkingDirectory></Exec></Actions>
</Task>`;
  const temp = path.join(DATA_DIR, 'atproxy-task.xml');
  fs.writeFileSync(temp, '\uFEFF' + xml, 'utf16le');
  let result = await run('schtasks.exe', ['/Create', '/TN', config.autostartTask, '/XML', temp, '/F'], 30000);
  if (!result.ok) {
    result = await run('schtasks.exe', ['/Create', '/TN', config.autostartTask, '/TR', '"' + command + '" ' + args, '/SC', 'ONSTART', '/RU', 'SYSTEM', '/RL', 'HIGHEST', '/F'], 30000);
  }
  try { fs.unlinkSync(temp); } catch (err) { /* ignore */ }
  store.auditAdd('autostart.set', config.autostartTask, result.ok ? 'installed' : 'failed');
  return { ok: result.ok, installed: result.ok, log: [result.ok ? 'Panel and engine will start automatically at boot' : 'Could not create the startup task: ' + (result.stderr || result.stdout).trim()] };
}

async function firewallStatus() {
  const ruleName = String(config.firewallRule || 'ATProxy Engine').replace(/'/g, "''");
  const script = "$r=@(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq '" + ruleName + "' -or $_.DisplayName -like 'ATProxy*' }); if($r.Count -gt 0){ $p=($r | Select-Object -ExpandProperty Profile -Unique) -join ','; 'true|' + $p } else { 'false|' }";
  const result = await run(powershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], 15000);
  const parts = (result.stdout || '').trim().split('|');
  return {
    installed: result.ok && parts[0].toLowerCase() === 'true',
    profile: parts[1] || '',
    rule: config.firewallRule
  };
}

async function setFirewall(enabled) {
  await requireAdmin();
  const name = String(config.firewallRule).replace(/'/g, "''");
  const program = engine.engineBinaryPath().replace(/'/g, "''");
  const script = enabled
    ? "$r=Get-NetFirewallRule -Name '" + name + "' -ErrorAction SilentlyContinue; if($r){Set-NetFirewallRule -Name '" + name + "' -Enabled True -Profile Any | Out-Null}else{New-NetFirewallRule -Name '" + name + "' -DisplayName 'ATProxy Engine' -Direction Inbound -Action Allow -Program '" + program + "' -Profile Any | Out-Null}"
    : "$r=Get-NetFirewallRule -Name '" + name + "' -ErrorAction SilentlyContinue; if($r){Disable-NetFirewallRule -Name '" + name + "'}";
  const result = await run(powershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], 30000);
  return { ok: result.ok, enabled, ...(result.ok ? {} : { error: (result.stderr || result.stdout).trim() || 'Firewall update failed' }) };
}

// ------------------------------------------------------------- helpers / backups / logs

function run(command, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(command, args, { timeout: timeoutMs || 20000, windowsHide: true, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ ok: !err, code: err && typeof err.code === 'number' ? err.code : err ? 1 : 0, stdout: (stdout || '').toString(), stderr: (stderr || '').toString() });
    });
  });
}

function listBackups() {
  return store.backupList().map((row) => ({ id: row.id, name: row.file, target: row.target, reason: row.reason, size: row.size, modified: row.ts }));
}

function readPanelLog(limit) {
  try { return loggingModule.redact(fs.readFileSync(LOG_PATH, 'latin1').slice(-Math.min(Math.max(Number(limit) || 12000, 0), 65536))); } catch (err) { return ''; }
}

function auditPayload(limit) {
  return store.auditList(limit).map((row) => ({
    ...row,
    actor: loggingModule.redact(row.actor),
    action: loggingModule.redact(row.action),
    target: loggingModule.redact(row.target),
    detail: loggingModule.redact(row.detail)
  }));
}

// ------------------------------------------------------------- validation

function stringArray(value, label, maximum) {
  if (!Array.isArray(value)) throw httpError(label + ' must be an array');
  if (value.length > (maximum || 1000)) throw httpError(label + ' has too many entries');
  return value.map((item) => {
    if (typeof item !== 'string' || !item.trim() || item.length > 255) throw httpError('Invalid entry in ' + label);
    return item.trim();
  });
}

function entryInputText(body) {
  if (body.values !== undefined) {
    if (!Array.isArray(body.values) || body.values.some((value) => typeof value !== 'string')) {
      throw httpError('Entry values must be an array of strings');
    }
    return body.values.join('\n');
  }
  if (body.text !== undefined && typeof body.text !== 'string') throw httpError('Entry text must be a string');
  return body.text || '';
}

function normalizeRule(value, label) {
  const result = normalizeEntry(value);
  if (!result.ok) throw httpError('Invalid ' + label + ': ' + value);
  return result.value;
}

function resolveOptionalGatewayId(value) {
  if (value === '' || value == null) return 0;
  if (typeof value !== 'number' && (typeof value !== 'string' || !/^\d+$/.test(value))) {
    throw httpError('Unknown or invalid gatewayId');
  }
  const id = Number(value);
  if (!Number.isInteger(id) || id < 0 || (id && !store.gatewayById(id))) {
    throw httpError('Unknown or invalid gatewayId');
  }
  return id;
}

function validateGatewayInput(body, existing) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw httpError('Invalid gateway payload');
  const has = (key) => Object.prototype.hasOwnProperty.call(body, key);
  const name = has('name') ? body.name : existing ? existing.name : '';
  if (typeof name !== 'string' || !name.trim() || name.trim().length > 120) {
    throw httpError('Gateway name is required and must be at most 120 characters');
  }
  const trimmedName = name.trim();
  const conflict = store.gatewayByName(trimmedName);
  if (conflict && (!existing || Number(conflict.id) !== Number(existing.id))) {
    throw httpError('Gateway "' + trimmedName + '" already exists', 409, 'duplicate_gateway');
  }
  const rawType = has('type') ? body.type : existing ? existing.type : 'direct';
  if (typeof rawType !== 'string' || !['direct', 'http', 'socks5'].includes(rawType.trim().toLowerCase())) {
    throw httpError('Gateway type must be direct, http, or socks5');
  }
  const type = rawType.trim().toLowerCase();

  for (const boolKey of ['enabled', 'failoverDirect', 'clearPassword']) {
    if (has(boolKey) && typeof body[boolKey] !== 'boolean') throw httpError(boolKey + ' must be boolean');
  }
  const enabled = has('enabled') ? body.enabled : existing ? existing.enabled : true;
  const failoverDirect = has('failoverDirect') ? body.failoverDirect : existing ? existing.failoverDirect : false;

  const rawBindIp = has('bindIp') ? body.bindIp : has('bind_ip') ? body.bind_ip : existing ? existing.bindIp : '';
  const checkedBind = validation.validateEgressIP(typeof rawBindIp === 'string' ? rawBindIp : String(rawBindIp ?? ''), 'gateway bind IP');
  const bindIp = checkedBind === '0.0.0.0' || checkedBind === '::' ? '' : checkedBind;

  let interfaceIndex = existing ? Number(existing.interfaceIndex) || 0 : 0;
  if (has('interfaceIndex')) {
    const rawIf = body.interfaceIndex === '' || body.interfaceIndex == null ? 0 : body.interfaceIndex;
    if (typeof rawIf === 'string' && /^\d+$/.test(rawIf.trim())) interfaceIndex = Number(rawIf.trim());
    else if (typeof rawIf === 'number' && Number.isInteger(rawIf)) interfaceIndex = rawIf;
    else throw httpError('interfaceIndex must be a non-negative integer');
    if (interfaceIndex < 0 || interfaceIndex > 65535) throw httpError('interfaceIndex must be between 0 and 65535');
  }

  let upstreamAddr = existing ? existing.upstreamAddr || '' : '';
  if (has('upstreamAddr')) {
    if (typeof body.upstreamAddr !== 'string') throw httpError('upstreamAddr must be a string');
    upstreamAddr = body.upstreamAddr.trim();
  }
  if (type === 'http' || type === 'socks5') {
    upstreamAddr = validation.validateUpstreamAddr(upstreamAddr, 'gateway upstream proxy');
  } else {
    upstreamAddr = '';
    if (!bindIp && interfaceIndex <= 0) {
      throw httpError('Direct gateway requires a local Bind IP or Windows Interface Index');
    }
  }

  let username = existing ? existing.username || '' : '';
  if (has('username')) {
    if (typeof body.username !== 'string' || body.username.length > 255) throw httpError('Invalid gateway username');
    username = body.username.trim();
  }
  let password;
  if (has('password')) {
    if (typeof body.password !== 'string' || body.password.length > 1024) throw httpError('Invalid gateway password');
    password = body.password;
  }

  let lists = existing && Array.isArray(existing.lists) ? existing.lists.slice() : [];
  if (has('lists')) {
    const requested = stringArray(body.lists, 'Gateway route lists', 200);
    const known = new Map(store.listAll().map((list) => [list.file.toLowerCase(), list.file]));
    lists = requested.map((file) => {
      const canonical = known.get(file.toLowerCase());
      if (!canonical) throw httpError('Unknown gateway route list: ' + file);
      return canonical;
    });
  }

  let domains = existing && Array.isArray(existing.domains) ? existing.domains.slice() : [];
  if (has('domains')) {
    const rawDomains = Array.isArray(body.domains)
      ? stringArray(body.domains, 'Gateway route domains', 500)
      : typeof body.domains === 'string'
        ? body.domains.split(/[,\n\r;|]+/).map((s) => s.trim()).filter(Boolean)
        : (() => { throw httpError('Gateway domains must be an array or string'); })();
    domains = rawDomains.map((item) => normalizeRule(item, 'gateway route domain'));
  }

  let priority = existing ? Number(existing.priority) || 100 : 100;
  if (has('priority')) {
    const p = typeof body.priority === 'string' && /^\d+$/.test(body.priority.trim()) ? Number(body.priority.trim()) : body.priority;
    if (typeof p !== 'number' || !Number.isInteger(p) || p < 1 || p > 10000) throw httpError('Gateway priority must be between 1 and 10000');
    priority = p;
  }

  return {
    name: trimmedName,
    type,
    enabled,
    bindIp,
    interfaceIndex,
    upstreamAddr,
    username,
    ...(password !== undefined ? { password } : {}),
    ...(body.clearPassword === true ? { clearPassword: true } : {}),
    lists,
    domains,
    failoverDirect,
    priority
  };
}

// Distinguishes "field not submitted" (keep the stored value) from "field
// submitted as empty" (explicit clear). Body keys are checked with hasOwnProperty
// so null/''/0 survive as deliberate values.
function pickSubmitted(body, keys) {
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(body, key)) return { value: body[key], submitted: true };
  }
  return { value: undefined, submitted: false };
}

function resolvePoolReference(value) {
  if (value === '' || value === null || value === undefined || Number(value) === 0) return 0;
  if (typeof value !== 'number' && (typeof value !== 'string' || !/^\d+$/.test(value))) {
    throw httpError('Unknown or invalid egressPoolId');
  }
  const id = Number(value);
  if (!Number.isInteger(id) || id < 0) throw httpError('Unknown or invalid egressPoolId');
  if (id && !store.poolById(id)) throw httpError('Unknown or invalid egressPoolId: ' + id);
  return id;
}

// Adapters are enumerated asynchronously; writers pass the snapshot they already
// fetched so a single request never shells out to PowerShell twice.
function egressWarnings(snapshot, entries) {
  if (!snapshot || (!snapshot.hasIndexes && !snapshot.hasIPs)) return [];
  const warnings = [];
  for (const entry of entries) {
    for (const warning of validation.assessEgressBinding(entry.value, snapshot, entry.label)) warnings.push(warning);
  }
  return warnings;
}

function validateFilterInput(body, existing, adapterSnapshot) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw httpError('Invalid filter payload');
  const has = (key) => Object.prototype.hasOwnProperty.call(body, key);
  const name = body.name !== undefined ? body.name : existing ? existing.name : '';
  if (typeof name !== 'string' || !name.trim() || name.trim().length > 120) throw httpError('Filter name is required and must be at most 120 characters');
  const normalizedName = name.trim();
  const mode = has('mode') ? body.mode : existing ? existing.mode : '';
  if (mode !== 'allow' && mode !== 'block' && mode !== 'route') throw httpError('Filter mode must be allow, block, or route');
  const known = new Map(store.listAll().map((list) => [list.file.toLowerCase(), list.file]));
  let lists = existing ? existing.lists.slice() : [];
  if (body.lists !== undefined) {
    const requested = stringArray(body.lists, 'Filter lists', 200);
    lists = requested.map((file) => {
      const canonical = known.get(file.toLowerCase());
      if (!canonical) throw httpError('Unknown filter list: ' + file);
      return canonical;
    });
  }
  // blockedLists/blockLists are aliases of the same stored column: accept both
  // spellings, never drop the block policy because one key was named differently.
  const blockedListsInput = pickSubmitted(body, ['blockedLists', 'blockLists', 'blocked_lists', 'block_lists']);
  let blockedLists = existing && Array.isArray(existing.blockedLists) ? existing.blockedLists.slice() : [];
  if (blockedListsInput.submitted) {
    const requested = stringArray(blockedListsInput.value, 'Filter blocked lists', 200);
    blockedLists = requested.map((file) => {
      const canonical = known.get(file.toLowerCase());
      if (!canonical) throw httpError('Unknown filter blocked list: ' + file);
      return canonical;
    });
  }
  const normalizeValues = (keys, label) => {
    const picked = pickSubmitted(body, keys);
    if (!picked.submitted) return existing && Array.isArray(existing[label.store]) ? existing[label.store].slice() : [];
    const seen = new Set();
    const result = [];
    for (const raw of stringArray(picked.value, label.name)) {
      const val = normalizeRule(raw, label.name);
      const lower = val.toLowerCase();
      if (!seen.has(lower)) {
        seen.add(lower);
        result.push(val);
      }
    }
    return result;
  };
  const domains = normalizeValues(['domains'], { name: 'filter domain', store: 'domains' });
  const wildcards = normalizeValues(['wildcards'], { name: 'filter wildcard', store: 'wildcards' });
  const blockedDomains = normalizeValues(['blockedDomains', 'blockDomains', 'blocked_domains', 'block_domains'], { name: 'blocked domain', store: 'blockedDomains' });
  const blockedWildcards = normalizeValues(['blockedWildcards', 'blockWildcards', 'blocked_wildcards', 'block_wildcards'], { name: 'blocked wildcard', store: 'blockedWildcards' });
  const cacheDomains = normalizeValues(['cacheDomains', 'cache_domains'], { name: 'cache domain', store: 'cacheDomains' });
  const cacheWildcards = normalizeValues(['cacheWildcards', 'cache_wildcards'], { name: 'cache wildcard', store: 'cacheWildcards' });
  // The per-domain lease timer is its own value: it is never derived from (or
  // overwritten by) the session timer.
  const cacheTtlInput = pickSubmitted(body, ['cacheTTL', 'cacheTtl', 'cache_ttl', 'cacheTtlSeconds']);
  let cacheTTL = existing && Number(existing.cacheTTL) > 0 ? Number(existing.cacheTTL) : 60;
  if (cacheTtlInput.submitted) {
    const rawTtl = Number(cacheTtlInput.value);
    if (!Number.isInteger(rawTtl) || rawTtl < 5 || rawTtl > 86400) {
      throw httpError('Cache lease timer must be an integer between 5 and 86400 seconds');
    }
    cacheTTL = rawTtl;
  }
  let cacheBurstTTL = existing && existing.cacheBurstTTL ? existing.cacheBurstTTL : 15;
  const burstInput = pickSubmitted(body, ['cacheBurstTTL', 'cacheBurstTtl', 'cache_burst_ttl']);
  if (burstInput.submitted) {
    const rawBurst = Number(burstInput.value);
    if (!Number.isInteger(rawBurst) || rawBurst < 5 || rawBurst > 3600) {
      throw httpError('Discovery burst timer must be an integer between 5 and 3600 seconds');
    }
    cacheBurstTTL = rawBurst;
  }
  let cacheSessionTTL = existing && existing.cacheSessionTTL ? existing.cacheSessionTTL : 1800;
  const sessionInput = pickSubmitted(body, ['cacheSessionTTL', 'cacheSessionTtl', 'cache_session_ttl']);
  if (sessionInput.submitted) {
    const rawSess = Number(sessionInput.value);
    if (!Number.isInteger(rawSess) || rawSess < 10 || rawSess > 86400) {
      throw httpError('Session cache timer must be an integer between 10 and 86400 seconds');
    }
    cacheSessionTTL = rawSess;
  }
  const needsEntries = mode === 'allow' || mode === 'route';
  const modeLabel = mode === 'route' ? 'Route' : 'Allow';
  if (needsEntries && !lists.length && !domains.length && !wildcards.length) throw httpError(modeLabel + ' filter requires at least one list, domain, or wildcard');
  for (const file of lists) {
    const list = store.listAll().find((item) => item.file === file);
    if (!list) throw httpError('Unknown filter list: ' + file);
    if (needsEntries && store.entriesCount(list.id) === 0) throw httpError(modeLabel + ' filter list is empty or missing: ' + file);
  }
  const outgoingInput = pickSubmitted(body, ['outgoingIp', 'outgoing_ip', 'outgoingIP']);
  const outgoingIp = validation.validateEgressIP(
    outgoingInput.submitted ? outgoingInput.value : existing ? existing.outgoingIp : '0.0.0.0',
    'filter egress IP');
  const autoLeaseInput = pickSubmitted(body, ['autoLease', 'auto_lease']);
  const autoLease = autoLeaseInput.submitted
    ? Boolean(autoLeaseInput.value)
    : existing && existing.autoLease !== undefined ? Boolean(existing.autoLease) : true;
  const interfaceInput = pickSubmitted(body, ['interfaceIndex', 'interface_index']);
  const interfaceIndex = validation.validateInterfaceIndex(
    interfaceInput.submitted ? interfaceInput.value : existing ? existing.interfaceIndex : 0, 'filter interfaceIndex');
  const gatewayInput = pickSubmitted(body, ['gatewayId', 'gateway_id']);
  const gatewayId = gatewayInput.submitted
    ? resolveOptionalGatewayId(gatewayInput.value)
    : existing ? Number(existing.gatewayId) || 0 : 0;
  const poolInput = pickSubmitted(body, ['egressPoolId', 'egress_pool_id', 'egressPool', 'poolId']);
  const egressPoolId = poolInput.submitted
    ? resolvePoolReference(poolInput.value)
    : existing ? Number(existing.egressPoolId) || 0 : 0;
  const warnings = egressWarnings(adapterSnapshot, [
    { label: 'Filter egress', value: { interfaceIndex, bindIP: outgoingIp } }
  ]);
  return { name: normalizedName, mode, lists, blockedLists, domains, wildcards, blockedDomains, blockedWildcards, cacheDomains, cacheWildcards, cacheTTL, cacheBurstTTL, cacheSessionTTL, autoLease, outgoingIp, interfaceIndex, gatewayId, egressPoolId, warnings };
}

function validateAccountInput(body, existing, adapterSnapshot) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw httpError('Invalid account payload');
  const has = (key) => Object.prototype.hasOwnProperty.call(body, key);
  if (has('passwordHash') || has('password_hash')) {
    throw httpError('Account password hashes cannot be supplied through the API');
  }
  const username = has('username') ? body.username : existing ? existing.username : '';
  if (typeof username !== 'string' || !username.trim() || username.trim().length > 100) throw httpError('Account username is required and must be at most 100 characters');
  let password = '';
  if (has('password')) {
    if (typeof body.password !== 'string' || body.password.length > authModule.MAX_PASSWORD_LENGTH) throw httpError('Invalid account password length');
    password = body.password;
  }
  const hasPassword = !!password || !!(existing && existing.hasPassword);
  const range = validation.validateIPRange(
    has('ipLow') ? body.ipLow : existing ? existing.ipLow : '',
    has('ipHigh') ? body.ipHigh : existing ? existing.ipHigh : ''
  );
  const networks = has('networks')
    ? validation.validateNetworks(body.networks, { passwordless: !hasPassword })
    : existing && Array.isArray(existing.networks) && existing.networks.length
      ? validation.validateNetworks(existing.networks, { passwordless: !hasPassword })
      : [];
  if (!hasPassword && !range.restricted && !networks.length) {
    throw httpError('Account requires a password or an explicit IP/subnet restriction');
  }
  if (!hasPassword && range.restricted && !networks.length && validation.isPasswordlessIPRangeTooBroad(range.low, range.high)) {
    throw httpError('Passwordless IP range cannot exceed /16 (use CIDR networks like 10.0.0.0/8 for private LANs)');
  }
  let webFilterIds = [];
  const multiFilterInput = pickSubmitted(body, ['webFilterIds', 'web_filter_ids', 'filterIds']);
  const singleFilterInput = pickSubmitted(body, ['webFilterId', 'web_filter_id']);
  if (multiFilterInput.submitted) {
    if (!Array.isArray(multiFilterInput.value)) throw httpError('webFilterIds must be an array of filter IDs');
    if (multiFilterInput.value.some((fid) => typeof fid !== 'number' && typeof fid !== 'string')) {
      throw httpError('webFilterIds must be an array of filter IDs');
    }
    webFilterIds = multiFilterInput.value.map(Number).filter((n) => Number.isInteger(n) && n > 0);
    for (const fid of webFilterIds) {
      if (!store.webFilterById(fid)) throw httpError('Unknown or invalid webFilterId: ' + fid);
    }
  } else if (singleFilterInput.submitted) {
    let fid = singleFilterInput.value;
    if (fid !== '' && fid != null) {
      fid = Number(fid);
      if (!Number.isInteger(fid) || fid < 0 || (fid > 0 && !store.webFilterById(fid))) {
        throw httpError('Unknown or invalid webFilterId');
      }
      if (fid > 0) webFilterIds = [fid];
    }
  } else if (existing) {
    webFilterIds = Array.isArray(existing.webFilterIds) && existing.webFilterIds.length
      ? existing.webFilterIds.slice()
      : (existing.webFilterId ? [Number(existing.webFilterId)] : []);
  }
  const webFilterId = webFilterIds[0] || null;
  const outgoingInput = pickSubmitted(body, ['outgoingIp', 'outgoing_ip', 'outgoingIP']);
  const outgoingIp = validation.validateEgressIP(
    outgoingInput.submitted ? outgoingInput.value : existing ? existing.outgoingIp : '0.0.0.0', 'account egress IP');
  const gatewayInput = pickSubmitted(body, ['gatewayId', 'gateway_id']);
  const gatewayId = gatewayInput.submitted
    ? resolveOptionalGatewayId(gatewayInput.value)
    : existing ? Number(existing.gatewayId) || 0 : 0;
  const poolInput = pickSubmitted(body, ['egressPoolId', 'egress_pool_id', 'egressPool', 'poolId']);
  const egressPoolId = poolInput.submitted
    ? resolvePoolReference(poolInput.value)
    : existing ? Number(existing.egressPoolId) || 0 : 0;
  let allowedPorts;
  if (has('allowedPorts')) allowedPorts = validation.validatePorts(body.allowedPorts);
  else if (existing && (existing.allowedPorts == null || (Array.isArray(existing.allowedPorts) && existing.allowedPorts.length === 0))) allowedPorts = undefined;
  else allowedPorts = validation.validatePorts(existing ? existing.allowedPorts : undefined);
  for (const key of ['allowHttp', 'allowSocks', 'enabled']) {
    if (has(key) && typeof body[key] !== 'boolean') throw httpError(key + ' must be boolean');
  }
  const account = {
    username: username.trim(),
    password,
    ipLow: range.low,
    ipHigh: range.high,
    networks,
    webFilterId: webFilterId || null,
    webFilterIds,
    outgoingIp,
    gatewayId,
    egressPoolId,
    allowedPorts,
    allowHttp: has('allowHttp') ? body.allowHttp : existing ? existing.allowHttp : true,
    allowSocks: has('allowSocks') ? body.allowSocks : existing ? existing.allowSocks : true,
    enabled: has('enabled') ? body.enabled : existing ? existing.enabled : true
  };
  if (!account.allowHttp && !account.allowSocks) throw httpError('Account requires at least one enabled proxy protocol');
  account.warnings = egressWarnings(adapterSnapshot, [{ label: 'Account egress', value: { bindIP: outgoingIp } }]);
  return account;
}

function validatePoolInput(body, existing) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw httpError('Invalid egress pool payload');
  const has = (key) => Object.prototype.hasOwnProperty.call(body, key);
  const name = has('name') ? body.name : existing ? existing.name : '';
  if (typeof name !== 'string' || !name.trim() || name.trim().length > 120) throw httpError('Pool name is required and must be at most 120 characters');
  const normalizedName = name.trim();
  const clash = store.poolByName(normalizedName);
  if (clash && (!existing || Number(clash.id) !== Number(existing.id))) throw httpError('An egress pool named "' + normalizedName + '" already exists');
  const strategyInput = pickSubmitted(body, ['strategy', 'algorithm']);
  const strategy = validation.validatePoolStrategy(
    strategyInput.submitted ? strategyInput.value : existing ? existing.strategy : 'sticky');
  const enabledInput = pickSubmitted(body, ['enabled']);
  if (enabledInput.submitted && typeof enabledInput.value !== 'boolean') throw httpError('enabled must be boolean');
  const enabled = enabledInput.submitted ? enabledInput.value : existing ? existing.enabled !== false : true;
  const membersInput = pickSubmitted(body, ['members', 'bindings']);
  const rawMembers = membersInput.submitted ? membersInput.value : existing ? existing.members : [];
  if (!Array.isArray(rawMembers)) throw httpError('members must be an array');
  if (!rawMembers.length) throw httpError('Egress pool requires at least one member (adapter and/or bind IP)');
  if (rawMembers.length > 32) throw httpError('Egress pool supports at most 32 members');
  const members = [];
  const seenIndexes = new Set();
  const seenIps = new Set();
  for (const raw of rawMembers) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw httpError('Each pool member must be an object');
    for (const key of Object.keys(raw)) {
      if (!['interfaceIndex', 'interface_index', 'bindIP', 'bindIp', 'bind_ip', 'ip', 'weight'].includes(key)) {
        throw httpError('Unknown pool member field: ' + key);
      }
    }
    const interfaceIndex = validation.validateInterfaceIndex(
      raw.interfaceIndex !== undefined ? raw.interfaceIndex : raw.interface_index, 'pool member interfaceIndex');
    const rawIp = raw.bindIP !== undefined ? raw.bindIP : raw.bindIp !== undefined ? raw.bindIp : raw.bind_ip !== undefined ? raw.bind_ip : raw.ip;
    const bindIP = rawIp === undefined || rawIp === null || String(rawIp).trim() === '' || String(rawIp).trim() === '0.0.0.0'
      ? '' : validation.validateEgressIP(String(rawIp).trim(), 'pool member bind IP');
    if (raw.weight === undefined || raw.weight === null || raw.weight === '') {
      throw httpError('Pool member weight must be an integer between 1 and 1000');
    }
    const weight = Number(raw.weight);
    if (!Number.isInteger(weight) || weight < 1 || weight > 1000) throw httpError('Pool member weight must be an integer between 1 and 1000');
    if (!interfaceIndex && !bindIP) throw httpError('Each pool member needs an interfaceIndex and/or a bindIP');
    if (interfaceIndex) {
      if (seenIndexes.has(interfaceIndex)) throw httpError('Egress pool duplicates interface index ' + interfaceIndex);
      seenIndexes.add(interfaceIndex);
    }
    if (bindIP) {
      if (seenIps.has(bindIP.toLowerCase())) throw httpError('Egress pool duplicates bind IP ' + bindIP);
      seenIps.add(bindIP.toLowerCase());
    }
    members.push({ interfaceIndex, bindIP, weight });
  }
  return { name: normalizedName, strategy, enabled, members };
}

function accountDto(account) {
  if (!account) return account;
  const dto = { ...account };
  // Null/empty stored values are the legacy unrestricted sentinel. Omit the
  // field so API consumers do not mistake null or [] for a valid restriction.
  if (dto.allowedPorts == null || (Array.isArray(dto.allowedPorts) && dto.allowedPorts.length === 0)) delete dto.allowedPorts;
  return dto;
}

function extractHostForQuickRule(rawHost) {
  if (typeof rawHost !== 'string' || !rawHost.trim()) throw httpError('Host or domain is required');
  let text = rawHost.trim();
  if (/^https?:\/\//i.test(text)) {
    try { text = new URL(text).hostname; } catch (err) { /* fall through */ }
  } else if (text.startsWith('[')) {
    const m = text.match(/^\[([^\]]+)\](?::\d+)?$/);
    if (m) text = m[1];
  } else if ((text.match(/:/g) || []).length === 1) {
    text = text.split(':')[0];
  }
  const norm = normalizeEntry(text);
  if (!norm.ok) throw httpError('Invalid host or domain: ' + rawHost);
  return norm;
}

// ------------------------------------------------------------- auth / http

function clientIp(req) {
  const socketIp = ((req.socket && req.socket.remoteAddress) || '').replace(/^::ffff:/, '').toLowerCase();
  if (!socketIp) return 'local';
  // Behind a TLS-terminating reverse proxy every client arrives from loopback.
  // Trust X-Forwarded-For only from configured trustedProxies; otherwise one
  // attacker could lock out the whole panel by tripping the loopback bucket.
  const trusted = Array.isArray(config.trustedProxies) ? config.trustedProxies : [];
  if (trusted.includes(socketIp)) {
    const header = req.headers['x-forwarded-for'];
    if (typeof header === 'string') {
      const chain = header.split(',').map((part) => part.trim().replace(/^::ffff:/, '')).filter(Boolean);
      // Walk right-to-left and take the last address that is not itself a
      // trusted proxy: that is the real client from this request's perspective.
      for (let i = chain.length - 1; i >= 0; i--) {
        const candidate = chain[i].toLowerCase();
        if (candidate && !trusted.includes(candidate) && net.isIP(candidate)) return candidate;
      }
    }
  }
  return socketIp;
}

let cachedLanIps = [];

function localHostInfo() {
  const hostname = os.hostname() || 'APP';
  const interfaces = os.networkInterfaces() || {};
  const ips = [];
  for (const addrs of Object.values(interfaces)) {
    for (const addr of addrs || []) {
      const isV4 = addr && (addr.family === 'IPv4' || addr.family === 4);
      if (isV4 && !addr.internal && addr.address && !String(addr.address).startsWith('169.254.') && addr.address !== '127.0.0.1' && addr.address !== 'localhost') {
        if (!ips.includes(addr.address)) ips.push(addr.address);
      }
    }
  }
  if (ips.length) {
    cachedLanIps = ips.slice();
  } else if (cachedLanIps.length) {
    ips.push(...cachedLanIps);
  }
  // A VPN client adapter can enumerate first and is unreachable from the LAN,
  // so prefer an explicit host, then a private LAN address, over raw order.
  const configuredHost = String(config.pacProxyHost || '').trim().replace(/^\[|\]$/g, '').split(':')[0];
  const lanIp = ips.find((ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip));
  const primaryIp = configuredHost || lanIp || ips[0] || '192.168.10.15';
  const httpListen = String(config.httpListen || '0.0.0.0:8080');
  const socksListen = String(config.socksListen || '0.0.0.0:1080');
  const httpPort = Number(httpListen.split(':').pop()) || 8080;
  const socksPort = Number(socksListen.split(':').pop()) || 1080;
  return {
    hostname,
    ips: ips.length ? ips : [primaryIp],
    primaryIp,
    panelBind: config.bind || '127.0.0.1',
    panelPort: Number(config.port) || 8090,
    httpProxy: primaryIp + ':' + httpPort,
    socksProxy: primaryIp + ':' + socksPort,
    pacUrl: 'http://' + primaryIp + ':' + httpPort + '/proxy.pac'
  };
}

function sessionToken(req) {
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 0 || part.slice(0, index).trim() !== COOKIE) continue;
    const token = part.slice(index + 1).trim();
    return /^[a-f0-9]{64}$/i.test(token) ? token : null;
  }
  return null;
}

function sessionFromCookie(req) {
  return store.sessionGet(sessionToken(req));
}

function sendJson(res, status, payload) {
  if (status >= 400 && payload && typeof payload === 'object' && !Array.isArray(payload)) {
    payload = { ...payload, ok: false };
  }
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY'
  });
  res.end(JSON.stringify(payload));
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let settled = false;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (settled) return;
      if (size > (limit || 2 * 1024 * 1024)) {
        settled = true;
        reject(httpError('Request body too large', 413, 'body_too_large'));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => { if (!settled) { settled = true; resolve(Buffer.concat(chunks).toString('utf8')); } });
    req.on('error', (err) => { if (!settled) { settled = true; reject(err); } });
  });
}

async function readJson(req, limit) {
  const text = await readBody(req, limit);
  if (!text) return {};
  let parsed;
  try { parsed = JSON.parse(text); } catch (err) { throw httpError('Invalid JSON body'); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw httpError('JSON body must be an object');
  return parsed;
}

function parseRequestOrigin(value) {
  if (typeof value !== 'string' || !value || value.length > 2048) return null;
  try {
    const parsed = new URL(value);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) return null;
    return parsed.origin;
  } catch (err) { return null; }
}

function requestSecurityError(req, requireOrigin) {
  const host = req.headers.host;
  if (typeof host !== 'string' || !host || host.length > 255 || /[\s\/\\@]/.test(host)) return 'Invalid Host header';
  const hostOrigin = parseRequestOrigin('http://' + host);
  if (!hostOrigin || !allowedManagementHosts.has(new URL(hostOrigin).host.toLowerCase())) return 'Host header is not allowed';
  const fetchSite = req.headers['sec-fetch-site'];
  if (fetchSite && !['same-origin', 'same-site', 'none'].includes(String(fetchSite).toLowerCase())) return 'Cross-site request refused';
  const origin = req.headers.origin;
  if (requireOrigin && !origin) return 'Origin header is required';
  if (origin) {
    const parsedOrigin = parseRequestOrigin(origin);
    if (!parsedOrigin) return 'Invalid Origin header';
    if (!allowedManagementOrigins.has(parsedOrigin)) return 'Cross-origin request refused';
  }
  return null;
}

function mutationOriginError(req, _authenticated) {
  return requestSecurityError(req, true);
}

function sendOperation(res, result, status) {
  if (result && result.ok === true) return sendJson(res, status || 200, result);
  const failure = result || {};
  const failureStatus = failure.code === 'restart_required'
    ? 409
    : Number.isInteger(failure.statusCode) && failure.statusCode >= 400 ? failure.statusCode : 502;
  return sendJson(res, failureStatus, failure);
}

// Every policy mutation runs inside one SQLite transaction that ends by rebuilding
// (but never writing) the engine payload. If the generated config would be invalid,
// the transaction rolls back and the caller gets a 409, so SQLite can never be left
// holding a state the engine refuses to load.
function commitChecked(mutate) {
  return store.transaction(() => {
    const value = mutate();
    const problem = engine.checkEnginePayload();
    if (problem) throw httpError(problem, 409, 'invalid_engine_payload');
    return value;
  });
}

// Every spelling a quick rule can arrive in: "*.<host>" from the dashboard's
// domain shortcut, the bare host, and the wildcard itself.
function ruleVariants(value) {
  const text = String(value || '');
  const bare = text.replace(/^\*\./, '');
  return Array.from(new Set([text, bare, '*.' + bare].filter(Boolean)));
}

// A filter's block side denies in every mode, including entries that arrive from
// a linked Sites/*.txt block list. Quick Allow only rewrites the filter's own
// inline rules, so the caller needs to know when a list still blocks the host.
function stillBlockedByLinkedList(filter, ruleValue) {
  const linked = (filter && Array.isArray(filter.blockedLists) ? filter.blockedLists : [])
    .map((file) => String(file).toLowerCase());
  if (!linked.length) return [];
  const hits = [];
  for (const list of store.listAll()) {
    if (!linked.includes(String(list.file).toLowerCase())) continue;
    if (ruleVariants(ruleValue).some((variant) => store.entryExists(list.id, variant))) hits.push(list.name);
  }
  return hits;
}

async function overview() {
  const [status, adapters, autostart] = await Promise.all([engine.getEngineStatus(), adapterSummary(), autostartStatus()]);
  const stats = store.stats();
  const filters = store.webFiltersAll();
  const users = store.accountsAll();
  const gateways = store.gatewaysAll();
  const pools = store.poolsAll();
  return {
    version: VERSION,
    host: localHostInfo(),
    status,
    watchdog: {
      failures: watchdogState.failures,
      lastAction: watchdogState.lastAction,
      lastActionAt: watchdogState.lastActionAt,
      restarts: watchdogState.restarts,
      enabled: !!store.settingGet('watchdog', true) && !!store.settingGet('desiredRunning', false)
    },
    preflight: preflightResult,
    counts: {
      files: stats.lists,
      entries: stats.entries,
      filters: filters.length,
      accounts: users.length,
      gateways: gateways.length,
      pools: pools.length,
      adapters: adapters.adapters.length,
      duplicates: stats.duplicates
    },
    storage: stats,
    gateways,
    pools,
    routeManagement: routeManagementSetting(),
    defaultGatewayId: Number(config.defaultGatewayId) || 0,
    defaultOutgoingIP: config.defaultOutgoingIP || '0.0.0.0',
    // Full stored records: a partial projection here is what previously made a
    // re-save from the dashboard silently drop mode/timers/egress bindings.
    filters,
    accounts: users.map(accountDto),
    autostart,
    audit: auditPayload(40),
    log: readPanelLog(4000)
  };
}

function summarizeNormalized(items) {
  return {
    total: items.length,
    new: items.filter((item) => item.status === 'new').length,
    duplicate: items.filter((item) => item.status === 'duplicate').length,
    elsewhere: items.filter((item) => item.status === 'elsewhere').length,
    invalid: items.filter((item) => item.status === 'invalid').length
  };
}

// ------------------------------------------------------------- routes

async function handleApi(req, res, url) {
  const securityError = requestSecurityError(req, false);
  if (securityError) return sendJson(res, 403, { error: securityError, code: 'request_origin_rejected' });
  let parts;
  try { parts = url.pathname.split('/').filter(Boolean).map((part) => decodeURIComponent(part)); } catch (err) { throw httpError('Invalid URL encoding'); }
  const isPost = req.method === 'POST';
  const isGet = req.method === 'GET';
  const isPut = req.method === 'PUT';
  const isDelete = req.method === 'DELETE';

  if (parts[1] === 'ping' && isGet) {
    const session = sessionFromCookie(req);
    return sendJson(res, 200, { ok: true, signedIn: !!session, version: VERSION, mustChangePassword: !!(session && config.forcePasswordChange), host: localHostInfo() });
  }

  if (parts[1] === 'login' && isPost) {
    const originError = mutationOriginError(req, false);
    if (originError) return sendJson(res, 403, { error: originError });
    const ip = clientIp(req);
    const body = await readJson(req, 16384);
    if (typeof body.password !== 'string' || body.password.length < 1 || body.password.length > authModule.MAX_PASSWORD_LENGTH) {
      return sendJson(res, 400, { error: 'Invalid password length' });
    }
    const locked = () => {
      const attempt = store.attemptGet(ip);
      if (attempt && Number(attempt.locked_until) > Date.now()) {
        const seconds = Math.ceil((Number(attempt.locked_until) - Date.now()) / 1000);
        const err = httpError('Too many attempts. Try again in ' + seconds + 's.', 429, 'locked_out');
        err.retryAfter = seconds;
        throw err;
      }
    };
    locked();
    let valid = false;
    try {
      valid = await authModule.verifyPassword(body.password, config.passwordHash, locked);
    } catch (err) {
      if (err.statusCode === 429) {
        res.setHeader('Retry-After', String(err.retryAfter || 1));
        return sendJson(res, 429, { error: err.message, code: err.code });
      }
      if (err.code === 'auth_busy') return sendJson(res, 429, { error: err.message, code: err.code });
      valid = false;
    }
    if (!valid) {
      const result = store.attemptFail(ip, config.maxLoginFailures, config.lockoutMinutes * 60000);
      if (result.lockedUntil > Date.now()) store.auditAdd('auth.lockout', ip, 'temporary lockout', 'system');
      const left = Math.max(Number(config.maxLoginFailures) - result.fails, 0);
      return sendJson(res, 401, { error: left ? 'Wrong password. ' + left + ' attempt' + (left === 1 ? '' : 's') + ' left.' : 'Locked for ' + config.lockoutMinutes + ' minutes.' });
    }
    store.attemptReset(ip);
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = Date.now() + Number(config.sessionHours) * 3600 * 1000;
    store.sessionAdd(token, expiresAt, ip, req.headers['user-agent'] || '');
    const secure = !!tlsActive;
    res.setHeader('Set-Cookie', COOKIE + '=' + token + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + config.sessionHours * 3600 + (secure ? '; Secure' : ''));
    store.auditAdd('auth.login', ip, 'signed in', 'system');
    return sendJson(res, 200, { ok: true, version: VERSION, mustChangePassword: config.forcePasswordChange, host: localHostInfo() });
  }

  if (parts[1] === 'logout' && isPost) {
    const session = sessionFromCookie(req);
    if (session) {
      const originError = mutationOriginError(req, true);
      if (originError) return sendJson(res, 403, { error: originError });
      store.sessionDeleteById(session.id);
    }
    res.setHeader('Set-Cookie', COOKIE + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' + (tlsActive ? '; Secure' : ''));
    return sendJson(res, 200, { ok: true });
  }

  const session = sessionFromCookie(req);
  if (!session) return sendJson(res, 401, { error: 'Not signed in' });
  if (config.forcePasswordChange && !(parts[1] === 'settings' && parts[2] === 'password' && isPost)) {
    return sendJson(res, 403, { error: 'Password change required', code: 'password_change_required', mustChangePassword: true });
  }
  if (!isGet) {
    const originError = mutationOriginError(req, true);
    if (originError) return sendJson(res, 403, { error: originError });
  }
  const rest = parts.slice(2);

  if (parts[1] === 'overview' && isGet) {
    notePortalActivity();
    return sendJson(res, 200, await overview());
  }
  if (parts[1] === 'status' && isGet) {
    notePortalActivity();
    return sendJson(res, 200, Object.assign(await engine.getEngineStatus(), { host: localHostInfo() }));
  }
  if (parts[1] === 'restart' && isPost) {
    const result = await engine.restartEngine('manual');
    if (result.ok) restoredEngineConfig = false;
    return sendOperation(res, result);
  }
  if (parts[1] === 'start' && isPost) {
    const result = await engine.startEngine('manual');
    if (result.ok) restoredEngineConfig = false;
    return sendOperation(res, result);
  }
  if (parts[1] === 'stop' && isPost) return sendOperation(res, await engine.stopEngine());
  if (parts[1] === 'reload' && isPost) return sendOperation(res, await engine.reloadEngine());
  if (parts[1] === 'metrics' && isGet) {
    return sendJson(res, 200, {
      ok: true,
      metrics: await engine.getEngineMetrics(),
      watchdog: { failures: watchdogState.failures, lastAction: watchdogState.lastAction, lastActionAt: watchdogState.lastActionAt, restarts: watchdogState.restarts },
      preflight: preflightResult
    });
  }
  if (parts[1] === 'preflight' && isPost) {
    const result = enginePreflight ? await enginePreflight() : preflightResult;
    return sendJson(res, 200, { ok: true, ...(result || {}) });
  }
  if (parts[1] === 'pac' && isPost) return sendJson(res, 200, { ok: true, log: await regeneratePac(!isLoopbackBind(clientIp(req))) });

  // ------------------------------------------------------- live monitor APIs
  if (parts[1] === 'monitor' && rest.length === 1 && rest[0] === 'clear' && isPost) {
    await readJson(req).catch(() => ({}));
    const result = await engine.clearActivity();
    store.auditAdd('monitor.clear', 'activity', 'cleared live traffic log');
    return sendOperation(res, result, 200);
  }

  if (parts[1] === 'monitor' && rest.length === 1 && rest[0] === 'quick-rule' && isPost) {
    const body = await readJson(req);
    const action = typeof body.action === 'string' ? body.action.trim().toLowerCase() : '';
    if (action !== 'allow' && action !== 'block' && action !== 'cache') throw httpError('Quick rule action must be allow, block, or cache');
    const norm = extractHostForQuickRule(body.host);
    const ruleValue = norm.value;
    const isWildcard = !!norm.wildcard || ruleValue.startsWith('*.');
    const allFilters = store.webFiltersAll();

    let targetFilter = null;
    if (body.filterId) {
      targetFilter = store.webFilterById(Number(body.filterId));
      if (!targetFilter) throw httpError('Target web filter not found');
    } else if (typeof body.filterName === 'string' && body.filterName.trim() && body.filterName !== '(unfiltered)') {
      targetFilter = allFilters.find((f) => f.name.toLowerCase() === body.filterName.trim().toLowerCase()) || null;
    }

    let summary = '';
    const pendingListWrites = [];
    // Quick rules mutate a stored filter exactly like PUT /api/filters/:id does:
    // the merged values go through validateFilterInput (so an allow/route filter can
    // never be persisted with an empty policy) and the whole transaction is only
    // committed once the generated engine payload still validates. .txt mirrors are
    // refreshed after the commit so a rolled-back rule cannot diverge file and DB.
    const applyFilterPatch = (filter, patch) => {
      const data = validateFilterInput(patch, filter, null);
      return store.webFilterUpdate(filter.id, data);
    };
    commitChecked(() => {
      if (action === 'cache') {
        if (!targetFilter) {
          const allowFilters = store.webFiltersAll().filter((f) => f.mode === 'allow');
          if (allowFilters.length === 1) targetFilter = allowFilters[0];
          // A client governed by more than one allow filter leaves the activity row
          // with a comma-joined display name ("Allow, USA"). Guessing there used to
          // put the lease on whichever filter happened to be first; make the caller
          // name the filter instead of silently picking one.
          else if (allowFilters.length > 1) throw httpError('Choose the web filter that should cache "' + ruleValue + '"', 400, 'filter_required');
        }
        if (targetFilter) {
          const cacheWildcards = new Set(targetFilter.cacheWildcards || []);
          const cacheDomains = new Set(targetFilter.cacheDomains || []);
          const wc = ruleValue.startsWith('*.') ? ruleValue : '*.' + ruleValue.replace(/^www\./, '');
          cacheWildcards.add(wc);
          applyFilterPatch(targetFilter, {
            cacheWildcards: [...cacheWildcards],
            cacheDomains: [...cacheDomains]
          });
          summary = 'Added ' + wc + ' to Cache / Dependent Lease in filter "' + targetFilter.name + '"';
        } else {
          summary = 'No target allow filter found for cache lease';
        }
        store.auditAdd('monitor.quick-cache', ruleValue, summary);
      } else if (action === 'block') {
        if (targetFilter) {
          const blockedDomains = new Set(targetFilter.blockedDomains || []);
          const blockedWildcards = new Set(targetFilter.blockedWildcards || []);
          if (isWildcard) blockedWildcards.add(ruleValue);
          else blockedDomains.add(ruleValue);
          const domains = (targetFilter.domains || []).filter((d) => d.toLowerCase() !== ruleValue.toLowerCase());
          const wildcards = (targetFilter.wildcards || []).filter((w) => w.toLowerCase() !== ruleValue.toLowerCase());
          applyFilterPatch(targetFilter, {
            domains,
            wildcards,
            blockedDomains: [...blockedDomains],
            blockedWildcards: [...blockedWildcards]
          });
          summary = 'Blocked ' + ruleValue + ' in filter "' + targetFilter.name + '"';
        } else {
          let blockList = store.listByName('Block');
          if (!blockList) {
            blockList = store.listCreate('Block', 'Block.txt');
          }
          store.entryAdd(blockList.id, ruleValue, ruleValue, norm.kind || 'domain');
          pendingListWrites.push({ id: blockList.id, name: blockList.name });
          summary = 'Added ' + ruleValue + ' to the global block list (' + blockList.file + ')';
        }
        store.auditAdd('monitor.quick-block', ruleValue, summary);
      } else {
        // Remove from Global Block lists if present so Quick Allow genuinely unblocks
        for (const list of store.listAll()) {
          if (/^(block|blocked|blacklist)(\.|-|_|\s|$)/i.test(list.name)) {
            if (store.entryRemove(list.id, ruleValue)) pendingListWrites.push({ id: list.id, name: list.name });
          }
        }
        if (!targetFilter) {
          const allowFilters = store.webFiltersAll().filter((f) => f.mode === 'allow');
          if (allowFilters.length === 1) targetFilter = allowFilters[0];
          // Never fall through to "removed from the global block list" when several
          // filters are configured: that reported success while the host stayed
          // blocked by the filter the client actually matches.
          else if (allowFilters.length > 1) throw httpError('Choose the web filter that should allow "' + ruleValue + '"', 400, 'filter_required');
        }
        if (targetFilter) {
          const blockedDomains = (targetFilter.blockedDomains || []).filter((d) => d.toLowerCase() !== ruleValue.toLowerCase());
          const blockedWildcards = (targetFilter.blockedWildcards || []).filter((w) => w.toLowerCase() !== ruleValue.toLowerCase());
          const domains = new Set(targetFilter.domains || []);
          const wildcards = new Set(targetFilter.wildcards || []);
          if (targetFilter.mode === 'allow' || targetFilter.mode === 'route') {
            if (isWildcard) wildcards.add(ruleValue);
            else domains.add(ruleValue);
          }
          applyFilterPatch(targetFilter, {
            domains: [...domains],
            wildcards: [...wildcards],
            blockedDomains,
            blockedWildcards
          });
          // A filter's block side denies in every mode, including entries that come
          // from a linked Sites/*.txt list. The allow-list entry above cannot
          // override that, so report the leftover instead of claiming success.
          const linkedHits = stillBlockedByLinkedList(targetFilter, ruleValue);
          summary = 'Allowed ' + ruleValue + ' in filter "' + targetFilter.name + '"' +
            (linkedHits.length ? ' — still listed in the linked block list "' + linkedHits.join(', ') + '", remove it there as well' : '');
        } else {
          summary = 'Removed ' + ruleValue + ' from the global block list (no allow-list web filter is configured)';
        }
        store.auditAdd('monitor.quick-allow', ruleValue, summary);
      }
    });
    for (const pending of pendingListWrites) {
      const refreshed = store.listById(pending.id);
      if (refreshed) writeListFile(refreshed, pending.name);
    }
    const result = await engine.reloadEngine();
    return sendOperation(res, { ...result, rule: ruleValue, action, summary, log: [summary].concat(result.log || []) });
  }

  // ------------------------------------------------------- gateways APIs
  if (parts[1] === 'gateways' && rest.length === 0) {
    if (isGet) {
      const { adapters, error } = await listAdapters();
      return sendJson(res, 200, {
        host: localHostInfo(),
        gateways: store.gatewaysAll(),
        defaultGatewayId: Number(config.defaultGatewayId) || 0,
        defaultOutgoingIP: config.defaultOutgoingIP || '0.0.0.0',
        adapters,
        adapterError: error || null,
        lists: store.listAll().map((list) => ({ name: list.name, file: list.file, entries: store.entriesCount(list.id) }))
      });
    }
    if (isPost) {
      const body = await readJson(req);
      const data = validateGatewayInput(body, null);
      attachAdapterNames('gateway', data, await cachedAdapterSnapshot());
      let gateway;
      commitChecked(() => {
        gateway = store.gatewayCreate(data);
        if (body.setAsDefault === true) {
          config.defaultGatewayId = gateway.id;
          saveConfig();
        }
        store.auditAdd('gateway.create', gateway.name, 'type=' + gateway.type);
        return gateway;
      });
      const result = await engine.reloadEngine();
      return sendOperation(res, { ...result, gateway, defaultGatewayId: Number(config.defaultGatewayId) || 0, log: result.log || [] });
    }
  }

  if (parts[1] === 'gateways' && rest.length === 1 && rest[0] === 'default' && isPost) {
    const body = await readJson(req);
    const id = resolveOptionalGatewayId(body.gatewayId);
    const prev = config.defaultGatewayId;
    config.defaultGatewayId = id;
    try { saveConfig(); } catch (err) { config.defaultGatewayId = prev; throw err; }
    store.auditAdd('gateway.default', id ? ('gateway #' + id) : 'system-default', 'updated default outgoing gateway');
    const result = await engine.reloadEngine();
    return sendOperation(res, { ...result, defaultGatewayId: id, log: result.log || [] });
  }

  if (parts[1] === 'gateways' && rest.length >= 1) {
    const id = Number(rest[0]);
    const existing = store.gatewayById(id);
    if (!existing) return sendJson(res, 404, { error: 'Gateway not found' });

    if (rest.length === 2 && rest[1] === 'test' && isPost) {
      const body = await readJson(req);
      const secretGw = store.gatewayByIdWithSecret(id);
      const testRes = await testGatewayConnectivity(secretGw, body.target);
      return sendJson(res, 200, testRes);
    }

    if (rest.length === 1 && (isPut || isPost)) {
      const body = await readJson(req);
      const data = validateGatewayInput(body, existing);
      attachAdapterNames('gateway', data, await cachedAdapterSnapshot());
      let gateway;
      commitChecked(() => {
        gateway = store.gatewayUpdate(id, data);
        if (body.setAsDefault === true) {
          config.defaultGatewayId = gateway.id;
          saveConfig();
        } else if (body.setAsDefault === false && Number(config.defaultGatewayId) === id) {
          config.defaultGatewayId = 0;
          saveConfig();
        }
        store.auditAdd('gateway.update', gateway.name, 'type=' + gateway.type);
        return gateway;
      });
      const result = await engine.reloadEngine();
      return sendOperation(res, { ...result, gateway, defaultGatewayId: Number(config.defaultGatewayId) || 0, log: result.log || [] });
    }

    if (rest.length === 1 && isDelete) {
      const oldDefault = config.defaultGatewayId;
      try {
        commitChecked(() => {
          store.gatewayDelete(id);
          if (Number(config.defaultGatewayId) === id) {
            config.defaultGatewayId = 0;
            saveConfig();
          }
          store.auditAdd('gateway.delete', existing.name, 'removed gateway #' + id);
        });
      } catch (err) {
        config.defaultGatewayId = oldDefault;
        throw err;
      }
      const result = await engine.reloadEngine();
      return sendOperation(res, { ...result, defaultGatewayId: Number(config.defaultGatewayId) || 0, log: result.log || [] });
    }
  }

  // ------------------------------------------------------- web filters APIs
  if (parts[1] === 'filters' && rest.length === 0) {
    if (isGet) {
      const { adapters, error } = await listAdapters();
      const snapshot = validation.buildAdapterSnapshot(adapters || []);
      const warnings = [];
      for (const filter of store.webFiltersAll()) {
        for (const warning of validation.assessEgressBinding(
          { interfaceIndex: filter.interfaceIndex, bindIP: filter.outgoingIp }, snapshot, 'Filter "' + filter.name + '"')) {
          warnings.push(warning);
        }
      }
      for (const gw of store.gatewaysAll()) {
        if (!gw.enabled) continue;
        for (const warning of validation.assessEgressBinding(
          { interfaceIndex: gw.interfaceIndex, bindIP: gw.bindIp }, snapshot, 'Gateway "' + gw.name + '"')) {
          warnings.push(warning);
        }
      }
      return sendJson(res, 200, {
        ok: true,
        filters: store.webFiltersAll(),
        gateways: store.gatewaysAll(),
        pools: store.poolsAll(),
        adapters: adapters || [],
        adapterError: error || null,
        routeManagement: routeManagementSetting(),
        warnings,
        lists: store.listAll().map((list) => ({ name: list.name, file: list.file, entries: store.entriesCount(list.id) }))
      });
    }
    if (isPost) {
      const body = await readJson(req);
      const { adapters } = await listAdapters();
      const snapshot = validation.buildAdapterSnapshot(adapters || []);
      const { warnings, ...data } = validateFilterInput(body, null, snapshot);
      attachAdapterNames('filter', data, snapshot);
      let filter;
      commitChecked(() => {
        filter = store.webFilterCreate(data);
        store.auditAdd('filter.create', filter.name, 'mode=' + filter.mode);
        return filter;
      });
      const result = await engine.reloadEngine();
      return sendOperation(res, { ...result, filter, warnings, log: result.log || [] });
    }
  }

  if (parts[1] === 'filters' && rest.length === 1) {
    const id = Number(rest[0]);
    const existing = store.webFilterById(id);
    if (!existing) return sendJson(res, 404, { error: 'Filter not found' });
    if (isPut || isPost) {
      const body = await readJson(req);
      const { adapters } = await listAdapters();
      const snapshot = validation.buildAdapterSnapshot(adapters || []);
      const { warnings, ...data } = validateFilterInput(body, existing, snapshot);
      attachAdapterNames('filter', data, snapshot);
      let filter;
      commitChecked(() => {
        filter = store.webFilterUpdate(id, data);
        store.auditAdd('filter.update', filter.name, 'mode=' + filter.mode);
        return filter;
      });
      const result = await engine.reloadEngine();
      return sendOperation(res, { ...result, filter, warnings, log: result.log || [] });
    }
    if (isDelete) {
      let outcome;
      commitChecked(() => {
        outcome = store.webFilterDelete(id);
        store.auditAdd('filter.delete', existing.name, 'removed filter #' + id +
          (outcome.unassignedAccounts.length ? '; unassigned ' + outcome.unassignedAccounts.length + ' account(s)' : ''));
        return outcome;
      });
      const result = await engine.reloadEngine();
      // Non-silent: every account that lost its filter is named in the response.
      return sendOperation(res, {
        ...result,
        removed: outcome.removed,
        filterId: id,
        unassignedAccounts: outcome.unassignedAccounts,
        log: result.log || []
      });
    }
  }

  // ------------------------------------------------------ egress pool APIs
  if (parts[1] === 'pools' && rest.length === 0) {
    if (isGet) {
      const { adapters, error } = await listAdapters();
      const snapshot = validation.buildAdapterSnapshot(adapters || []);
      const pools = store.poolsAll().map((pool) => ({
        ...pool,
        members: pool.members.map((member) => ({
          ...member,
          adapterName: validation.adapterNameFor(snapshot, member)
        }))
      }));
      const warnings = [];
      for (const pool of pools) {
        for (const member of pool.members) {
          for (const warning of validation.assessEgressBinding(member, snapshot, 'Pool "' + pool.name + '" member')) {
            warnings.push(warning);
          }
        }
      }
      return sendJson(res, 200, {
        ok: true,
        pools,
        routeManagement: routeManagementSetting(),
        usage: pools.reduce((acc, pool) => Object.assign(acc, { [pool.id]: store.poolReferences(pool.id) }), {}),
        adapters: adapters || [],
        adapterError: error || null,
        warnings
      });
    }
    if (isPost) {
      const body = await readJson(req);
      const data = validatePoolInput(body, null);
      attachAdapterNames('pool', data, await cachedAdapterSnapshot());
      let pool;
      commitChecked(() => {
        pool = store.poolCreate(data);
        store.auditAdd('pool.create', pool.name, 'strategy=' + pool.strategy + ' members=' + pool.members.length);
        return pool;
      });
      const result = await engine.reloadEngine();
      return sendOperation(res, { ...result, pool, log: result.log || [] });
    }
  }

  if (parts[1] === 'pools' && rest.length === 1) {
    const id = Number(rest[0]);
    if (!Number.isInteger(id) || id <= 0) return sendJson(res, 400, { error: 'Invalid pool id' });
    const existing = store.poolById(id);
    if (!existing) return sendJson(res, 404, { error: 'Egress pool not found' });
    if (isPut || isPost) {
      const body = await readJson(req);
      const data = validatePoolInput(body, existing);
      attachAdapterNames('pool', data, await cachedAdapterSnapshot());
      let pool;
      commitChecked(() => {
        pool = store.poolUpdate(id, data);
        store.auditAdd('pool.update', pool.name, 'strategy=' + pool.strategy + ' members=' + pool.members.length);
        return pool;
      });
      const result = await engine.reloadEngine();
      return sendOperation(res, { ...result, pool, log: result.log || [] });
    }
    if (isDelete) {
      let outcome;
      commitChecked(() => {
        outcome = store.poolDelete(id);
        store.auditAdd('pool.delete', existing.name, 'removed pool #' + id +
          '; detached ' + (outcome.filters.length + outcome.accounts.length) + ' reference(s)');
        return outcome;
      });
      const result = await engine.reloadEngine();
      return sendOperation(res, {
        ...result,
        removed: outcome.removed,
        poolId: id,
        detachedFilters: outcome.filters,
        detachedAccounts: outcome.accounts,
        log: result.log || []
      });
    }
  }

  // ------------------------------------------------------- accounts APIs
  if (parts[1] === 'accounts' && rest.length === 0) {
    if (isGet) return sendJson(res, 200, {
      ok: true,
      accounts: store.accountsAll().map(accountDto),
      filters: store.webFiltersAll(),
      gateways: store.gatewaysAll(),
      pools: store.poolsAll()
    });
    if (isPost) {
      const body = await readJson(req);
      const { adapters } = await listAdapters();
      const snapshot = validation.buildAdapterSnapshot(adapters || []);
      const { warnings, ...data } = validateAccountInput(body, null, snapshot);
      if (data.password) data.passwordHash = engineModule.hashAccountPassword(data.password);
      delete data.password;
      const problem = engine.validateAccountCandidate(data, null);
      if (problem) throw httpError(problem, 400, 'validation_failed');
      let account;
      commitChecked(() => {
        account = store.accountCreate(data);
        store.auditAdd('account.create', account.username, 'created account #' + account.id);
        return account;
      });
      const result = await engine.reloadEngine();
      return sendOperation(res, { ...result, account: accountDto(account), warnings, log: result.log || [] });
    }
  }

  if (parts[1] === 'accounts' && rest.length === 1) {
    const id = Number(rest[0]);
    const existing = store.accountById(id);
    if (!existing) return sendJson(res, 404, { error: 'Account not found' });
    if (isPut || isPost) {
      const body = await readJson(req);
      const { adapters } = await listAdapters();
      const snapshot = validation.buildAdapterSnapshot(adapters || []);
      const { warnings, ...data } = validateAccountInput(body, existing, snapshot);
      if (data.password) data.passwordHash = engineModule.hashAccountPassword(data.password);
      delete data.password;
      const problem = engine.validateAccountCandidate(data, existing);
      if (problem) throw httpError(problem, 400, 'validation_failed');
      let account;
      commitChecked(() => {
        account = store.accountUpdate(id, data);
        store.auditAdd('account.update', account.username, 'updated account #' + id);
        return account;
      });
      const result = await engine.reloadEngine();
      return sendOperation(res, { ...result, account: accountDto(account), warnings, log: result.log || [] });
    }
    if (isDelete) {
      commitChecked(() => {
        store.accountDelete(id);
        store.auditAdd('account.delete', existing.username, 'removed account #' + id);
      });
      const result = await engine.reloadEngine();
      return sendOperation(res, { ...result, log: result.log || [] });
    }
  }

  // ------------------------------------------------------- domain lists APIs
  if (parts[1] === 'lists' && rest.length === 0) {
    if (isGet) return sendJson(res, 200, {
      dir: filterDirPath(),
      lists: store.listAll().map((list) => Object.assign(list, { referencedBy: filterReferences()[list.file.toLowerCase()] || [] })),
      duplicates: store.stats().duplicates
    });
    if (isPost) {
      const body = await readJson(req);
      if (typeof body.name !== 'string') return sendJson(res, 400, { error: 'Invalid file name' });
      const name = body.name.replace(/\.txt$/i, '').trim();
      if (!isSafeFileName(name)) return sendJson(res, 400, { error: 'Invalid file name' });
      if (store.listByName(name) || store.listAll().some((list) => list.file.toLowerCase() === (name + '.txt').toLowerCase())) return sendJson(res, 409, { error: name + '.txt already exists' });
      const file = name + '.txt';
      const full = filePathFor(name);
      const results = fs.existsSync(full) ? normalizeBatch(readListFile(full)) : [];
      let createdFile = false;
      try {
        store.transaction(() => {
          const list = store.listCreate(name, file);
          for (const item of results) if (item.ok) store.entryAdd(list.id, item.value, item.value, item.kind);
          if (!fs.existsSync(full)) { fs.mkdirSync(filterDirPath(), { recursive: true }); fs.writeFileSync(full, ''); createdFile = true; }
        });
      } catch (err) {
        if (createdFile) try { fs.unlinkSync(full); } catch (cleanupErr) { /* ignore */ }
        throw err;
      }
      store.auditAdd('list.create', name, 'created ' + file);
      return sendJson(res, 200, { ok: true, list: listMeta(name) });
    }
  }

  if (parts[1] === 'duplicates' && isGet) return sendJson(res, 200, { duplicates: store.duplicateReport(Number(url.searchParams.get('limit')) || 500), stats: store.stats() });

  if (parts[1] === 'import' && isPost) {
    await readJson(req).catch(() => ({}));
    const result = importLists(true);
    store.auditAdd('lists.import', filterDirPath(), JSON.stringify(result));
    if (result.ok && result.imported > 0 && store.settingGet('restartLists', true)) {
      await engine.reloadEngine().catch(() => {});
    }
    return sendJson(res, result.ok ? 200 : 500, Object.assign({}, result, { ok: result.ok }));
  }

  if (parts[1] === 'audit' && isGet) return sendJson(res, 200, { audit: auditPayload(Number(url.searchParams.get('limit')) || 100) });

  if (parts[1] === 'lists' && rest.length === 1 && isPut) {
    const oldName = rest[0];
    const list = store.listByName(oldName);
    if (!list) return sendJson(res, 404, { error: oldName + ' was not found' });
    const body = await readJson(req);
    if (typeof body.name !== 'string') return sendJson(res, 400, { error: 'Invalid new list name' });
    const newName = body.name.replace(/\.txt$/i, '').trim();
    if (!isSafeFileName(newName)) return sendJson(res, 400, { error: 'Invalid new list name' });
    if (newName.toLowerCase() === list.name.toLowerCase()) return sendJson(res, 200, { ok: true, list: listMeta(list.name) });
    const newFile = newName + '.txt';
    if (store.listByName(newName) || store.listAll().some((item) => item.file.toLowerCase() === newFile.toLowerCase())) return sendJson(res, 409, { error: newName + '.txt already exists' });
    const oldPath = listFilePath(list);
    const newPath = filePathFor(newName);
    if (newFile.toLowerCase() !== list.file.toLowerCase() && fs.existsSync(newPath)) return sendJson(res, 409, { error: newName + '.txt already exists on disk' });
    let renamed = false;
    let created = false;
    try {
      store.transaction(() => {
        backupFile(oldPath, 'list rename');
        if (oldPath && fs.existsSync(oldPath)) { fs.renameSync(oldPath, newPath); renamed = true; }
        else {
          const rows = store.entriesAll(list.id);
          fs.writeFileSync(newPath, rows.map((row) => row.value + ';\r\n').join(''), 'latin1');
          created = true;
        }
        store.listRename(list.id, newName, newFile);
        store.renameListReferences(list.file, newFile, list.name, newName);
      });
    } catch (err) {
      if (renamed) try { fs.renameSync(newPath, oldPath); } catch (rollbackErr) { /* preserve original failure */ }
      if (created) try { fs.unlinkSync(newPath); } catch (cleanupErr) { /* ignore */ }
      throw err;
    }
    store.auditAdd('list.rename', list.name, 'renamed to ' + newName);
    const result = await finishListChange(newName, undefined, !isLoopbackBind(clientIp(req)));
    return sendOperation(res, { ...result, list: listMeta(newName), log: result.log });
  }

  if (parts[1] === 'lists' && rest.length >= 1) {
    const name = rest[0];
    const list = store.listByName(name);
    if (!list) return sendJson(res, 404, { error: name + ' was not found' });
    if (rest.length === 1) {
      if (isGet) {
        const page = store.entriesPage(list.id, { search: url.searchParams.get('search') || '', offset: Number(url.searchParams.get('offset')) || 0, limit: Number(url.searchParams.get('limit')) || 200 });
        return sendJson(res, 200, Object.assign(listMeta(name), page, { duplicates: store.stats().duplicates }));
      }
      if (isDelete) {
        const refs = (listMeta(name).referencedBy || []).filter((ref) => ref.filter !== 'Global Block List');
        if (refs.length) return sendJson(res, 409, { error: 'List is referenced by a web filter or gateway', referencedBy: refs });
        const full = listFilePath(list);
        store.transaction(() => {
          backupFile(full, 'list delete');
          try { fs.unlinkSync(full); } catch (err) { if (err.code !== 'ENOENT') throw err; }
          store.listDelete(list.id);
          store.auditAdd('list.delete', name, 'deleted ' + list.file);
        });
        const result = await finishListChange(name, undefined, !isLoopbackBind(clientIp(req)));
        return sendOperation(res, { ...result, log: result.log });
      }
    }

    if (rest.length === 2 && rest[1] === 'check' && isPost) {
      const body = await readJson(req);
      const text = entryInputText(body);
      const results = normalizeBatch(text).map((item) => {
        if (!item.ok) return { raw: item.raw, status: 'invalid', reason: item.reason };
        const inList = store.entryExists(list.id, item.value);
        const others = store.listsHaving(item.value, list.id);
        return { raw: item.raw, value: item.value, kind: item.kind, status: inList ? 'duplicate' : others.length ? 'elsewhere' : 'new', lists: others, collapsed: item.duplicates || 0 };
      });
      return sendJson(res, 200, { results, summary: summarizeNormalized(results) });
    }

    if (rest.length === 2 && rest[1] === 'entries') {
      if (isPost) {
        const body = await readJson(req);
        if (body.restart !== undefined && typeof body.restart !== 'boolean') throw httpError('restart must be boolean');
        const text = entryInputText(body);
        const results = normalizeBatch(text);
        let added = 0;
        let duplicates = 0;
        let invalid = 0;
        const inserted = [];
        const elsewhere = [];
        store.transaction(() => {
          for (const item of results) {
            if (!item.ok) { invalid += 1; continue; }
            const otherLists = store.listsHaving(item.value, list.id);
            if (store.entryAdd(list.id, item.value, item.value, item.kind)) {
              added += 1;
              inserted.push(item.value);
              store.auditAdd('entry.add', name, item.value);
            } else duplicates += 1;
            if (otherLists.length) elsewhere.push({ value: item.value, lists: otherLists });
          }
          if (added) writeListFile(store.listById(list.id), name);
        });
        const result = added ? await finishListChange(name, body.restart, !isLoopbackBind(clientIp(req))) : { ok: true, log: [] };
        return sendOperation(res, { ...result, added, duplicates, invalid, elsewhere, items: inserted, log: result.log, total: store.entriesCount(list.id), pendingRestart: pendingRestart() });
      }
      if (isDelete) {
        const body = await readJson(req);
        const text = entryInputText(body);
        let removed = 0;
        // Deleting the last entry of a list an allow/route filter depends on would
        // make the generated config invalid, so the payload gate rolls it back. The
        // .txt mirror is written only after the transaction commits, so a rejected
        // change can never leave the file and the database diverging.
        commitChecked(() => {
          for (const item of normalizeBatch(text)) if (item.ok && store.entryRemove(list.id, item.value)) removed += 1;
          if (removed) store.auditAdd('entry.remove', name, removed + ' entries');
          return removed;
        });
        if (removed) writeListFile(store.listById(list.id), name);
        const result = removed ? await finishListChange(name, undefined, !isLoopbackBind(clientIp(req))) : { ok: true, log: [] };
        return sendOperation(res, { ...result, removed, log: result.log, total: store.entriesCount(list.id) });
      }
    }

    if (rest.length === 2 && rest[1] === 'bulk' && isPost) {
      const body = await readJson(req);
      if (body.text !== undefined && typeof body.text !== 'string') throw httpError('Entry text must be a string');
      if (body.dryRun !== undefined && typeof body.dryRun !== 'boolean') throw httpError('dryRun must be boolean');
      if (body.restart !== undefined && typeof body.restart !== 'boolean') throw httpError('restart must be boolean');
      const mapped = normalizeBatch(body.text || '').map((item) => {
        if (!item.ok) return { raw: item.raw, status: 'invalid', reason: item.reason };
        const inList = store.entryExists(list.id, item.value);
        const others = store.listsHaving(item.value, list.id);
        return { raw: item.raw, value: item.value, kind: item.kind, status: inList ? 'duplicate' : others.length ? 'elsewhere' : 'new', lists: others };
      });
      const wouldAdd = mapped.filter((item) => item.status === 'new');
      if (body.dryRun) return sendJson(res, 200, { ok: true, dryRun: true, preview: mapped.slice(0, 500), summary: summarizeNormalized(mapped), wouldAdd: wouldAdd.map((item) => item.value) });
      let added = 0;
      store.transaction(() => {
        for (const item of wouldAdd) {
          if (store.entryAdd(list.id, item.value, item.value, item.kind)) { added += 1; store.auditAdd('entry.bulk', name, item.value); }
        }
        if (added) writeListFile(store.listById(list.id), name);
      });
      const result = added ? await finishListChange(name, body.restart, !isLoopbackBind(clientIp(req))) : { ok: true, log: [] };
      return sendOperation(res, {
        ...result, added,
        duplicates: mapped.filter((item) => item.status === 'duplicate').length,
        elsewhere: mapped.filter((item) => item.status === 'elsewhere').length,
        invalid: mapped.filter((item) => item.status === 'invalid').length,
        items: wouldAdd.map((item) => item.value), summary: summarizeNormalized(mapped), total: store.entriesCount(list.id), log: result.log, pendingRestart: pendingRestart(),
        ...(result.error ? { error: result.error } : {})
      });
    }

    if (rest.length === 2 && rest[1] === 'export' && isGet) {
      const format = (url.searchParams.get('format') || 'txt').toLowerCase();
      const rows = store.entriesAll(list.id);
      if (format === 'csv') {
        const body = 'domain,type,added\r\n' + rows.map((row) => '"' + row.value.replace(/"/g, '""') + '",' + row.kind + ',' + row.created_at).join('\r\n') + '\r\n';
        res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="' + list.name.replace(/["\\]/g, '') + '.csv"', 'Cache-Control': 'no-store' });
        return res.end(body);
      }
      const body = rows.map((row) => row.value + ';\r\n').join('');
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Disposition': 'attachment; filename="' + list.name.replace(/["\\]/g, '') + '.txt"', 'Cache-Control': 'no-store' });
      return res.end(body);
    }
  }

  if (parts[1] === 'engine' && isGet) return sendJson(res, 200, {
    configPath: engine.engineConfigPath(), binaryPath: engine.engineBinaryPath(), current: engine.publicEnginePayload(), status: await engine.getEngineStatus()
  });

  if (parts[1] === 'engine' && isPost) {
    const body = await readJson(req);
    const keys = ['httpEnabled', 'socksEnabled', 'allowPrivateIPs', 'httpListen', 'socksListen', 'adminListen', 'defaultOutgoingIP', 'defaultGatewayId', 'engineDialSeconds', 'engineHeaderSeconds', 'engineIdleSeconds', 'engineMaxConns', 'routeManagement'];
    const old = {};
    const next = {};
    for (const key of keys) {
      old[key] = key === 'routeManagement' ? routeManagementSetting() : config[key];
      next[key] = old[key];
    }
    if (body.httpListen !== undefined) next.httpListen = validation.validateListen(body.httpListen, 'httpListen');
    if (body.socksListen !== undefined) next.socksListen = validation.validateListen(body.socksListen, 'socksListen');
    if (body.adminListen !== undefined) next.adminListen = validation.validateListen(body.adminListen, 'adminListen');
    if (body.defaultOutgoingIP !== undefined) next.defaultOutgoingIP = validation.validateEgressIP(body.defaultOutgoingIP, 'defaultOutgoingIP');
    if (body.defaultGatewayId !== undefined) next.defaultGatewayId = resolveOptionalGatewayId(body.defaultGatewayId);
    if (body.routeManagement !== undefined) next.routeManagement = validation.validateRouteManagement(body.routeManagement);
    for (const key of ['httpEnabled', 'socksEnabled', 'allowPrivateIPs']) {
      if (body[key] !== undefined) {
        if (typeof body[key] !== 'boolean') throw httpError(key + ' must be boolean');
        next[key] = body[key];
      }
    }
    if (!next.httpEnabled && !next.socksEnabled) throw httpError('At least one proxy listener must be enabled');
    for (const key of ['engineDialSeconds', 'engineHeaderSeconds', 'engineIdleSeconds', 'engineMaxConns']) {
      if (body[key] !== undefined) {
        const value = body[key];
        if (typeof value !== 'number' || !Number.isInteger(value) || value <= 0 || (key === 'engineMaxConns' ? value > 1000000 : value > 86400)) {
          throw httpError('Invalid ' + key);
        }
        next[key] = value;
      }
    }
    const configNext = { ...next };
    delete configNext.routeManagement; // persisted in the settings table, not panel.config.json
    const oldConfig = {};
    for (const key of Object.keys(configNext)) oldConfig[key] = config[key];
    Object.assign(config, configNext);
    try {
      store.transaction(() => {
        if (body.routeManagement !== undefined) writeRouteManagementSetting(next.routeManagement);
        const problem = engine.checkEnginePayload();
        if (problem) throw httpError(problem, 409, 'invalid_engine_payload');
        saveConfig();
      });
    } catch (err) {
      Object.assign(config, oldConfig);
      try { saveConfig(); } catch (writeErr) { /* in-memory state already rolled back */ }
      throw err;
    }
    store.auditAdd('engine.save', 'engine.config.json', 'updated engine parameters' +
      (body.routeManagement !== undefined ? ' (routeManagement=' + next.routeManagement + ')' : ''));
    const result = await engine.reloadEngine();
    return sendOperation(res, {
      ...result,
      routeManagement: routeManagementSetting(),
      log: result.log || [],
      status: await engine.getEngineStatus()
    });
  }

  if (parts[1] === 'adapters' && isGet) return sendJson(res, 200, await adapterSummary());
  if (parts[1] === 'adapters' && rest.length === 1 && rest[0] === 'preview' && isPost) {
    const result = await applyAdapterMapping(await readJson(req), true);
    return sendJson(res, result.ok ? 200 : 400, result);
  }
  if (parts[1] === 'adapters' && rest.length === 1 && rest[0] === 'clear' && isPost) {
    const body = await readJson(req);
    if (typeof body.filterKey !== 'string') throw httpError('filterKey must be a string');
    const result = await clearMapping(body.filterKey);
    return sendOperation(res, result, 200);
  }
  if (parts[1] === 'adapters' && isPost) {
    const result = await applyAdapterMapping(await readJson(req), false);
    return sendOperation(res, result, 200);
  }

  if (parts[1] === 'settings' && rest.length === 1 && rest[0] === 'password' && isPost) {
    const body = await readJson(req, 16384);
    if (typeof body.currentPassword !== 'string' || body.currentPassword.length < 1 || body.currentPassword.length > authModule.MAX_PASSWORD_LENGTH) throw httpError('Invalid current password');
    if (typeof body.newPassword !== 'string' || body.newPassword.length < authModule.MIN_PASSWORD_LENGTH || body.newPassword.length > authModule.MAX_PASSWORD_LENGTH) {
      throw httpError('New password must be between ' + authModule.MIN_PASSWORD_LENGTH + ' and ' + authModule.MAX_PASSWORD_LENGTH + ' characters');
    }
    const valid = await authModule.verifyPassword(body.currentPassword, config.passwordHash);
    if (!valid) return sendJson(res, 401, { error: 'Current password is incorrect', code: 'invalid_current_password' });
    const passwordHash = await authModule.hashPassword(body.newPassword);
    const oldHash = config.passwordHash;
    const oldForce = config.forcePasswordChange;
    config.passwordHash = passwordHash;
    config.forcePasswordChange = false;
    try { saveConfig(); } catch (err) {
      config.passwordHash = oldHash;
      config.forcePasswordChange = oldForce;
      throw err;
    }
    store.sessionRevokeOthers(session.id);
    store.auditAdd('auth.password', 'panel', 'password changed');
    return sendJson(res, 200, { ok: true, mustChangePassword: false });
  }

  if (parts[1] === 'settings' && isGet) return sendJson(res, 200, {
    version: VERSION,
    host: localHostInfo(),
    filterDir: filterDirPath(),
    dataDir: DATA_DIR,
    installDir: installDir(),
    forcePasswordChange: config.forcePasswordChange,
    sessionHours: config.sessionHours,
    storage: store.stats(),
    pacProxyHost: config.pacProxyHost || '',
    pacUsaProxy: config.pacUsaProxy || '',
    pacIndiaProxy: config.pacIndiaProxy || '',
    gateways: store.gatewaysAll(),
    engine: {
      httpEnabled: config.httpEnabled, httpListen: config.httpListen, socksEnabled: config.socksEnabled, socksListen: config.socksListen,
      adminListen: config.adminListen, engineDialSeconds: config.engineDialSeconds, engineHeaderSeconds: config.engineHeaderSeconds,
      engineIdleSeconds: config.engineIdleSeconds, engineMaxConns: config.engineMaxConns,
      defaultOutgoingIP: config.defaultOutgoingIP, defaultGatewayId: Number(config.defaultGatewayId) || 0,
      allowPrivateIPs: config.allowPrivateIPs, routeManagement: routeManagementSetting()
    },
    routeManagement: routeManagementSetting(),
    pools: store.poolsAll(),
    automation: {
      autoRestart: store.settingGet('autoRestart', true), regeneratePac: store.settingGet('regeneratePac', true),
      watchdog: store.settingGet('watchdog', true), restartLists: store.settingGet('restartLists', true)
    }
  });

  if (parts[1] === 'settings' && isPost) {
    const body = await readJson(req);
    if (body.password !== undefined || body.passwordHash !== undefined) throw httpError('Use POST /api/settings/password to change the panel password');
    const auto = body.automation !== undefined ? body.automation : body;
    if (!auto || typeof auto !== 'object' || Array.isArray(auto)) throw httpError('Invalid automation settings');
    for (const key of ['autoRestart', 'regeneratePac', 'watchdog', 'restartLists']) {
      if (auto[key] !== undefined && typeof auto[key] !== 'boolean') throw httpError(key + ' must be boolean');
    }
    const pacUpdates = {};
    for (const key of ['pacUsaProxy', 'pacIndiaProxy']) if (body[key] !== undefined) pacUpdates[key] = validation.validateProxyEndpoint(body[key], key);
    if (body.pacProxyHost !== undefined) {
      if (typeof body.pacProxyHost !== 'string') throw httpError('pacProxyHost must be a string');
      const host = body.pacProxyHost.trim();
      if (host) validation.validateHost(host, 'pacProxyHost');
      pacUpdates.pacProxyHost = host;
    }
    const oldPac = { pacUsaProxy: config.pacUsaProxy, pacIndiaProxy: config.pacIndiaProxy, pacProxyHost: config.pacProxyHost };
    const routeManagement = body.routeManagement !== undefined
      ? validation.validateRouteManagement(body.routeManagement) : null;
    try {
      store.transaction(() => {
        for (const key of ['autoRestart', 'regeneratePac', 'watchdog', 'restartLists']) if (typeof auto[key] === 'boolean') store.settingSet(key, auto[key]);
        if (routeManagement !== null) writeRouteManagementSetting(routeManagement);
        Object.assign(config, pacUpdates);
        const problem = engine.checkEnginePayload();
        if (problem) throw httpError(problem, 409, 'invalid_engine_payload');
        saveConfig();
      });
    } catch (err) {
      Object.assign(config, oldPac);
      throw err;
    }
    store.auditAdd('settings.save', 'panel', Object.keys(body).join(', '));
    return sendJson(res, 200, {
      ok: true,
      autoRestart: store.settingGet('autoRestart', true), regeneratePac: store.settingGet('regeneratePac', true),
      watchdog: store.settingGet('watchdog', true), restartLists: store.settingGet('restartLists', true),
      routeManagement: routeManagementSetting()
    });
  }

  if (parts[1] === 'security' && isGet) {
    const attempt = store.attemptGet(clientIp(req));
    return sendJson(res, 200, {
      hashAlgorithm: 'scrypt', sessionHours: config.sessionHours, maxLoginFailures: config.maxLoginFailures, lockoutMinutes: config.lockoutMinutes,
      https: !!tlsActive, ip: clientIp(req), failures: attempt ? Number(attempt.fails) : 0, lockedUntil: attempt ? Number(attempt.locked_until) : 0,
      sessions: store.sessionAll().map((row) => ({ id: row.id, created: row.created_at, expires: row.expires_at, ip: row.ip, userAgent: row.user_agent, current: row.id === session.id }))
    });
  }

  if (parts[1] === 'security' && rest.length === 1 && rest[0] === 'revoke' && isPost) {
    const body = await readJson(req);
    if (body.token !== undefined) throw httpError('Revoke by opaque session id, not a bearer token');
    if (body.all === true) {
      const revoked = store.sessionRevokeOthers(session.id);
      return sendJson(res, 200, { ok: true, revoked });
    }
    if (typeof body.id !== 'string' || !/^sess_[A-Za-z0-9_-]{20,40}$/.test(body.id)) throw httpError('A valid session id is required');
    const target = store.sessionAll().find((row) => row.id === body.id);
    if (!target) return sendJson(res, 404, { error: 'Session not found' });
    store.sessionDeleteById(body.id);
    if (body.id === session.id) res.setHeader('Set-Cookie', COOKIE + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    return sendJson(res, 200, { ok: true, revoked: 1 });
  }

  if (parts[1] === 'autostart' && isGet) return sendJson(res, 200, await autostartStatus());
  if (parts[1] === 'autostart' && isPost) {
    const body = await readJson(req);
    if (typeof body.enabled !== 'boolean') throw httpError('enabled must be boolean');
    return sendOperation(res, await setAutostart(body.enabled), 200);
  }

  if (parts[1] === 'firewall' && isGet) return sendJson(res, 200, await firewallStatus());
  if (parts[1] === 'firewall' && isPost) {
    const body = await readJson(req);
    if (typeof body.enabled !== 'boolean') throw httpError('enabled must be boolean');
    return sendOperation(res, await setFirewall(body.enabled), 200);
  }

  if (parts[1] === 'backups' && isGet) return sendJson(res, 200, { backups: listBackups() });
  if (parts[1] === 'backups' && isPost) {
    await readJson(req).catch(() => ({}));
    const backups = backupModule.createBackups({ store, dataDir: DATA_DIR, configPath: CONFIG_PATH, engineConfigPath: engine.engineConfigPath(), reason: 'manual backup' });
    store.auditAdd('backup.create', 'data/backups', backups.length + ' snapshot(s)');
    return sendJson(res, 201, { ok: true, backups });
  }

  if (parts[1] === 'restore' && isPost) {
    const body = await readJson(req);
    if (typeof body.name !== 'string') throw httpError('Invalid backup name');
    const name = body.name;
    try {
      const record = store.backupList().find((row) => row.file === name);
      if (record && record.target === 'engine.config.json') {
        const result = backupModule.restoreEngineConfig({
          store,
          dataDir: DATA_DIR,
          engineConfigPath: engine.engineConfigPath(),
          validateEngineConfig: engine.validateEngineConfig,
          name
        });
        store.settingSet('engineConfigRestorePending', true);
        store.settingSet('pendingRestart', true);
        store.auditAdd('backup.restore', name, 'restored engine.config.json; restart required');
        return sendJson(res, 200, { ok: true, ...result, log: ['Restored engine.config.json; restart the engine to activate it'] });
      }
      const result = backupModule.stageRestore({
        store,
        dataDir: DATA_DIR,
        configPath: CONFIG_PATH,
        configBaseDir: PANEL_DIR,
        validateConfig: (candidate) => validateRuntimeConfigDataDir(candidate, DATA_DIR),
        name
      });
      store.auditAdd('backup.restore.stage', name, 'pending ' + result.target + ' restore');
      return sendJson(res, 202, { ok: true, ...result, message: 'Restore staged. Restart the panel to apply it; all sessions will be revoked.' });
    } catch (err) {
      if (Number(err.statusCode) === 400 || err instanceof TypeError || err instanceof SyntaxError || err.code === 'ENOENT' || err.code === 'ERR_INVALID_ARG_TYPE' ||
        /invalid|not found|only sqlite|unsupported backup/i.test(err.message || '')) {
        return sendJson(res, 400, { error: err.message || 'Invalid backup' });
      }
      throw err;
    }
  }

  if (parts[1] === 'logs' && isGet) return sendJson(res, 200, { log: readPanelLog(24000) });
  return sendJson(res, 404, { error: 'Unknown endpoint' });
}

// ------------------------------------------------------------- static files

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};
const CSP = [
  "default-src 'self'", "img-src 'self' data:", "style-src 'self' 'unsafe-inline'", "script-src 'self'",
  "connect-src 'self'", "manifest-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self'"
].join('; ');

function serveStatic(req, res, url) {
  const asset = staticModule.resolveStaticAsset(PANEL_DIR, url.pathname);
  if (!asset) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' }); return res.end('Not found'); }
  fs.readFile(asset.path, (err, data) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Not found'); }
    const ext = path.extname(asset.path).toLowerCase();
    res.writeHead(200, {
      'Content-Type': TYPES[ext] || 'application/octet-stream',
      'Cache-Control': ext === '.html' ? 'no-store' : 'no-cache',
      'Content-Security-Policy': CSP,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Frame-Options': 'DENY'
    });
    res.end(data);
  });
}

async function handler(req, res) {
  let url;
  try { url = new URL(req.url, 'http://' + (req.headers.host || 'localhost')); } catch (err) {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Bad request');
  }
  try {
    if (url.pathname.startsWith('/api/')) return await handleApi(req, res, url);
    return serveStatic(req, res, url);
  } catch (err) {
    const status = Number(err.statusCode) || 500;
    if (status >= 500) console.error(new Date().toISOString() + ' ' + (err && err.stack ? err.stack : err));
    if (!res.headersSent) sendJson(res, status, { error: status >= 500 ? 'Internal server error' : err.message, ...(err.code ? { code: err.code } : {}) });
    else res.end();
  }
}

// ------------------------------------------------------------- boot

async function main() {
  let initial = readConfig();
  initial = activateInstalledRuntimeConfig(initial);
  config = initial.config;
  DATA_DIR = resolveDataDir(config);
  const restoreDataDir = DATA_DIR;
  const restoreOptions = {
    store,
    dataDir: restoreDataDir,
    dbPath: path.join(restoreDataDir, 'atproxy.db'),
    configPath: CONFIG_PATH,
    configBaseDir: PANEL_DIR,
    validateConfig: (candidate) => validateRuntimeConfigDataDir(candidate, restoreDataDir)
  };
  let pending = null;
  const restoreWasPending = backupModule.hasPendingRestore(restoreDataDir);
  try {
    pending = backupModule.applyPendingRestore(restoreOptions);
  } catch (err) {
    process.stderr.write('ATProxy pending restore failed; restart remains pending: ' + loggingModule.redact(err.message) + '\n');
    process.exitCode = 1;
    return;
  }

  function rollbackStartup(error) {
    try { store.handle().close(); } catch (err) { /* database may not be open */ }
    try {
      backupModule.rollbackPendingRestore(restoreOptions);
    } catch (rollbackErr) {
      throw new Error(error.message + '; restore rollback failed: ' + rollbackErr.message);
    }
  }

  try {
    if (pending || restoreWasPending) {
      initial = readConfig();
      config = initial.config;
      DATA_DIR = resolveDataDir(config);
      restoredEngineConfig = true;
    }
    LOG_PATH = path.join(DATA_DIR, 'panel.log');
    logger = loggingModule.createLogger(LOG_PATH);
    await bootstrapPassword();
    configureTls();
    store.open(DATA_DIR);
    if (pending) {
      store.sessionRevokeAll();
      store.settingSet('desiredRunning', false);
      store.auditAdd('backup.restore.apply', 'panel', 'pending restore applied; sessions revoked');
    }
    if (store.settingGet('engineConfigRestorePending', false)) restoredEngineConfig = true;
    store.sessionPurge();
    engine = engineModule.createController({ store, config, dataDir: DATA_DIR, installDir: PANEL_DIR, normalizeBatch });
    logger.installConsoleMirror();

    const imported = importLists(false);
    if (!imported.ok) console.error('Filter import note: ' + imported.error);
    if (store.settingGet('routeManagement', undefined) !== 'auto') writeRouteManagementSetting('auto');
    if (store.settingGet('autoRestart', undefined) === undefined) store.settingSet('autoRestart', true);
    if (store.settingGet('regeneratePac', undefined) === undefined) store.settingSet('regeneratePac', true);
    if (store.settingGet('watchdog', undefined) === undefined) store.settingSet('watchdog', true);
    if (store.settingGet('restartLists', undefined) === undefined) store.settingSet('restartLists', true);
    // One-time capacity raise: 2048 was the single-user-era default and is low
    // for 250+ users where one browser easily holds a dozen tunnels. Only the
    // exact legacy default value is migrated, never an operator's custom cap.
    if (Number(config.engineMaxConns) === 2048) {
      config.engineMaxConns = 8192;
      try { saveConfig(); store.auditAdd('settings.capacity', 'engineMaxConns', '2048 -> 8192 (sized for 250+ users)'); } catch (err) { console.error('Capacity default update failed: ' + err.message); }
    }
    try {
      migrateLegacyIniIfNeeded();
      migrationReady = true;
    } catch (err) {
      migrationReady = false;
      console.error('Legacy migration remains retryable: ' + err.message);
    }
    try {
      const seeded = ensureDefaults();
      if (seeded && !restoredEngineConfig) engine.writeEngineConfig();
    } catch (err) {
      console.error('Defaults initialization error: ' + err.message);
    }

    const server = tlsActive
      ? https.createServer({ cert: fs.readFileSync(config.tlsCert), key: fs.readFileSync(config.tlsKey) }, handler)
      : http.createServer(handler);
    const failStartup = (err) => {
      console.error('ATProxy panel could not start on ' + config.bind + ':' + config.port + ' - ' + err.message);
      if (pending) {
        try { rollbackStartup(err); } catch (rollbackErr) { console.error(loggingModule.redact(rollbackErr.message)); }
      }
      try { server.close(); } catch (closeErr) { /* not listening */ }
      process.exitCode = 1;
    };
    server.on('error', failStartup);

    server.listen(config.port, config.bind, () => {
      if (pending) {
        try {
          backupModule.completePendingRestore(restoreOptions);
          pending = null;
        } catch (err) {
          failStartup(err);
          return;
        }
      }
      const scheme = tlsActive ? 'https' : 'http';
      console.log('ATProxy ' + VERSION + ' panel listening on ' + scheme + '://' + config.bind + ':' + config.port);
      console.log('Database:    ' + store.getPath());
      if (migrationReady && config.autoStartEngineOnBoot && process.env.ATP_AUTO_START_ENGINE !== '0' && !restoredEngineConfig) {
        engine.startEngine('panel startup').then((result) => {
          if (!result.ok) console.error('Engine start error: ' + (result.error || 'unknown engine startup failure'));
        }).catch((err) => console.error('Engine start error: ' + err.message));
      }
    });

    // ------------------------------------------------------------ watchdog
    // Health-aware, not PID-aware: an engine process that exists but answers no
    // admin request (wedged accept loop, deadlocked limiter, lost listener) is
    // just as down as a crashed one for the 250+ users behind it. Two
    // consecutive authenticated /admin/health failures trigger a restart with
    // exponential backoff; every decision is audited and mirrored to the
    // Windows Event Log so outages are visible outside the panel.
    let watchdogBusy = false;
    const watchdog = watchdogState;
    setInterval(async () => {
      if (watchdogBusy || restoredEngineConfig || !store.settingGet('watchdog', true) || !store.settingGet('desiredRunning', false)) return;
      watchdogBusy = true;
      watchdog.lastCheck = Date.now();
      try {
        if (Date.now() < watchdog.nextRetryAt) return;
        let pids = null;
        try { pids = await engine.findEnginePids(); } catch (err) { return; }
        if (!pids.length) {
          watchdog.lastAction = 'engine process missing; starting';
          watchdog.lastActionAt = Date.now();
          console.log(new Date().toISOString() + ' watchdog: verified engine path is down, restarting');
          const result = await engine.startEngine('watchdog');
          watchdog.restarts++;
          watchdog.lastAction = result.ok ? 'started engine (recovered)' : 'engine start failed: ' + (result.error || 'unknown');
          watchdog.lastActionAt = Date.now();
          store.auditAdd('watchdog.restart', 'atproxy-engine.exe', result.ok ? 'recovered' : 'failed', 'system');
          writeEventLog('ATProxy watchdog restarted the engine process: ' + (result.ok ? 'recovered' : 'failed: ' + (result.error || 'unknown')));
          if (!result.ok) {
            watchdog.failures++;
            watchdog.nextRetryAt = Date.now() + watchdogBackoffMs(watchdog.failures);
          } else {
            watchdog.failures = 0;
          }
          return;
        }
        const health = await engine.adminRequest('GET', '/admin/health').catch(() => null);
        if (health && health.ok) {
          if (watchdog.failures) console.log(new Date().toISOString() + ' watchdog: engine health restored without intervention');
          watchdog.failures = 0;
          watchdog.lastAction = 'healthy (pid ' + health.pid + ', uptime ' + Math.round(health.uptimeSeconds || 0) + 's)';
          // Portal-driven capture: while nobody polls the dashboard/monitor,
          // keep the engine from recording the traffic list (tile counters keep
          // running). Re-opening the portal resumes capture within seconds.
          if (Date.now() - lastPortalPollAt > 120000) await engine.pauseActivityCapture();
          return;
        }
        watchdog.failures++;
        console.log(new Date().toISOString() + ' watchdog: engine process exists but failed authenticated health probe (' + watchdog.failures + ')');
        if (watchdog.failures >= 2) {
          const reason = 'watchdog health probe failed ' + watchdog.failures + 'x';
          watchdog.lastAction = 'engine unresponsive; restarting';
          watchdog.lastActionAt = Date.now();
          const result = await engine.restartEngine(reason);
          watchdog.restarts++;
          watchdog.lastAction = result.ok ? 'restarted engine (recovered)' : 'engine restart failed: ' + (result.error || 'unknown');
          watchdog.lastActionAt = Date.now();
          store.auditAdd('watchdog.restart', 'atproxy-engine.exe', result.ok ? 'recovered after unresponsive health' : 'failed', 'system');
          writeEventLog('ATProxy watchdog force-restarted an unresponsive engine: ' + (result.ok ? 'recovered' : 'failed: ' + (result.error || 'unknown')));
          watchdog.failures = result.ok ? 0 : watchdog.failures;
          if (!result.ok) watchdog.nextRetryAt = Date.now() + watchdogBackoffMs(watchdog.failures);
        }
      } catch (err) {
        // An async tick must never throw out: an unhandled rejection would
        // terminate the whole panel. Log and try again on the next tick.
        console.error(new Date().toISOString() + ' watchdog tick failed: ' + (err && err.message ? err.message : err));
      } finally {
        watchdogBusy = false;
      }
    }, 15000).unref();
    setInterval(() => {
      try { store.sessionPurge(); } catch (err) { console.error('Session purge failed: ' + err.message); }
    }, 10 * 60 * 1000).unref();

    // ------------------------------------------------------- maintenance
    // Bounded growth: audit/attempts rows and backup files are pruned on a
    // schedule so startup, backups, and the dashboard stay fast for years.
    function runMaintenance() {
      try {
        const auditDays = Math.max(1, Number(store.settingGet('retentionAuditDays', 90)) || 90);
        const auditRemoved = store.auditPrune(auditDays, 50000);
        const attemptsRemoved = store.attemptPrune(30);
        const keepPerTarget = Math.max(1, Number(store.settingGet('retentionBackups', 10)) || 10);
        const removedFiles = backupModule.pruneBackups({ dataDir: DATA_DIR, keepPerTarget });
        if (removedFiles.length) {
          let remaining = [];
          try { remaining = fs.readdirSync(path.join(DATA_DIR, 'backups')); } catch (err) { /* dir may be gone */ }
          store.backupRowsPrune(remaining);
        }
        if (auditRemoved || attemptsRemoved || removedFiles.length) {
          console.log(new Date().toISOString() + ' maintenance: pruned ' + auditRemoved + ' audit rows, ' + attemptsRemoved + ' attempt rows, ' + removedFiles.length + ' backup files');
        }
        // Keep the WAL file from growing unbounded between checkpoints.
        store.handle().prepare('PRAGMA wal_checkpoint(PASSIVE)').get();
        store.settingSet('lastMaintenanceAt', new Date().toISOString());
      } catch (err) {
        console.error(new Date().toISOString() + ' maintenance pass failed: ' + err.message);
      }
    }
    setTimeout(runMaintenance, 90 * 1000).unref();
    setInterval(runMaintenance, 6 * 60 * 60 * 1000).unref();

    // ---------------------------------------------------------- preflight
    // A partial boot (panel up, engine dead, filter dir missing) is the worst
    // outcome for an operator at 3am. Check the essentials shortly after the
    // listener opens and surface a single actionable summary.
    async function runStartupPreflight() {
      const checks = [];
      const add = (name, ok, detail) => checks.push({ name, ok: !!ok, detail: detail || '' });
      try {
        const probe = path.join(DATA_DIR, '.preflight-' + process.pid);
        fs.writeFileSync(probe, 'x');
        fs.unlinkSync(probe);
        add('Data directory writable', true);
      } catch (err) {
        add('Data directory writable', false, DATA_DIR + ': ' + err.message);
      }
      try {
        let binPath = '';
        try { binPath = engine.engineBinaryPath(); } catch (err) { /* controller without helper */ }
        add('Engine binary present', !binPath || fs.existsSync(binPath), binPath);
      } catch (err) {
        add('Engine binary present', false, err.message);
      }
      add('Filter directory present', fs.existsSync(filterDirPath()), filterDirPath());
      try {
        const status = await engine.getEngineStatus();
        add('Engine authenticated', !status.desiredRunning || !!status.running, status.running ? 'pid ' + (status.pids || []).join(',') : 'engine not running (desired=' + status.desiredRunning + ')');
        if (status.engineVersionDrift) {
          add('Engine version matches panel', false, 'engine ' + status.engineVersion + ' vs expected ' + status.expectedEngineVersion);
        } else if (status.engineVersion) {
          add('Engine version matches panel', true, status.engineVersion);
        }
        if (status.desiredRunning && status.running && status.listeners && status.listeners.length) {
          add('Proxy listeners owned by engine', true, status.listeners.join(', '));
        }
      } catch (err) {
        add('Engine status reachable', false, err.message);
      }
      // Reconcile saved egress bindings against live adapters: an adapter that
      // vanished (VPN profile removed, NIC disabled) must surface as a warning
      // here instead of as mysterious 502s for the users behind it.
      try {
        const snapshot = await cachedAdapterSnapshot(5 * 60 * 1000);
        if (snapshot && snapshot.hasIndexes) {
          const missing = [];
          const check = (kind, name, binding) => {
            const ifIndex = Number(binding.interfaceIndex) || 0;
            const bindIP = String(binding.bindIP || binding.outgoingIp || '').trim();
            if (ifIndex > 0 && !snapshot.indexes.has(ifIndex)) missing.push(kind + ' "' + name + '" (if ' + ifIndex + (binding.interfaceName ? ' / ' + binding.interfaceName : '') + ')');
            else if (ifIndex > 0 && binding.interfaceName && snapshot.namesByIndex.has(ifIndex) && snapshot.namesByIndex.get(ifIndex).toLowerCase() !== String(binding.interfaceName).toLowerCase()) {
              missing.push(kind + ' "' + name + '" (index ' + ifIndex + ' is now "' + snapshot.namesByIndex.get(ifIndex) + '", stored "' + binding.interfaceName + '")');
            } else if (!ifIndex && bindIP && bindIP !== '0.0.0.0' && snapshot.hasIPs && !snapshot.namesByIP.has(bindIP.toLowerCase())) {
              missing.push(kind + ' "' + name + '" (' + bindIP + ' not on this host)');
            }
          };
          for (const filter of store.webFiltersAll()) check('Filter', filter.name, filter);
          for (const gateway of store.gatewaysAll()) check('Gateway', gateway.name, gateway);
          for (const pool of store.poolsAll()) pool.members.forEach((member, i) => check('Pool ' + pool.name + ' member ' + (i + 1), pool.name, member));
          if (missing.length) add('Egress bindings present', false, missing.join('; '));
          else add('Egress bindings present', true);
        }
      } catch (err) { /* adapter enumeration unavailable: skip silently */ }
      preflightResult = { at: new Date().toISOString(), checks, warnings: checks.filter((c) => !c.ok) };
      if (preflightResult.warnings.length) {
        console.warn(new Date().toISOString() + ' preflight warnings: ' + preflightResult.warnings.map((w) => w.name + (w.detail ? ' (' + w.detail + ')' : '')).join('; '));
      } else {
        console.log(new Date().toISOString() + ' preflight: all checks passed');
      }
      return preflightResult;
    }
    setTimeout(() => { runStartupPreflight().catch(() => {}); }, 8000).unref();
    enginePreflight = runStartupPreflight;
  } catch (err) {
    if (pending) {
      try { rollbackStartup(err); } catch (rollbackErr) { throw rollbackErr; }
    }
    throw err;
  }
}

main().catch((err) => {
  process.stderr.write('ATProxy startup failed: ' + loggingModule.redact(err && err.message ? err.message : err) + '\n');
  process.exitCode = 1;
});
