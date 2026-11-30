'use strict';

// ATProxy 4.0 Go proxy engine controller. SQLite is the source of truth;
// engine.config.json is an atomically generated export.

const http = require('http');
const fs = require('fs');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const { execFile, execFileSync, spawn } = require('child_process');

function loadSibling(name) {
  const local = path.join(__dirname, name + '.js');
  return fs.existsSync(local) ? require(local) : require(path.join(__dirname, 'atproxy-' + name + '.js'));
}

const validation = loadSibling('validation');
// 600k PBKDF2-SHA256 iterations (2023+ OWASP guidance for SHA-based KDFs).
// The stored format embeds the iteration count, and both the engine and this
// module verify any count in the supported range, so existing account hashes
// keep working and new/changed passwords get the stronger cost automatically.
const PBKDF2_ITERATIONS = 600000;
const PBKDF2_SALT_BYTES = 16;
const PBKDF2_KEY_BYTES = 32;
const MAX_ACCOUNT_PASSWORD_LENGTH = 1024;
const ENGINE_DRAIN_GRACE_MS = 6000;
const ENGINE_DRAIN_MARGIN_MS = 250;
const EXPECTED_ENGINE_VERSION = '4.3.0';

// fsync a just-written file before it is renamed into place. Best-effort on
// platforms/policies that reject the open; the rename stays atomic either way.
function syncFile(file) {
  let fd;
  try {
    fd = fs.openSync(file, 'r+');
    fs.fsyncSync(fd);
  } catch (err) { /* volume does not allow explicit sync */ }
  finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch (err) { /* ignore */ } } }
}

function syncDir(dir) {
  if (process.platform === 'win32') return; // Windows has no directory fsync
  let fd;
  try {
    fd = fs.openSync(dir, 'r');
    fs.fsyncSync(fd);
  } catch (err) { /* not supported here */ }
  finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch (err) { /* ignore */ } } }
}

function hashAccountPassword(password) {
  if (typeof password !== 'string' || password.length < 1 || password.length > MAX_ACCOUNT_PASSWORD_LENGTH) {
    throw new Error('Account password must be between 1 and ' + MAX_ACCOUNT_PASSWORD_LENGTH + ' characters');
  }
  const salt = crypto.randomBytes(PBKDF2_SALT_BYTES);
  const derived = crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, PBKDF2_KEY_BYTES, 'sha256');
  return 'pbkdf2$sha256$' + PBKDF2_ITERATIONS + '$' + salt.toString('hex') + '$' + derived.toString('hex');
}

function requireStoredMode(mode) {
  if (mode !== 'allow' && mode !== 'block' && mode !== 'route') throw new Error('Invalid stored web filter mode');
  return mode;
}

// Interface selection is the simple user-facing control. Route management stays
// automatic in the background so a selected adapter can reach destinations
// without requiring a separate admin setting. Keep "off" only as an explicit
// legacy/debug override; missing or invalid values resolve to the safe product default.
function normalizeRouteManagement(_value) {
  // There is no user-facing route toggle: interface bindings always get automatic
  // route management so the selected egress works without extra configuration.
  return 'auto';
}

function normalizePoolStrategy(value) {
  return String(value === undefined || value === null ? '' : value).trim().toLowerCase() === 'round-robin' ? 'round-robin' : 'sticky';
}

function accountPortsPayload(value) {
  // SQLite represents the legacy unrestricted policy as null (and older
  // readers may expose []). The Go config contract requires omission instead:
  // an explicit [] is invalid.
  if (value === undefined || value === null || (Array.isArray(value) && value.length === 0)) return {};
  if (!Array.isArray(value)) return { allowedPorts: null };
  return { allowedPorts: value.map((port) => typeof port === 'number' ? port : NaN) };
}

function validAccountPasswordHash(stored) {
  if (typeof stored !== 'string') return false;
  const parts = stored.split('$');
  if (parts.length !== 5 || parts[0] !== 'pbkdf2' || parts[1] !== 'sha256' || !/^\d+$/.test(parts[2])) return false;
  const iters = Number(parts[2]);
  if (!Number.isSafeInteger(iters) || iters < 10000 || iters > 2000000) return false;
  return /^[a-f0-9]{32}$/i.test(parts[3]) && /^[a-f0-9]{64}$/i.test(parts[4]);
}

function verifyAccountPassword(password, stored) {
  if (!validAccountPasswordHash(stored) || typeof password !== 'string' || !password || password.length > MAX_ACCOUNT_PASSWORD_LENGTH) return false;
  const parts = stored.split('$');
  const iters = Number(parts[2]);
  const salt = Buffer.from(parts[3], 'hex');
  const expected = Buffer.from(parts[4], 'hex');
  const actual = crypto.pbkdf2Sync(password, salt, iters, expected.length, 'sha256');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

// Dashboard counters are per calendar day. The engine reports lifetime totals
// (they only fall when it restarts), so the panel stores a baseline for the
// current day and shows the difference; the baseline rolls over on the first
// status read after local midnight, so "Requests" never grows forever.
const COUNTER_WINDOW_KEY = 'counterWindow';
const COUNTER_FIELDS = ['totalConnections', 'blockedRequests', 'bytesIn', 'bytesOut'];
const zeroCounters = () => ({ totalConnections: 0, blockedRequests: 0, bytesIn: 0, bytesOut: 0 });

function localDayKey(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate());
}

function resolveDayCounters(stored, current, now) {
  const at = now || new Date();
  const day = localDayKey(at);
  const live = zeroCounters();
  for (const key of COUNTER_FIELDS) live[key] = Number(current && current[key]) || 0;
  const base = stored && typeof stored === 'object' && stored.date ? stored : null;
  // A counter below the baseline means the engine restarted mid-day: its totals
  // began again at zero, so today starts over instead of going negative.
  const restarted = !!base && COUNTER_FIELDS.some((key) => live[key] < (Number(base[key]) || 0));
  if (!base || base.date !== day || restarted) {
    return { changed: true, window: Object.assign({ date: day, startedAt: at.toISOString() }, live), counters: zeroCounters() };
  }
  const counters = {};
  for (const key of COUNTER_FIELDS) counters[key] = Math.max(0, live[key] - (Number(base[key]) || 0));
  return { changed: false, window: base, counters };
}

function createController(options) {
  const store = options.store;
  const config = options.config;
  const run = options.runCmd || runCmd;
  const spawnProcess = options.spawnProcess || spawn;
  const requestAdmin = options.adminRequest || adminRequest;

  function installDir() {
    return options.installDir || path.resolve(__dirname, '..');
  }

  function powershellPath() {
    if (process.platform === 'win32' && process.env.SystemRoot) {
      const full = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
      if (fs.existsSync(full)) return full;
    }
    return 'powershell.exe';
  }

  function engineBinaryPath() {
    if (config.engineBin) return path.resolve(config.engineBin);
    const candidates = [
      path.join(installDir(), 'atproxy-engine.exe'),
      path.resolve(__dirname, 'atproxy-engine.exe'),
      path.resolve(__dirname, '..', 'atproxy-engine.exe'),
      path.resolve(__dirname, '..', '..', 'atproxy-engine.exe')
    ];
    for (const candidate of candidates) if (fs.existsSync(candidate)) return candidate;
    return candidates[0];
  }

  function engineConfigPath() {
    if (config.engineConfigPath) return path.resolve(config.engineConfigPath);
    if (process.env.ATP_ENGINE_CONFIG) return path.resolve(process.env.ATP_ENGINE_CONFIG);
    return path.join(installDir(), 'engine.config.json');
  }

  function validateEngineConfigSnapshot(parsed, source) {
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid engine configuration snapshot');
    if (typeof source !== 'string' || !source.trim()) throw new Error('Engine configuration snapshot path is unavailable');
    const problem = validateEnginePayload(parsed, parsed.lists);
    if (problem) throw new Error(problem);
    const binary = engineBinaryPath();
    if (!fs.existsSync(binary)) throw new Error('Engine configuration validation is unavailable');
    try {
      // The native -check mode performs the same strict decoding and semantic
      // validation as startup/reload, but exits before opening any listener.
      execFileSync(binary, ['-check', '-config', path.resolve(source)], {
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 15000,
        maxBuffer: 64 * 1024
      });
    } catch (err) {
      throw new Error('Engine configuration snapshot failed native validation');
    }
  }

  function splitListen(value, fallbackHost, fallbackPort) {
    const text = String(value || '');
    if (text.startsWith('[')) {
      const match = text.match(/^\[([^\]]+)\]:(\d+)$/);
      if (match) return { host: match[1], port: Number(match[2]) };
    }
    const index = text.lastIndexOf(':');
    if (index > 0 && /^\d+$/.test(text.slice(index + 1))) {
      return { host: text.slice(0, index), port: Number(text.slice(index + 1)) };
    }
    return { host: fallbackHost, port: fallbackPort };
  }

  function adminAddress() {
    return splitListen(config.adminListen, '127.0.0.1', 18080);
  }

  function restoredAdminToken() {
    if (!store.settingGet('engineConfigRestorePending', false)) return null;
    try {
      const parsed = JSON.parse(fs.readFileSync(engineConfigPath(), 'utf8').replace(/^\uFEFF/, ''));
      const token = parsed && parsed.admin && parsed.admin.token;
      return typeof token === 'string' && token.length > 0 && token.length <= 1024 ? token : null;
    } catch (err) {
      return null;
    }
  }

  function adminToken() {
    const restored = restoredAdminToken();
    if (restored) return restored;
    const saved = store.settingGet('engineAdminToken', '');
    if (saved) return String(saved);
    if (config.adminToken) return String(config.adminToken);
    if (config.engine && config.engine.adminToken) return String(config.engine.adminToken);
    const generated = crypto.randomBytes(24).toString('hex');
    store.settingSet('engineAdminToken', generated);
    return generated;
  }

  function buildListsMap() {
    const map = {};
    for (const list of store.listAll()) {
      const filename = list.file || (list.name + '.txt');
      if (path.basename(filename) !== filename || /[\\/]/.test(filename)) throw new Error('Unsafe list file reference: ' + filename);
      map[filename] = store.entriesAll(list.id).map((row) => row.value);
    }
    return map;
  }

  function buildEnginePayload(overrides) {
    const over = overrides || {};
    const currentVer = (Number(store.settingGet('engineConfigVersion', 0)) || 0) + 1;
    const lists = buildListsMap();

    const gateways = (typeof store.gatewaysForEngine === 'function' ? store.gatewaysForEngine() : []).map((gw) => ({
      id: Number(gw.id),
      name: String(gw.name),
      type: String(gw.type),
      enabled: !!gw.enabled,
      ...(gw.bindIp && gw.bindIp !== '0.0.0.0' ? { bindIP: String(gw.bindIp) } : {}),
      ...(Number(gw.interfaceIndex) > 0 ? { interfaceIndex: Number(gw.interfaceIndex) } : {}),
      ...(gw.interfaceName ? { interfaceName: String(gw.interfaceName) } : {}),
      ...(gw.upstreamAddr ? { upstreamAddr: String(gw.upstreamAddr) } : {}),
      ...(gw.username ? { username: String(gw.username) } : {}),
      ...(gw.password ? { password: String(gw.password) } : {}),
      ...(Array.isArray(gw.lists) && gw.lists.length ? { lists: gw.lists.slice() } : {}),
      ...(Array.isArray(gw.domains) && gw.domains.length ? { domains: gw.domains.slice() } : {}),
      ...(gw.failoverDirect ? { failoverDirect: true } : {}),
      ...(Number(gw.priority) > 0 ? { priority: Number(gw.priority) } : {})
    }));
    const validGatewayIds = new Set(gateways.map((gw) => gw.id));

    // Multi-interface egress pools. Members keep exactly what the operator
    // submitted: interfaceIndex 0 means "any adapter", bindIP '' means "no bind".
    const egressPools = (typeof store.poolsAll === 'function' ? store.poolsAll() : []).map((pool) => ({
      id: Number(pool.id),
      name: String(pool.name),
      strategy: normalizePoolStrategy(pool.strategy),
      enabled: pool.enabled !== false,
      members: (Array.isArray(pool.members) ? pool.members : []).map((member) => ({
        interfaceIndex: Number(member.interfaceIndex) || 0,
        ...(member.interfaceName ? { interfaceName: String(member.interfaceName) } : {}),
        bindIP: member.bindIP ? String(member.bindIP) : '',
        weight: Number(member.weight) > 0 ? Number(member.weight) : 1
      }))
    }));
    const validPoolIds = new Set(egressPools.map((pool) => pool.id));
    const poolReference = (value) => (Number(value) > 0 && validPoolIds.has(Number(value)) ? Number(value) : 0);

    const webFilters = store.webFiltersAll().map((filter) => ({
      id: Number(filter.id),
      name: String(filter.name),
      mode: requireStoredMode(filter.mode),
      lists: Array.isArray(filter.lists) ? filter.lists.slice() : [],
      ...(Array.isArray(filter.blockedLists) && filter.blockedLists.length ? { blockLists: filter.blockedLists.slice() } : {}),
      domains: Array.isArray(filter.domains) ? filter.domains.slice() : [],
      wildcards: Array.isArray(filter.wildcards) ? filter.wildcards.slice() : [],
      blockDomains: Array.isArray(filter.blockedDomains) ? filter.blockedDomains.slice() : [],
      blockWildcards: Array.isArray(filter.blockedWildcards) ? filter.blockedWildcards.slice() : [],
      ...(Array.isArray(filter.cacheDomains) && filter.cacheDomains.length ? { cacheDomains: filter.cacheDomains.slice() } : {}),
      ...(Array.isArray(filter.cacheWildcards) && filter.cacheWildcards.length ? { cacheWildcards: filter.cacheWildcards.slice() } : {}),
      ...(Number(filter.cacheTTL) > 0 ? { cacheTTL: Number(filter.cacheTTL) } : {}),
      ...(Number(filter.cacheBurstTTL) > 0 ? { cacheBurstTTL: Number(filter.cacheBurstTTL) } : {}),
      ...(Number(filter.cacheSessionTTL) > 0 ? { cacheSessionTTL: Number(filter.cacheSessionTTL) } : {}),
      autoLease: Boolean(filter.autoLease !== undefined ? filter.autoLease : filter.auto_lease !== undefined ? filter.auto_lease : true),
      outgoingIP: filter.outgoingIp && filter.outgoingIp !== '0.0.0.0' ? String(filter.outgoingIp) : '',
      ...(Number(filter.interfaceIndex) > 0 ? { interfaceIndex: Number(filter.interfaceIndex) } : {}),
      ...(filter.interfaceName ? { interfaceName: String(filter.interfaceName) } : {}),
      ...(Number(filter.gatewayId) > 0 && validGatewayIds.has(Number(filter.gatewayId)) ? { gatewayId: Number(filter.gatewayId) } : {}),
      ...(poolReference(filter.egressPoolId) ? { egressPoolId: poolReference(filter.egressPoolId) } : {})
    }));

    // Raw account hashes cross this internal-only DB boundary for engine auth.
    const accounts = store.accountsForEngine().map((account) => {
      const filterIds = Array.isArray(account.webFilterIds) && account.webFilterIds.length
        ? account.webFilterIds.map(Number).filter((n) => Number.isInteger(n) && n > 0)
        : (account.webFilterId ? [Number(account.webFilterId)] : []);
      return {
        id: Number(account.id),
        username: String(account.username),
        passwordHash: account.passwordHash ? String(account.passwordHash) : '',
        enabled: !!account.enabled,
        ipLow: account.ipLow ? String(account.ipLow) : '',
        ipHigh: account.ipHigh ? String(account.ipHigh) : '',
        ...(Array.isArray(account.networks) && account.networks.length ? { networks: account.networks.slice() } : {}),
        outgoingIP: account.outgoingIp && account.outgoingIp !== '0.0.0.0' ? String(account.outgoingIp) : '',
        ...(Number(account.gatewayId) > 0 && validGatewayIds.has(Number(account.gatewayId)) ? { gatewayId: Number(account.gatewayId) } : {}),
        webFilterId: filterIds[0] || 0,
        ...(filterIds.length ? { webFilterIds: filterIds } : {}),
        ...(poolReference(account.egressPoolId) ? { egressPoolId: poolReference(account.egressPoolId) } : {}),
        ...accountPortsPayload(account.allowedPorts),
        allowHTTP: account.allowHttp !== false,
        allowSOCKS: account.allowSocks !== false
      };
    });

    // The panel's "Block" list is the global block list. Older panel.config.json
    // files predate the globalBlockList key, and an install without that key
    // silently ignored every global block entry, so derive it from the database.
    const globalBlockNames = new Set(
      (Array.isArray(config.globalBlockList) ? config.globalBlockList : []).map((file) => String(file).toLowerCase())
    );
    const dbBlockList = store.listByName('Block');
    if (dbBlockList && Object.prototype.hasOwnProperty.call(lists, dbBlockList.file)) {
      globalBlockNames.add(String(dbBlockList.file).toLowerCase());
    }
    const globalBlockList = Object.keys(lists).filter((file) => globalBlockNames.has(file.toLowerCase()));
    const defaultGwId = Number(config.defaultGatewayId) > 0 && validGatewayIds.has(Number(config.defaultGatewayId))
      ? Number(config.defaultGatewayId)
      : 0;

    const payload = {
      version: over.version !== undefined ? Number(over.version) : currentVer,
      generatedAt: new Date().toISOString(),
      listeners: {
        http: { enabled: config.httpEnabled !== false, listen: config.httpListen || '0.0.0.0:8080' },
        socks: { enabled: config.socksEnabled !== false, listen: config.socksListen || '0.0.0.0:1080' }
      },
      admin: { listen: config.adminListen || '127.0.0.1:18080', token: adminToken() },
      timeouts: {
        dialSeconds: Number(config.engineDialSeconds) || 15,
        headerSeconds: Number(config.engineHeaderSeconds) || 30,
        idleSeconds: Number(config.engineIdleSeconds) || 300
      },
      limits: { maxConcurrentConnections: Number(config.engineMaxConns) || 2048 },
      defaultOutgoingIP: config.defaultOutgoingIP && config.defaultOutgoingIP !== '0.0.0.0' ? String(config.defaultOutgoingIP) : '',
      ...(defaultGwId > 0 ? { defaultGatewayId: defaultGwId } : {}),
      allowPrivateIPs: !!config.allowPrivateIPs,
      routeManagement: normalizeRouteManagement(store.settingGet('routeManagement', config.routeManagement)),
      egressPools,
      ...(typeof config.filterDir === 'string' && config.filterDir.trim() ? { listsDir: path.resolve(config.filterDir) } : {}),
      globalBlockList,
      lists,
      ...(gateways.length ? { gateways } : {}),
      webFilters,
      accounts
    };
    if (over.allowPrivateIPs !== undefined) payload.allowPrivateIPs = !!over.allowPrivateIPs;
    if (over.routeManagement !== undefined) payload.routeManagement = normalizeRouteManagement(over.routeManagement);
    const problem = validateEnginePayload(payload, lists);
    if (problem) throw new Error(problem);
    return payload;
  }

  // Builds (but never writes) the current payload so callers can validate a
  // pending SQLite change before committing it.
  function checkEnginePayload() {
    try {
      buildEnginePayload();
      return null;
    } catch (err) {
      return err.message;
    }
  }

  function validateAccountCandidate(data, existing) {
    const current = existing
      ? store.accountsForEngine().find((account) => Number(account.id) === Number(existing.id))
      : null;
    const username = data.username !== undefined ? data.username : current ? current.username : '';
    if (typeof username !== 'string') throw new Error('Invalid account username');
    const candidate = {
      username,
      passwordHash: data.passwordHash !== undefined ? data.passwordHash : (current ? current.passwordHash : ''),
      enabled: data.enabled !== undefined ? data.enabled : current ? current.enabled : true,
      ipLow: data.ipLow !== undefined ? data.ipLow : current ? current.ipLow : '',
      ipHigh: data.ipHigh !== undefined ? data.ipHigh : current ? current.ipHigh : '',
      networks: data.networks !== undefined ? data.networks : (current && Array.isArray(current.networks) ? current.networks : []),
      outgoingIP: data.outgoingIp !== undefined
        ? (data.outgoingIp !== '0.0.0.0' ? data.outgoingIp : '')
        : (current && current.outgoingIp !== '0.0.0.0' ? current.outgoingIp : ''),
      gatewayId: data.gatewayId !== undefined ? Number(data.gatewayId) || 0 : (current ? Number(current.gatewayId) || 0 : 0),
      webFilterId: data.webFilterId !== undefined ? data.webFilterId : current ? current.webFilterId : 0,
      webFilterIds: data.webFilterIds !== undefined
        ? data.webFilterIds
        : (current && Array.isArray(current.webFilterIds) ? current.webFilterIds : undefined),
      egressPoolId: data.egressPoolId !== undefined
        ? Number(data.egressPoolId) || 0
        : (current ? Number(current.egressPoolId) || 0 : 0),
      allowedPorts: data.allowedPorts !== undefined
        ? data.allowedPorts
        : current && Array.isArray(current.allowedPorts) && current.allowedPorts.length ? current.allowedPorts : undefined,
      allowHTTP: data.allowHttp !== undefined ? data.allowHttp : current ? current.allowHttp : true,
      allowSOCKS: data.allowSocks !== undefined ? data.allowSocks : current ? current.allowSocks : true
    };
    const filterIds = new Set(store.webFiltersAll().map((filter) => Number(filter.id)));
    const gatewayIds = new Set((typeof store.gatewaysAll === 'function' ? store.gatewaysAll() : []).map((gw) => Number(gw.id)));
    const poolIds = new Set((typeof store.poolsAll === 'function' ? store.poolsAll() : []).map((pool) => Number(pool.id)));
    return validateAccountPayload(candidate, filterIds, gatewayIds, poolIds);
  }

  function publicEnginePayload() {
    const payload = buildEnginePayload();
    return {
      ...payload,
      admin: { listen: payload.admin.listen },
      ...(Array.isArray(payload.gateways)
        ? {
            gateways: payload.gateways.map((gw) => {
              const { password, ...safe } = gw;
              return { ...safe, hasPassword: !!password };
            })
          }
        : {}),
      accounts: payload.accounts.map((account) => {
        const { passwordHash, ...safe } = account;
        return { ...safe, hasPassword: !!passwordHash };
      })
    };
  }

  function writeEngineConfig(overrides) {
    const payload = buildEnginePayload(overrides);
    const target = engineConfigPath();
    fs.mkdirSync(path.dirname(target), { recursive: true });
    const temp = target + '.tmp-' + process.pid + '-' + crypto.randomBytes(5).toString('hex');
    try {
      fs.writeFileSync(temp, JSON.stringify(payload, null, 2) + '\r\n', { mode: 0o600 });
      // Durability before the rename: without the fsync, a power loss can leave
      // the "atomic" new config missing while the old one is already gone.
      syncFile(temp);
      fs.renameSync(temp, target);
      syncDir(path.dirname(target));
    } finally {
      try { fs.unlinkSync(temp); } catch (err) { /* already renamed */ }
    }
    store.settingSet('engineConfigVersion', payload.version);
    return payload;
  }

  async function findEnginePids() {
    const rows = await processRowsForBinary();
    const exact = rows.filter((row) => row && samePath(row.ExecutablePath, engineBinaryPath()));
    // Production PowerShell rows use ProcessId; injected/test lookups use pid.
    const pids = [...new Set(exact.map((row) => Number(row.pid ?? row.ProcessId)).filter((pid) => Number.isInteger(pid) && pid > 0))].sort((a, b) => a - b);
    store.settingSet('ownedEnginePids', pids.map((pid) => ({ pid, path: engineBinaryPath(), verifiedAt: new Date().toISOString() })));
    return pids;
  }

  async function processRowsForBinary() {
    if (options.processLookup) {
      const result = await options.processLookup(engineBinaryPath());
      return Array.isArray(result) ? result : result ? [result] : [];
    }
    if (process.platform !== 'win32') return [];
    const binary = engineBinaryPath().replace(/'/g, "''");
    const script = [
      "$ErrorActionPreference='Stop';",
      "$wanted=[IO.Path]::GetFullPath('" + binary + "');",
      "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and ([IO.Path]::GetFullPath($_.ExecutablePath).TrimEnd('\\') -ieq $wanted.TrimEnd('\\')) } |",
      "Select-Object ProcessId,ExecutablePath,CreationDate | ConvertTo-Json -Depth 3 -Compress"
    ].join(' ');
    const result = await run(powershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], 15000);
    if (!result.ok) throw new Error('Could not enumerate engine processes: ' + String(result.stderr || result.stdout || 'PowerShell lookup failed').trim());
    let parsed;
    try { parsed = JSON.parse((result.stdout || '').trim() || '[]'); } catch (err) {
      throw new Error('Could not parse engine process enumeration');
    }
    const rows = Array.isArray(parsed) ? parsed : [parsed];
    return rows.filter((row) => row && samePath(row.ExecutablePath, engineBinaryPath()));
  }

  function samePath(left, right) {
    if (!left || !right) return false;
    let a = path.resolve(String(left));
    let b = path.resolve(String(right));
    if (process.platform === 'win32') { a = a.toLowerCase(); b = b.toLowerCase(); }
    return a === b;
  }

  async function adminRequest(method, pathname, bodyObj) {
    const address = adminAddress();
    const token = adminToken();
    const payload = bodyObj ? JSON.stringify(bodyObj) : null;
    return new Promise((resolve, reject) => {
      const req = http.request({
        host: address.host,
        port: address.port,
        path: pathname,
        method,
        timeout: 8000,
        headers: {
          Authorization: 'Bearer ' + token,
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {})
        }
      }, (res) => {
        let data = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          data += chunk;
          if (data.length > 2 * 1024 * 1024) req.destroy(new Error('Engine admin response too large'));
        });
        res.on('end', () => {
          let parsed = null;
          try { parsed = data ? JSON.parse(data) : null; } catch (err) { parsed = { raw: data }; }
          if (res.statusCode >= 400 || (parsed && parsed.ok === false)) {
            const err = new Error((parsed && parsed.error) || ('Engine admin returned ' + res.statusCode));
            err.statusCode = res.statusCode;
            err.code = parsed && parsed.code;
            err.data = parsed;
            return reject(err);
          }
          resolve(parsed || {});
        });
      });
      req.on('timeout', () => req.destroy(new Error('Engine admin request timed out')));
      req.on('error', reject);
      if (payload) req.write(payload);
      req.end();
    });
  }

  async function verifiedHealth(expectedPid) {
    try {
      const [health, status] = await Promise.all([
        requestAdmin('GET', '/admin/health'),
        requestAdmin('GET', '/admin/status')
      ]);
      return !!(health && health.ok && status && status.ok &&
        Number(health.pid) === Number(expectedPid) && Number(status.pid) === Number(expectedPid));
    } catch (err) {
      return false;
    }
  }

  async function waitForHealth(pid, timeoutMs) {
    const deadline = Date.now() + (Number(timeoutMs) || 8000);
    while (Date.now() < deadline) {
      if (await verifiedHealth(pid)) return true;
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    return false;
  }

  async function waitForPidExit(pid, timeoutMs) {
    const configuredGrace = Number(options.shutdownGraceMs);
    const graceMs = Number.isFinite(configuredGrace) && configuredGrace >= 0
      ? configuredGrace
      : ENGINE_DRAIN_GRACE_MS + ENGINE_DRAIN_MARGIN_MS;
    const deadline = Date.now() + (Number(timeoutMs) || graceMs);
    while (Date.now() < deadline) {
      const pids = await findEnginePids();
      if (!pids.includes(pid)) return false;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    return (await findEnginePids()).includes(pid);
  }

  function dayCounters(adminInfo) {
    if (!adminInfo) return { counters: zeroCounters(), window: null };
    const resolved = resolveDayCounters(store.settingGet(COUNTER_WINDOW_KEY, null), adminInfo, new Date());
    if (resolved.changed) store.settingSet(COUNTER_WINDOW_KEY, resolved.window);
    return resolved;
  }

  async function getEngineStatus() {
    let pids = [];
    let lookupError = null;
    try { pids = await findEnginePids(); } catch (err) { lookupError = err.message; }
    const httpAddress = splitListen(config.httpListen, '0.0.0.0', 8080);
    const socksAddress = splitListen(config.socksListen, '0.0.0.0', 1080);
    let adminInfo = null;
    let healthInfo = null;
    if (pids.length) {
      [adminInfo, healthInfo] = await Promise.all([
        requestAdmin('GET', '/admin/status').catch(() => null),
        requestAdmin('GET', '/admin/health').catch(() => null)
      ]);
    }
    const adminPid = adminInfo && Number(adminInfo.pid);
    const healthPid = healthInfo && Number(healthInfo.pid);
    const verified = !lookupError && pids.some((pid) => pid === adminPid && pid === healthPid);
    // Avoid opening a raw TCP socket on every status poll when the verified
    // admin status already reports HTTP listener state (prevents inflating
    // totalConnections on every 3-second UI refresh).
    const httpOpen = verified
      ? (adminInfo && typeof adminInfo.httpEnabled === 'boolean'
          ? adminInfo.httpEnabled
          : await waitForPort(httpAddress.port, 1200, httpAddress.host === '0.0.0.0' ? '127.0.0.1' : httpAddress.host))
      : false;
    const storedGateways = typeof store.gatewaysAll === 'function' ? store.gatewaysAll().length : 0;
    const day = dayCounters(adminInfo);
    return {
      running: verified,
      verified,
      ...(lookupError ? { error: lookupError } : {}),
      pids,
      exePath: engineBinaryPath(),
      configPath: engineConfigPath(),
      httpPort: httpAddress.port,
      socksPort: socksAddress.port,
      httpOpen,
      adminListen: config.adminListen || '127.0.0.1:18080',
      configVersion: adminInfo ? adminInfo.configVersion : store.settingGet('engineConfigVersion', 0),
      engineVersion: adminInfo ? adminInfo.version : EXPECTED_ENGINE_VERSION,
      // Version handshake: panel and engine ship together; drift means one half
      // was replaced without the other and config features may silently mismatch.
      expectedEngineVersion: EXPECTED_ENGINE_VERSION,
      engineVersionDrift: !!(adminInfo && adminInfo.version && adminInfo.version !== EXPECTED_ENGINE_VERSION),
      lastReloadError: adminInfo && adminInfo.lastReloadError ? String(adminInfo.lastReloadError) : '',
      listeners: adminInfo && Array.isArray(adminInfo.listeners) ? adminInfo.listeners : [],
      uptimeSeconds: adminInfo ? adminInfo.uptimeSeconds || 0 : 0,
      activeConnections: adminInfo ? adminInfo.activeConnections || 0 : 0,
      totalConnections: day.counters.totalConnections,
      blockedRequests: day.counters.blockedRequests,
      bytesIn: day.counters.bytesIn,
      bytesOut: day.counters.bytesOut,
      // Dashboard counters cover one calendar day; the UI labels the window.
      counterWindow: day.window ? { date: day.window.date, startedAt: day.window.startedAt } : null,
      maxConnections: adminInfo ? adminInfo.maxConnections || (Number(config.engineMaxConns) || 2048) : (Number(config.engineMaxConns) || 2048),
      accounts: adminInfo ? adminInfo.accounts || store.accountsAll().length : store.accountsAll().length,
      filters: adminInfo ? adminInfo.filters || store.webFiltersAll().length : store.webFiltersAll().length,
      gateways: adminInfo && typeof adminInfo.gateways === 'number' ? adminInfo.gateways : storedGateways,
      activity: adminInfo && Array.isArray(adminInfo.activity) ? adminInfo.activity : [],
      autoRestart: store.settingGet('autoRestart', true),
      restartLists: store.settingGet('restartLists', true),
      watchdog: store.settingGet('watchdog', true),
      pendingRestart: store.settingGet('pendingRestart', false),
      desiredRunning: store.settingGet('desiredRunning', false),
      adminReachable: !!(adminInfo && healthInfo)
    };
  }

  async function clearActivityInternal() {
    let pids = [];
    try { pids = await findEnginePids(); } catch (err) { pids = []; }
    if (!pids.length) return { ok: true, cleared: false };
    try {
      const res = await requestAdmin('POST', '/admin/activity/clear', {});
      return { ok: true, cleared: true, ...res };
    } catch (err) {
      return { ok: false, error: err.message || 'Could not clear engine activity' };
    }
  }

  async function startEngineInternal(reason) {
    const log = [];
    const preserveRestoredConfig = store.settingGet('engineConfigRestorePending', false) === true;
    store.settingSet('desiredRunning', true);
    if (!preserveRestoredConfig) {
      try {
        writeEngineConfig();
      } catch (err) {
        store.settingSet('desiredRunning', false);
        return { ok: false, error: err.message, log, pids: [] };
      }
    }
    let existing;
    try {
      existing = await findEnginePids();
    } catch (err) {
      store.settingSet('desiredRunning', false);
      return { ok: false, error: err.message, log, pids: [] };
    }
    if (existing.length) {
      if (preserveRestoredConfig) return restartEngineInternal('restored engine configuration');
      try {
        const result = await requestAdmin('POST', '/admin/reload', {});
        if (result.code === 'restart_required') return restartEngineInternal('listener restart required');
        let verifiedPid = null;
        for (const pid of existing) {
          if (await verifiedHealth(pid)) { verifiedPid = pid; break; }
        }
        if (!verifiedPid) {
          return { ok: false, error: 'Engine did not pass authenticated health/PID verification after reload', log, pids: existing, reloaded: true };
        }
        store.settingSet('pendingRestart', false);
        log.push('Engine already running (pid ' + verifiedPid + ') \u2014 configuration hot-reloaded and health verified');
        return { ok: true, log, pids: existing, reloaded: true, verified: true };
      } catch (err) {
        if (err.code === 'restart_required') return restartEngineInternal('listener restart required');
        store.settingSet('desiredRunning', false);
        return { ok: false, error: 'Engine is running but authenticated reload failed: ' + err.message, log, pids: existing };
      }
    }
    const bin = engineBinaryPath();
    if (!fs.existsSync(bin)) {
      store.settingSet('desiredRunning', false);
      return { ok: false, error: 'Engine binary not found: ' + bin, log: ['Engine binary not found: ' + bin], pids: [] };
    }
    const cfgPath = engineConfigPath();
    let child;
    try {
      child = await new Promise((resolve, reject) => {
        const spawned = spawnProcess(bin, ['-config', cfgPath], {
          cwd: path.dirname(cfgPath), detached: true, stdio: 'ignore', windowsHide: true
        });
        spawned.once('error', reject);
        spawned.once('spawn', () => resolve(spawned));
      });
    } catch (err) {
      store.settingSet('desiredRunning', false);
      return { ok: false, error: 'Could not start engine: ' + err.message, log: ['Could not start engine: ' + err.message], pids: [] };
    }
    if (!Number.isInteger(child.pid) || child.pid <= 0) {
      store.settingSet('desiredRunning', false);
      return { ok: false, error: 'Engine spawn did not provide a PID', log: ['Engine spawn did not provide a PID'], pids: [] };
    }
    const pid = child.pid;
    store.settingSet('ownedEnginePids', [{ pid, path: bin, startedAt: new Date().toISOString() }]);
    child.once('exit', () => {
      const owned = store.settingGet('ownedEnginePids', []);
      store.settingSet('ownedEnginePids', owned.filter((item) => Number(item.pid) !== pid));
    });
    child.unref();
    log.push('Started atproxy-engine.exe (pid ' + pid + ')' + (reason ? ' - ' + reason : ''));
    const healthy = await waitForHealth(pid, Number(config.restartTimeoutMs) || 8000);
    if (!healthy) {
      // The admin API is process-global. Never use it for cleanup unless the
      // authenticated health response identifies the exact child we spawned.
      let adminPid = null;
      try {
        const health = await requestAdmin('GET', '/admin/health');
        adminPid = Number(health && health.pid);
      } catch (err) {
        adminPid = null;
      }
      if (adminPid === pid) {
        await requestAdmin('POST', '/admin/shutdown', {}).catch(() => {});
      } else {
        log.push('Skipped admin shutdown because authenticated health/PID did not match the spawned engine');
      }
      let pids = [];
      try {
        const stillRunning = await waitForPidExit(pid);
        if (stillRunning) {
          const verified = await findEnginePids();
          if (verified.includes(pid)) await run('taskkill.exe', ['/F', '/PID', String(pid)], 15000);
        }
        pids = await findEnginePids();
      } catch (cleanupErr) {
        log.push('Could not verify failed engine process for cleanup: ' + cleanupErr.message);
      }
      let healthyExisting = false;
      for (const existingPid of pids) {
        if (await verifiedHealth(existingPid)) {
          healthyExisting = true;
          break;
        }
      }
      if (!healthyExisting) store.settingSet('desiredRunning', false);
      return { ok: false, error: 'Engine did not pass authenticated health/PID verification', log, pids };
    }
    if (preserveRestoredConfig) {
      const token = restoredAdminToken();
      if (token) store.settingSet('engineAdminToken', token);
      store.settingSet('engineConfigRestorePending', false);
    }
    store.settingSet('pendingRestart', false);
    log.push('Engine authenticated health verified for pid ' + pid);
    return { ok: true, log, pids: [pid], verified: true };
  }

  async function waitForEngineExit(initialPids) {
    const configuredGrace = Number(options.shutdownGraceMs);
    const graceMs = Number.isFinite(configuredGrace) && configuredGrace >= 0
      ? configuredGrace
      : ENGINE_DRAIN_GRACE_MS + ENGINE_DRAIN_MARGIN_MS;
    const configuredPoll = Number(options.shutdownPollMs);
    const pollMs = Number.isFinite(configuredPoll) && configuredPoll > 0 ? configuredPoll : 100;
    const deadline = Date.now() + graceMs;
    let remaining = initialPids.slice();
    while (remaining.length && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, Math.min(pollMs, Math.max(1, deadline - Date.now()))));
      remaining = await findEnginePids();
    }
    return remaining.length ? await findEnginePids() : remaining;
  }

  async function stopEngineInternal() {
    const log = [];
    store.settingSet('desiredRunning', false);
    let pids;
    try {
      pids = await findEnginePids();
    } catch (err) {
      return { ok: false, error: err.message, log, pids: [] };
    }
    if (!pids.length) {
      store.settingSet('ownedEnginePids', []);
      log.push('The proxy engine was not running');
      return { ok: true, log, pids: [] };
    }
    await requestAdmin('POST', '/admin/shutdown', {}).catch(() => {});
    try {
      // Go drains active proxy connections for five seconds. Poll past that
      // deadline (plus a small process-exit margin) before any forced kill.
      pids = await waitForEngineExit(pids);
    } catch (err) {
      return { ok: false, error: err.message, log, pids: [] };
    }
    for (const pid of pids) {
      // Re-verify executable path immediately before each PID-specific kill.
      try {
        const verified = await findEnginePids();
        if (!verified.includes(pid)) continue;
      } catch (err) {
        log.push('Could not re-verify engine pid ' + pid + ': ' + err.message);
        continue;
      }
      const result = await run('taskkill.exe', ['/F', '/PID', String(pid)], 15000);
      if (!result.ok) log.push('Could not stop verified engine pid ' + pid + ': ' + (result.stderr || result.stdout).trim());
    }
    await new Promise((resolve) => setTimeout(resolve, 300));
    let remaining;
    try {
      remaining = await findEnginePids();
    } catch (err) {
      return { ok: false, error: err.message, log, pids: [] };
    }
    if (!remaining.length) store.settingSet('ownedEnginePids', []);
    log.push(remaining.length ? 'Failed to stop engine pids: ' + remaining.join(', ') : 'Stopped verified atproxy-engine.exe process(es)');
    return { ok: remaining.length === 0, ...(remaining.length ? { error: 'Failed to stop engine' } : {}), log, pids: remaining };
  }

  async function restartEngineInternal(reason) {
    const log = ['Restarting ATProxy engine' + (reason ? ': ' + reason : '')];
    const stop = await stopEngineInternal();
    log.push(...stop.log);
    if (!stop.ok) return { ok: false, error: stop.error || 'Engine stop failed; restart aborted', log, pids: stop.pids };
    await new Promise((resolve) => setTimeout(resolve, 250));
    const start = await startEngineInternal(reason);
    log.push(...start.log);
    if (start.ok) store.settingSet('pendingRestart', false);
    return { ok: start.ok, ...(start.error ? { error: start.error } : {}), log, pids: start.pids || [] };
  }

  async function reloadEngineInternal() {
    const log = [];
    if (store.settingGet('engineConfigRestorePending', false)) {
      return {
        ok: false,
        code: 'restart_required',
        error: 'Restored engine configuration must be activated by an explicit engine restart',
        log,
        pids: []
      };
    }
    let version = store.settingGet('engineConfigVersion', 0);
    try {
      writeEngineConfig();
      version = store.settingGet('engineConfigVersion', 0);
    } catch (err) {
      return { ok: false, error: err.message, log, pids: [], version };
    }
    let pids;
    try {
      pids = await findEnginePids();
    } catch (err) {
      return { ok: false, error: err.message, log, pids: [], version };
    }
    if (!pids.length) {
      if (store.settingGet('desiredRunning', false)) {
        const started = await startEngineInternal('config hot-reload');
        return { ...started, reloaded: false, version };
      }
      store.settingSet('pendingRestart', false);
      log.push('Engine config written (version ' + version + '); engine is stopped');
      return { ok: true, log, reloaded: false, version, pids: [] };
    }
    try {
      const result = await requestAdmin('POST', '/admin/reload', {});
      if (result.code === 'restart_required') {
        store.settingSet('pendingRestart', true);
        log.push('Listener changes require an explicit engine restart');
        return { ok: false, code: 'restart_required', error: 'Listener changes require an explicit engine restart', log, reloaded: false, pids, version };
      }
      store.settingSet('pendingRestart', false);
      log.push('Engine hot-reloaded configuration (version ' + (result.version || version) + ', ' + result.accounts + ' accounts, ' + result.filters + ' filters)');
      return { ok: true, log, reloaded: true, result, version: result.version || version, pids };
    } catch (err) {
      if (err.code === 'restart_required') {
        store.settingSet('pendingRestart', true);
        log.push('Listener changes require an explicit engine restart');
        return { ok: false, code: 'restart_required', error: err.message || 'Listener changes require an explicit engine restart', log, reloaded: false, pids, version };
      }
      // A failed authenticated reload is not proof that listener changes are
      // safe to apply. Keep the current process running and require an explicit
      // restart instead of silently disrupting active proxy connections.
      log.push('Authenticated hot-reload failed (' + err.message + '); explicit restart required');
      return { ok: false, error: 'Engine hot-reload failed: ' + err.message, log, reloaded: false, pids, version };
    }
  }

  let lifecycleTail = Promise.resolve();
  function serialize(fn) {
    const result = lifecycleTail.then(fn, fn);
    lifecycleTail = result.catch(() => {});
    return result;
  }

  async function getEngineMetrics() {
    try {
      return await requestAdmin('GET', '/admin/metrics');
    } catch (err) {
      return null;
    }
  }

  // Portal-driven activity capture. The panel refreshes a short TTL on the
  // engine while any signed-in browser is polling the dashboard/monitor, and
  // the watchdog stops capture (which clears the engine's traffic ring) once
  // the portal has been idle. Counters for the tiles keep running regardless.
  let activityTtlSentAt = 0;
  async function refreshActivityTTL(ttlSeconds) {
    const now = Date.now();
    if (now - activityTtlSentAt < 30000) return;
    activityTtlSentAt = now;
    try {
      await requestAdmin('POST', '/admin/activity/monitor', { ttlSeconds: Math.max(1, Number(ttlSeconds) || 120) });
    } catch (err) { /* engine down: nothing to refresh */ }
  }

  async function pauseActivityCapture() {
    try {
      await requestAdmin('POST', '/admin/activity/monitor', { ttlSeconds: 0 });
    } catch (err) { /* engine down: capture is already off in practice */ }
  }

  return {
    engineBinaryPath,
    engineConfigPath,
    validateEngineConfig: options.validateEngineConfig || validateEngineConfigSnapshot,
    hashAccountPassword,
    verifyAccountPassword,
    validateAccountCandidate,
    buildEnginePayload,
    checkEnginePayload,
    transactionCheck: (fn) => store.transaction(fn),
    publicEnginePayload,
    writeEngineConfig,
    findEnginePids,
    getEngineStatus,
    getEngineMetrics,
    refreshActivityTTL,
    pauseActivityCapture,
    clearActivity: clearActivityInternal,
    startEngine: (reason) => serialize(() => startEngineInternal(reason)),
    stopEngine: () => serialize(() => stopEngineInternal()),
    restartEngine: (reason) => serialize(() => restartEngineInternal(reason)),
    reloadEngine: () => serialize(() => reloadEngineInternal()),
    adminRequest: requestAdmin,
    waitForPort
  };
}

async function runCmd(command, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(command, args, { timeout: timeoutMs || 15000, windowsHide: true }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        code: err && typeof err.code === 'number' ? err.code : err ? 1 : 0,
        stdout: (stdout || '').toString(),
        stderr: (stderr || '').toString()
      });
    });
  });
}

function waitForPort(port, timeoutMs, host) {
  const deadline = Date.now() + (timeoutMs || 5000);
  const bindHost = host || '127.0.0.1';
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => { if (!settled) { settled = true; resolve(value); } };
    const attempt = () => {
      if (settled || Date.now() > deadline) return finish(false);
      const socket = net.connect({ host: bindHost, port });
      let retried = false;
      const retry = () => {
        if (retried || settled) return;
        retried = true;
        socket.destroy();
        if (Date.now() > deadline) return finish(false);
        setTimeout(attempt, 250);
      };
      socket.setTimeout(1200);
      socket.once('connect', () => { socket.destroy(); finish(true); });
      socket.once('error', retry);
      socket.once('timeout', retry);
    };
    attempt();
  });
}

function validateAccountPayload(account, filterIds, gatewayIds, poolIds) {
  try {
    if (!account || typeof account.username !== 'string' || !account.username) return 'Account username is missing or invalid';
    if (typeof account.passwordHash !== 'string') return 'Account "' + account.username + '" has an invalid password hash';
    if (account.passwordHash && !validAccountPasswordHash(account.passwordHash)) {
      return 'Account "' + account.username + '" has an invalid password hash';
    }
    const range = validation.validateIPRange(account.ipLow || '', account.ipHigh || '');
    const networks = account.networks !== undefined
      ? validation.validateNetworks(account.networks, { passwordless: !account.passwordHash })
      : [];
    if (!account.passwordHash) {
      if (!range.restricted && !networks.length) return 'Account "' + account.username + '" needs a password or an explicit IP restriction';
      if (range.restricted && !networks.length && validation.isPasswordlessIPRangeTooBroad(range.low, range.high)) {
        return 'Account "' + account.username + '" has a passwordless IP range broader than /16 (use CIDR networks for private LANs)';
      }
    }
    validation.validateEgressIP(account.outgoingIP || '', 'account egress IP');
    if (account.allowedPorts !== undefined) validation.validatePorts(account.allowedPorts);
    const filterId = Number(account.webFilterId);
    if (!Number.isInteger(filterId) || filterId < 0 || (filterId && !filterIds.has(filterId))) return 'Account "' + account.username + '" references a missing filter';
    if (Array.isArray(account.webFilterIds)) {
      for (const fid of account.webFilterIds) {
        const idNum = Number(fid);
        if (!Number.isInteger(idNum) || idNum <= 0 || !filterIds.has(idNum)) {
          return 'Account "' + account.username + '" references a missing filter';
        }
      }
    }
    const gatewayId = Number(account.gatewayId || 0);
    if (!Number.isInteger(gatewayId) || gatewayId < 0 || (gatewayId && gatewayIds && !gatewayIds.has(gatewayId))) {
      return 'Account "' + account.username + '" references a missing gateway';
    }
    const poolId = Number(account.egressPoolId || 0);
    if (!Number.isInteger(poolId) || poolId < 0 || (poolId && poolIds && !poolIds.has(poolId))) {
      return 'Account "' + account.username + '" references a missing egress pool';
    }
    if (typeof account.allowHTTP !== 'boolean' || typeof account.allowSOCKS !== 'boolean') return 'Account "' + account.username + '" has invalid protocol settings';
    if (!account.allowHTTP && !account.allowSOCKS) return 'Account "' + account.username + '" has no enabled proxy protocol';
    return null;
  } catch (err) {
    return err.message;
  }
}

function validatePoolMembers(pool) {
  const members = Array.isArray(pool.members) ? pool.members : null;
  if (!members || !members.length) return 'Egress pool "' + pool.name + '" needs at least one member';
  const indexes = new Set();
  const ips = new Set();
  for (const member of members) {
    if (!member || typeof member !== 'object') return 'Egress pool "' + pool.name + '" has a malformed member';
    const index = member.interfaceIndex;
    if (index === undefined || index === null) {
      return 'Egress pool "' + pool.name + '" member is missing interfaceIndex';
    }
    if (!Number.isInteger(Number(index)) || Number(index) < 0 || Number(index) > 65535) {
      return 'Egress pool "' + pool.name + '" member has an invalid interfaceIndex';
    }
    const bindIP = member.bindIP === undefined || member.bindIP === null ? '' : String(member.bindIP);
    if (bindIP && bindIP !== '0.0.0.0') {
      try { validation.validateEgressIP(bindIP, 'pool member bind IP'); }
      catch (err) { return 'Egress pool "' + pool.name + '" member has an invalid bindIP: ' + err.message; }
    }
    const numericIndex = Number(index);
    if (numericIndex > 0) {
      if (indexes.has(numericIndex)) return 'Egress pool "' + pool.name + '" duplicates interface index ' + numericIndex;
      indexes.add(numericIndex);
    }
    if (bindIP && bindIP !== '0.0.0.0') {
      const key = bindIP.toLowerCase();
      if (ips.has(key)) return 'Egress pool "' + pool.name + '" duplicates bind IP ' + bindIP;
      ips.add(key);
    }
    if (!Number.isInteger(Number(member.weight)) || Number(member.weight) < 1 || Number(member.weight) > 1000) {
      return 'Egress pool "' + pool.name + '" member weight must be an integer between 1 and 1000';
    }
    if (numericIndex <= 0 && !bindIP) return 'Egress pool "' + pool.name + '" member needs an interfaceIndex and/or a bindIP';
  }
  return null;
}

function validateEnginePayload(payload, lists) {
  try {
    if (!payload || typeof payload !== 'object' || !payload.listeners ||
      !payload.listeners.http || !payload.listeners.socks || !payload.admin ||
      !Array.isArray(payload.webFilters) || !Array.isArray(payload.accounts) ||
      !Array.isArray(payload.globalBlockList)) {
      return 'Invalid engine configuration payload structure';
    }
    if (!payload.listeners.http.enabled && !payload.listeners.socks.enabled) return 'At least one proxy listener (HTTP or SOCKS5) must be enabled';
    if (payload.listeners.http.enabled) validation.validateListen(payload.listeners.http.listen, 'HTTP listener');
    if (payload.listeners.socks.enabled) validation.validateListen(payload.listeners.socks.listen, 'SOCKS listener');
    validation.validateListen(payload.admin.listen, 'admin listener');
    if (!payload.admin.token || payload.admin.token.length > 1024) return 'Engine admin token is missing or invalid';
    validation.validateEgressIP(payload.defaultOutgoingIP, 'default egress IP');
    const gatewayIds = new Set();
    if (payload.gateways !== undefined) {
      if (!Array.isArray(payload.gateways)) return 'Engine gateways must be an array';
      for (const gw of payload.gateways) {
        if (!gw || typeof gw !== 'object' || !Number.isInteger(Number(gw.id)) || Number(gw.id) <= 0) return 'Invalid gateway ID in engine configuration';
        if (gatewayIds.has(Number(gw.id))) return 'Duplicate gateway ID in engine configuration';
        gatewayIds.add(Number(gw.id));
        if (typeof gw.name !== 'string' || !gw.name.trim()) return 'Gateway name is required';
        if (!['direct', 'http', 'socks5'].includes(gw.type)) return 'Gateway "' + gw.name + '" has invalid type';
        if (gw.bindIP) validation.validateEgressIP(gw.bindIP, 'gateway bind IP');
        if (gw.type === 'http' || gw.type === 'socks5') {
          validation.validateUpstreamAddr(gw.upstreamAddr || '', 'gateway upstream address');
        } else if ((!gw.bindIP || gw.bindIP === '0.0.0.0') && !(Number(gw.interfaceIndex) > 0)) {
          return 'Direct gateway "' + gw.name + '" requires bindIP or interfaceIndex';
        }
        if (Array.isArray(gw.lists)) {
          for (const file of gw.lists) {
            if (!Object.prototype.hasOwnProperty.call(lists, file)) return 'Gateway "' + gw.name + '" references missing list "' + file + '"';
          }
        }
      }
    }
    if (payload.defaultGatewayId !== undefined && Number(payload.defaultGatewayId) > 0 && !gatewayIds.has(Number(payload.defaultGatewayId))) {
      return 'Default gateway ID references a missing gateway';
    }
    if (payload.routeManagement !== undefined && !validation.ROUTE_MANAGEMENT_MODES.includes(payload.routeManagement)) {
      return 'routeManagement must be "off" or "auto"';
    }
    const poolIds = new Set();
    if (payload.egressPools !== undefined) {
      if (!Array.isArray(payload.egressPools)) return 'Egress pools must be an array';
      for (const pool of payload.egressPools) {
        if (!pool || typeof pool !== 'object' || !Number.isInteger(Number(pool.id)) || Number(pool.id) <= 0) {
          return 'Invalid egress pool ID in engine configuration';
        }
        if (poolIds.has(Number(pool.id))) return 'Duplicate egress pool ID in engine configuration';
        poolIds.add(Number(pool.id));
        if (typeof pool.name !== 'string' || !pool.name.trim()) return 'Egress pool name is required';
        if (!validation.POOL_STRATEGIES.includes(pool.strategy)) return 'Egress pool "' + pool.name + '" has invalid strategy';
        if (typeof pool.enabled !== 'boolean') return 'Egress pool "' + pool.name + '" has invalid enabled flag';
        const memberProblem = validatePoolMembers(pool);
        if (memberProblem) return memberProblem;
      }
    }
    const filterIds = new Set(payload.webFilters.map((filter) => Number(filter.id)));
    for (const filter of payload.webFilters) {
      requireStoredMode(filter.mode);
      for (const file of filter.lists) {
        if (!Object.prototype.hasOwnProperty.call(lists, file)) return 'Web filter "' + filter.name + '" references missing list "' + file + '"';
        if ((filter.mode === 'allow' || filter.mode === 'route') && (!Array.isArray(lists[file]) || !lists[file].length)) {
          return (filter.mode === 'route' ? 'Route' : 'Allow') + ' filter "' + filter.name + '" references an empty list "' + file + '"';
        }
      }
      if (Array.isArray(filter.blockLists)) {
        for (const file of filter.blockLists) {
          if (!Object.prototype.hasOwnProperty.call(lists, file)) return 'Web filter "' + filter.name + '" references missing block list "' + file + '"';
        }
      }
      if ((filter.mode === 'allow' || filter.mode === 'route') && !filter.lists.length && !filter.domains.length && !filter.wildcards.length) {
        return (filter.mode === 'route' ? 'Route' : 'Allow') + ' filter "' + filter.name + '" has an empty policy';
      }
      validation.validateEgressIP(filter.outgoingIP, 'filter egress IP');
      if (filter.gatewayId !== undefined && Number(filter.gatewayId) > 0 && !gatewayIds.has(Number(filter.gatewayId))) {
        return 'Web filter "' + filter.name + '" references a missing gateway';
      }
      if (filter.egressPoolId !== undefined && Number(filter.egressPoolId) > 0 && !poolIds.has(Number(filter.egressPoolId))) {
        return 'Web filter "' + filter.name + '" references a missing egress pool';
      }
    }
    for (const account of payload.accounts) {
      const problem = validateAccountPayload(account, filterIds, gatewayIds, poolIds);
      if (problem) return problem;
    }
    for (const file of payload.globalBlockList) if (!Object.prototype.hasOwnProperty.call(lists, file)) return 'Global block list references missing list "' + file + '"';
  } catch (err) {
    return err.message;
  }
  return null;
}

module.exports = { createController, hashAccountPassword, verifyAccountPassword, localDayKey, resolveDayCounters, ENGINE_DRAIN_GRACE_MS, ENGINE_DRAIN_MARGIN_MS };
