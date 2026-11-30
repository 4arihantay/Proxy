'use strict';

const fs = require('fs');
const path = require('path');
const net = require('net');
const validationFile = path.join(__dirname, 'validation.js');
const {
  validateEgressIP,
  validateHost,
  validateListen,
  validateProxyEndpoint
} = fs.existsSync(validationFile) ? require(validationFile) : require(path.join(__dirname, 'atproxy-validation.js'));

const DEFAULTS = {
  port: 8090,
  bind: '127.0.0.1',
  dataDir: '',
  filterDir: 'Sites',
  autostartTask: 'ATProxy',
  autoStartEngineOnBoot: true,
  allowInsecureRemote: false,
  allowedOrigins: [],
  restartTimeoutMs: 15000,
  sessionHours: 12,
  maxLoginFailures: 5,
  lockoutMinutes: 5,
  tlsCert: '',
  tlsKey: '',
  engineConfigPath: '',
  engineBin: '',
  httpEnabled: true,
  httpListen: '0.0.0.0:8080',
  socksEnabled: true,
  socksListen: '0.0.0.0:1080',
  adminListen: '127.0.0.1:18080',
  engineDialSeconds: 15,
  engineHeaderSeconds: 30,
  engineIdleSeconds: 300,
  // Sized for 250+ concurrent users; each client may hold several tunnels.
  engineMaxConns: 8192,
  defaultOutgoingIP: '0.0.0.0',
  defaultGatewayId: 0,
  allowPrivateIPs: false,
  pacProxyHost: '',
  pacUsaProxy: '',
  // gateways for the multi‑proxy UI (stored in panel.config.json)
  gateways: [],
  pacIndiaProxy: '',
  firewallRule: 'ATProxy Engine',
  // Socket addresses whose X-Forwarded-For header may be trusted for client
  // identity (TLS-terminating reverse proxy on this host). Loopback only by
  // default, which is equivalent to "never trust forwarded headers".
  trustedProxies: ['127.0.0.1', '::1'],
  forcePasswordChange: false
};

const BOOLEAN_KEYS = [
  'allowInsecureRemote', 'autoStartEngineOnBoot', 'forcePasswordChange',
  'httpEnabled', 'socksEnabled', 'allowPrivateIPs'
];
const INTEGER_KEYS = [
  'port', 'maxLoginFailures', 'sessionHours', 'restartTimeoutMs',
  'engineDialSeconds', 'engineHeaderSeconds', 'engineIdleSeconds', 'engineMaxConns',
  'defaultGatewayId'
];
const STRING_KEYS = [
  'bind', 'dataDir', 'filterDir', 'autostartTask', 'tlsCert', 'tlsKey',
  'engineConfigPath', 'engineBin', 'httpListen', 'socksListen', 'adminListen',
  'defaultOutgoingIP', 'pacProxyHost', 'pacUsaProxy', 'pacIndiaProxy',
  'firewallRule', 'adminToken'
];
const PATH_KEYS = ['dataDir', 'filterDir', 'engineConfigPath', 'engineBin', 'tlsCert', 'tlsKey'];

function configError(message) {
  const err = new Error(message);
  err.code = 'invalid_config';
  return err;
}

function validatePanelConfig(raw, baseDir) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw configError('panel.config.json must contain an object');
  }
  const merged = Object.assign({}, DEFAULTS, raw);
  for (const key of BOOLEAN_KEYS) {
    if (raw[key] !== undefined && typeof raw[key] !== 'boolean') throw configError(key + ' must be boolean');
  }
  merged.allowInsecureRemote = raw.allowInsecureRemote === true;
  merged.autoStartEngineOnBoot = raw.autoStartEngineOnBoot !== false;
  merged.forcePasswordChange = raw.forcePasswordChange === true;

  for (const key of INTEGER_KEYS) {
    if (typeof merged[key] !== 'number' || !Number.isFinite(merged[key]) || !Number.isInteger(merged[key])) {
      throw configError(key + ' must be an integer');
    }
  }
  if (merged.port < 1 || merged.port > 65535) throw configError('Invalid panel port');
  if (merged.maxLoginFailures < 1 || merged.maxLoginFailures > 100) throw configError('Invalid maxLoginFailures');
  if (merged.sessionHours < 1 || merged.sessionHours > 8760) throw configError('Invalid sessionHours');
  if (merged.restartTimeoutMs < 1000 || merged.restartTimeoutMs > 120000) throw configError('Invalid restartTimeoutMs');
  if (merged.engineMaxConns < 1 || merged.engineMaxConns > 1000000) throw configError('Invalid engineMaxConns');
  if (merged.defaultGatewayId < 0 || merged.defaultGatewayId > 1000000) throw configError('Invalid defaultGatewayId');
  for (const key of ['engineDialSeconds', 'engineHeaderSeconds', 'engineIdleSeconds']) {
    if (merged[key] < 1 || merged[key] > 86400) throw configError('Invalid ' + key);
  }
  if (typeof merged.lockoutMinutes !== 'number' || !Number.isFinite(merged.lockoutMinutes) || merged.lockoutMinutes < 0 || merged.lockoutMinutes > 1440) {
    throw configError('Invalid lockoutMinutes');
  }

  for (const key of STRING_KEYS) {
    if (merged[key] !== undefined && typeof merged[key] !== 'string') throw configError(key + ' must be a string');
  }
  merged.bind = merged.bind.trim();
  if (!merged.bind || (merged.bind !== 'localhost' && !net.isIP(merged.bind))) throw configError('Invalid panel bind address');

  if (raw.allowedOrigins !== undefined && !Array.isArray(raw.allowedOrigins)) throw configError('allowedOrigins must be an array');
  const configuredOrigins = raw.allowedOrigins === undefined ? [] : raw.allowedOrigins.slice();
  if (configuredOrigins.length > 16) throw configError('allowedOrigins may contain at most 16 origins');
  merged.allowedOrigins = [];
  const seenOrigins = new Set();
  for (const value of configuredOrigins) {
    if (typeof value !== 'string' || !value.trim() || value.length > 2048) throw configError('allowedOrigins entries must be nonempty strings');
    let parsed;
    try { parsed = new URL(value.trim()); } catch (err) { throw configError('allowedOrigins entry is not a valid origin'); }
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) {
      throw configError('allowedOrigins entries must be exact HTTP(S) origins without paths or credentials');
    }
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    const family = net.isIP(hostname);
    const loopback = hostname === 'localhost' || (family === 4 && hostname.startsWith('127.')) || (family === 6 && hostname === '::1');
    if (parsed.protocol === 'http:' && !loopback && merged.allowInsecureRemote !== true) {
      throw configError('Non-loopback HTTP allowedOrigins require allowInsecureRemote: true');
    }
    if (!seenOrigins.has(parsed.origin)) {
      seenOrigins.add(parsed.origin);
      merged.allowedOrigins.push(parsed.origin);
    }
  }

  if (raw.trustedProxies !== undefined) {
    if (!Array.isArray(raw.trustedProxies)) throw configError('trustedProxies must be an array');
    if (raw.trustedProxies.length > 32) throw configError('trustedProxies may contain at most 32 addresses');
    merged.trustedProxies = [];
    for (const value of raw.trustedProxies) {
      if (typeof value !== 'string' || !net.isIP(value.trim().replace(/^\[|\]$/g, ''))) {
        throw configError('trustedProxies entries must be plain IP addresses');
      }
      const ip = value.trim().replace(/^\[|\]$/g, '').toLowerCase();
      if (!merged.trustedProxies.includes(ip)) merged.trustedProxies.push(ip);
    }
  }

  if (raw.passwordHash !== undefined && raw.passwordHash !== null && typeof raw.passwordHash !== 'string') {
    throw configError('passwordHash must be a string');
  }
  if (raw.password !== undefined && typeof raw.password !== 'string') throw configError('Legacy panel password must be a string');
  if (raw.password !== undefined && raw.password.length > 1024) throw configError('Invalid legacy panel password');
  if (merged.passwordHash !== undefined && merged.passwordHash !== null) {
    merged.passwordHash = merged.passwordHash.trim();
    if (merged.passwordHash && !/^scrypt\$[a-f0-9]{32,128}\$[a-f0-9]{128}$/i.test(merged.passwordHash)) {
      throw configError('Invalid panel password hash');
    }
  }

  try {
    merged.httpListen = validateListen(merged.httpListen, 'HTTP listener');
    merged.socksListen = validateListen(merged.socksListen, 'SOCKS listener');
    merged.adminListen = validateListen(merged.adminListen, 'admin listener');
    merged.defaultOutgoingIP = validateEgressIP(merged.defaultOutgoingIP, 'defaultOutgoingIP');
    merged.pacUsaProxy = validateProxyEndpoint(merged.pacUsaProxy, 'pacUsaProxy');
    merged.pacIndiaProxy = validateProxyEndpoint(merged.pacIndiaProxy, 'pacIndiaProxy');
    if (merged.pacProxyHost.trim()) validateHost(merged.pacProxyHost, 'pacProxyHost');
  } catch (err) {
    throw configError(err.message);
  }
  if (!merged.httpEnabled && !merged.socksEnabled) throw configError('At least one proxy listener must be enabled');
  if (!!merged.tlsCert.trim() !== !!merged.tlsKey.trim()) throw configError('Both tlsCert and tlsKey are required');
  if (merged.adminToken && merged.adminToken.length > 1024) throw configError('Invalid adminToken length');

  for (const key of PATH_KEYS) merged[key] = merged[key].trim();
  for (const key of ['pacProxyHost', 'pacUsaProxy', 'pacIndiaProxy']) merged[key] = merged[key].trim();
  merged.adminToken = (merged.adminToken || '').trim();
  for (const key of PATH_KEYS) {
    if (merged[key]) merged[key] = path.resolve(baseDir || process.cwd(), merged[key]);
  }
  return merged;
}

function readConfig(file, baseDir) {
  let raw = {};
  let exists = true;
  try {
    raw = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
  } catch (err) {
    if (err.code !== 'ENOENT') throw new Error('panel.config.json is not valid JSON: ' + err.message);
    exists = false;
  }
  return { config: validatePanelConfig(raw, baseDir), exists };
}

module.exports = { DEFAULTS, validatePanelConfig, readConfig };
