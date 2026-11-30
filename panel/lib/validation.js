'use strict';

const net = require('net');

function invalid(message) {
  const err = new Error(message);
  err.statusCode = 400;
  err.code = 'validation_failed';
  return err;
}

function isIPv4(value) {
  return typeof value === 'string' && net.isIPv4(value);
}

function isIP(value) {
  return typeof value === 'string' && net.isIP(value) > 0;
}

function requireString(value, label) {
  if (typeof value !== 'string') throw invalid(label + ' must be a string');
  return value;
}

function validateEgressIP(value, label) {
  const text = requireString(value, label || 'egress IP').trim();
  if (!text || text === '0.0.0.0' || text === '::') return text || '0.0.0.0';
  if (!isIP(text)) throw invalid('Invalid ' + (label || 'egress IP'));
  return text;
}

// Structural-only interface index check. Existence of the index on this host is
// reported separately as a warning by assessEgressBinding(): a VPN adapter that
// is momentarily disconnected must not stop the operator from saving policy.
function validateInterfaceIndex(value, label) {
  if (value === undefined || value === null || value === '') return 0;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!/^\d+$/.test(trimmed)) throw invalid('Invalid ' + (label || 'interface index'));
    const parsed = Number(trimmed);
    if (!Number.isSafeInteger(parsed) || parsed > 65535) throw invalid('Invalid ' + (label || 'interface index'));
    return parsed;
  }
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 65535) {
    throw invalid('Invalid ' + (label || 'interface index'));
  }
  return value;
}

// Snapshot of what the panel can currently see on the host. An enumeration that
// yields no usable indices or addresses disables the checks instead of producing
// false warnings (for example the os.networkInterfaces() fallback, which never
// reports Windows interface indices).
function buildAdapterSnapshot(adapters) {
  const indexes = new Set();
  const ips = new Set();
  const namesByIndex = new Map();
  const namesByIP = new Map();
  for (const adapter of Array.isArray(adapters) ? adapters : []) {
    if (!adapter || typeof adapter !== 'object') continue;
    const index = Number(adapter.index) || 0;
    if (index > 0) {
      indexes.add(index);
      if (!namesByIndex.has(index)) namesByIndex.set(index, String(adapter.name || ''));
    }
    for (const entry of Array.isArray(adapter.ips) ? adapter.ips : []) {
      const ip = String((entry && entry.ip) || '').trim();
      if (!ip) continue;
      ips.add(ip.toLowerCase());
      if (!namesByIP.has(ip.toLowerCase())) namesByIP.set(ip.toLowerCase(), String(adapter.name || ''));
    }
  }
  return { indexes, ips, namesByIndex, namesByIP, hasIndexes: indexes.size > 0, hasIPs: ips.size > 0 };
}

function adapterNameFor(snapshot, member) {
  if (!snapshot || !snapshot.hasIndexes && !snapshot.hasIPs) return '';
  const index = Number(member && member.interfaceIndex) || 0;
  if (index > 0 && snapshot.namesByIndex.has(index)) return snapshot.namesByIndex.get(index);
  const ip = String((member && member.bindIP) || '').trim().toLowerCase();
  if (ip && snapshot.namesByIP.has(ip)) return snapshot.namesByIP.get(ip);
  return '';
}

// Returns human readable warnings; never throws for "not present on this host".
function assessEgressBinding(value, snapshot, label) {
  const warnings = [];
  if (!snapshot || (!snapshot.hasIndexes && !snapshot.hasIPs)) return warnings;
  const name = label || 'egress binding';
  const index = Number(value && value.interfaceIndex) || 0;
  const bindIP = String((value && (value.bindIP || value.outgoingIp)) || '').trim();
  if (index > 0 && snapshot.hasIndexes && !snapshot.indexes.has(index)) {
    warnings.push(name + ': interface index ' + index + ' is not present on this host right now; traffic will fail until that adapter is enabled again');
  }
  if (bindIP && bindIP !== '0.0.0.0' && bindIP !== '::' && snapshot.hasIPs && !snapshot.ips.has(bindIP.toLowerCase())) {
    warnings.push(name + ': bind IP ' + bindIP + ' is not assigned to any local adapter right now; traffic through it will fail until the adapter returns');
  }
  if (index > 0 && bindIP && bindIP !== '0.0.0.0' && snapshot.hasIndexes && snapshot.hasIPs &&
    snapshot.indexes.has(index) && snapshot.ips.has(bindIP.toLowerCase())) {
    const nameByIndex = snapshot.namesByIndex.get(index);
    const nameByIP = snapshot.namesByIP.get(bindIP.toLowerCase());
    if (nameByIndex && nameByIP && nameByIndex !== nameByIP) {
      warnings.push(name + ': interface index ' + index + ' (' + nameByIndex + ') and bind IP ' + bindIP + ' (' + nameByIP + ') point at different adapters');
    }
  }
  return warnings;
}

const ROUTE_MANAGEMENT_MODES = ['off', 'auto'];
const POOL_STRATEGIES = ['sticky', 'round-robin'];

function validateRouteManagement(value) {
  if (typeof value !== 'string') throw invalid('routeManagement must be "off" or "auto"');
  const normalized = value.trim().toLowerCase();
  if (!ROUTE_MANAGEMENT_MODES.includes(normalized)) throw invalid('routeManagement must be "off" or "auto"');
  return normalized;
}

function validatePoolStrategy(value) {
  if (typeof value !== 'string') throw invalid('Pool strategy must be "sticky" or "round-robin"');
  const normalized = value.trim().toLowerCase();
  if (!POOL_STRATEGIES.includes(normalized)) throw invalid('Pool strategy must be "sticky" or "round-robin"');
  return normalized;
}

function ipv4Uint32(value) {
  return value.split('.').reduce((sum, part) => (sum * 256) + Number(part), 0);
}

function ipv6Bytes(value) {
  let text = value.toLowerCase();
  const dotted = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const bytes = dotted[1].split('.').map(Number);
    text = text.slice(0, -dotted[1].length) + ((bytes[0] << 8) | bytes[1]).toString(16) + ':' + ((bytes[2] << 8) | bytes[3]).toString(16);
  }
  const halves = text.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  const groups = halves.length > 1 ? left.concat(Array(8 - left.length - right.length).fill('0'), right) : left;
  const out = Buffer.alloc(16);
  for (let index = 0; index < 8; index++) out.writeUInt16BE(parseInt(groups[index], 16), index * 2);
  return out;
}

function isPasswordlessIPRangeTooBroad(lowValue, highValue) {
  const low = String(lowValue || '').trim();
  const high = String(highValue || '').trim();
  if (!low && !high) return true;
  const aIp = low || high;
  const bIp = high || low;
  const family = net.isIP(aIp);
  if (!family || family !== net.isIP(bIp)) return true;
  if (family === 4) {
    const a = ipv4Uint32(aIp);
    const b = ipv4Uint32(bIp);
    return b < a || (b - a) > 0xffff;
  }
  const aBytes = ipv6Bytes(aIp);
  const bBytes = ipv6Bytes(bIp);
  if (Buffer.compare(aBytes, bBytes) > 0) return true;
  const aHi = aBytes.readBigUInt64BE(0);
  const bHi = bBytes.readBigUInt64BE(0);
  const aLo = aBytes.readBigUInt64BE(8);
  const bLo = bBytes.readBigUInt64BE(8);
  if (bHi - aHi > 1n) return true;
  if (bHi === aHi) return false;
  return bLo >= aLo;
}

function validateIPRange(lowValue, highValue) {
  let low = requireString(lowValue, 'Account IP range low bound').trim();
  let high = requireString(highValue, 'Account IP range high bound').trim();
  if (!low && !high) return { low: '', high: '', restricted: false };
  // Match the engine's legacy semantics: one explicit bound restricts to that IP.
  low = low || high;
  high = high || low;
  if (!isIP(low) || !isIP(high)) throw invalid('Invalid account IP range');
  if (net.isIP(low) !== net.isIP(high)) throw invalid('Account IP range bounds must use the same address family');
  const a = net.isIP(low) === 4 ? ipv4Uint32(low) : null;
  const b = net.isIP(high) === 4 ? ipv4Uint32(high) : null;
  if (a !== null && a > b) throw invalid('Account IP range low bound exceeds high bound');
  if (a === null && Buffer.compare(ipv6Bytes(low), ipv6Bytes(high)) > 0) throw invalid('Account IP range low bound exceeds high bound');
  return { low, high, restricted: true };
}

function ipv4MaskToPrefix(maskText) {
  if (!isIPv4(maskText)) return null;
  const num = ipv4Uint32(maskText);
  let seenZero = false;
  let bits = 0;
  for (let i = 31; i >= 0; i--) {
    const bit = Math.floor(num / Math.pow(2, i)) % 2;
    if (bit === 1) {
      if (seenZero) return null;
      bits += 1;
    } else {
      seenZero = true;
    }
  }
  return bits;
}

function isPrivateOrLANIPv4Prefix(ipText, bits) {
  if (bits <= 0) return false;
  const addr = ipv4Uint32(ipText);
  const mask = bits === 32 ? 0xffffffff : (0xffffffff - (Math.pow(2, 32 - bits) - 1));
  const masked = (addr & mask) >>> 0;
  const first = (masked >>> 24) & 0xff;
  const second = (masked >>> 16) & 0xff;
  if (first === 10 && bits >= 8) return true; // 10.0.0.0/8
  if (first === 127 && bits >= 8) return true; // 127.0.0.0/8
  if (first === 172 && second >= 16 && second <= 31 && bits >= 12) return true; // 172.16.0.0/12
  if (first === 192 && second === 168 && bits >= 16) return true; // 192.168.0.0/16
  if (first === 100 && second >= 64 && second <= 127 && bits >= 10) return true; // 100.64.0.0/10 CGNAT
  return false;
}

function isPrivateOrLANIPv6Prefix(ipText, bits) {
  if (bits <= 0) return false;
  const bytes = ipv6Bytes(ipText);
  if ((bytes[0] & 0xfe) === 0xfc && bits >= 7) return true; // fc00::/7 ULA
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80 && bits >= 10) return true; // fe80::/10 link-local
  if (bits === 128 && bytes.slice(0, 15).every((b) => b === 0) && bytes[15] === 1) return true; // ::1/128
  return false;
}

function validateNetworks(value, options) {
  const opts = options || {};
  if (value === undefined) return [];
  let parts;
  if (Array.isArray(value)) {
    for (const item of value) {
      if (typeof item !== 'string') throw invalid('Account networks must contain strings');
    }
    parts = value.join('\n').split(/[,\n\r;|]+/).map((s) => s.trim()).filter(Boolean);
  } else if (typeof value === 'string') {
    parts = value.split(/[,\n\r;|]+/).map((s) => s.trim()).filter(Boolean);
  } else {
    throw invalid('Account networks must be an array or comma-separated string');
  }
  if (parts.length > 200) throw invalid('Account networks may contain at most 200 entries');
  const out = [];
  const seen = new Set();
  for (const raw of parts) {
    let canonical = '';
    if (raw.includes('/')) {
      const slash = raw.indexOf('/');
      const hostPart = raw.slice(0, slash).trim().replace(/^\[|\]$/g, '');
      const rightPart = raw.slice(slash + 1).trim();
      const family = net.isIP(hostPart);
      if (!family || !rightPart) throw invalid('Invalid account network CIDR: ' + raw);
      let bits = null;
      if (/^\d+$/.test(rightPart)) {
        bits = Number(rightPart);
        const maxBits = family === 4 ? 32 : 128;
        if (!Number.isInteger(bits) || bits < 0 || bits > maxBits) throw invalid('Invalid CIDR prefix length in ' + raw);
      } else if (family === 4) {
        bits = ipv4MaskToPrefix(rightPart);
        if (bits === null) throw invalid('Invalid subnet mask in ' + raw);
      } else {
        throw invalid('Invalid IPv6 prefix in ' + raw);
      }
      if (opts.passwordless) {
        if (bits <= 0) throw invalid('Passwordless account network cannot match all addresses (' + raw + ')');
        if (family === 4 && bits < 16 && !isPrivateOrLANIPv4Prefix(hostPart, bits)) {
          throw invalid('Passwordless public IPv4 CIDR cannot be broader than /16 (' + raw + ')');
        }
        if (family === 6 && bits < 64 && !isPrivateOrLANIPv6Prefix(hostPart, bits)) {
          throw invalid('Passwordless IPv6 CIDR cannot be broader than /64 (' + raw + ')');
        }
      }
      canonical = hostPart.toLowerCase() + '/' + bits;
    } else if (raw.includes('-')) {
      const dash = raw.indexOf('-');
      const left = raw.slice(0, dash).trim().replace(/^\[|\]$/g, '');
      const right = raw.slice(dash + 1).trim().replace(/^\[|\]$/g, '');
      if (!left || !right) throw invalid('Invalid account IP range: ' + raw);
      const range = validateIPRange(left, right);
      if (opts.passwordless && isPasswordlessIPRangeTooBroad(range.low, range.high)) {
        throw invalid('Passwordless IP range cannot exceed /16 (use CIDR like 10.0.0.0/8 for private LANs): ' + raw);
      }
      canonical = range.low.toLowerCase() === range.high.toLowerCase()
        ? range.low.toLowerCase()
        : range.low.toLowerCase() + '-' + range.high.toLowerCase();
    } else {
      const clean = raw.replace(/^\[|\]$/g, '');
      if (!isIP(clean)) throw invalid('Invalid account IP or CIDR network: ' + raw);
      canonical = clean.toLowerCase();
    }
    if (!seen.has(canonical)) {
      seen.add(canonical);
      out.push(canonical);
    }
  }
  return out;
}

function validatePorts(value) {
  if (value === undefined) return [80, 443, 8080, 8443];
  let parts;
  if (Array.isArray(value)) parts = value;
  else if (typeof value === 'string') parts = value.split(/[\s,;]+/).filter(Boolean);
  else throw invalid('Allowed ports must be an array or comma-separated string');
  if (!parts.length) throw invalid('At least one allowed port is required');
  const ports = [];
  for (const part of parts) {
    if (typeof part === 'string') {
      if (!/^\d+$/.test(part.trim())) throw invalid('Invalid allowed port');
    } else if (typeof part !== 'number') {
      throw invalid('Invalid allowed port');
    }
    const port = Number(part);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw invalid('Invalid allowed port');
    if (!ports.includes(port)) ports.push(port);
  }
  return ports;
}

function validateListen(value, label) {
  const text = requireString(value, label).trim();
  let host;
  let portText;
  if (text.startsWith('[')) {
    const match = text.match(/^\[([^\]]+)\]:(\d+)$/);
    if (!match || net.isIP(match[1]) !== 6) throw invalid('Invalid ' + label + ' (expected IPv6:port)');
    host = match[1];
    portText = match[2];
  } else {
    const index = text.lastIndexOf(':');
    if (index <= 0) throw invalid('Invalid ' + label + ' (expected host:port)');
    host = text.slice(0, index);
    portText = text.slice(index + 1);
    if (net.isIP(host) !== 4 && host !== 'localhost') throw invalid('Invalid ' + label + ' address');
  }
  if (!/^\d+$/.test(portText)) throw invalid('Invalid ' + label + ' port');
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw invalid('Invalid ' + label + ' port');
  return text;
}

function parseListen(value, label) {
  const text = validateListen(value, label);
  if (text.startsWith('[')) {
    const match = text.match(/^\[([^\]]+)\]:(\d+)$/);
    return { host: match[1], port: Number(match[2]), text };
  }
  const index = text.lastIndexOf(':');
  return { host: text.slice(0, index), port: Number(text.slice(index + 1)), text };
}

function validateHost(value, label) {
  const host = requireString(value, label || 'host').trim();
  if (!host || (!net.isIP(host) && !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(host))) {
    throw invalid('Invalid ' + (label || 'host'));
  }
  return host;
}

function validateUpstreamAddr(value, label) {
  const text = requireString(value, label || 'upstream proxy address').trim();
  if (!text) throw invalid((label || 'Upstream proxy address') + ' is required');
  let host = '';
  let portText = '';
  if (text.startsWith('[')) {
    const match = text.match(/^\[([^\]]+)\]:(\d+)$/);
    if (!match || net.isIP(match[1]) !== 6) throw invalid('Invalid ' + (label || 'upstream address') + ' (expected [IPv6]:port)');
    host = match[1];
    portText = match[2];
  } else {
    const idx = text.lastIndexOf(':');
    if (idx <= 0) throw invalid('Invalid ' + (label || 'upstream address') + ' (expected host:port)');
    host = validateHost(text.slice(0, idx), (label || 'upstream') + ' host');
    portText = text.slice(idx + 1);
  }
  if (!/^\d+$/.test(portText)) throw invalid('Invalid ' + (label || 'upstream') + ' port');
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw invalid('Invalid ' + (label || 'upstream') + ' port');
  return (net.isIP(host) === 6 ? '[' + host + ']' : host) + ':' + port;
}

function parseUpstreamAddr(value, label) {
  const normalized = validateUpstreamAddr(value, label);
  if (normalized.startsWith('[')) {
    const match = normalized.match(/^\[([^\]]+)\]:(\d+)$/);
    return { host: match[1], port: Number(match[2]), text: normalized };
  }
  const idx = normalized.lastIndexOf(':');
  return { host: normalized.slice(0, idx), port: Number(normalized.slice(idx + 1)), text: normalized };
}

function validateProxyEndpoint(value, label) {
  const text = requireString(value, label).trim();
  if (!text || text === 'DIRECT') return text;
  const match = text.match(/^(?:(PROXY|HTTP|HTTPS|SOCKS|SOCKS4|SOCKS5)\s+)?(.+):(\d+)$/i);
  if (!match) throw invalid('Invalid ' + label + ' endpoint');
  const type = (match[1] || 'PROXY').toUpperCase();
  let host = match[2];
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  validateHost(host, label + ' host');
  const port = Number(match[3]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw invalid('Invalid ' + label + ' port');
  return type + ' ' + (net.isIP(host) === 6 ? '[' + host + ']' : host) + ':' + port;
}

module.exports = {
  invalid,
  isIPv4,
  isIP,
  isPasswordlessIPRangeTooBroad,
  validateEgressIP,
  validateInterfaceIndex,
  buildAdapterSnapshot,
  adapterNameFor,
  assessEgressBinding,
  validateIPRange,
  validateNetworks,
  validatePorts,
  validateListen,
  parseListen,
  validateHost,
  validateUpstreamAddr,
  parseUpstreamAddr,
  validateProxyEndpoint,
  validateRouteManagement,
  validatePoolStrategy,
  ROUTE_MANAGEMENT_MODES,
  POOL_STRATEGIES
};
