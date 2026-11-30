'use strict';

const net = require('net');
const fs = require('fs');
const path = require('path');
const validationFile = path.join(__dirname, 'validation.js');
const { invalid, parseListen, validateHost, validateProxyEndpoint } = fs.existsSync(validationFile)
  ? require(validationFile)
  : require(path.join(__dirname, 'atproxy-validation.js'));

function isPrivateIPv4(address) {
  if (!net.isIPv4(address)) return false;
  const parts = address.split('.').map(Number);
  return parts[0] === 10 ||
    (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
    (parts[0] === 192 && parts[1] === 168);
}

function ipv6Groups(address) {
  let text = address.toLowerCase();
  const dotted = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const bytes = dotted[1].split('.').map(Number);
    text = text.slice(0, -dotted[1].length) + ((bytes[0] << 8) | bytes[1]).toString(16) + ':' + ((bytes[2] << 8) | bytes[3]).toString(16);
  }
  const halves = text.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  return left.concat(Array(8 - left.length - right.length).fill('0'), right).map(group => parseInt(group, 16));
}

function isLoopbackHost(host) {
  const text = String(host || '').toLowerCase().replace(/\.$/, '');
  if (text === 'localhost' || /^127\./.test(text)) return true;
  if (net.isIP(text) !== 6) return false;
  const groups = ipv6Groups(text);
  return groups.slice(0, 7).every(group => group === 0) && groups[7] === 1;
}

function isUnspecifiedHost(host) {
  const text = String(host || '').toLowerCase();
  return text === '0.0.0.0' || (net.isIP(text) === 6 && ipv6Groups(text).every(group => group === 0));
}

function isRoutableListenerHost(host) {
  const text = String(host || '').toLowerCase();
  const family = net.isIP(text);
  if (!family || isUnspecifiedHost(text) || isLoopbackHost(text)) return false;
  if (family === 4) {
    const [a, b] = text.split('.').map(Number);
    // Accept only globally routable unicast. Special-purpose, documentation,
    // benchmarking, multicast, and shared-address ranges need an explicit host.
    return !(a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 0 || b === 2 || b === 168)) ||
      (a === 198 && (b === 18 || b === 19 || b === 51)) ||
      (a === 203 && b === 0) || a >= 224);
  }
  const groups = ipv6Groups(text);
  const first = groups[0];
  const second = groups[1];
  if (first >= 0xfc00 && first <= 0xfdff) return false;
  if (first >= 0xfe80 && first <= 0xfebf) return false;
  if (first >= 0xff00) return false;
  if (first === 0 && (second === 0 || second === 0xffff)) return false;
  if (first === 0x64 && second === 0xff9b) return false;
  if (first === 0x100 && second === 0) return false;
  if (first === 0x2001 && (second <= 0x01ff || second === 0x0db8)) return false;
  if (first === 0x2002) return false;
  return true;
}

function jsString(value) {
  if (typeof value !== 'string') throw invalid('PAC list entries must be strings');
  return JSON.stringify(value).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
}

function activeLocalListener(config) {
  if (config.httpEnabled !== false) {
    return { type: 'PROXY', ...parseListen(config.httpListen, 'HTTP listener') };
  }
  if (config.socksEnabled !== false) {
    return { type: 'SOCKS5', ...parseListen(config.socksListen, 'SOCKS listener') };
  }
  throw invalid('PAC requires an explicit proxy endpoint or an active proxy listener');
}

function assertRemoteSafe(endpoint, remoteClient) {
  if (!remoteClient || endpoint === 'DIRECT') return;
  const match = endpoint.match(/^(?:(?:PROXY|HTTP|HTTPS|SOCKS|SOCKS4|SOCKS5)\s+)?(.+):(\d+)$/i);
  if (!match) throw invalid('Invalid PAC proxy endpoint');
  const host = match[1].replace(/^\[|\]$/g, '');
  if (isLoopbackHost(host)) throw invalid('A remote client cannot use a loopback PAC proxy endpoint');
}

function generatePac(options) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) throw invalid('Invalid PAC options');
  const config = options.config === undefined ? {} : options.config;
  const lists = options.lists === undefined ? {} : options.lists;
  if (!config || typeof config !== 'object' || Array.isArray(config)) throw invalid('Invalid PAC configuration');
  if (!lists || typeof lists !== 'object' || Array.isArray(lists)) throw invalid('Invalid PAC lists');
  for (const key of ['usa', 'india']) {
    if (lists[key] !== undefined && !Array.isArray(lists[key])) throw invalid('PAC ' + key + ' list must be an array');
  }
  if (options.remoteClient !== undefined && typeof options.remoteClient !== 'boolean') throw invalid('remoteClient must be boolean');
  const remoteClient = options.remoteClient !== false;
  if (config.pacProxyHost !== undefined && typeof config.pacProxyHost !== 'string') throw invalid('pacProxyHost must be a string');
  const host = (config.pacProxyHost || '').trim();
  if (host) validateHost(host, 'pacProxyHost');
  const usaExplicit = validateProxyEndpoint(config.pacUsaProxy === undefined ? '' : config.pacUsaProxy, 'pacUsaProxy');
  const indiaExplicit = validateProxyEndpoint(config.pacIndiaProxy === undefined ? '' : config.pacIndiaProxy, 'pacIndiaProxy');
  let localEndpoint = null;
  if (!usaExplicit || !indiaExplicit) {
    const listener = activeLocalListener(config);
    let proxyHost = host || listener.host;
    if (!host && (!proxyHost || isUnspecifiedHost(proxyHost))) {
      throw invalid('pacProxyHost is required when the active listener uses a wildcard address');
    }
    validateHost(proxyHost, 'PAC proxy host');
    if (remoteClient && isLoopbackHost(proxyHost)) throw invalid('A remote client cannot use a loopback PAC proxy host');
    if (!host && remoteClient && !isRoutableListenerHost(proxyHost)) {
      throw invalid('A routable pacProxyHost is required when the active listener is not a public interface');
    }
    proxyHost = net.isIP(proxyHost) === 6 ? '[' + proxyHost + ']' : proxyHost;
    localEndpoint = listener.type + ' ' + proxyHost + ':' + listener.port;
  }
  const usa = usaExplicit || localEndpoint;
  const india = indiaExplicit || localEndpoint;
  assertRemoteSafe(usa, remoteClient);
  assertRemoteSafe(india, remoteClient);
  const usaValues = (lists.usa || []).map(jsString).join(',\n  ');
  const indiaValues = (lists.india || []).map(jsString).join(',\n  ');
  const usaReturn = jsString(usa + '; DIRECT');
  const indiaReturn = jsString(india + '; DIRECT');
  return `// ATProxy native auto-generated PAC
var usaDomains = [
  ${usaValues}
];
var indiaDomains = [
  ${indiaValues}
];

function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  for (var i = 0; i < usaDomains.length; i++) {
    var d = usaDomains[i];
    if (d.charAt(0) === '*') {
      if (host === d.slice(1) || host.slice(-d.length + 1) === d.slice(1)) return ${usaReturn};
    } else if (host === d) {
      return ${usaReturn};
    }
  }
  for (var j = 0; j < indiaDomains.length; j++) {
    var id = indiaDomains[j];
    if (id.charAt(0) === '*') {
      if (host === id.slice(1) || host.slice(-id.length + 1) === id.slice(1)) return ${indiaReturn};
    } else if (host === id) {
      return ${indiaReturn};
    }
  }
  return "DIRECT";
}
`;
}

module.exports = { generatePac, isPrivateIPv4, isLoopbackHost };
