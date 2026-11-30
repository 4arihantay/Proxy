'use strict';

// Turns anything a human pastes into the form CCProxy expects:
//   https://WWW.Example.com:443/some/path?utm=1#top  ->  www.example.com
//   user:pass@example.org/path                       ->  example.org
//   .Example.COM.                                    ->  *.example.com
//   [2001:db8::1]:8080                               ->  [2001:db8::1]
//   *.Example.com                                    ->  *.example.com
// Invalid input is reported with a reason instead of being written to a list.

const net = require('net');
const { domainToASCII } = require('url');

const INVISIBLE = /[\u200B-\u200D\u2060\uFEFF]/g;
const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const HOSTS_LINE = /^(?:0\.0\.0\.0|127\.0\.0\.1|::1|\d{1,3}(?:\.\d{1,3}){3})\s+(\S+)/;

function bad(reason) {
  return { ok: false, reason };
}

function unwrap(input) {
  let s = String(input == null ? '' : input)
    .replace(INVISIBLE, '')
    .replace(/\u00A0/g, ' ')
    .trim();
  // Markdown links and bracketed URLs must be unwrapped before any brackets
  // are trimmed, otherwise the URL loses its closing parenthesis.
  const markdown = s.match(/\]\(\s*([^)\s]+)\s*\)/) || s.match(/^[(\[]\s*([^)\]]+)\s*[)\]]$/);
  if (markdown) s = markdown[1].trim();
  s = s
    .replace(/^[\s"'`\u201C\u201D\u2018\u2019(]+/, '')
    .replace(/[\s"'`\u201C\u201D\u2018\u2019)]+$/, '')
    .replace(/[.,;]+$/, '');
  return s;
}

// Splits a pasted blob into candidate entries. Commas, semicolons, pipes and
// whitespace all separate entries, which is how CCProxy list files work too.
function splitTokens(text) {
  const out = [];
  for (const line of String(text == null ? '' : text).replace(INVISIBLE, '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const hosts = trimmed.match(HOSTS_LINE);
    if (hosts) {
      out.push(hosts[1]);
      continue;
    }
    for (const token of trimmed.split(/[\s,;|]+/)) if (token.trim()) out.push(token.trim());
  }
  return out;
}

function normalizeEntry(raw, options) {
  const opts = Object.assign({ keepPath: false, allowSingleLabel: false }, options || {});
  let s = unwrap(raw);
  if (!s) return bad('empty');
  if (/^(#|\/\/|;|!)/.test(s)) return bad('comment');

  // hosts-file line: "0.0.0.0 ads.example.net"
  const hostsLine = s.match(HOSTS_LINE);
  if (hostsLine) s = hostsLine[1];

  // CIDR has to be recognised before the path split, which would cut "/24".
  const cidrEarly = s.match(/^((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,2})$/);
  if (cidrEarly) {
    if (!IPV4.test(cidrEarly[1])) return bad('invalid CIDR address');
    if (Number(cidrEarly[2]) > 32) return bad('invalid CIDR prefix');
    return { ok: true, value: cidrEarly[1] + '/' + Number(cidrEarly[2]), kind: 'cidr' };
  }

  // IPv6 CIDRs must be recognized before the first slash is treated as a path.
  // The normalized value is unbracketed, as required by CIDR parsers.
  const cidrV6 = s.match(/^(\[[0-9A-Fa-f:.]+\]|[0-9A-Fa-f:.]+)\/(\d{1,3})$/);
  if (cidrV6) {
    const address = cidrV6[1].replace(/^\[|\]$/g, '');
    if (net.isIP(address) !== 6) return bad('invalid IPv6 CIDR address');
    if (Number(cidrV6[2]) > 128) return bad('invalid IPv6 CIDR prefix');
    return { ok: true, value: address.toLowerCase() + '/' + Number(cidrV6[2]), kind: 'cidr' };
  }
  // Do not let malformed bracketed CIDRs fall through to URL host parsing,
  // which can silently discard an unmatched bracket and accept the address.
  if (/^[\[\]0-9A-Fa-f:.\[\]]+\/\d{1,3}$/.test(s) && /[\[\]]/.test(s)) {
    return bad('invalid IPv6 CIDR address');
  }

  // Strip any number of leading schemes (https://, socks5://, ftp://, ...).
  for (let i = 0; i < 3; i++) {
    const before = s;
    s = s.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
    if (s === before) break;
  }
  s = s.replace(/^(mailto|tel|javascript|data|intent|market|android-app):/i, '').trim();
  if (!s) return bad('empty');

  const slash = s.indexOf('/');
  let authority = slash === -1 ? s : s.slice(0, slash);
  const pathPart = slash === -1 ? '' : s.slice(slash);

  const at = authority.lastIndexOf('@');
  if (at !== -1) authority = authority.slice(at + 1);
  if (!authority) return bad('missing host');

  let host = authority;
  let port = '';
  if (host.startsWith('[')) {
    const match = host.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
    if (!match) return bad('invalid IPv6 address');
    host = '[' + match[1] + ']';
    port = match[2] || '';
  } else {
    const match = host.match(/^(.*):(\d{1,5})$/);
    if (match) {
      host = match[1];
      port = match[2];
    }
  }

  host = host.replace(/\.+$/, '');
  let wildcard = false;
  if (host.startsWith('*.')) {
    wildcard = true;
    host = host.slice(2);
  } else if (host.startsWith('.')) {
    wildcard = true;
    host = host.slice(1);
  } else if (host.includes('*')) {
    return bad('wildcards must be written as *.example.com');
  }

  if (!host) return bad('missing host');

  if (port) {
    const number = parseInt(port, 10);
    if (!Number.isFinite(number) || number < 1 || number > 65535) return bad('invalid port');
  }

  if (host.includes('/')) return bad('invalid host');

  let path = '';
  if (opts.keepPath && pathPart) {
    path = pathPart.split('#')[0].split('?')[0].replace(/\/+$/, '');
    if (path === '/') path = '';
  }

  const family = net.isIP(host.replace(/^\[|\]$/g, ''));
  if (family) {
    let value = family === 6 ? host.toLowerCase() : host;
    if (wildcard) return bad('a wildcard cannot be an IP address');
    if (port) {
      const number = parseInt(port, 10);
      if (number !== 80 && number !== 443) value += ':' + number;
    }
    return { ok: true, value: value + path, kind: family === 6 ? 'ipv6' : 'ip' };
  }

  const ascii = domainToASCII(host);
  if (!ascii) return bad('invalid domain');
  if (ascii.length > 253) return bad('domain is too long');
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(ascii)) {
    return bad('invalid domain');
  }
  if (!opts.allowSingleLabel && !ascii.includes('.')) return bad('domain needs a dot');

  let value = ascii + path;
  if (port) {
    const number = parseInt(port, 10);
    if (number !== 80 && number !== 443) value += ':' + number;
  }
  if (wildcard) value = '*.' + value;
  if (value.length > 255) return bad('entry is too long');

  const result = {
    ok: true,
    value,
    kind: wildcard ? 'wildcard' : (ascii.includes('.') ? 'domain' : 'host')
  };
  if (wildcard) result.wildcard = true;
  return result;
}

// Normalizes a blob and de-duplicates it. Each result keeps the original token
// so the UI can show "you pasted X, it will be stored as Y".
function normalizeBatch(text, options) {
  const results = [];
  const seen = new Map();
  for (const token of splitTokens(text)) {
    const result = normalizeEntry(token, options);
    if (result.ok) {
      const key = result.value.toLowerCase();
      if (seen.has(key)) {
        seen.get(key).duplicates += 1;
        continue;
      }
      const item = {
        raw: token,
        ok: true,
        value: result.value,
        kind: result.kind,
        duplicates: 0
      };
      seen.set(key, item);
      results.push(item);
    } else {
      results.push({ raw: token, ok: false, reason: result.reason });
    }
  }
  return results;
}

function summarize(results) {
  const valid = results.filter((r) => r.ok);
  return {
    total: results.length,
    valid: valid.length,
    invalid: results.length - valid.length,
    collapsed: valid.reduce((sum, r) => sum + (r.duplicates || 0), 0)
  };
}

module.exports = { normalizeEntry, normalizeBatch, splitTokens, summarize, IPV4 };
