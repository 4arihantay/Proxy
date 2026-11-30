'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const { normalizeEntry, normalizeBatch, summarize } = require('../lib/normalize');
const validation = require('../lib/validation');
const { generatePac, isPrivateIPv4 } = require('../lib/pac');
const { validatePanelConfig } = require('../lib/config');

test('IPv6 CIDRs normalize safely and preserve IPv4 and domain behavior', () => {
  assert.deepEqual(normalizeEntry('2001:DB8::ABCD/64'), {
    ok: true, value: '2001:db8::abcd/64', kind: 'cidr'
  });
  assert.deepEqual(normalizeEntry('[2001:db8::1]/128'), {
    ok: true, value: '2001:db8::1/128', kind: 'cidr'
  });
  assert.deepEqual(normalizeEntry('::ffff:192.0.2.1/120'), {
    ok: true, value: '::ffff:192.0.2.1/120', kind: 'cidr'
  });
  for (const input of [
    '2001:db8::1/129', '2001:db8::zz/64', '192.0.2.1/33',
    '[2001:db8::1/64', '2001:db8::1]/64', '[[2001:db8::1]]/64',
    '[2001:db8::1]2001:db8::2/64'
  ]) {
    assert.equal(normalizeEntry(input).ok, false, input);
  }
  assert.deepEqual(normalizeEntry('https://WWW.Example.com:443/path'), {
    ok: true, value: 'www.example.com', kind: 'domain'
  });
  assert.deepEqual(normalizeEntry('.Example.COM.'), {
    ok: true, value: '*.example.com', kind: 'wildcard', wildcard: true
  });
  const batch = normalizeBatch('Example.com\nexample.com\nbad_host');
  assert.equal(batch[0].duplicates, 1);
  assert.deepEqual(summarize(batch), { total: 2, valid: 1, invalid: 1, collapsed: 1 });
});

test('validation rejects malformed ranges, listeners, egress IPs, and coerced ports', () => {
  assert.deepEqual(validation.validatePorts([80, '443', 80]), [80, 443]);
  assert.deepEqual(validation.validatePorts('80, 443;8080'), [80, 443, 8080]);
  for (const value of [[true], [{}], [null], [[80]], [new String('80')], [80.5], [0], [65536], '', [], null, true, 80, { 0: 80 }]) {
    assert.throws(() => validation.validatePorts(value), (err) => err.statusCode === 400, JSON.stringify(value));
  }
  for (const value of [[], {}, null, true, 80]) {
    assert.throws(() => validation.validateEgressIP(value), (err) => err.statusCode === 400);
    assert.throws(() => validation.validateIPRange(value, ''), (err) => err.statusCode === 400);
    assert.throws(() => validation.validateListen(value, 'listener'), (err) => err.statusCode === 400);
    assert.throws(() => validation.validateProxyEndpoint(value, 'PAC'), (err) => err.statusCode === 400);
  }
  assert.deepEqual(validation.validateIPRange('', ''), {
    low: '', high: '', restricted: false
  });
  assert.deepEqual(validation.validateIPRange('2001:db8::1', ''), {
    low: '2001:db8::1', high: '2001:db8::1', restricted: true
  });
  assert.deepEqual(validation.validateIPRange('', '192.0.2.10'), {
    low: '192.0.2.10', high: '192.0.2.10', restricted: true
  });
  for (const args of [
    ['not-an-ip', ''], ['', 'not-an-ip'], [true, ''], ['', 80]
  ]) {
    assert.throws(() => validation.validateIPRange(...args), (err) => err.statusCode === 400, JSON.stringify(args));
  }
  assert.throws(() => validation.validateIPRange('2001:db8::2', '2001:db8::1'), /low bound/);
  assert.throws(() => validation.validateIPRange('192.0.2.2', '2001:db8::1'), /same address family/);
  assert.throws(() => validation.validateEgressIP('not-an-ip'), /Invalid/);
  assert.equal(validation.validateListen('[::1]:8080', 'HTTP listener'), '[::1]:8080');
  assert.throws(() => validation.validateListen('::1:8080', 'HTTP listener'), /Invalid/);
  assert.throws(() => validation.validateListen('127.0.0.1:70000', 'HTTP listener'), /Invalid/);
  assert.equal(validation.validateProxyEndpoint('SOCKS5 192.0.2.10:1080', 'PAC'), 'SOCKS5 192.0.2.10:1080');
  assert.equal(validation.validateProxyEndpoint('proxy.example:3128', 'PAC'), 'PROXY proxy.example:3128');
  assert.throws(() => validation.validateProxyEndpoint('PROXY 192.0.2.10:0', 'PAC'), /Invalid/);
});

test('panel configuration validates exact types while allowing blank bootstrap hashes', () => {
  for (const passwordHash of [undefined, null, '', '   ']) {
    const raw = { dataDir: 'relative-data' };
    if (passwordHash !== undefined) raw.passwordHash = passwordHash;
    const config = validatePanelConfig(raw, path.resolve('config-base'));
    assert.equal(config.passwordHash == null ? '' : config.passwordHash.trim(), '');
    assert.equal(config.dataDir, path.resolve('config-base', 'relative-data'));
  }
  for (const raw of [
    { passwordHash: 42 },
    { passwordHash: 'scrypt$not-a-valid-hash' },
    { password: ['legacy'] },
    { autoStartEngineOnBoot: 'false' },
    { httpEnabled: false, socksEnabled: false },
    { httpListen: ['127.0.0.1:8080'] },
    { tlsCert: 'cert.pem' },
    { pacIndiaProxy: null }
  ]) {
    assert.throws(() => validatePanelConfig(raw), (err) => err.code === 'invalid_config', JSON.stringify(raw));
  }
});

test('panel allowedOrigins accepts exact deduplicated origins and rejects unsafe values', () => {
  const config = validatePanelConfig({
    allowedOrigins: [
      'https://panel.example.test',
      'https://PANEL.example.test:443/',
      'http://localhost:9090',
      'http://127.0.0.1:9090',
      'http://[::1]:9090'
    ]
  });
  assert.deepEqual(config.allowedOrigins, [
    'https://panel.example.test',
    'http://localhost:9090',
    'http://127.0.0.1:9090',
    'http://[::1]:9090'
  ]);

  for (const allowedOrigins of [
    'https://panel.example.test',
    [42],
    [''],
    ['https://panel.example.test/path'],
    ['https://user:pass@panel.example.test'],
    ['https://panel.example.test?query=1'],
    ['ftp://panel.example.test'],
    ['http://panel.example.test'],
    Array.from({ length: 17 }, (_, index) => 'https://panel-' + index + '.example.test')
  ]) {
    assert.throws(() => validatePanelConfig({ allowedOrigins }), (err) => err.code === 'invalid_config');
  }
  const trustedHttp = validatePanelConfig({
    allowInsecureRemote: true,
    allowedOrigins: ['http://192.0.2.10:8090']
  });
  assert.deepEqual(trustedHttp.allowedOrigins, ['http://192.0.2.10:8090']);
});

test('native PAC uses a routable configured host and escapes JavaScript values', () => {
  const dangerous = 'bad";globalThis.injected=true;//\u2028next';
  const pac = generatePac({
    config: { pacProxyHost: '192.168.77.50', httpListen: '0.0.0.0:18081' },
    lists: { usa: ['usa.example', dangerous], india: ['india.example'] }
  });
  assert.ok(pac.includes('PROXY 192.168.77.50:18081; DIRECT'));
  assert.ok(!pac.includes('PROXY 127.0.0.1'));
  assert.ok(pac.includes('bad\\";globalThis.injected=true;//\\u2028next'));
  assert.ok(!pac.includes('\u2028'));
  assert.ok(pac.includes('host === d.slice(1)'));
  assert.equal(isPrivateIPv4('10.1.2.3'), true);
  assert.equal(isPrivateIPv4('172.31.255.255'), true);
  assert.equal(isPrivateIPv4('172.32.0.1'), false);
  assert.equal(isPrivateIPv4('192.0.2.1'), false);
});

test('PAC defaults use only the enabled listener and never expose loopback to remote clients', () => {
  const socks = generatePac({
    config: { httpEnabled: false, socksEnabled: true, httpListen: '127.0.0.1:18081', socksListen: '8.8.8.8:1080' },
    lists: {}
  });
  assert.ok(socks.includes('SOCKS5 8.8.8.8:1080; DIRECT'));
  assert.ok(!socks.includes('18081'));

  assert.throws(() => generatePac({
    config: { httpEnabled: true, httpListen: '0.0.0.0:18081' }, lists: {}
  }), /wildcard/);
  assert.throws(() => generatePac({
    config: { httpEnabled: true, httpListen: '127.0.0.1:18081' }, lists: {}
  }), /remote client/);
  assert.throws(() => generatePac({
    config: { httpEnabled: false, socksEnabled: false }, lists: {}
  }), /active proxy listener/);

  const local = generatePac({
    config: { httpEnabled: true, httpListen: '127.0.0.1:18081' },
    lists: {}, remoteClient: false
  });
  assert.ok(local.includes('PROXY 127.0.0.1:18081; DIRECT'));
});

test('PAC accepts explicit country endpoints without listeners and validates list values', () => {
  const pac = generatePac({
    config: {
      httpEnabled: false, socksEnabled: false,
      pacUsaProxy: 'PROXY 192.0.2.10:3128',
      pacIndiaProxy: 'SOCKS5 198.51.100.20:1080'
    },
    lists: { usa: ['usa.example'], india: ['india.example'] }
  });
  assert.ok(pac.includes('PROXY 192.0.2.10:3128; DIRECT'));
  assert.throws(() => generatePac({
    config: {
      pacUsaProxy: 'PROXY 127.0.0.1:3128',
      pacIndiaProxy: 'SOCKS5 198.51.100.20:1080'
    }, lists: {}
  }), /remote client/);
  assert.throws(() => generatePac({
    config: { httpEnabled: true, httpListen: '8.8.8.8:18081' },
    lists: { usa: [80] }
  }), /strings/);
  assert.throws(() => generatePac({ config: {}, lists: { usa: 'usa.example' } }), /array/);
  assert.throws(() => generatePac({ config: null, lists: {} }), /configuration/);
});

test('PAC supports explicit country endpoints and brackets IPv6 proxy hosts', () => {
  const pac = generatePac({
    config: {
      pacProxyHost: '2001:db8::10',
      httpListen: '[::]:8080',
      pacUsaProxy: 'HTTP proxy.example:3128',
      pacIndiaProxy: 'SOCKS5 198.51.100.20:1080'
    },
    lists: { usa: [], india: [] }
  });
  assert.ok(pac.includes('HTTP proxy.example:3128; DIRECT'));
  assert.ok(pac.includes('SOCKS5 198.51.100.20:1080; DIRECT'));
  const defaults = generatePac({
    config: { pacProxyHost: '2001:db8::10', httpListen: '[::]:8080' },
    lists: { usa: [], india: [] }
  });
  assert.ok(defaults.includes('PROXY [2001:db8::10]:8080; DIRECT'));
  assert.throws(() => generatePac({ config: { httpListen: '0.0.0.0:70000' }, lists: {} }), /Invalid HTTP listener port/);
});
