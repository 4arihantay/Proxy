'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { generatePac } = require('../lib/pac');

function findProxyForURL(pac, url, host) {
  const context = {};
  vm.runInNewContext(pac, context);
  return context.FindProxyForURL(url, host);
}

test('PAC rejects unsafe remote-client defaults from listener addresses', () => {
  const unsafeListeners = [
    '127.0.0.1:18081',
    'localhost:18081',
    '10.0.0.8:18081',
    '172.16.0.8:18081',
    '192.168.1.8:18081',
    '169.254.1.8:18081',
    '100.64.0.8:18081',
    '192.0.2.8:18081',
    '198.18.0.8:18081',
    '198.51.100.8:18081',
    '203.0.113.8:18081',
    '224.0.0.8:18081',
    '0.0.0.0:18081',
    '[::]:18081',
    '[::1]:18081',
    '[0:0:0:0:0:0:0:1]:18081',
    '[::ffff:192.0.2.8]:18081',
    '[64:ff9b::8]:18081',
    '[2001:db8::8]:18081',
    '[fd00::8]:18081',
    '[fe80::8]:18081',
    '[ff02::8]:18081'
  ];
  for (const httpListen of unsafeListeners) {
    assert.throws(() => generatePac({ config: { httpListen }, lists: {} }), (err) => {
      assert.equal(err.code, 'validation_failed');
      assert.equal(err.statusCode, 400);
      return /wildcard|remote client|routable pacProxyHost/.test(err.message);
    }, httpListen);
  }
});

test('PAC uses the enabled HTTP listener, its port, and preserves DIRECT fallback', () => {
  const pac = generatePac({
    config: {
      httpListen: '8.8.8.8:18081',
      socksListen: '1.1.1.1:1080'
    },
    lists: { usa: ['*.usa.example'], india: ['india.example'] }
  });
  assert.equal(findProxyForURL(pac, 'https://www.usa.example/', 'www.usa.example'), 'PROXY 8.8.8.8:18081; DIRECT');
  assert.equal(findProxyForURL(pac, 'https://india.example/', 'india.example'), 'PROXY 8.8.8.8:18081; DIRECT');
  assert.equal(findProxyForURL(pac, 'https://unlisted.example/', 'unlisted.example'), 'DIRECT');
  assert.ok(!pac.includes('1.1.1.1'));
});

test('PAC brackets safe IPv6 listener defaults and falls back to the enabled SOCKS port', () => {
  const http = generatePac({
    config: {
      httpListen: '[2606:4700:4700::1111]:18081',
      socksListen: '[fd00::10]:1080'
    },
    lists: {}
  });
  assert.ok(http.includes('PROXY [2606:4700:4700::1111]:18081; DIRECT'));
  assert.ok(!http.includes('fd00::10'));

  const socks = generatePac({
    config: {
      httpEnabled: false,
      httpListen: '[fd00::10]:18081',
      socksListen: '[2606:4700:4700::2222]:1080'
    },
    lists: {}
  });
  assert.ok(socks.includes('SOCKS5 [2606:4700:4700::2222]:1080; DIRECT'));
  assert.ok(!socks.includes('18081'));
});

test('PAC accepts validated explicit hosts instead of unsafe listener defaults', () => {
  const cases = [
    ['192.168.77.50', 'PROXY 192.168.77.50:18081; DIRECT'],
    ['proxy.example', 'PROXY proxy.example:18081; DIRECT'],
    ['2001:db8::10', 'PROXY [2001:db8::10]:18081; DIRECT']
  ];
  for (const [pacProxyHost, expected] of cases) {
    const pac = generatePac({
      config: { pacProxyHost, httpListen: '192.168.1.8:18081' },
      lists: {}
    });
    assert.ok(pac.includes(expected));
  }
  assert.throws(() => generatePac({
    config: { pacProxyHost: 'http://proxy.example', httpListen: '0.0.0.0:18081' }, lists: {}
  }), /Invalid pacProxyHost/);
  assert.throws(() => generatePac({
    config: { pacProxyHost: 'localhost', httpListen: '0.0.0.0:18081' }, lists: {}
  }), /remote client/);
});

test('PAC keeps explicit country endpoints and DIRECT semantics without listeners', () => {
  const pac = generatePac({
    config: {
      httpEnabled: false,
      socksEnabled: false,
      pacUsaProxy: 'PROXY 192.168.1.20:3128',
      pacIndiaProxy: 'SOCKS5 [fd00::20]:1080'
    },
    lists: { usa: ['usa.example'], india: ['india.example'] }
  });
  assert.equal(findProxyForURL(pac, 'https://usa.example/', 'usa.example'), 'PROXY 192.168.1.20:3128; DIRECT');
  assert.equal(findProxyForURL(pac, 'https://india.example/', 'india.example'), 'SOCKS5 [fd00::20]:1080; DIRECT');
  assert.equal(findProxyForURL(pac, 'https://unlisted.example/', 'unlisted.example'), 'DIRECT');

  const direct = generatePac({
    config: {
      httpEnabled: false,
      socksEnabled: false,
      pacUsaProxy: 'DIRECT',
      pacIndiaProxy: 'DIRECT'
    },
    lists: { usa: ['usa.example'], india: ['india.example'] }
  });
  assert.equal(findProxyForURL(direct, 'https://usa.example/', 'usa.example'), 'DIRECT; DIRECT');
  assert.equal(findProxyForURL(direct, 'https://india.example/', 'india.example'), 'DIRECT; DIRECT');
  assert.equal(findProxyForURL(direct, 'https://unlisted.example/', 'unlisted.example'), 'DIRECT');
});

test('PAC fails closed when one country still needs an unsafe listener-derived endpoint', () => {
  for (const httpListen of ['192.168.1.8:18081', '0.0.0.0:18081']) {
    assert.throws(() => generatePac({
      config: {
        httpListen,
        pacUsaProxy: 'PROXY 198.51.100.20:3128',
        pacIndiaProxy: ''
      },
      lists: {}
    }), /wildcard|routable pacProxyHost/);
  }
});
