// Standalone library tests for x402-agent-paywall-proxy. Offline, in-process Fetch only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createPaywallProxy,
  validateProxyConfig,
  normalizeNetwork,
  isValidEvmAddress,
  parseAtomicBigInt,
  formatUsdcAtomic,
  resolveSafeUpstreamUrl,
  decodePaymentRequired,
  decodePaymentResponse,
  utf8ToBase64,

} from '../built/index.js';

// base64ToUtf8 may not be exported; decode via atob fallback
function b64decode(s) { return Buffer.from(s, 'base64').toString('utf8'); }

const PAY_TO = '0x1111111111111111111111111111111111111111';
const PAYER = '0x2222222222222222222222222222222222222222';
const ZERO = '0x0000000000000000000000000000000000000000';
const BIG = '9007199254740993123456';
const ORIGIN = 'https://paywall.example.test';
const UPSTREAM = 'https://upstream.example.test/api';
const SECRET = 'Bearer secret-upstream-key';

function tx(n) { return '0x' + n.toString(16).padStart(64, '0'); }
function pay(obj) { return utf8ToBase64(JSON.stringify(obj)); }

function makeProxy(over = {}) {
  const calls = { verify: 0, upstream: [], failures: [] };
  const upstream = over.upstream ?? (async () => new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } }));
  const { upstream: _u, verify, ...rest } = over;
  void _u;
  const proxy = createPaywallProxy({
    upstreamBaseUrl: UPSTREAM,
    payTo: PAY_TO,
    network: 'base',
    rules: [
      { method: 'GET', path: '/v1/quote', amountAtomic: '10000', injectUpstreamHeaders: { Authorization: SECRET, 'X-Upstream-Key': 'upstream-key-value-2' } },
      { method: 'GET', path: '/v1/items/:id', amountAtomic: '2500', upstreamPathRewrite: '/items/:id/details' },
      { method: '*', path: '/pub/*', free: true },
      { method: 'POST', path: '/v1/big', amountAtomic: BIG },
      { method: 'GET', path: '/v1/*', amountAtomic: '7' },
    ],
    verifyPayment: verify ?? (async () => { calls.verify++; return { ok: true }; }),
    upstreamFetch: async (req) => { calls.upstream.push(req); return upstream(req); },
    onUpstreamFailure: async (f) => { calls.failures.push(f); },
    ...rest,
  });
  return { proxy, calls };
}

test('network, address and BigInt helpers', () => {
  assert.equal(normalizeNetwork('base'), 'eip155:8453');
  assert.equal(normalizeNetwork('base-sepolia'), 'eip155:84532');
  assert.equal(normalizeNetwork('eip155:10'), 'eip155:10');
  assert.equal(isValidEvmAddress(PAY_TO), true);
  assert.equal(isValidEvmAddress(ZERO), false);
  assert.equal(isValidEvmAddress('0x123'), false);
  assert.equal(parseAtomicBigInt(BIG) > BigInt(Number.MAX_SAFE_INTEGER), true);
  assert.equal(formatUsdcAtomic(BIG), '9007199254740993.123456');
  assert.throws(() => parseAtomicBigInt('1.5'));
  assert.throws(() => parseAtomicBigInt(-1));
});

test('validateProxyConfig accepts good config and rejects bad ones', () => {
  const good = validateProxyConfig({ upstreamBaseUrl: UPSTREAM, payTo: PAY_TO, network: 'base', rules: [{ path: '/a', amountAtomic: BIG }] });
  assert.equal(good.valid, true);
  const missingPay = validateProxyConfig({ upstreamBaseUrl: UPSTREAM, rules: [{ path: '/a', amountAtomic: '1' }] });
  assert.equal(missingPay.valid, true);
  assert.equal(missingPay.warnings.length >= 1, true);
  for (const bad of [
    { upstreamBaseUrl: 'ftp://x.example', rules: [{ path: '/a', amountAtomic: '1' }] },
    { upstreamBaseUrl: 'https://user:pw@127.0.0.1', rules: [{ path: '/a', amountAtomic: '1' }] },
    { upstreamBaseUrl: UPSTREAM, payTo: ZERO, rules: [{ path: '/a', amountAtomic: '1' }] },
    { upstreamBaseUrl: UPSTREAM, rules: [{ path: '/a' }] },
    { upstreamBaseUrl: UPSTREAM, rules: [{ path: '/a', amountAtomic: '-5' }] },
    { upstreamBaseUrl: UPSTREAM, rules: [{ path: 'a', amountAtomic: '1' }] },
    { upstreamBaseUrl: UPSTREAM, rules: [{ path: '/a', amountAtomic: '1', method: 'TRACE' }] },
    { upstreamBaseUrl: UPSTREAM, rules: [{ path: '/a', amountAtomic: '1', upstreamPathRewrite: '/../x' }] },
    { upstreamBaseUrl: UPSTREAM, rules: [] },
  ]) assert.equal(validateProxyConfig(bad).valid, false, JSON.stringify(bad));
  assert.throws(() => createPaywallProxy({ upstreamBaseUrl: 'ftp://x', rules: [{ path: '/a', amountAtomic: '1' }] }));
});

test('GET /health, manifest and OPTIONS CORS', async () => {
  const { proxy } = makeProxy();
  const h = await proxy.fetch(new Request(ORIGIN + '/health'));
  assert.equal(h.status, 200);
  const hb = await h.json();
  assert.equal(hb.ok, true);
  assert.equal(hb.configured, true);
  assert.equal(hb.network, 'eip155:8453');
  assert.equal(hb.ruleCount, 5);

  const m = await proxy.fetch(new Request(ORIGIN + '/.well-known/x402.json'));
  assert.equal(m.status, 200);
  const mb = await m.json();
  assert.equal(mb.x402Version, 2);
  assert.equal(mb.payTo, PAY_TO);
  assert.equal(mb.resources.length, 5);
  assert.equal(mb.resources[0].amount, '10000');
  assert.equal(mb.resources[0].amountFormatted, '0.01 USDC');
  assert.equal(mb.resources[3].amount, BIG);

  const o = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { method: 'OPTIONS' }));
  assert.equal(o.status, 204);
  const expose = o.headers.get('access-control-expose-headers');
  for (const n of ['PAYMENT-REQUIRED', 'PAYMENT-RESPONSE', 'X-X402-Refundable']) assert.ok(expose.includes(n), n);
  assert.equal(proxy.handleRequest === proxy.handleRequest, true);
  const h2 = await proxy.handleRequest(new Request(ORIGIN + '/health'));
  assert.equal(h2.status, 200);
});

test('fail-closed 503 PAY_TO_UNSET for missing, zero, malformed payTo and invalid env override', async () => {
  for (const cfg of [{ payTo: undefined }, { payTo: ZERO }, { payTo: 'nope' }]) {
    const { proxy, calls } = makeProxy(cfg);
    const h = await proxy.fetch(new Request(ORIGIN + '/health'));
    assert.equal(h.status, 200);
    const hb = await h.json();
    assert.equal(hb.configured, false);
    assert.equal(hb.error, 'PAY_TO_UNSET');
    assert.equal((await proxy.fetch(new Request(ORIGIN + '/.well-known/x402.json'))).status, 503);
    const p = await proxy.fetch(new Request(ORIGIN + '/v1/quote'));
    assert.equal(p.status, 503);
    assert.equal((await p.json()).code, 'PAY_TO_UNSET');
    assert.equal(calls.upstream.length, 0);
    // env supplies a valid payTo -> works
    const ok = await proxy.fetch(new Request(ORIGIN + '/v1/quote'), { X402_PAY_TO: PAY_TO });
    assert.equal(ok.status, 402);
  }
  const { proxy } = makeProxy();
  const bad = await proxy.fetch(new Request(ORIGIN + '/v1/quote'), { X402_PAY_TO: ZERO });
  assert.equal(bad.status, 503, 'invalid env must not fall back to config.payTo');
  const bad2 = await proxy.fetch(new Request(ORIGIN + '/.well-known/x402.json'), { X402_PAY_TO: 'bad' });
  assert.equal(bad2.status, 503);
  // free route still served when payTo unset
  const { proxy: p2, calls: c2 } = makeProxy({ payTo: undefined });
  const f = await p2.fetch(new Request(ORIGIN + '/pub/info'));
  assert.equal(f.status, 200);
  assert.equal(c2.upstream.length, 1);
});

test('unpaid -> 402 challenge, paid -> 200 with receipt, replay -> 402; X-PAYMENT accepted', async () => {
  const { proxy, calls } = makeProxy();
  const u = await proxy.fetch(new Request(ORIGIN + '/v1/quote'));
  assert.equal(u.status, 402);
  const ch = decodePaymentRequired(u.headers.get('payment-required'));
  assert.equal(ch.x402Version, 2);
  assert.equal(ch.accepts[0].amount, '10000');
  assert.equal(ch.accepts[0].network, 'eip155:8453');
  assert.equal(ch.accepts[0].payTo, PAY_TO);
  assert.equal((await u.json()).code, 'PAYMENT_REQUIRED');

  const hdr = pay({ txHash: tx(1), nonce: 'n-1', payer: PAYER });
  const p = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': hdr } }));
  assert.equal(p.status, 200);
  const rc = decodePaymentResponse(p.headers.get('payment-response'));
  assert.equal(rc.amount, '10000');
  assert.equal(rc.txHash, tx(1));
  assert.equal(rc.network, 'eip155:8453');
  assert.equal(calls.upstream.length, 1);
  assert.equal(calls.upstream[0].url, UPSTREAM + '/v1/quote');

  const r = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': hdr } }));
  assert.equal(r.status, 402);
  assert.equal((await r.json()).code, 'PAYMENT_REPLAY');

  // same nonce, different raw header -> still replay
  const r2 = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'x-payment': pay({ nonce: 'n-1', payer: PAYER, extra: 1 }) } }));
  assert.equal(r2.status, 402);
  assert.equal((await r2.json()).code, 'PAYMENT_REPLAY');

  const p2 = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'x-payment': pay({ txHash: tx(2), nonce: 'n-2', payer: PAYER }) } }));
  assert.equal(p2.status, 200);
  assert.equal(calls.upstream.length, 2);
});

test('invalid payment does not burn txHash/nonce; network/payTo/amount mismatch rejected', async () => {
  let accept = false;
  const { proxy, calls } = makeProxy({ verify: async () => { calls.verify++; return accept ? { ok: true } : { ok: false, reason: 'nope' }; } });
  const hdr = pay({ txHash: tx(10), nonce: 'nv', payer: PAYER });
  const bad = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': hdr } }));
  assert.equal(bad.status, 402);
  assert.equal((await bad.json()).code, 'PAYMENT_INVALID');
  assert.equal(calls.upstream.length, 0);
  accept = true;
  const good = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': hdr } }));
  assert.equal(good.status, 200);

  for (const obj of [
    { txHash: tx(11), network: 'base-sepolia' },
    { txHash: tx(12), payTo: PAYER },
    { txHash: tx(13), amount: '9999' },
  ]) {
    const r = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': pay(obj) } }));
    assert.equal(r.status, 402);
    assert.equal((await r.json()).code, 'PAYMENT_INVALID');
  }
  const garbage = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': '!!!not-base64' } }));
  assert.equal(garbage.status, 200, 'opaque token keyed by hash is passed to verifyPayment');
});

test('rule matching: :param with upstreamPathRewrite, prefix /*, free, 404', async () => {
  const { proxy, calls } = makeProxy();
  const hdr = pay({ txHash: tx(20) });
  const p = await proxy.fetch(new Request(ORIGIN + '/v1/items/abc?x=1', { headers: { 'payment-signature': hdr } }));
  assert.equal(p.status, 200);
  assert.equal(calls.upstream[0].url, 'https://upstream.example.test/api/items/abc/details?x=1');

  const f = await proxy.fetch(new Request(ORIGIN + '/pub/docs/readme'));
  assert.equal(f.status, 200);
  assert.equal(f.headers.get('payment-response'), null);
  assert.equal(calls.upstream[1].url, UPSTREAM + '/pub/docs/readme');

  const pre = await proxy.fetch(new Request(ORIGIN + '/v1/other/thing'));
  assert.equal(pre.status, 402);
  const ch = decodePaymentRequired(pre.headers.get('payment-required'));
  assert.equal(ch.accepts[0].amount, '7');

  const nf = await proxy.fetch(new Request(ORIGIN + '/nope'));
  assert.equal(nf.status, 404);
  assert.equal((await nf.json()).code, 'ROUTE_NOT_FOUND');
  const mm = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { method: 'DELETE' }));
  assert.equal(mm.status, 404);
  assert.equal(calls.upstream.length, 2);
});

test('SSRF & path traversal rejected with 400 INVALID_PATH, upstream never called', async () => {
  const { proxy, calls } = makeProxy();
  const attacks = [
    '/pub/..%2f..%2fadmin',
    '/pub/..%2Fadmin',
    '/pub/%252e%252e/x',
    '//evil.example/x',
    '/pub//evil.example',
    '/%2F%2Fevil.example',
    '/https://evil.example/x',
    '/pub/http://evil.example',
    '/a%5cb',
    '/pub/%5C..%5C',
    '/pub/%00',
    '/@evil.example/x',
    '/pub/%40evil.example',
  ];
  for (const a of attacks) {
    const r = await proxy.fetch(new Request(ORIGIN + a, { headers: { 'payment-signature': pay({ txHash: tx(30) }) } }));
    assert.equal(r.status, 400, a);
    assert.equal((await r.json()).code, 'INVALID_PATH', a);
  }
  // Dot segments (.., %2e%2e) are normalized away by the Fetch URL parser before a handler sees them,
  // so raw dot segments are rejected by the exported guard itself.
  for (const raw of ['/v1/../quote', '/v1/%2e%2e/quote', '/v1/.%2e/quote', '/v1/..', 'https://p.example/a/../b', '/a\\b']) {
    const res = resolveSafeUpstreamUrl(raw.startsWith('http') ? raw : ORIGIN + raw, UPSTREAM);
    assert.equal(res.ok, false, raw);
    assert.equal(res.code, 'INVALID_PATH');
  }
  // Host override tricks
  const h1 = await proxy.fetch(new Request(ORIGIN + '/pub/x', { headers: { 'x-forwarded-host': 'evil.example' } }));
  assert.equal(h1.status, 400);
  const h2 = await proxy.fetch(new Request(ORIGIN + '/pub/x', { headers: { host: 'evil.example' } }));
  assert.equal(h2.status, 400);
  const h3 = await proxy.fetch(new Request(ORIGIN + '/pub/x', { headers: { 'x-forwarded-host': 'paywall.example.test' } }));
  assert.equal(h3.status, 200);
  assert.equal(calls.upstream.length, 1);
  assert.equal(calls.upstream[0].headers.has('x-forwarded-host'), false);

  const ok = resolveSafeUpstreamUrl(ORIGIN + '/v1/quote?z=2', UPSTREAM);
  assert.equal(ok.ok, true);
  assert.equal(ok.url.href, UPSTREAM + '/v1/quote?z=2');
  assert.equal(ok.url.origin, 'https://upstream.example.test');
});

test('upstream auth header non-leak and request header stripping', async () => {
  const { proxy, calls } = makeProxy({
    upstream: async (req) => {
      const h = new Headers({ 'content-type': 'application/json', connection: 'keep-alive', 'transfer-encoding': 'chunked' });
      req.headers.forEach((v, k) => { try { h.set('x-echo-' + k, v); } catch {} });
      h.set('authorization', req.headers.get('authorization') ?? '');
      h.set('x-upstream-key', req.headers.get('x-upstream-key') ?? '');
      h.set('x-fine', 'yes');
      return new Response('{"ok":true}', { status: 200, headers: h });
    },
  });
  const r = await proxy.fetch(new Request(ORIGIN + '/v1/quote', {
    headers: {
      'payment-signature': pay({ txHash: tx(40) }),
      'x-payment': pay({ txHash: tx(40) }),
      connection: 'keep-alive, x-custom-hop',
      'x-custom-hop': '1',
      'keep-alive': 'timeout=5',
      te: 'trailers',
      'x-client': 'agent',
    },
  }));
  assert.equal(r.status, 200);
  const up = calls.upstream[0];
  assert.equal(up.headers.get('authorization'), SECRET);
  assert.equal(up.headers.get('x-upstream-key'), 'upstream-key-value-2');
  assert.equal(up.headers.get('x-client'), 'agent');
  for (const n of ['payment-signature', 'x-payment', 'connection', 'keep-alive', 'te', 'x-custom-hop', 'host']) {
    assert.equal(up.headers.has(n), false, 'upstream must not receive ' + n);
  }
  for (const n of ['authorization', 'x-upstream-key', 'connection', 'transfer-encoding', 'x-echo-authorization', 'x-echo-x-upstream-key']) {
    assert.equal(r.headers.has(n), false, 'caller must not see ' + n);
  }
  assert.equal(r.headers.get('x-fine'), 'yes');
  const text = await r.text();
  for (const [k, v] of r.headers.entries()) {
    void k;
    assert.equal(v.includes('secret-upstream-key'), false);
    assert.equal(v.includes('upstream-key-value-2'), false);
  }
  assert.equal(text.includes('secret-upstream-key'), false);
  assert.ok(r.headers.get('payment-response'));
});

test('10-way concurrent replay race: exactly 1x200, 9x402 PAYMENT_REPLAY, 1 verify, 1 upstream', async () => {
  const { proxy, calls } = makeProxy({
    verify: async () => { calls.verify++; await new Promise((r) => setTimeout(r, 5)); return true; },
  });
  const hdr = pay({ txHash: tx(50), nonce: 'race', payer: PAYER });
  const results = await Promise.all(Array.from({ length: 10 }, () => proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': hdr } }))));
  const codes = [];
  for (const r of results) codes.push(r.status === 402 ? '402:' + (await r.json()).code : String(r.status));
  assert.equal(codes.filter((c) => c === '200').length, 1);
  assert.equal(codes.filter((c) => c === '402:PAYMENT_REPLAY').length, 9);
  assert.equal(calls.verify, 1);
  assert.equal(calls.upstream.length, 1);
});

test('upstream 502 and network error mark refundable and invoke onUpstreamFailure', async () => {
  const { proxy, calls } = makeProxy({ upstream: async () => new Response('bad gateway', { status: 502 }) });
  const r = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': pay({ txHash: tx(60), nonce: 'rf1', payer: PAYER }) } }));
  assert.equal(r.status, 502);
  assert.equal(r.headers.get('x-x402-refundable'), 'true');
  assert.equal(await r.text(), 'bad gateway');
  assert.equal(calls.failures.length, 1);
  const f = calls.failures[0];
  assert.equal(f.reason, 'UPSTREAM_5XX');
  assert.equal(f.status, 502);
  assert.equal(f.txHash, tx(60));
  assert.equal(f.nonce, 'rf1');
  assert.equal(f.payer, PAYER);
  assert.equal(f.amountAtomic, '10000');
  assert.equal(f.route, 'GET /v1/quote');
  const rec = JSON.parse(b64decode(r.headers.get('x-x402-refund')));
  assert.equal(rec.refundable, true);
  assert.equal(proxy.getRefunds().length, 1);
  // payment stays spent (refund is handled out of band)
  const again = await proxy.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': pay({ txHash: tx(60), nonce: 'rf1', payer: PAYER }) } }));
  assert.equal(again.status, 402);

  const { proxy: p2, calls: c2 } = makeProxy({ upstream: async () => { throw new TypeError('fetch failed'); } });
  const n = await p2.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': pay({ txHash: tx(61), nonce: 'rf2', payer: PAYER }) } }));
  assert.equal(n.status, 502);
  assert.equal(n.headers.get('x-x402-refundable'), 'true');
  const nb = await n.json();
  assert.equal(nb.refundable, true);
  assert.equal(c2.failures.length, 1);
  assert.equal(c2.failures[0].reason, 'UPSTREAM_NETWORK_ERROR');
  assert.equal(c2.failures[0].status, null);
  assert.equal(c2.failures[0].amountAtomic, '10000');

  // upstream 4xx is not refundable
  const { proxy: p3, calls: c3 } = makeProxy({ upstream: async () => new Response('nope', { status: 404 }) });
  const f4 = await p3.fetch(new Request(ORIGIN + '/v1/quote', { headers: { 'payment-signature': pay({ txHash: tx(62) }) } }));
  assert.equal(f4.status, 404);
  assert.equal(f4.headers.get('x-x402-refundable'), null);
  assert.ok(f4.headers.get('payment-response'));
  assert.equal(c3.failures.length, 0);

  // free route 5xx: no refund hook
  const { proxy: p4, calls: c4 } = makeProxy({ upstream: async () => new Response('x', { status: 503 }) });
  const fr = await p4.fetch(new Request(ORIGIN + '/pub/x'));
  assert.equal(fr.status, 503);
  assert.equal(c4.failures.length, 0);
});

test('BigInt > Number.MAX_SAFE_INTEGER preserved in manifest, 402, receipt and refund hook', async () => {
  const { proxy, calls } = makeProxy({ upstream: async () => new Response('err', { status: 500 }) });
  const m = proxy.getManifest(ORIGIN);
  assert.equal(m.resources[3].amount, BIG);
  const u = await proxy.fetch(new Request(ORIGIN + '/v1/big', { method: 'POST', body: '{}' }));
  assert.equal(u.status, 402);
  assert.equal(decodePaymentRequired(u.headers.get('payment-required')).accepts[0].amount, BIG);
  const p = await proxy.fetch(new Request(ORIGIN + '/v1/big', { method: 'POST', body: '{"a":1}', headers: { 'payment-signature': pay({ txHash: tx(70), amount: BIG }) } }));
  assert.equal(p.status, 500);
  assert.equal(decodePaymentResponse(p.headers.get('payment-response')).amount, BIG);
  assert.equal(calls.failures[0].amountAtomic, BIG);
  assert.equal(await calls.upstream[0].text(), '{"a":1}');
});

test('POST body forwarded to upstream on paid route', async () => {
  const { proxy, calls } = makeProxy();
  const p = await proxy.fetch(new Request(ORIGIN + '/v1/big', { method: 'POST', body: 'hello', headers: { 'content-type': 'text/plain', 'payment-signature': pay({ txHash: tx(80) }) } }));
  assert.equal(p.status, 200);
  assert.equal(await calls.upstream[0].text(), 'hello');
  assert.equal(calls.upstream[0].method, 'POST');
});
