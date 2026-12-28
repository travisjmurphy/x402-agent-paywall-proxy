// Standalone CLI tests for x402-agent-paywall-proxy. Offline.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const BIN = fileURLToPath(new URL('../bin/x402-paywall.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'pp63-cli-'));
const PAY_TO = '0x1111111111111111111111111111111111111111';
const BIG = '9007199254740993123456';
const SECRET = 'Bearer cli-upstream-placeholder';

function write(name, data) { const p = join(dir, name); writeFileSync(p, typeof data === 'string' ? data : JSON.stringify(data)); return p; }
function run(args) {
  const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', timeout: 60_000 });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

const valid = write('valid.json', {
  upstreamBaseUrl: 'https://upstream.example.test/api',
  payTo: PAY_TO,
  network: 'base',
  rules: [
    { method: 'GET', path: '/v1/quote', amountAtomic: BIG, injectUpstreamHeaders: { Authorization: SECRET } },
    { method: 'GET', path: '/v1/items/:id', amountAtomic: '500', upstreamPathRewrite: '/items/:id' },
    { method: 'POST', path: '/v1/submit', amountAtomic: '1000' },
    { method: '*', path: '/pub/*', free: true },
  ],
});
const noPay = write('nopay.json', { upstreamBaseUrl: 'https://upstream.example.test', network: 'base-sepolia', rules: [{ path: '/a', amountAtomic: '5' }] });
const invalid = write('invalid.json', { upstreamBaseUrl: 'ftp://x.example', payTo: '0x0000000000000000000000000000000000000000', rules: [{ path: '/a' }] });
const broken = write('broken.json', '{not json');

test('CLI --help and --version', () => {
  const h = run(['--help']);
  assert.equal(h.code, 0);
  assert.ok(h.out.includes('check-rules') && h.out.includes('export-manifest') && h.out.includes('simulate'));
  assert.equal(run(['-h']).code, 0);
  const v = run(['--version']);
  assert.equal(v.code, 0);
  assert.equal(v.out.trim(), '1.0.0');
  assert.equal(run(['-V']).out.trim(), '1.0.0');
  assert.equal(run([]).code, 2);
  assert.equal(run(['bogus']).code, 2);
});

test('CLI check-rules exit 0 / 1 / 2', () => {
  const ok = run(['check-rules', '--input', valid]);
  assert.equal(ok.code, 0, ok.out + ok.err);
  const okj = run(['check-rules', '--input', noPay, '--json']);
  assert.equal(okj.code, 0);
  assert.equal(JSON.parse(okj.out).valid, true);
  const bad = run(['check-rules', '--input', invalid, '--json']);
  assert.equal(bad.code, 1);
  assert.equal(JSON.parse(bad.out).valid, false);
  assert.equal(run(['check-rules', '--input', broken]).code, 2);
  assert.equal(run(['check-rules']).code, 2);
  assert.equal(run(['check-rules', '--input', join(dir, 'missing.json')]).code, 2);
});

test('CLI export-manifest exit 0 / 2', () => {
  const r = run(['export-manifest', '--input', valid, '--base-url', 'https://paywall.example.test']);
  assert.equal(r.code, 0, r.err);
  const m = JSON.parse(r.out);
  assert.equal(m.x402Version, 2);
  assert.equal(m.network, 'eip155:8453');
  assert.equal(m.resources[0].amount, BIG);
  assert.equal(m.resources[0].resource, 'https://paywall.example.test/v1/quote');
  assert.equal(r.out.includes(SECRET), false);
  const outFile = join(dir, 'manifest.json');
  const w = run(['export-manifest', '--input', valid, '--out', outFile]);
  assert.equal(w.code, 0);
  assert.equal(JSON.parse(readFileSync(outFile, 'utf8')).resources.length, 4);
  assert.equal(run(['export-manifest', '--input', invalid]).code, 2);
  assert.equal(run(['export-manifest']).code, 2);
  const sep = run(['export-manifest', '--input', noPay, '--json']);
  assert.equal(sep.code, 0);
  assert.equal(JSON.parse(sep.out).network, 'eip155:84532');
});

test('CLI simulate 4-step offline suite exit 0, bad args exit 2', () => {
  const r = run(['simulate', '--input', valid, '--json']);
  assert.equal(r.code, 0, r.out + r.err);
  const j = JSON.parse(r.out);
  assert.equal(j.ok, true);
  assert.deepEqual(j.steps.map((s) => s.step), ['unpaid', 'paid', 'replay', 'upstream_502']);
  assert.deepEqual(j.steps.map((s) => s.status), [402, 200, 402, 502]);
  assert.equal(j.steps[0].amount, BIG);
  assert.equal(j.steps[1].amount, BIG);
  assert.equal(j.steps[1].injectedHeadersLeaked, false);
  assert.equal(j.steps[2].code, 'PAYMENT_REPLAY');
  assert.equal(j.steps[3].refundable, true);
  assert.equal(j.steps[3].refundHookCalls, 1);
  assert.equal(j.steps[3].refundAmountAtomic, BIG);
  assert.equal(r.out.includes(SECRET), false);

  const p = run(['simulate', '--input', valid, '--route', '/v1/items/:id']);
  assert.equal(p.code, 0, p.out + p.err);
  assert.ok(p.out.includes('all 4 checks passed'));
  const post = run(['simulate', '--input', valid, '--route', '/v1/submit', '--method', 'POST']);
  assert.equal(post.code, 0, post.out + post.err);

  assert.equal(run(['simulate', '--input', valid, '--route', '/nope']).code, 2);
  assert.equal(run(['simulate', '--input', valid, '--route', '/pub/*']).code, 2);
  assert.equal(run(['simulate', '--input', valid, '--method', 'TRACE']).code, 2);
  assert.equal(run(['simulate', '--input', invalid]).code, 2);
  assert.equal(run(['simulate']).code, 2);
  assert.equal(run(['simulate', '--input', broken]).code, 2);
});
