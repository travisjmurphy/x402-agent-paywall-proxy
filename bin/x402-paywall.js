#!/usr/bin/env node
// Offline CLI for x402-agent-paywall-proxy. Zero network calls. Node-only file IO lives here, not in src/.
import { readFileSync, writeFileSync } from 'node:fs';
import {
  VERSION,
  createPaywallProxy,
  validateProxyConfig,
  decodePaymentRequired,
  decodePaymentResponse,
  utf8ToBase64,
} from '../built/index.js';

const HELP = `x402-paywall ${VERSION} - offline x402 reverse-proxy paywall rule check, manifest export and simulation

Usage:
  x402-paywall check-rules     --input <config.json> [--json]
  x402-paywall export-manifest --input <config.json> [--base-url <url>] [--out <file>] [--json]
  x402-paywall simulate        --input <config.json> [--route <path>] [--method <GET|POST>] [--json]
  x402-paywall --help | --version

Commands:
  check-rules      Validate a proxy config (upstreamBaseUrl, payTo, network, rules, exact BigInt amounts).
  export-manifest  Emit the /.well-known/x402.json x402 v2 discovery manifest generated from rules[].
  simulate         Run unpaid -> 402, paid -> 200 (PAYMENT-RESPONSE, injected headers not leaked),
                   replay -> 402 PAYMENT_REPLAY, upstream 502 -> refund hook, against a mocked
                   in-process upstream. No network calls. Injected header values are never printed.

Exit codes:
  check-rules:      0 valid, 1 invalid, 2 usage or file error
  export-manifest:  0 ok, 2 usage, file or config error
  simulate:         0 all 4 checks passed, 1 a check failed, 2 usage, file or config error
`;

class UsageError extends Error {}

function parseArgs(argv) {
  const opts = { _: [] };
  const flags = new Set(['--json', '--help', '-h', '--version', '-V']);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (flags.has(a)) { opts[a.replace(/^-+/, '')] = true; continue; }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      let key, val;
      if (eq > 0) { key = a.slice(2, eq); val = a.slice(eq + 1); }
      else { key = a.slice(2); val = argv[++i]; }
      if (val === undefined || (val.startsWith('--') && eq < 0)) throw new UsageError('missing value for --' + key);
      opts[key] = val;
      continue;
    }
    opts._.push(a);
  }
  return opts;
}

function readConfig(path) {
  if (!path) throw new UsageError('--input <config.json> is required');
  let txt;
  try {
    txt = readFileSync(path, 'utf8');
  } catch (e) {
    throw new UsageError('cannot read input ' + path + ': ' + (e && e.code ? e.code : 'error'));
  }
  try {
    return JSON.parse(txt);
  } catch {
    throw new UsageError('input ' + path + ' is not valid JSON');
  }
}

function writeOut(path, text) {
  try {
    writeFileSync(path, text);
  } catch (e) {
    throw new UsageError('cannot write ' + path + ': ' + (e && e.code ? e.code : 'error'));
  }
}

function cmdCheckRules(opts) {
  const config = readConfig(opts.input);
  const v = validateProxyConfig(config);
  if (opts.json) console.log(JSON.stringify(v, null, 2));
  else if (v.valid) {
    console.log('valid: ' + config.rules.length + ' rule(s)');
    for (const w of v.warnings) console.log('  warning: ' + w);
  } else {
    console.log('invalid:');
    for (const e of v.errors) console.log('  - ' + e);
  }
  return v.valid ? 0 : 1;
}

function requireValid(config, opts) {
  const v = validateProxyConfig(config);
  if (!v.valid) {
    if (opts.json) console.log(JSON.stringify({ ok: false, errors: v.errors, warnings: v.warnings }, null, 2));
    else { console.error('invalid config:'); for (const e of v.errors) console.error('  - ' + e); }
    throw new UsageError('config is invalid');
  }
}

function buildManifestProxy(config) {
  return createPaywallProxy({ ...config, verifyPayment: async () => true, upstreamFetch: async () => new Response(null, { status: 599 }) });
}

function cmdExportManifest(opts) {
  const config = readConfig(opts.input);
  requireValid(config, opts);
  const manifest = buildManifestProxy(config).getManifest(opts['base-url'] ?? '');
  const text = JSON.stringify(manifest, null, 2) + '\n';
  if (opts.out) writeOut(opts.out, text);
  if (!opts.out || opts.json) process.stdout.write(text);
  else console.error('wrote ' + opts.out);
  return 0;
}

const SIM_PAY_TO = '0x1111111111111111111111111111111111111111';
const SIM_PAYER = '0x2222222222222222222222222222222222222222';
const SIM_INJECT_NAME = 'x-sim-upstream-key';
const SIM_INJECT_VALUE = 'sim-upstream-placeholder-value';

function concretePath(pattern) {
  let p = pattern.endsWith('/*') ? pattern.slice(0, -2) + '/sim' : pattern;
  p = p.replace(/:([A-Za-z_][A-Za-z0-9_]*)/g, 'sim');
  return p === '' ? '/' : p;
}

async function cmdSimulate(opts) {
  const config = readConfig(opts.input);
  requireValid(config, opts);
  const method = String(opts.method ?? 'GET').toUpperCase();
  if (!['GET', 'POST', 'PUT', 'DELETE', 'PATCH'].includes(method)) throw new UsageError('--method must be GET, POST, PUT, DELETE or PATCH');
  const rules = config.rules;
  let rule;
  if (opts.route) {
    rule = rules.find((r) => r && r.path === opts.route && (String(r.method ?? 'GET').toUpperCase() === method || String(r.method ?? 'GET') === '*'));
    if (!rule) throw new UsageError('no rule matches --route ' + opts.route + ' with method ' + method);
  } else {
    rule = rules.find((r) => r && r.free !== true && (String(r.method ?? 'GET').toUpperCase() === method || String(r.method ?? 'GET') === '*'));
    if (!rule) throw new UsageError('no paid rule found for method ' + method);
  }
  if (rule.free === true) throw new UsageError('selected rule is free; simulate needs a paid rule');

  // Ensure injected headers exist so the non-leak check is meaningful; values are never printed.
  const injected = { ...(rule.injectUpstreamHeaders ?? {}) };
  if (Object.keys(injected).length === 0) injected[SIM_INJECT_NAME] = SIM_INJECT_VALUE;
  const simRules = rules.map((r) => (r === rule ? { ...r, injectUpstreamHeaders: injected } : r));
  const injectedNames = Object.keys(injected).map((k) => k.toLowerCase());
  const injectedValues = Object.values(injected).map(String).filter((v) => v.length > 0);

  let verifyCalls = 0;
  let upstreamCalls = 0;
  let upstreamMode = 'ok';
  const upstreamSeen = [];
  const failures = [];
  const proxy = createPaywallProxy({
    ...config,
    payTo: config.payTo && /^0x[0-9a-fA-F]{40}$/.test(config.payTo) && !/^0x0{40}$/.test(config.payTo) ? config.payTo : SIM_PAY_TO,
    rules: simRules,
    verifyPayment: async () => { verifyCalls++; return { ok: true }; },
    upstreamFetch: async (req) => {
      upstreamCalls++;
      upstreamSeen.push({ url: req.url, headers: req.headers });
      if (upstreamMode === '502') return new Response(JSON.stringify({ error: 'bad gateway' }), { status: 502, headers: { 'content-type': 'application/json' } });
      // Mock upstream echoes every request header back as a response header (worst case for leaks).
      const h = new Headers({ 'content-type': 'application/json' });
      req.headers.forEach((v, k) => { if (!['content-type', 'content-length'].includes(k)) { try { h.set('x-echo-' + k, v); } catch {} } });
      for (const k of injectedNames) { try { h.set(k, req.headers.get(k) ?? ''); } catch {} }
      return new Response(JSON.stringify({ ok: true, upstream: new URL(req.url).pathname }), { status: 200, headers: h });
    },
    onUpstreamFailure: async (f) => { failures.push(f); },
  });

  const origin = 'https://paywall.example.test';
  const path = concretePath(rule.path);
  const steps = [];

  const unpaid = await proxy.fetch(new Request(origin + path, { method }));
  let unpaidBody = null;
  try { unpaidBody = await unpaid.json(); } catch {}
  let challengeAmount = null;
  const pr = unpaid.headers.get('payment-required');
  if (pr) { try { challengeAmount = decodePaymentRequired(pr).accepts[0].amount; } catch {} }
  steps.push({ step: 'unpaid', status: unpaid.status, expected: 402, amount: challengeAmount, pass: unpaid.status === 402 && !!pr && !!unpaidBody });

  const txHash = '0x' + '5a'.repeat(32);
  const paymentHeader = utf8ToBase64(JSON.stringify({ txHash, nonce: 'sim-nonce-1', payer: SIM_PAYER, network: config.network ?? 'base' }));
  const paidReq = () => new Request(origin + path, { method, headers: { 'payment-signature': paymentHeader, 'x-payment': paymentHeader } });
  const paid = await proxy.fetch(paidReq());
  const paidText = await paid.text();
  let receiptAmount = null;
  const presp = paid.headers.get('payment-response');
  if (presp) { try { receiptAmount = decodePaymentResponse(presp).amount; } catch {} }
  const seen = upstreamSeen[upstreamSeen.length - 1];
  const injectedReachedUpstream = !!seen && injectedNames.every((k) => seen.headers.get(k) === String(injected[Object.keys(injected).find((n) => n.toLowerCase() === k)]));
  const paymentStripped = !!seen && !seen.headers.has('payment-signature') && !seen.headers.has('x-payment');
  let leaked = false;
  for (const k of injectedNames) if (paid.headers.has(k)) leaked = true;
  for (const [k, v] of paid.headers.entries()) { void k; for (const val of injectedValues) if (v.includes(val)) leaked = true; }
  for (const val of injectedValues) if (paidText.includes(val)) leaked = true;
  steps.push({
    step: 'paid', status: paid.status, expected: 200, amount: receiptAmount,
    injectedHeadersReachedUpstream: injectedReachedUpstream, paymentHeadersStripped: paymentStripped, injectedHeadersLeaked: leaked,
    pass: paid.status === 200 && !!presp && injectedReachedUpstream && paymentStripped && !leaked,
  });

  const replay = await proxy.fetch(paidReq());
  let replayBody = null;
  try { replayBody = await replay.json(); } catch {}
  steps.push({ step: 'replay', status: replay.status, expected: 402, code: replayBody && replayBody.code, pass: replay.status === 402 && !!replayBody && replayBody.code === 'PAYMENT_REPLAY' });

  upstreamMode = '502';
  const paymentHeader2 = utf8ToBase64(JSON.stringify({ txHash: '0x' + '6b'.repeat(32), nonce: 'sim-nonce-2', payer: SIM_PAYER }));
  const fail = await proxy.fetch(new Request(origin + path, { method, headers: { 'payment-signature': paymentHeader2 } }));
  await fail.text();
  const hook = failures[0];
  steps.push({
    step: 'upstream_502', status: fail.status, expected: 502,
    refundable: fail.headers.get('x-x402-refundable') === 'true',
    refundHookCalls: failures.length,
    refundAmountAtomic: hook ? hook.amountAtomic : null,
    pass: fail.status === 502 && fail.headers.get('x-x402-refundable') === 'true' && failures.length === 1 && !!hook && hook.reason === 'UPSTREAM_5XX' && hook.status === 502,
  });

  const ok = steps.every((s) => s.pass);
  const result = { ok, route: method + ' ' + rule.path, requestPath: path, verifyPaymentCalls: verifyCalls, upstreamCalls, steps };
  if (opts.json) console.log(JSON.stringify(result, null, 2));
  else {
    console.log('simulate ' + result.route + ' (request ' + path + ')');
    for (const s of steps) {
      console.log('  ' + (s.pass ? 'PASS' : 'FAIL') + ' ' + s.step + ': HTTP ' + s.status + ' (expected ' + s.expected + ')' + (s.code ? ' ' + s.code : '') + (s.amount ? ' amount=' + s.amount : ''));
    }
    console.log(ok ? 'all 4 checks passed' : 'simulation failed');
  }
  return ok ? 0 : 1;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error('error: ' + e.message);
    return 2;
  }
  if (opts.help || opts.h) { process.stdout.write(HELP); return 0; }
  if (opts.version || opts.V) { console.log(VERSION); return 0; }
  const cmd = opts._[0];
  if (!cmd) { process.stdout.write(HELP); return 2; }
  if (opts._.length > 1) { console.error('error: unexpected argument ' + opts._[1]); return 2; }
  try {
    if (cmd === 'check-rules') return cmdCheckRules(opts);
    if (cmd === 'export-manifest') return cmdExportManifest(opts);
    if (cmd === 'simulate') return await cmdSimulate(opts);
    console.error('error: unknown command ' + cmd);
    return 2;
  } catch (e) {
    if (e instanceof UsageError) { console.error('error: ' + e.message); return 2; }
    console.error('error: ' + (e && e.message ? e.message : String(e)));
    return 2;
  }
}

main().then((code) => { process.exitCode = code; });
