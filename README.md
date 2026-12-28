# x402-agent-paywall-proxy

Zero-dependency, runtime-portable **reverse-proxy x402 paywall**. Put it in front of any existing REST/HTTP API and charge per request with x402 micropayments, without changing the upstream code.

- Standard Fetch `Request`/`Response` and Web Crypto `crypto.subtle` only. No `node:*` imports in `src/` or `built/`, so it runs on Cloudflare Workers, Node 24+, Bun and Deno.
- Zero runtime dependencies. MIT licensed.

## Install / import

```js
import { createPaywallProxy } from "./built/index.js";

const proxy = createPaywallProxy({
  upstreamBaseUrl: "https://upstream.example.test/api",
  payTo: undefined,            // or set env.X402_PAY_TO at request time; never hardcoded
  network: "base",             // -> "eip155:8453" ("base-sepolia" -> "eip155:84532")
  rules: [
    { method: "GET", path: "/v1/quote", amountAtomic: "10000",
      injectUpstreamHeaders: { Authorization: "Bearer <upstream key kept server-side>" } },
    { method: "GET", path: "/v1/items/:id", amountAtomic: "2500", upstreamPathRewrite: "/items/:id/details" },
    { method: "*", path: "/pub/*", free: true },
  ],
  verifyPayment: async ({ payment, requirement }) => {
    // Call your facilitator / settlement check here. Return true or { ok: true }.
    return { ok: true };
  },
  onUpstreamFailure: async (refund) => {
    // refund.amountAtomic, refund.txHash, refund.payer ... issue a refund out of band.
  },
});

export default { fetch: (req, env, ctx) => proxy.fetch(req, env, ctx) };
```

## Behaviour

- `GET /health` -> `{ ok, service, version, configured, network, ruleCount }`.
- `GET /.well-known/x402.json` -> x402 v2 discovery manifest generated from `rules[]` (exact BigInt `amount`, `amountFormatted`, CAIP-2 `network`, `asset`, `payTo`, `method`, `path`, `description`).
- `OPTIONS` -> CORS preflight exposing `PAYMENT-REQUIRED`, `PAYMENT-RESPONSE`, `X-X402-Refundable`.
- **payTo**: `env?.X402_PAY_TO ?? config.payTo`. If `env.X402_PAY_TO` is set but invalid, the proxy fails closed and does not fall back. Missing/invalid payTo: `/health` returns 200 with `configured: false, error: "PAY_TO_UNSET"`; the manifest and paid routes return `503 PAY_TO_UNSET`. Free routes still work.
- **Path safety first**: every non-endpoint request goes through `resolveSafeUpstreamUrl` before payment or upstream. It inspects the raw and percent-decoded path for `..`, `%2e%2e`, backslashes, null bytes, `//`, scheme injection and `@` userinfo tricks, rejects `X-Forwarded-Host` / `Host` mismatches and `X-Original-URL` style overrides, and asserts the resolved URL keeps the upstream origin. Failures return `400 INVALID_PATH` and never reach payment or upstream.
- **Rules**: method `GET|POST|PUT|DELETE|PATCH|*`; exact paths, `:param` paths, and prefix paths ending in `/*`. Exact beats `:param` beats longest prefix. No match -> `404 ROUTE_NOT_FOUND`.
- **Free rule**: forwarded straight to the upstream with `injectUpstreamHeaders`.
- **Paid rule**: unpaid -> `402` + Base64 `PAYMENT-REQUIRED` + JSON challenge. With `PAYMENT-SIGNATURE` or `X-PAYMENT`: parse, reserve in an async-mutex replay guard keyed on txHash / nonce / payment hash (replay -> `402 PAYMENT_REPLAY`), call `verifyPayment` (rejection -> `402 PAYMENT_INVALID`, keys released, not burned), commit, then forward.
- **Forwarding**: hop-by-hop headers (`connection`, `keep-alive`, `proxy-*`, `te`, `trailers`, `transfer-encoding`, `upgrade`, `host`, plus anything named in `Connection`), payment headers and forwarding-override headers are stripped; `injectUpstreamHeaders` are added server-side. Redirects are not followed (`redirect: "manual"`).
- **Response non-leak**: hop-by-hop headers, injected header names, and any response header whose value contains an injected header value are removed before the response goes back to the caller.
- **Upstream 5xx or network error on a paid request**: response gets `X-X402-Refundable: true` and a Base64 JSON `X-X402-Refund` record, the record is stored (`getRefunds()`), and `onUpstreamFailure({ reason, status, txHash, nonce, payer, amountAtomic, route, requestUrl, timestamp, ... })` is awaited. Upstream 5xx status and body are passed through; a network error returns `502` JSON. The payment stays spent; refunds are settled out of band by the operator.

## Note on dot segments

Fetch runtimes (Node, Bun, Workers) normalize `..` and `%2e%2e` path segments in `request.url` before any handler runs, so a normalized request cannot carry them. `resolveSafeUpstreamUrl` still rejects raw `..` / `%2e%2e` inputs, and the proxy rejects the traversal forms that do survive normalization (`..%2f`, `%252e%252e`, `//`, `%2F%2F`, scheme injection, encoded backslashes, null bytes, `@`).

## Limits

- Replay guard and refund records are in memory, per isolate. Use a shared store in front of multiple isolates if you need global replay protection.
- `verifyPayment` is injected; this library does not talk to a facilitator or chain.

## CLI (offline, zero network calls)

```
x402-paywall check-rules     --input <config.json> [--json]        # 0 valid, 1 invalid, 2 usage/file error
x402-paywall export-manifest --input <config.json> [--base-url <url>] [--out <file>] [--json]   # 0 or 2
x402-paywall simulate        --input <config.json> [--route <path>] [--method <GET|POST>] [--json]
x402-paywall --help | --version
```

`simulate` runs four checks against a mocked in-process upstream: unpaid -> 402, paid -> 200 (with `PAYMENT-RESPONSE`, injected headers reach upstream but are not leaked), replay -> 402 `PAYMENT_REPLAY`, upstream 502 -> refund hook + `X-X402-Refundable: true`. Exit 0 if all pass, 1 if any fails, 2 on usage/file/config error. Injected header values are never printed.

## Development

```
npm run build
npm test
npm run scan:secrets
```
