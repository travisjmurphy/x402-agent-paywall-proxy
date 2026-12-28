// Reverse-proxy x402 paywall on standard Fetch Request/Response. Runtime-portable.

import {
  ProxyError,
  VERSION,
  defaultAssetForNetwork,
  formatUsdcAtomic,
  isPlainObject,
  isValidEvmAddress,
  matchRule,
  normalizeNetwork,
  parseUpstreamBaseUrl,
  resolveSafeUpstreamUrl,
  upstreamPathFor,
  utf8ToBase64,
  validateProxyConfig,
  normalizeRule,
  type NormalizedRule,
  type ProxyRule,
  type RuleMatch,
  type UpstreamBase,
} from "./rules.js";
import {
  createReplayGuard,
  encodePaymentRequired,
  encodePaymentResponse,
  parsePaymentSignatureHeader,
  replayKeysFor,
  type ParsedPayment,
  type PaymentReceipt,
  type PaymentRequiredChallenge,
  type PaymentRequirement,
} from "./payment.js";

export interface ProxyEnv {
  X402_PAY_TO?: string;
  [key: string]: unknown;
}

export interface VerifyPaymentInput {
  payment: ParsedPayment;
  rawHeader: string;
  requirement: PaymentRequirement;
  request: Request;
  rule: PublicRule;
}

export interface VerifyPaymentResult {
  ok?: boolean;
  valid?: boolean;
  success?: boolean;
  isValid?: boolean;
  payer?: string;
  txHash?: string;
  transaction?: string;
  reason?: string;
  [extra: string]: unknown;
}

export type VerifyPayment = (
  input: VerifyPaymentInput,
) => boolean | VerifyPaymentResult | Promise<boolean | VerifyPaymentResult>;

export type UpstreamFetch = (request: Request) => Promise<Response>;

export interface PublicRule {
  method: string;
  path: string;
  free: boolean;
  amount: string;
  description: string;
}

export interface RefundRecord {
  refundable: true;
  reason: "UPSTREAM_5XX" | "UPSTREAM_NETWORK_ERROR";
  status: number | null;
  txHash: string | null;
  nonce: string | null;
  payer: string | null;
  paymentHash: string;
  amountAtomic: string;
  payTo: string;
  network: string;
  route: string;
  requestUrl: string;
  timestamp: string;
}

export type UpstreamFailure = RefundRecord;

export interface CorsOptions {
  allowOrigin?: string;
  allowMethods?: string;
  allowHeaders?: string;
  exposeHeaders?: string;
  maxAge?: number;
}

export interface PaywallProxyConfig {
  upstreamBaseUrl: string;
  payTo?: string;
  network?: string;
  asset?: string;
  rules: ProxyRule[];
  verifyPayment?: VerifyPayment;
  upstreamFetch?: UpstreamFetch;
  serverInfo?: { name?: string; version?: string; description?: string };
  onUpstreamFailure?: (failure: UpstreamFailure) => void | Promise<void>;
  cors?: CorsOptions | false;
  maxReplayEntries?: number;
  maxTimeoutSeconds?: number;
  now?: () => Date;
}

export interface PaywallProxy {
  fetch(request: Request, env?: ProxyEnv, ctx?: unknown): Promise<Response>;
  handleRequest(request: Request, env?: ProxyEnv, ctx?: unknown): Promise<Response>;
  getManifest(baseUrl?: string, env?: ProxyEnv): Record<string, unknown>;
  /** Refund records produced by upstream 5xx / network failures (in memory). */
  getRefunds(): RefundRecord[];
  spentCount(): number;
}

const HOP_BY_HOP = [
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
];
const PAYMENT_REQUEST_HEADERS = ["payment-signature", "x-payment"];
const FORWARDING_HEADERS = ["x-forwarded-host", "x-original-url", "x-rewrite-url", "x-forwarded-uri", "x-forwarded-prefix"];
const DEFAULT_ALLOW_HEADERS = "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT";
const EXPOSE_HEADERS = "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-X402-Refundable";

function jsonSafe(value: unknown): string {
  return JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? v.toString() : v));
}

export function createPaywallProxy(config: PaywallProxyConfig): PaywallProxy {
  if (!isPlainObject(config)) throw new ProxyError("INVALID_CONFIG", "config must be an object");
  // A malformed/zero payTo is not a construction error: the proxy fails closed at request time
  // with 503 PAY_TO_UNSET (unless env.X402_PAY_TO supplies a valid address).
  const check = validateProxyConfig({ ...config, payTo: undefined });
  if (!check.valid) throw new ProxyError("INVALID_CONFIG", "invalid proxy config: " + check.errors.join("; "));

  const base: UpstreamBase = parseUpstreamBaseUrl(config.upstreamBaseUrl);
  const network = normalizeNetwork(config.network ?? "base");
  const asset: string = config.asset ?? defaultAssetForNetwork(network) ?? "";
  if (!asset) throw new ProxyError("INVALID_CONFIG", "asset is required for network " + network);
  const serviceName = config.serverInfo?.name ?? "x402-agent-paywall-proxy";
  const serviceVersion = config.serverInfo?.version ?? VERSION;
  const maxTimeoutSeconds = config.maxTimeoutSeconds ?? 60;
  const now = config.now ?? (() => new Date());
  const guard = createReplayGuard({ maxEntries: config.maxReplayEntries ?? 100_000 });
  const refunds: RefundRecord[] = [];
  const rules: NormalizedRule[] = config.rules.map((r, i) => normalizeRule(r, i));
  const upstreamFetch: UpstreamFetch =
    config.upstreamFetch ?? ((req: Request) => globalThis.fetch(req));

  function resolvePayTo(env?: ProxyEnv): string | undefined {
    // If env.X402_PAY_TO is set (even to an invalid value) it wins; never fall back to config.
    const envVal = env ? env.X402_PAY_TO : undefined;
    const candidate = envVal !== undefined && envVal !== null && envVal !== "" ? envVal : config.payTo;
    return isValidEvmAddress(candidate) ? (candidate as string) : undefined;
  }

  function corsHeaders(): Record<string, string> {
    if (config.cors === false) return {};
    const c = config.cors ?? {};
    return {
      "Access-Control-Allow-Origin": c.allowOrigin ?? "*",
      "Access-Control-Expose-Headers": c.exposeHeaders ?? EXPOSE_HEADERS,
    };
  }

  function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
    return new Response(jsonSafe(body), {
      status,
      headers: { "Content-Type": "application/json", ...corsHeaders(), ...extra },
    });
  }

  function errorJson(status: number, code: string, message: string, extra: Record<string, unknown> = {}): Response {
    return json({ error: code, code, message, ...extra }, status);
  }

  function publicRule(r: NormalizedRule): PublicRule {
    return { method: r.method, path: r.path, free: r.free, amount: r.amount, description: r.description };
  }

  function requirementFor(r: NormalizedRule, payTo: string, baseUrl: string): PaymentRequirement {
    return {
      scheme: "exact",
      network,
      asset,
      payTo,
      amount: r.amount,
      maxAmountRequired: r.amount,
      resource: baseUrl.replace(/\/+$/, "") + r.path,
      description: r.description,
      mimeType: r.mimeType,
      maxTimeoutSeconds,
      extra: { name: "USDC", version: "2" },
    };
  }

  function paymentRequired(r: NormalizedRule, payTo: string, baseUrl: string, error: string, code: string, reason?: string): Response {
    const challenge: PaymentRequiredChallenge = { x402Version: 2, error, accepts: [requirementFor(r, payTo, baseUrl)] };
    return json({ ...challenge, code, ...(reason ? { reason } : {}) }, 402, { "PAYMENT-REQUIRED": encodePaymentRequired(challenge) });
  }

  function getManifest(baseUrl = "", env?: ProxyEnv): Record<string, unknown> {
    const payTo = resolvePayTo(env);
    return {
      x402Version: 2,
      service: serviceName,
      version: serviceVersion,
      ...(config.serverInfo?.description ? { description: config.serverInfo.description } : {}),
      network,
      asset,
      payTo: payTo ?? null,
      configured: payTo !== undefined,
      upstreamOrigin: base.origin,
      resources: rules.map((r) => ({
        method: r.method,
        path: r.path,
        resource: baseUrl.replace(/\/+$/, "") + r.path,
        free: r.free,
        scheme: "exact",
        amount: r.amount,
        amountFormatted: formatUsdcAtomic(r.amount) + " USDC",
        network,
        asset,
        payTo: payTo ?? null,
        description: r.description,
        mimeType: r.mimeType,
      })),
    };
  }

  function sanitizeResponseHeaders(upstream: Headers, rule: NormalizedRule): Headers {
    const out = new Headers();
    const drop = new Set<string>([...HOP_BY_HOP, ...PAYMENT_REQUEST_HEADERS, "payment-required", "payment-response", "x-x402-refundable", "x-x402-refund"]);
    const conn = upstream.get("connection");
    if (conn) for (const t of conn.split(",")) drop.add(t.trim().toLowerCase());
    for (const k of Object.keys(rule.injectUpstreamHeaders)) drop.add(k.toLowerCase());
    const secrets = Object.values(rule.injectUpstreamHeaders).filter((v) => v.length >= 4);
    upstream.forEach((v, k) => {
      if (drop.has(k.toLowerCase())) return;
      // Also drop any header (e.g. an echo header) whose value carries an injected secret.
      if (secrets.some((s) => v.includes(s))) return;
      out.append(k, v);
    });
    // Body is passed through as decoded bytes by Fetch; drop stale encoding/length.
    out.delete("content-encoding");
    out.delete("content-length");
    for (const [k, v] of Object.entries(corsHeaders())) out.set(k, v);
    return out;
  }

  function buildUpstreamRequest(request: Request, url: URL, rule: NormalizedRule): Request {
    const headers = new Headers();
    const drop = new Set<string>([...HOP_BY_HOP, ...PAYMENT_REQUEST_HEADERS, ...FORWARDING_HEADERS, "payment-required", "payment-response"]);
    const conn = request.headers.get("connection");
    if (conn) for (const t of conn.split(",")) drop.add(t.trim().toLowerCase());
    request.headers.forEach((v, k) => {
      if (!drop.has(k.toLowerCase())) headers.append(k, v);
    });
    for (const [k, v] of Object.entries(rule.injectUpstreamHeaders)) headers.set(k, v);
    const method = request.method.toUpperCase();
    const init: RequestInit & { duplex?: "half" } = { method, headers, redirect: "manual" };
    if (method !== "GET" && method !== "HEAD" && request.body) {
      init.body = request.body;
      init.duplex = "half";
    }
    return new Request(url.toString(), init);
  }

  async function forward(
    request: Request,
    url: URL,
    rule: NormalizedRule,
    paid: { receipt: PaymentReceipt; payment: ParsedPayment; payTo: string } | null,
    requestUrl: string,
  ): Promise<Response> {
    let upstreamRes: Response | null = null;
    let networkError: string | null = null;
    try {
      upstreamRes = await upstreamFetch(buildUpstreamRequest(request, url, rule));
    } catch (e) {
      networkError = e instanceof Error ? e.message : "upstream fetch failed";
    }

    const failed = networkError !== null || (upstreamRes !== null && upstreamRes.status >= 500);
    if (paid && failed) {
      const record: RefundRecord = {
        refundable: true,
        reason: networkError !== null ? "UPSTREAM_NETWORK_ERROR" : "UPSTREAM_5XX",
        status: upstreamRes ? upstreamRes.status : null,
        txHash: paid.payment.txHash ?? (typeof paid.receipt.txHash === "string" ? paid.receipt.txHash : null),
        nonce: paid.payment.nonce ?? null,
        payer: paid.payment.payer ?? (typeof paid.receipt.payer === "string" ? paid.receipt.payer : null),
        paymentHash: paid.payment.paymentHash,
        amountAtomic: rule.amount,
        payTo: paid.payTo,
        network,
        route: request.method.toUpperCase() + " " + rule.path,
        requestUrl,
        timestamp: now().toISOString(),
      };
      refunds.push(record);
      if (config.onUpstreamFailure) {
        try {
          await config.onUpstreamFailure({ ...record });
        } catch {
          /* hook errors must not break the response */
        }
      }
      const refundHeaders: Record<string, string> = {
        "X-X402-Refundable": "true",
        "X-X402-Refund": utf8ToBase64(JSON.stringify(record)),
        "PAYMENT-RESPONSE": encodePaymentResponse({ ...paid.receipt, settled: true, refundable: true }),
      };
      if (upstreamRes) {
        const headers = sanitizeResponseHeaders(upstreamRes.headers, rule);
        for (const [k, v] of Object.entries(refundHeaders)) headers.set(k, v);
        return new Response(upstreamRes.body, { status: upstreamRes.status, statusText: upstreamRes.statusText, headers });
      }
      return json(
        { error: "UPSTREAM_UNAVAILABLE", code: "UPSTREAM_UNAVAILABLE", message: "upstream request failed", refundable: true, refund: record },
        502,
        refundHeaders,
      );
    }

    if (!upstreamRes) {
      return errorJson(502, "UPSTREAM_UNAVAILABLE", "upstream request failed");
    }
    const headers = sanitizeResponseHeaders(upstreamRes.headers, rule);
    if (paid) headers.set("PAYMENT-RESPONSE", encodePaymentResponse(paid.receipt));
    const noBody = request.method.toUpperCase() === "HEAD" || upstreamRes.status === 204 || upstreamRes.status === 304;
    return new Response(noBody ? null : upstreamRes.body, { status: upstreamRes.status, statusText: upstreamRes.statusText, headers });
  }

  async function handle(request: Request, env?: ProxyEnv): Promise<Response> {
    const method = request.method.toUpperCase();
    const url = new URL(request.url);
    const path = url.pathname;
    const origin = url.origin;

    if (method === "OPTIONS" && config.cors !== false) {
      const c = config.cors ?? {};
      return new Response(null, {
        status: 204,
        headers: {
          ...corsHeaders(),
          "Access-Control-Allow-Methods": c.allowMethods ?? "GET, POST, PUT, DELETE, PATCH, OPTIONS",
          "Access-Control-Allow-Headers": c.allowHeaders ?? DEFAULT_ALLOW_HEADERS,
          "Access-Control-Max-Age": String(c.maxAge ?? 600),
        },
      });
    }

    const payTo = resolvePayTo(env);

    if (method === "GET" && path === "/health") {
      if (!payTo) return json({ ok: true, service: serviceName, version: serviceVersion, configured: false, error: "PAY_TO_UNSET", network, ruleCount: rules.length });
      return json({ ok: true, service: serviceName, version: serviceVersion, configured: true, network, ruleCount: rules.length });
    }

    if (method === "GET" && path === "/.well-known/x402.json") {
      if (!payTo) return errorJson(503, "PAY_TO_UNSET", "payTo address is not configured or invalid; paid endpoints are disabled.");
      return json(getManifest(origin, env));
    }

    // SSRF / path-traversal check first, before payment or upstream.
    const pre = resolveSafeUpstreamUrl(request, config.upstreamBaseUrl);
    if (!pre.ok) return errorJson(400, "INVALID_PATH", "request path rejected: " + pre.reason);

    const match: RuleMatch | null = matchRule(rules, method, path);
    if (!match) return errorJson(404, "ROUTE_NOT_FOUND", "no paywall rule matches " + method + " " + path);
    const rule = match.rule;

    const target = resolveSafeUpstreamUrl(request, config.upstreamBaseUrl, {
      upstreamPath: upstreamPathFor(match, path),
      search: url.search,
    });
    if (!target.ok) return errorJson(400, "INVALID_PATH", "upstream path rejected: " + target.reason);

    if (rule.free) return forward(request, target.url, rule, null, request.url);

    if (!payTo) return errorJson(503, "PAY_TO_UNSET", "payTo address is not configured or invalid; paid endpoints are disabled.");

    const rawHeader = request.headers.get("PAYMENT-SIGNATURE") ?? request.headers.get("X-PAYMENT");
    if (!rawHeader || rawHeader.trim() === "") {
      return paymentRequired(rule, payTo, origin, "Payment required", "PAYMENT_REQUIRED");
    }

    let payment: ParsedPayment;
    try {
      payment = await parsePaymentSignatureHeader(rawHeader.trim());
    } catch (e) {
      return paymentRequired(rule, payTo, origin, "Invalid payment", "PAYMENT_INVALID", e instanceof Error ? e.message : "unparseable payment");
    }

    const invalid = (reason: string) => paymentRequired(rule, payTo, origin, "Invalid payment", "PAYMENT_INVALID", reason);

    if (payment.network !== undefined && payment.network !== network) return invalid("payment network does not match");
    if (payment.payTo !== undefined && payment.payTo.toLowerCase() !== payTo.toLowerCase()) return invalid("payment payTo does not match");
    if (payment.amountAtomic !== undefined && BigInt(payment.amountAtomic) < BigInt(rule.amount)) return invalid("payment amount is below the price");

    const res = await guard.reserve(replayKeysFor(payment));
    if (res.status === "replay") {
      return paymentRequired(rule, payTo, origin, "Payment already used", "PAYMENT_REPLAY", "payment already used or in flight");
    }
    const reservation = res.reservation;

    let verdict: boolean | VerifyPaymentResult;
    try {
      if (!config.verifyPayment) throw new ProxyError("NO_VERIFIER", "no verifyPayment configured");
      verdict = await config.verifyPayment({
        payment,
        rawHeader: rawHeader.trim(),
        requirement: requirementFor(rule, payTo, origin),
        request,
        rule: publicRule(rule),
      });
    } catch (e) {
      await reservation.release();
      return invalid("verification error: " + (e instanceof Error ? e.message : "error"));
    }
    let ok = false;
    let vres: VerifyPaymentResult = {};
    if (typeof verdict === "boolean") ok = verdict;
    else if (isPlainObject(verdict)) {
      vres = verdict as VerifyPaymentResult;
      const flags = [vres.ok, vres.valid, vres.success, vres.isValid].filter((f) => f !== undefined);
      ok = flags.length > 0 && flags.every((f) => f === true);
    }
    if (!ok) {
      await reservation.release();
      return invalid(typeof vres.reason === "string" ? vres.reason : "payment verification failed");
    }
    await reservation.commit();

    const txHash = payment.txHash ?? (typeof vres.txHash === "string" ? vres.txHash : typeof vres.transaction === "string" ? vres.transaction : undefined);
    const payer = payment.payer ?? (typeof vres.payer === "string" ? vres.payer : undefined);
    if (txHash && !payment.txHash) payment = { ...payment, txHash };
    if (payer && !payment.payer) payment = { ...payment, payer };
    const receipt: PaymentReceipt = {
      settled: true,
      ...(txHash ? { txHash } : {}),
      ...(payer ? { payer } : {}),
      payTo,
      network,
      asset,
      amount: rule.amount,
      route: method + " " + rule.path,
      settledAt: now().toISOString(),
    };
    return forward(request, target.url, rule, { receipt, payment, payTo }, request.url);
  }

  async function safeHandle(request: Request, env?: ProxyEnv): Promise<Response> {
    try {
      return await handle(request, env);
    } catch {
      return errorJson(500, "INTERNAL_ERROR", "unexpected proxy error");
    }
  }

  return {
    fetch: (request, env) => safeHandle(request, env),
    handleRequest: (request, env) => safeHandle(request, env),
    getManifest,
    getRefunds: () => refunds.map((r) => ({ ...r })),
    spentCount: () => guard.size(),
  };
}
