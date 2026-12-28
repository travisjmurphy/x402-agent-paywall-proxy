// Rules, network normalization, exact BigInt amounts, address validation, config validation,
// and the SSRF / path-traversal guard. Standard Web APIs only (no runtime-specific imports).

export const VERSION = "1.0.0";

export class ProxyError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "ProxyError";
    this.code = code;
  }
}

export const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const USDC_BASE_SEPOLIA = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";

const NETWORK_ALIASES: Record<string, string> = {
  base: "eip155:8453",
  "base-mainnet": "eip155:8453",
  "eip155:8453": "eip155:8453",
  "base-sepolia": "eip155:84532",
  "eip155:84532": "eip155:84532",
};

const DEFAULT_ASSETS: Record<string, string> = {
  "eip155:8453": USDC_BASE,
  "eip155:84532": USDC_BASE_SEPOLIA,
};

const CAIP2_RE = /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/;

/** Normalize "base" -> "eip155:8453", "base-sepolia" -> "eip155:84532"; pass through other CAIP-2 ids. */
export function normalizeNetwork(network: unknown): string {
  if (typeof network !== "string" || network.trim() === "") {
    throw new ProxyError("INVALID_NETWORK", "network must be a non-empty string");
  }
  const key = network.trim().toLowerCase();
  const alias = NETWORK_ALIASES[key];
  if (alias) return alias;
  const trimmed = network.trim();
  if (CAIP2_RE.test(trimmed)) return trimmed;
  throw new ProxyError("INVALID_NETWORK", "unsupported network: " + network);
}

/** Short alias for a CAIP-2 id when one exists ("eip155:8453" -> "base"), else the id itself. */
export function networkAlias(network: string): string {
  const n = normalizeNetwork(network);
  if (n === "eip155:8453") return "base";
  if (n === "eip155:84532") return "base-sepolia";
  return n;
}

/** Default USDC asset for a network, or undefined if unknown. */
export function defaultAssetForNetwork(network: string): string | undefined {
  return DEFAULT_ASSETS[normalizeNetwork(network)];
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

/** Strict EVM address check: 0x + 40 hex chars, not the zero address. */
export function isValidEvmAddress(addr: unknown): boolean {
  if (typeof addr !== "string") return false;
  if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) return false;
  return addr.toLowerCase() !== ZERO_ADDRESS;
}

/** Parse an exact non-negative integer atomic amount (string, bigint, or safe integer number). */
export function parseAtomicBigInt(value: unknown): bigint {
  if (typeof value === "bigint") {
    if (value < 0n) throw new ProxyError("INVALID_AMOUNT", "atomic amount must be non-negative");
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new ProxyError("INVALID_AMOUNT", "numeric atomic amounts must be non-negative safe integers; use a decimal string");
    }
    return BigInt(value);
  }
  if (typeof value === "string") {
    const s = value.trim();
    if (!/^[0-9]+$/.test(s)) throw new ProxyError("INVALID_AMOUNT", "atomic amount must be a non-negative integer string");
    return BigInt(s);
  }
  throw new ProxyError("INVALID_AMOUNT", "atomic amount is required");
}

/** Format a USDC atomic amount as an exact decimal string ("10000" -> "0.01"). */
export function formatUsdcAtomic(value: unknown, decimals = 6): string {
  const n = parseAtomicBigInt(value);
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
    throw new ProxyError("INVALID_DECIMALS", "decimals must be an integer between 0 and 36");
  }
  if (decimals === 0) return n.toString();
  const base = 10n ** BigInt(decimals);
  const whole = n / base;
  const frac = (n % base).toString().padStart(decimals, "0").replace(/0+$/, "");
  return frac.length ? whole.toString() + "." + frac : whole.toString();
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const CHUNK = 0x2000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

/** Decode standard or URL-safe Base64 (padding optional). Throws on invalid input. */
export function base64ToBytes(input: string): Uint8Array {
  let s = input.trim().replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new ProxyError("INVALID_BASE64", "invalid base64");
  s = s.replace(/=+$/, "");
  if (s.length % 4 === 1) throw new ProxyError("INVALID_BASE64", "invalid base64 length");
  while (s.length % 4 !== 0) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function base64ToUtf8(input: string): string {
  return new TextDecoder("utf-8", { fatal: true }).decode(base64ToBytes(input));
}

export function utf8ToBase64(s: string): string {
  return bytesToBase64(utf8(s));
}

/** Deterministic JSON with recursively sorted object keys. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    if (typeof value === "bigint") return JSON.stringify(value.toString());
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k])).join(",") + "}";
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === "string" ? utf8(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

// ---------------------------------------------------------------------------
// Upstream base URL
// ---------------------------------------------------------------------------

export interface UpstreamBase {
  /** Origin, e.g. "https://api.example.com". */
  origin: string;
  /** Path prefix without trailing slash, e.g. "/v1" or "". */
  prefix: string;
}

/** Validate upstreamBaseUrl: http(s), no credentials, no query/fragment. Returns origin + path prefix. */
export function parseUpstreamBaseUrl(value: unknown): UpstreamBase {
  if (typeof value !== "string" || value.trim() === "") {
    throw new ProxyError("INVALID_UPSTREAM", "upstreamBaseUrl must be a non-empty string");
  }
  const raw = value.trim();
  if (/[\\\s]/.test(raw)) throw new ProxyError("INVALID_UPSTREAM", "upstreamBaseUrl must not contain whitespace or backslashes");
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new ProxyError("INVALID_UPSTREAM", "upstreamBaseUrl is not a valid absolute URL");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new ProxyError("INVALID_UPSTREAM", "upstreamBaseUrl must use http: or https:");
  }
  if (u.username !== "" || u.password !== "" || /^[a-z]+:\/\/[^/]*@/i.test(raw)) {
    throw new ProxyError("INVALID_UPSTREAM", "upstreamBaseUrl must not contain credentials");
  }
  if (u.search !== "" || u.hash !== "" || /[?#]/.test(raw)) {
    throw new ProxyError("INVALID_UPSTREAM", "upstreamBaseUrl must not contain a query or fragment");
  }
  if (!u.hostname) throw new ProxyError("INVALID_UPSTREAM", "upstreamBaseUrl must have a host");
  return { origin: u.origin, prefix: u.pathname.replace(/\/+$/, "") };
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

export type RuleMethod = "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "*";
const METHODS = new Set(["GET", "POST", "PUT", "DELETE", "PATCH", "*"]);

export interface ProxyRule {
  method?: RuleMethod | string;
  /** Exact path, ":param" path, or prefix path ending in "/*". */
  path: string;
  amountAtomic?: string | bigint | number;
  amount?: string | bigint | number;
  free?: boolean;
  description?: string;
  mimeType?: string;
  /** Upstream path template; ":param" and "*" (prefix remainder) are substituted. */
  upstreamPathRewrite?: string;
  /** Headers added server-side on the upstream request; never echoed to callers. */
  injectUpstreamHeaders?: Record<string, string>;
}

export interface NormalizedRule {
  index: number;
  method: string;
  path: string;
  kind: "exact" | "param" | "prefix";
  segments: string[];
  prefix: string;
  free: boolean;
  amount: string;
  description: string;
  mimeType: string;
  upstreamPathRewrite?: string;
  injectUpstreamHeaders: Record<string, string>;
}

export interface ProxyConfigInput {
  upstreamBaseUrl?: string;
  payTo?: string;
  network?: string;
  asset?: string;
  rules?: ProxyRule[];
  serverInfo?: { name?: string; version?: string; description?: string };
  [key: string]: unknown;
}

export interface ValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

export function isValidRulePath(path: unknown): boolean {
  if (typeof path !== "string" || !path.startsWith("/") || /[\s?#\\%\u0000]/.test(path)) return false;
  if (path.includes("//")) return false;
  let p = path;
  if (p.endsWith("/*")) p = p.slice(0, -2) || "/";
  if (p.includes("*")) return false;
  const segs = p.split("/").slice(1);
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i]!;
    if (s === "" && !(i === 0 && segs.length === 1)) return false;
    if (s === "." || s === "..") return false;
    if (s.startsWith(":") && !/^:[A-Za-z_][A-Za-z0-9_]*$/.test(s)) return false;
  }
  return true;
}

function isValidRewrite(rw: unknown): boolean {
  if (typeof rw !== "string" || !rw.startsWith("/") || /[\s?#\\@\u0000]/.test(rw)) return false;
  if (rw.startsWith("//") || /^\/[a-z][a-z0-9+.-]*:/i.test(rw)) return false;
  for (const seg of rw.split("/")) {
    let d = seg;
    try {
      d = decodeURIComponent(seg);
    } catch {
      return false;
    }
    if (d === "." || d === ".." || d.includes("\\") || d.includes("\u0000")) return false;
  }
  return true;
}

export function normalizeRule(r: ProxyRule, index: number): NormalizedRule {
  const method = String(r.method ?? "GET").toUpperCase();
  const free = r.free === true;
  const amount = free ? "0" : parseAtomicBigInt(r.amountAtomic ?? r.amount).toString();
  const isPrefix = r.path.endsWith("/*");
  const prefix = isPrefix ? r.path.slice(0, -2) : "";
  const segments = r.path.split("/").slice(1);
  const kind: NormalizedRule["kind"] = isPrefix ? "prefix" : r.path.includes("/:") ? "param" : "exact";
  const inject: Record<string, string> = {};
  if (r.injectUpstreamHeaders) {
    for (const [k, v] of Object.entries(r.injectUpstreamHeaders)) inject[k.toLowerCase()] = String(v);
  }
  const out: NormalizedRule = {
    index,
    method,
    path: r.path,
    kind,
    segments,
    prefix,
    free,
    amount,
    description: r.description ?? (free ? "Free route " + method + " " + r.path : "Paid route " + method + " " + r.path),
    mimeType: r.mimeType ?? "application/json",
    injectUpstreamHeaders: inject,
  };
  if (r.upstreamPathRewrite !== undefined) out.upstreamPathRewrite = r.upstreamPathRewrite;
  return out;
}

/**
 * Validate a proxy config. payTo may be omitted (it can come from env.X402_PAY_TO at runtime),
 * which yields a warning; a present but malformed/zero payTo is an error.
 */
export function validateProxyConfig(config: unknown): ValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  if (!isPlainObject(config)) return { valid: false, errors: ["config must be an object"], warnings };
  const c = config as ProxyConfigInput;

  try {
    parseUpstreamBaseUrl(c.upstreamBaseUrl);
  } catch (e) {
    errors.push(e instanceof Error ? e.message : "upstreamBaseUrl is invalid");
  }

  if (c.payTo === undefined || c.payTo === null || c.payTo === "") {
    warnings.push("payTo is not set; the proxy will fail closed with 503 PAY_TO_UNSET unless env.X402_PAY_TO is provided");
  } else if (!isValidEvmAddress(c.payTo)) {
    errors.push("payTo must be a non-zero 0x-prefixed 20-byte EVM address");
  }

  let network = "eip155:8453";
  if (c.network !== undefined) {
    try {
      network = normalizeNetwork(c.network);
    } catch {
      errors.push("network is invalid: " + String(c.network));
    }
  } else {
    warnings.push("network not set; defaulting to eip155:8453");
  }

  if (c.asset !== undefined) {
    if (typeof c.asset !== "string" || c.asset.trim() === "") errors.push("asset must be a non-empty string");
  } else if (!DEFAULT_ASSETS[network]) {
    errors.push("asset is required for network " + network + " (no default USDC asset known)");
  }

  if (c.serverInfo !== undefined && !isPlainObject(c.serverInfo)) errors.push("serverInfo must be an object");

  if (!Array.isArray(c.rules) || c.rules.length === 0) {
    errors.push("rules must be a non-empty array");
  } else {
    const seen = new Set<string>();
    c.rules.forEach((r, i) => {
      const label = "rules[" + i + "]";
      if (!isPlainObject(r)) {
        errors.push(label + " must be an object");
        return;
      }
      const rule = r as unknown as ProxyRule;
      const method = String(rule.method ?? "GET").toUpperCase();
      if (!METHODS.has(method)) errors.push(label + ".method must be GET, POST, PUT, DELETE, PATCH or *");
      if (!isValidRulePath(rule.path)) {
        errors.push(label + ".path must be a valid path starting with / (exact, :param or prefix /*)");
      } else {
        if (rule.path === "/health" || rule.path === "/.well-known/x402.json") errors.push(label + ".path " + rule.path + " is reserved");
        const key = method + " " + rule.path;
        if (seen.has(key)) errors.push(label + " duplicates rule " + key);
        seen.add(key);
      }
      if (rule.free !== undefined && typeof rule.free !== "boolean") errors.push(label + ".free must be a boolean");
      const price = rule.amountAtomic ?? rule.amount;
      if (rule.free === true) {
        if (price !== undefined) {
          try {
            if (parseAtomicBigInt(price) !== 0n) warnings.push(label + " is free but has a non-zero amount; amount ignored");
          } catch {
            errors.push(label + " amount is not a valid atomic integer");
          }
        }
      } else if (price === undefined) {
        errors.push(label + " needs amountAtomic (or free: true)");
      } else {
        try {
          parseAtomicBigInt(price);
        } catch (e) {
          errors.push(label + " amountAtomic is invalid: " + (e instanceof Error ? e.message : "error"));
        }
      }
      if (rule.upstreamPathRewrite !== undefined) {
        if (!isValidRewrite(rule.upstreamPathRewrite)) {
          errors.push(label + ".upstreamPathRewrite must be a safe absolute path");
        } else if (rule.upstreamPathRewrite.includes("*") && !String(rule.path).endsWith("/*")) {
          errors.push(label + ".upstreamPathRewrite may use * only with a prefix /* rule");
        }
      }
      if (rule.injectUpstreamHeaders !== undefined) {
        if (!isPlainObject(rule.injectUpstreamHeaders)) {
          errors.push(label + ".injectUpstreamHeaders must be an object of header name -> string value");
        } else {
          for (const [k, v] of Object.entries(rule.injectUpstreamHeaders)) {
            if (!HEADER_NAME_RE.test(k)) errors.push(label + ".injectUpstreamHeaders has an invalid header name");
            if (typeof v !== "string" || /[\r\n\u0000]/.test(v)) errors.push(label + ".injectUpstreamHeaders values must be strings without CR/LF");
            if (["host", "payment-signature", "x-payment"].includes(k.toLowerCase())) {
              errors.push(label + ".injectUpstreamHeaders must not set " + k);
            }
          }
        }
      }
      if (rule.description !== undefined && typeof rule.description !== "string") errors.push(label + ".description must be a string");
    });
  }
  return { valid: errors.length === 0, errors, warnings };
}

// ---------------------------------------------------------------------------
// Rule matching
// ---------------------------------------------------------------------------

export interface RuleMatch {
  rule: NormalizedRule;
  params: Record<string, string>;
  /** Remainder after the prefix for prefix rules (starts with "/" or ""). */
  rest: string;
}

function splitPath(path: string): string[] {
  let parts = path.split("/").slice(1);
  if (parts.length > 1 && parts[parts.length - 1] === "") parts = parts.slice(0, -1);
  return parts;
}

function methodOk(rule: NormalizedRule, method: string): boolean {
  return rule.method === "*" || rule.method === method || (method === "HEAD" && rule.method === "GET");
}

/** Match a request path against rules: exact first, then :param, then longest prefix /*. */
export function matchRule(rules: NormalizedRule[], method: string, path: string): RuleMatch | null {
  const m = method.toUpperCase();
  const parts = splitPath(path);
  for (const rule of rules) {
    if (rule.kind !== "exact" || !methodOk(rule, m)) continue;
    const segs = splitPath(rule.path);
    if (segs.length === parts.length && segs.every((s, i) => s === parts[i])) return { rule, params: {}, rest: "" };
  }
  for (const rule of rules) {
    if (rule.kind !== "param" || !methodOk(rule, m)) continue;
    const segs = splitPath(rule.path);
    if (segs.length !== parts.length) continue;
    const params: Record<string, string> = {};
    let ok = true;
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i]!;
      const p = parts[i]!;
      if (s.startsWith(":")) {
        if (p === "") { ok = false; break; }
        let v = p;
        try { v = decodeURIComponent(p); } catch { /* keep raw */ }
        params[s.slice(1)] = v;
      } else if (s !== p) { ok = false; break; }
    }
    if (ok) return { rule, params, rest: "" };
  }
  const prefixes = rules.filter((r) => r.kind === "prefix" && methodOk(r, m)).sort((a, b) => b.prefix.length - a.prefix.length);
  for (const rule of prefixes) {
    const pre = rule.prefix;
    if (pre === "" || path === pre || path.startsWith(pre + "/")) {
      const rest = path.slice(pre.length);
      return { rule, params: {}, rest };
    }
  }
  return null;
}

/** Compute the upstream path for a matched rule (applies upstreamPathRewrite if present). */
export function upstreamPathFor(match: RuleMatch, requestPath: string): string {
  const rw = match.rule.upstreamPathRewrite;
  if (rw === undefined) return requestPath;
  return rw.replace(/:([A-Za-z_][A-Za-z0-9_]*)|\*/g, (tok, name: string | undefined) => {
    if (tok === "*") return match.rest;
    const v = name !== undefined ? match.params[name] : undefined;
    return v === undefined ? tok : encodeURIComponent(v);
  });
}

// ---------------------------------------------------------------------------
// SSRF & path-traversal guard
// ---------------------------------------------------------------------------

export type SafeUrlResult =
  | { ok: true; url: URL }
  | { ok: false; code: "INVALID_PATH"; reason: string };

function bad(reason: string): SafeUrlResult {
  return { ok: false, code: "INVALID_PATH", reason };
}

/** Raw path (not normalized) from a request URL string or a bare path. */
export function rawPathOf(input: string): string {
  let s = input;
  const m = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]*/.exec(s);
  if (m) s = s.slice(m[0].length);
  const q = s.search(/[?#]/);
  if (q >= 0) s = s.slice(0, q);
  return s === "" ? "/" : s;
}

function decodeLayers(s: string): string[] | null {
  const layers = [s];
  let cur = s;
  for (let i = 0; i < 3; i++) {
    let next: string;
    try {
      next = decodeURIComponent(cur);
    } catch {
      return null;
    }
    if (next === cur) break;
    layers.push(next);
    cur = next;
  }
  return layers;
}

/** Inspect a path (raw + percent-decoded layers) for traversal / SSRF patterns. Returns a reason or null. */
export function inspectPathSafety(path: string): string | null {
  const layers = decodeLayers(path);
  if (!layers) return "malformed percent-encoding";
  for (const l of layers) {
    if (l.includes("\u0000")) return "null byte";
    if (l.includes("\\")) return "backslash";
    if (l.includes("@")) return "userinfo trick";
    if (/[a-z][a-z0-9+.-]*:\/\//i.test(l) || /^\/?[a-z][a-z0-9+.-]*:/i.test(l)) return "scheme injection";
    if (l.startsWith("//") || l.includes("//")) return "protocol-relative or empty segment";
    for (const seg of l.split("/")) {
      if (seg === ".." || seg === ".") return "dot segment";
    }
    if (/[\u0001-\u001f\u007f\s]/.test(l)) return "control character or whitespace";
  }
  if (!path.startsWith("/")) return "path must start with /";
  return null;
}

export interface SafeUrlOptions {
  /** Optional upstream path (after rewrite) to use instead of the incoming path. */
  upstreamPath?: string;
  /** Query string to append (including leading "?" or empty). */
  search?: string;
  /** Request headers, checked for Host / X-Forwarded-Host override tricks. */
  headers?: Headers | Record<string, string>;
  /** The host the proxy is served on; defaults to the incoming request URL host. */
  expectedHost?: string;
}

function headerGet(h: Headers | Record<string, string> | undefined, name: string): string | null {
  if (!h) return null;
  if (typeof (h as Headers).get === "function") return (h as Headers).get(name);
  const rec = h as Record<string, string>;
  for (const k of Object.keys(rec)) if (k.toLowerCase() === name) return rec[k] ?? null;
  return null;
}

function hostOf(value: string): string | null {
  const v = value.trim().toLowerCase();
  if (v === "" || /[\s/@\\]/.test(v)) return null;
  try {
    return new URL("http://" + v).host;
  } catch {
    return null;
  }
}

/**
 * SSRF / path-traversal guard. Checks the raw and percent-decoded incoming path, rejects
 * Host / X-Forwarded-Host override tricks, resolves against upstreamBaseUrl and asserts the
 * final URL origin equals the upstream origin. Fails closed with code INVALID_PATH.
 */
export function resolveSafeUpstreamUrl(
  incoming: string | URL | Request,
  upstreamBaseUrl: string,
  options: SafeUrlOptions = {},
): SafeUrlResult {
  let base: UpstreamBase;
  try {
    base = parseUpstreamBaseUrl(upstreamBaseUrl);
  } catch (e) {
    return bad("invalid upstream base: " + (e instanceof Error ? e.message : "error"));
  }

  let rawUrl: string;
  let headers = options.headers;
  if (typeof incoming === "string") rawUrl = incoming;
  else if (incoming instanceof URL) rawUrl = incoming.href;
  else if (incoming && typeof (incoming as Request).url === "string") {
    rawUrl = (incoming as Request).url;
    if (!headers) headers = (incoming as Request).headers;
  } else return bad("incoming request URL is missing");

  let incomingHost: string | null = null;
  try {
    incomingHost = new URL(rawUrl).host.toLowerCase();
  } catch {
    if (!rawUrl.startsWith("/")) return bad("incoming request URL is invalid");
  }
  const expectedHost = (options.expectedHost ?? incomingHost ?? "").toLowerCase();

  const fwd = headerGet(headers, "x-forwarded-host");
  if (fwd !== null) {
    for (const part of fwd.split(",")) {
      const h = hostOf(part);
      if (h === null || (expectedHost !== "" && h !== expectedHost)) return bad("X-Forwarded-Host override rejected");
    }
  }
  const hostHdr = headerGet(headers, "host");
  if (hostHdr !== null) {
    const h = hostOf(hostHdr);
    if (h === null || (expectedHost !== "" && h !== expectedHost)) return bad("Host header mismatch rejected");
  }
  for (const name of ["x-original-url", "x-rewrite-url", "x-forwarded-uri", "x-forwarded-prefix"]) {
    const v = headerGet(headers, name);
    if (v !== null && inspectPathSafety(rawPathOf(v)) !== null) return bad(name + " override rejected");
    if (v !== null && /^[a-z][a-z0-9+.-]*:\/\//i.test(v.trim())) return bad(name + " override rejected");
  }

  const rawPath = rawPathOf(rawUrl);
  const reason = inspectPathSafety(rawPath);
  if (reason) return bad(reason);

  let targetPath = rawPath;
  if (options.upstreamPath !== undefined) {
    const r2 = inspectPathSafety(options.upstreamPath);
    if (r2) return bad("rewrite: " + r2);
    targetPath = options.upstreamPath;
  }

  let search = options.search;
  if (search === undefined) {
    try {
      search = new URL(rawUrl, "http://placeholder.invalid").search;
    } catch {
      search = "";
    }
  }

  const joined = base.prefix + (targetPath.startsWith("/") ? targetPath : "/" + targetPath);
  let out: URL;
  try {
    out = new URL(base.origin + joined + search);
  } catch {
    return bad("upstream URL could not be resolved");
  }
  if (out.origin !== base.origin) return bad("resolved origin differs from upstream origin");
  if (out.username !== "" || out.password !== "") return bad("resolved URL contains userinfo");
  const finalReason = inspectPathSafety(out.pathname);
  if (finalReason) return bad("resolved path: " + finalReason);
  return { ok: true, url: out };
}
