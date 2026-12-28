export declare const VERSION = "1.0.0";
export declare class ProxyError extends Error {
    code: string;
    constructor(code: string, message: string);
}
export declare const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export declare const USDC_BASE_SEPOLIA = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
/** Normalize "base" -> "eip155:8453", "base-sepolia" -> "eip155:84532"; pass through other CAIP-2 ids. */
export declare function normalizeNetwork(network: unknown): string;
/** Short alias for a CAIP-2 id when one exists ("eip155:8453" -> "base"), else the id itself. */
export declare function networkAlias(network: string): string;
/** Default USDC asset for a network, or undefined if unknown. */
export declare function defaultAssetForNetwork(network: string): string | undefined;
export declare function isPlainObject(v: unknown): v is Record<string, unknown>;
/** Strict EVM address check: 0x + 40 hex chars, not the zero address. */
export declare function isValidEvmAddress(addr: unknown): boolean;
/** Parse an exact non-negative integer atomic amount (string, bigint, or safe integer number). */
export declare function parseAtomicBigInt(value: unknown): bigint;
/** Format a USDC atomic amount as an exact decimal string ("10000" -> "0.01"). */
export declare function formatUsdcAtomic(value: unknown, decimals?: number): string;
export declare function utf8(s: string): Uint8Array;
export declare function bytesToHex(bytes: Uint8Array): string;
export declare function bytesToBase64(bytes: Uint8Array): string;
/** Decode standard or URL-safe Base64 (padding optional). Throws on invalid input. */
export declare function base64ToBytes(input: string): Uint8Array;
export declare function base64ToUtf8(input: string): string;
export declare function utf8ToBase64(s: string): string;
/** Deterministic JSON with recursively sorted object keys. */
export declare function canonicalJson(value: unknown): string;
export declare function sha256Hex(data: string | Uint8Array): Promise<string>;
export interface UpstreamBase {
    /** Origin, e.g. "https://api.example.com". */
    origin: string;
    /** Path prefix without trailing slash, e.g. "/v1" or "". */
    prefix: string;
}
/** Validate upstreamBaseUrl: http(s), no credentials, no query/fragment. Returns origin + path prefix. */
export declare function parseUpstreamBaseUrl(value: unknown): UpstreamBase;
export type RuleMethod = "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "*";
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
    serverInfo?: {
        name?: string;
        version?: string;
        description?: string;
    };
    [key: string]: unknown;
}
export interface ValidationResult {
    valid: boolean;
    errors: string[];
    warnings: string[];
}
export declare function isValidRulePath(path: unknown): boolean;
export declare function normalizeRule(r: ProxyRule, index: number): NormalizedRule;
/**
 * Validate a proxy config. payTo may be omitted (it can come from env.X402_PAY_TO at runtime),
 * which yields a warning; a present but malformed/zero payTo is an error.
 */
export declare function validateProxyConfig(config: unknown): ValidationResult;
export interface RuleMatch {
    rule: NormalizedRule;
    params: Record<string, string>;
    /** Remainder after the prefix for prefix rules (starts with "/" or ""). */
    rest: string;
}
/** Match a request path against rules: exact first, then :param, then longest prefix /*. */
export declare function matchRule(rules: NormalizedRule[], method: string, path: string): RuleMatch | null;
/** Compute the upstream path for a matched rule (applies upstreamPathRewrite if present). */
export declare function upstreamPathFor(match: RuleMatch, requestPath: string): string;
export type SafeUrlResult = {
    ok: true;
    url: URL;
} | {
    ok: false;
    code: "INVALID_PATH";
    reason: string;
};
/** Raw path (not normalized) from a request URL string or a bare path. */
export declare function rawPathOf(input: string): string;
/** Inspect a path (raw + percent-decoded layers) for traversal / SSRF patterns. Returns a reason or null. */
export declare function inspectPathSafety(path: string): string | null;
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
/**
 * SSRF / path-traversal guard. Checks the raw and percent-decoded incoming path, rejects
 * Host / X-Forwarded-Host override tricks, resolves against upstreamBaseUrl and asserts the
 * final URL origin equals the upstream origin. Fails closed with code INVALID_PATH.
 */
export declare function resolveSafeUpstreamUrl(incoming: string | URL | Request, upstreamBaseUrl: string, options?: SafeUrlOptions): SafeUrlResult;
