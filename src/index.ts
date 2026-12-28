// x402-agent-paywall-proxy public API. Zero runtime dependencies, standard Fetch + Web Crypto only.
export {
  VERSION,
  ProxyError,
  USDC_BASE,
  USDC_BASE_SEPOLIA,
  normalizeNetwork,
  networkAlias,
  defaultAssetForNetwork,
  isValidEvmAddress,
  parseAtomicBigInt,
  formatUsdcAtomic,
  parseUpstreamBaseUrl,
  validateProxyConfig,
  isValidRulePath,
  normalizeRule,
  matchRule,
  upstreamPathFor,
  rawPathOf,
  inspectPathSafety,
  resolveSafeUpstreamUrl,
  canonicalJson,
  utf8ToBase64,
  sha256Hex,
} from "./rules.js";
export type {
  ProxyRule,
  NormalizedRule,
  ProxyConfigInput,
  ValidationResult,
  RuleMethod,
  RuleMatch,
  SafeUrlResult,
  SafeUrlOptions,
  UpstreamBase,
} from "./rules.js";

export {
  encodePaymentRequired,
  decodePaymentRequired,
  parsePaymentSignatureHeader,
  encodePaymentResponse,
  decodePaymentResponse,
  replayKeysFor,
  createReplayGuard,
} from "./payment.js";
export type {
  PaymentRequirement,
  PaymentRequiredChallenge,
  ParsedPayment,
  PaymentReceipt,
  ReplayGuard,
  Reservation,
  ReservationResult,
} from "./payment.js";

export { createPaywallProxy } from "./proxy.js";
export type {
  PaywallProxy,
  PaywallProxyConfig,
  ProxyEnv,
  PublicRule,
  VerifyPayment,
  VerifyPaymentInput,
  VerifyPaymentResult,
  UpstreamFetch,
  RefundRecord,
  UpstreamFailure,
  CorsOptions,
} from "./proxy.js";
