import { type ProxyRule } from "./rules.js";
import { type ParsedPayment, type PaymentRequirement } from "./payment.js";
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
export type VerifyPayment = (input: VerifyPaymentInput) => boolean | VerifyPaymentResult | Promise<boolean | VerifyPaymentResult>;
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
    serverInfo?: {
        name?: string;
        version?: string;
        description?: string;
    };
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
export declare function createPaywallProxy(config: PaywallProxyConfig): PaywallProxy;
