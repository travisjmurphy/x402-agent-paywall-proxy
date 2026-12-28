export interface PaymentRequirement {
    scheme: "exact";
    network: string;
    asset: string;
    payTo: string;
    amount: string;
    maxAmountRequired: string;
    resource: string;
    description?: string;
    mimeType: string;
    maxTimeoutSeconds: number;
    extra: {
        name: string;
        version: string;
    };
}
export interface PaymentRequiredChallenge {
    x402Version: 2;
    error: string;
    accepts: PaymentRequirement[];
    [key: string]: unknown;
}
/** Encode a challenge as Base64 JSON for the PAYMENT-REQUIRED header. */
export declare function encodePaymentRequired(challenge: unknown): string;
/** Decode a Base64 / Base64URL JSON PAYMENT-REQUIRED header. */
export declare function decodePaymentRequired(header: string): PaymentRequiredChallenge;
export interface ParsedPayment {
    txHash?: string;
    nonce?: string;
    payer?: string;
    network?: string;
    amountAtomic?: string;
    payTo?: string;
    signature?: string;
    scheme?: string;
    /** SHA-256 hex of the raw header (or canonical JSON for object payments). */
    paymentHash: string;
    /** Decoded payment object when the header carried JSON. */
    payload?: Record<string, unknown>;
}
/**
 * Parse a PAYMENT-SIGNATURE / X-PAYMENT header (Base64/Base64URL JSON, raw JSON, or structured key=value).
 * Always computes a SHA-256 paymentHash.
 */
export declare function parsePaymentSignatureHeader(header: unknown): Promise<ParsedPayment>;
export interface PaymentReceipt {
    settled: boolean;
    txHash?: string;
    payer?: string;
    payTo: string;
    network: string;
    asset: string;
    amount: string;
    route: string;
    settledAt: string;
    [key: string]: unknown;
}
/** Encode a receipt as Base64 JSON for the PAYMENT-RESPONSE header. */
export declare function encodePaymentResponse(receipt: unknown): string;
export declare function decodePaymentResponse(header: string): PaymentReceipt;
/** Replay keys for a parsed payment: txHash (case-insensitive), nonce (scoped by payer), raw paymentHash. */
export declare function replayKeysFor(p: ParsedPayment): string[];
export type ReservationResult = {
    status: "reserved";
    reservation: Reservation;
} | {
    status: "replay";
    matchedKey: string;
};
export interface Reservation {
    keys: string[];
    /** Mark the keys spent (call after successful verification). */
    commit(): Promise<void>;
    /** Release the keys without burning them (call when verification fails). */
    release(): Promise<void>;
}
export interface ReplayGuard {
    reserve(keys: string[]): Promise<ReservationResult>;
    isSpent(key: string): boolean;
    size(): number;
}
/** In-memory replay guard. All state transitions run under one async mutex. */
export declare function createReplayGuard(options?: {
    maxEntries?: number;
}): ReplayGuard;
