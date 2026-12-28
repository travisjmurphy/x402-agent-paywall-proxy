// Payment header codec and async-mutex replay guard. Web Crypto crypto.subtle only.
import { ProxyError, base64ToUtf8, canonicalJson, isPlainObject, isValidEvmAddress, normalizeNetwork, parseAtomicBigInt, sha256Hex, utf8ToBase64, } from "./rules.js";
/** Encode a challenge as Base64 JSON for the PAYMENT-REQUIRED header. */
export function encodePaymentRequired(challenge) {
    return utf8ToBase64(JSON.stringify(challenge));
}
/** Decode a Base64 / Base64URL JSON PAYMENT-REQUIRED header. */
export function decodePaymentRequired(header) {
    if (typeof header !== "string" || header.trim() === "")
        throw new ProxyError("INVALID_HEADER", "empty PAYMENT-REQUIRED header");
    let parsed;
    try {
        parsed = JSON.parse(base64ToUtf8(header));
    }
    catch {
        throw new ProxyError("INVALID_HEADER", "PAYMENT-REQUIRED header is not Base64 JSON");
    }
    if (!isPlainObject(parsed) || !Array.isArray(parsed.accepts)) {
        throw new ProxyError("INVALID_HEADER", "PAYMENT-REQUIRED header missing accepts[]");
    }
    return parsed;
}
function pickString(objs, keys) {
    for (const o of objs) {
        for (const k of keys) {
            const v = o[k];
            if (typeof v === "string" && v.trim() !== "")
                return v.trim();
            if (typeof v === "number" && Number.isSafeInteger(v))
                return String(v);
            if (typeof v === "bigint")
                return v.toString();
        }
    }
    return undefined;
}
function collectObjects(root) {
    const out = [root];
    const queue = [root];
    let depth = 0;
    while (queue.length && depth < 12) {
        const cur = queue.shift();
        depth++;
        for (const k of ["payload", "authorization", "permit", "payment", "x402"]) {
            const v = cur[k];
            if (isPlainObject(v) && !out.includes(v)) {
                out.push(v);
                queue.push(v);
            }
        }
    }
    return out;
}
function parseStructured(raw) {
    if (!/^[A-Za-z_][A-Za-z0-9_-]*\s*=/.test(raw.trim()))
        return undefined;
    const out = {};
    const re = /([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:"([^"]*)"|([^,;\s]+))/g;
    let m;
    while ((m = re.exec(raw)) !== null)
        out[m[1]] = m[2] ?? m[3] ?? "";
    return Object.keys(out).length ? out : undefined;
}
function decodeJsonish(raw) {
    const t = raw.trim();
    if (t.startsWith("{")) {
        try {
            const p = JSON.parse(t);
            return isPlainObject(p) ? p : undefined;
        }
        catch {
            return undefined;
        }
    }
    try {
        const p = JSON.parse(base64ToUtf8(t));
        return isPlainObject(p) ? p : undefined;
    }
    catch {
        return undefined;
    }
}
/**
 * Parse a PAYMENT-SIGNATURE / X-PAYMENT header (Base64/Base64URL JSON, raw JSON, or structured key=value).
 * Always computes a SHA-256 paymentHash.
 */
export async function parsePaymentSignatureHeader(header) {
    let obj;
    let hashInput;
    if (isPlainObject(header)) {
        obj = header;
        hashInput = canonicalJson(header);
    }
    else if (typeof header === "string" && header.trim() !== "") {
        const raw = header.trim();
        hashInput = raw;
        obj = decodeJsonish(raw) ?? parseStructured(raw);
    }
    else {
        throw new ProxyError("PAYMENT_INVALID", "payment header is empty");
    }
    const paymentHash = await sha256Hex(hashInput);
    if (!obj)
        return { paymentHash };
    const objs = collectObjects(obj);
    const result = { paymentHash, payload: obj };
    const txHash = pickString(objs, ["txHash", "transaction", "transactionHash", "tx"]);
    const nonce = pickString(objs, ["nonce"]);
    const payer = pickString(objs, ["payer", "from", "sender"]);
    const payTo = pickString(objs, ["payTo", "to", "recipient"]);
    const network = pickString(objs, ["network"]);
    const amount = pickString(objs, ["amountAtomic", "amount", "value", "maxAmountRequired"]);
    const signature = pickString(objs, ["signature", "sig"]);
    const scheme = pickString(objs, ["scheme"]);
    if (txHash)
        result.txHash = txHash;
    if (nonce)
        result.nonce = nonce;
    if (payer)
        result.payer = payer;
    if (payTo)
        result.payTo = payTo;
    if (network) {
        try {
            result.network = normalizeNetwork(network);
        }
        catch {
            result.network = network;
        }
    }
    if (amount !== undefined) {
        try {
            result.amountAtomic = parseAtomicBigInt(amount).toString();
        }
        catch {
            throw new ProxyError("PAYMENT_INVALID", "payment amount is not a valid atomic integer");
        }
    }
    if (signature)
        result.signature = signature;
    if (scheme)
        result.scheme = scheme;
    return result;
}
/** Encode a receipt as Base64 JSON for the PAYMENT-RESPONSE header. */
export function encodePaymentResponse(receipt) {
    return utf8ToBase64(JSON.stringify(receipt));
}
export function decodePaymentResponse(header) {
    const p = JSON.parse(base64ToUtf8(header));
    if (!isPlainObject(p))
        throw new ProxyError("INVALID_HEADER", "PAYMENT-RESPONSE is not a JSON object");
    return p;
}
/** Replay keys for a parsed payment: txHash (case-insensitive), nonce (scoped by payer), raw paymentHash. */
export function replayKeysFor(p) {
    const keys = ["ph:" + p.paymentHash];
    if (p.txHash)
        keys.push("tx:" + p.txHash.toLowerCase());
    if (p.nonce) {
        const scope = p.payer && isValidEvmAddress(p.payer) ? p.payer.toLowerCase() : (p.payer ?? "").toLowerCase();
        keys.push("nonce:" + scope + ":" + p.nonce.toLowerCase());
    }
    return keys;
}
/** In-memory replay guard. All state transitions run under one async mutex. */
export function createReplayGuard(options = {}) {
    const maxEntries = options.maxEntries ?? 100_000;
    if (!Number.isInteger(maxEntries) || maxEntries < 1)
        throw new ProxyError("INVALID_CONFIG", "maxEntries must be a positive integer");
    const spent = new Map();
    const inflight = new Set();
    let tail = Promise.resolve();
    function withLock(fn) {
        const run = tail.then(fn);
        tail = run.then(() => undefined, () => undefined);
        return run;
    }
    function evict() {
        while (spent.size > maxEntries) {
            const oldest = spent.keys().next();
            if (oldest.done)
                break;
            spent.delete(oldest.value);
        }
    }
    return {
        reserve(keys) {
            const uniq = [...new Set(keys)];
            return withLock(() => {
                for (const k of uniq) {
                    if (spent.has(k) || inflight.has(k))
                        return { status: "replay", matchedKey: k };
                }
                for (const k of uniq)
                    inflight.add(k);
                let done = false;
                return {
                    status: "reserved",
                    reservation: {
                        keys: uniq,
                        commit: () => withLock(() => {
                            if (done)
                                return;
                            done = true;
                            for (const k of uniq) {
                                inflight.delete(k);
                                spent.delete(k);
                                spent.set(k, true);
                            }
                            evict();
                        }),
                        release: () => withLock(() => {
                            if (done)
                                return;
                            done = true;
                            for (const k of uniq)
                                inflight.delete(k);
                        }),
                    },
                };
            });
        },
        isSpent(key) {
            return spent.has(key);
        },
        size() {
            return spent.size;
        },
    };
}
