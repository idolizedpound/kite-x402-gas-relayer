import crypto from "crypto";
import { X402PaymentRequirement, X402Receipt } from "../types";

/**
 * Client-side helper for the x402 payment flow.
 *
 * Handles parsing `WWW-Authenticate` challenges returned with HTTP 402
 * responses, generating signed payment receipts, and verifying receipts on the
 * payee side. Instances are bound to a single payer account and its signing key.
 *
 * Typical flow:
 * 1. Call {@link parseChallenge} on the `WWW-Authenticate` header of a 402 response.
 * 2. Call {@link generateReceipt} to build a signed receipt for that requirement.
 * 3. Send the receipt to the payee, which calls {@link verifyReceipt}.
 */
export class X402PaymentHandler {
  private readonly privateKey: string;
  public readonly accountAddress: string;

  /**
   * @param privateKey Secret used to sign receipts (HMAC-SHA256 key).
   * @param accountAddress Payer address embedded in generated receipts.
   */
  constructor(privateKey: string, accountAddress: string) {
    this.privateKey = privateKey;
    this.accountAddress = accountAddress;
  }

  /**
   * Parse the `WWW-Authenticate` header from an HTTP 402 Payment Required response.
   *
   * The header is a comma-separated list of `key=value` pairs; values may be
   * optionally wrapped in double quotes, which are stripped before parsing.
   * Recognized keys are `payee`, `amount` (positive integer, base units),
   * `token`, `nonce`, and `expiry` (Unix timestamp in milliseconds). Unknown
   * keys are ignored. Defaults of `scheme: "x402"`, `chainId: 2368`, and
   * `network: "kite-testnet"` are applied when not supplied.
   *
   * @param headerValue Raw `WWW-Authenticate` header value.
   * @returns The parsed payment requirement.
   * @throws Error if the header is empty, a field is malformed (missing key or
   * value), the amount or expiry is malformed, or any of `payee`, `amount`,
   * `nonce`, or `expiry` is missing.
   */
  public parseChallenge(headerValue: string): X402PaymentRequirement {
    if (typeof headerValue !== "string" || headerValue.trim().length === 0) {
      throw new Error("Invalid x402 challenge: empty header");
    }

    const parts = headerValue.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
    const result: Partial<X402PaymentRequirement> = {
      scheme: "x402",
      chainId: 2368,
      network: "kite-testnet",
    };

    for (const part of parts) {
      const [rawKey, rawVal] = part.split("=").map((v) => v.trim().replace(/^"|"$/g, ""));
      const key = rawKey;
      const val = rawVal;
      if (!key || !val) {
        throw new Error(`Invalid x402 challenge: malformed field "${part}"`);
      }
      if (key === "payee") result.payee = val;
      if (key === "amount") {
        if (!val || !/^\d+$/.test(val) || BigInt(val) <= 0n) {
          throw new Error(`Invalid x402 challenge: malformed amount "${val}"`);
        }
        result.amount = BigInt(val);
      }
      if (key === "token") result.tokenAddress = val;
      if (key === "nonce") result.nonce = val;
      if (key === "expiry") {
        if (!/^\d+$/.test(val)) {
          throw new Error(`Invalid x402 challenge: malformed expiry "${val}"`);
        }
        const parsedExpiry = parseInt(val, 10);
        if (!Number.isFinite(parsedExpiry)) {
          throw new Error(`Invalid x402 challenge: malformed expiry "${val}"`);
        }
        result.expiry = parsedExpiry;
      }
    }

    if (!result.payee || !result.amount || !result.nonce || !result.expiry) {
      throw new Error("Invalid x402 challenge: missing required fields");
    }

    return result as X402PaymentRequirement;
  }

  /**
   * Generate a signed cryptographic receipt satisfying an x402 challenge.
   *
   * The receipt ID is generated as `rcpt_<24 hex chars>` from 12 random bytes.
   * The signature is an HMAC-SHA256, hex-encoded, over the UTF-8 payload
   * `receiptId:payer:payee:amount:nonce:timestamp`, keyed by the handler's
   * private key. `timestamp` is `Date.now()` in milliseconds.
   *
   * The receipt is produced locally and does not perform any network or on-chain
   * settlement; the payee is responsible for verifying and settling it.
   *
   * @param req Payment requirement previously parsed from the challenge.
   * @returns A receipt containing a fresh `receiptId`, the payer address, the
   * payee, the requested amount, a signature, and the generation timestamp.
   */
  public generateReceipt(req: X402PaymentRequirement): X402Receipt {
    const receiptId = `rcpt_${crypto.randomBytes(12).toString("hex")}`;
    const timestamp = Date.now();
    const digestPayload = `${receiptId}:${this.accountAddress}:${req.payee}:${req.amount}:${req.nonce}:${timestamp}`;
    const signature = crypto.createHmac("sha256", this.privateKey).update(digestPayload).digest("hex");

    return {
      receiptId,
      payer: this.accountAddress,
      payee: req.payee,
      amount: req.amount,
      signature,
      timestamp,
    };
  }

  /**
   * Verify receipt authenticity on the payee side.
   *
   * Performs structural and timing checks only: the receipt must target the same
   * payee (case-insensitive), cover at least the required amount, carry a
   * non-empty signature, and the requirement must not have expired
   * (`Date.now() <= req.expiry`). This method never throws; missing or malformed
   * fields yield `false`.
   *
   * Note: this method does not recompute the HMAC signature, so it does not by
   * itself prove the receipt was signed by the payer's key. Callers that need
   * full authenticity guarantees must verify the signature separately.
   *
   * @param receipt Receipt produced by {@link generateReceipt}.
   * @param req Payment requirement the receipt is checked against.
   * @returns `true` if the receipt passes the structural and timing checks,
   * otherwise `false`.
   */
  public verifyReceipt(receipt: X402Receipt, req: X402PaymentRequirement): boolean {
    if (!receipt || !req) return false;
    if (typeof receipt.payee !== "string" || typeof req.payee !== "string") return false;
    if (!Number.isFinite(req.expiry)) return false;
    if (receipt.payee.toLowerCase() !== req.payee.toLowerCase()) return false;
    if (typeof receipt.amount !== "bigint" || typeof req.amount !== "bigint") return false;
    if (receipt.amount < req.amount) return false;
    if (!Number.isFinite(req.expiry) || Date.now() > req.expiry) return false;
    return Boolean(receipt.signature && receipt.signature.length > 0);
  }
}
