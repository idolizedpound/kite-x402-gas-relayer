/**
 * Core Type Definitions for kite-x402-gas-relayer
 * Compatible with KiteAI x402 Protocol Specifications (eip155:2368)
 */

/**
 * Payment requirement issued by a payee to a payer under the x402 scheme.
 *
 * @property scheme - Protocol scheme identifier; always `"x402"`.
 * @property network - Target KiteAI network name.
 * @property chainId - EIP-155 chain ID (2368 for Kite Testnet).
 * @property payee - Address that will receive the payment.
 * @property amount - Payment amount in the token's smallest unit (e.g. wei).
 * @property tokenAddress - Contract address of the ERC-20 token used for payment.
 * @property nonce - Unique per-requirement nonce used to prevent replay.
 * @property expiry - Unix timestamp (seconds) after which the requirement is invalid.
 */
export interface X402PaymentRequirement {
  scheme: "x402";
  network: "kite-testnet" | "kite-mainnet";
  chainId: number; // 2368 for Kite Testnet
  payee: string;
  amount: bigint;
  tokenAddress: string;
  nonce: string;
  expiry: number;
}

/**
 * Signed proof of a completed x402 payment.
 *
 * @property receiptId - Unique identifier for the receipt.
 * @property payer - Address that signed and submitted the payment.
 * @property payee - Address that received the payment.
 * @property amount - Paid amount in the token's smallest unit (e.g. wei).
 * @property signature - Payer signature over the receipt payload.
 * @property timestamp - Unix timestamp (seconds) when the receipt was created.
 * @property blockNumber - Optional inclusion block once the payment is mined.
 */
export interface X402Receipt {
  receiptId: string;
  payer: string;
  payee: string;
  amount: bigint;
  signature: string;
  timestamp: number;
  blockNumber?: number;
}

/**
 * Runtime configuration for a relayer-managed agent.
 *
 * @property agentId - Stable identifier for the agent.
 * @property accountAddress - On-chain address controlled by the agent.
 * @property rpcEndpoint - JSON-RPC endpoint used to submit and query transactions.
 * @property settlementThreshold - Minimum accumulated amount (in the token's smallest unit) before settlement is triggered.
 * @property timeoutMs - Maximum time in milliseconds to wait for an operation before timing out.
 */
export interface AgentConfig {
  agentId: string;
  accountAddress: string;
  rpcEndpoint: string;
  settlementThreshold: bigint;
  timeoutMs: number;
}

/**
 * Audit record for a single relayer execution.
 *
 * Status transitions: `PENDING` → `VERIFIED` on successful verification,
 * or `PENDING` → `FAILED` on error. `receipt` is populated once a payment
 * receipt has been produced and attached to the record.
 *
 * @property id - Unique identifier for the execution.
 * @property status - Current lifecycle state of the execution.
 * @property timestamp - Unix timestamp (seconds) when the execution was recorded.
 * @property payloadDigest - Hash of the request payload used for integrity checks.
 * @property receipt - Optional payment receipt associated with the execution.
 */
export interface ExecutionRecord {
  id: string;
  status: "PENDING" | "VERIFIED" | "FAILED";
  timestamp: number;
  payloadDigest: string;
  receipt?: X402Receipt;
}
