/**
 * Core Type Definitions for kite-x402-gas-relayer
 * Compatible with KiteAI x402 Protocol Specifications (eip155:2368)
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

export interface X402Receipt {
  receiptId: string;
  payer: string;
  payee: string;
  amount: bigint;
  signature: string;
  timestamp: number;
  blockNumber?: number;
}

export interface AgentConfig {
  agentId: string;
  accountAddress: string;
  rpcEndpoint: string;
  settlementThreshold: bigint;
  timeoutMs: number;
}

export interface ExecutionRecord {
  id: string;
  status: "PENDING" | "VERIFIED" | "FAILED";
  timestamp: number;
  payloadDigest: string;
  receipt?: X402Receipt;
}

// Compile-time edge-case assertions (erased at runtime).
type Assert<T extends true> = T;
type IsExact<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2
  ? true
  : false;

// The x402 scheme must remain a literal, not a widened string.
export type _SchemeIsLiteral = Assert<IsExact<X402PaymentRequirement["scheme"], "x402">>;

// Network must be restricted to the two supported Kite networks.
export type _NetworkIsUnion = Assert<
  IsExact<X402PaymentRequirement["network"], "kite-testnet" | "kite-mainnet">
>;

// Receipt must stay optional on execution records.
export type _ReceiptIsOptional = Assert<
  IsExact<undefined extends ExecutionRecord["receipt"] ? true : false, true>
>;

// Status must remain the strict three-state union.
export type _StatusIsUnion = Assert<
  IsExact<ExecutionRecord["status"], "PENDING" | "VERIFIED" | "FAILED">
>;
