/** Normalized x402 v1 requirement (superset of v2 fields we check). */
export interface X402Requirement {
  scheme: string;
  network: string;
  /** Decimal amount the server demands, e.g. "0.005". */
  maxAmountRequired: string;
  payTo: string;
  asset?: string;
  resource?: string;
  description?: string;
}

export interface X402Required {
  x402Version: number;
  accepts: X402Requirement[];
}

export interface X402Signature {
  x402Version: number;
  scheme: string;
  network: string;
  payload: Record<string, unknown>;
}

/** Facilitator settlement response (v1 SettleResponse shape). */
export interface X402Settlement {
  success: boolean;
  errorReason?: string;
  errorMessage?: string;
  payer?: string;
  transaction?: string;
  network?: string;
}

/** EIP-3009 authorization carried in exact-scheme EVM payloads. */
export interface Eip3009Authorization {
  from: string;
  to: string;
  value: string;
  validAfter: string;
  validBefore: string;
  nonce: string;
}

export interface CheckResult {
  name: string;
  ok: boolean;
  detail?: string;
}

export interface VerifyPaymentOptions {
  /** Expected recipient override; defaults to requirement.payTo. */
  expectedPayTo?: string;
  /** Decimals for the asset; auto-detected for known USDC deployments. */
  decimals?: number;
  /** Current time, epoch seconds. Default Date.now()/1000. */
  now?: () => number;
}

export interface PaymentVerification {
  ok: boolean;
  checks: CheckResult[];
  /** The requirement the signature was matched against, if any. */
  matched?: X402Requirement;
}
