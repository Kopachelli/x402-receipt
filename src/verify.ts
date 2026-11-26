import type {
  X402Required, X402Requirement, X402Signature, X402Settlement,
  Eip3009Authorization, CheckResult, PaymentVerification, VerifyPaymentOptions,
} from './types.js';
import { isCaip2, isValidAddressFor, decimalsForAsset } from './validate.js';

function b64json(header: string): any {
  // Headers may arrive raw-base64 or already-decoded depending on client.
  const trimmed = header.trim();
  if (trimmed.startsWith('{')) return JSON.parse(trimmed);
  const bin = atob(trimmed);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

/** Decode a PAYMENT-REQUIRED header (v1 or v2 shape) into normalized form. */
export function decodePaymentRequired(header: string): X402Required {
  const raw = b64json(header);
  const acceptsRaw = raw.accepts ?? (raw.paymentRequirements ? [raw.paymentRequirements] : []);
  const accepts: X402Requirement[] = (acceptsRaw as any[]).map((a) => ({
    scheme: a.scheme,
    network: a.network,
    maxAmountRequired: String(a.maxAmountRequired ?? a.amount ?? ''),
    payTo: a.payTo ?? a.pay_to ?? '',
    asset: a.asset,
    resource: a.resource,
    description: a.description,
  }));
  return { x402Version: raw.x402Version ?? 2, accepts };
}

/** Decode a PAYMENT-SIGNATURE header into normalized form. */
export function decodePaymentSignature(header: string): X402Signature {
  const raw = b64json(header);
  // v2 nests under paymentPayload; v1 is flat.
  const p = raw.paymentPayload ?? raw;
  return {
    x402Version: raw.x402Version ?? p.x402Version ?? 1,
    scheme: p.scheme,
    network: p.network,
    payload: p.payload ?? {},
  };
}

/** Parse "0.005" decimal string to atomic units as bigint. */
export function decimalToAtomic(amount: string, decimals: number): bigint {
  const m = amount.trim().match(/^(\d+)(?:\.(\d+))?$/);
  if (!m) throw new Error(`invalid decimal amount: ${amount}`);
  const intPart = m[1].replace(/^0+/, '') || '0';
  const frac = (m[2] ?? '').padEnd(decimals, '0').slice(0, decimals);
  // Reject precision loss beyond `decimals`.
  if ((m[2] ?? '').length > decimals && /[1-9]/.test((m[2] ?? '').slice(decimals))) {
    throw new Error(`amount ${amount} exceeds ${decimals} decimals`);
  }
  return BigInt(intPart) * 10n ** BigInt(decimals) + BigInt(frac || '0');
}

function extractAuthorization(payload: Record<string, unknown>): Eip3009Authorization | null {
  const auth = (payload.authorization ?? payload.auth) as Record<string, unknown> | undefined;
  if (!auth) return null;
  const g = (k: string) => (auth[k] ?? auth[k.replace(/[A-Z]/g, (c) => '_' + c.toLowerCase())] ?? '') as string;
  return {
    from: String(g('from')),
    to: String(g('to')),
    value: String(g('value')),
    validAfter: String(g('validAfter')),
    validBefore: String(g('validBefore')),
    nonce: String(g('nonce')),
  };
}

/**
 * Cross-check a decoded PAYMENT-SIGNATURE against the server's
 * PAYMENT-REQUIRED accepts list. Structural verification only — the
 * EIP-712/EIP-3009 signature itself is verified by the facilitator; pair
 * this with verifySettlement on the facilitator's response.
 */
export function verifyPayment(
  required: X402Required,
  signature: X402Signature,
  options: VerifyPaymentOptions = {},
): PaymentVerification {
  const checks: CheckResult[] = [];
  const push = (name: string, ok: boolean, detail?: string) => checks.push({ name, ok, detail });

  // 1. Find a matching requirement on scheme + network.
  const matched = required.accepts.find(
    (a) => a.scheme === signature.scheme && a.network === signature.network,
  );
  push('requirement-match', !!matched,
    matched ? `${signature.scheme} on ${signature.network}` : `no accept entry for ${signature.scheme}/${signature.network}`);

  // 2. Network is CAIP-2.
  push('caip2-network', isCaip2(signature.network), signature.network);

  // 3. PayTo address is valid for the network.
  if (matched) {
    const payTo = options.expectedPayTo ?? matched.payTo;
    push('payto-valid', isValidAddressFor(signature.network, payTo), payTo);
  }

  // 4. Scheme-specific payload checks.
  const decimals = options.decimals ?? (matched?.asset ? decimalsForAsset(matched.asset) : undefined);
  const nowSec = Math.floor((options.now ?? Date.now)() / 1000);

  if (signature.scheme === 'exact') {
    const ns = signature.network.split(':')[0];
    if (ns === 'eip155') {
      const sig = signature.payload.signature;
      push('evm-signature-shape', typeof sig === 'string' && /^0x[0-9a-fA-F]{130}$/.test(sig),
        typeof sig === 'string' ? `${sig.length} chars` : 'missing');
      const auth = extractAuthorization(signature.payload);
      if (auth) {
        push('authorization-to', matched ? auth.to.toLowerCase() === (options.expectedPayTo ?? matched.payTo).toLowerCase() : isValidAddressFor(signature.network, auth.to), auth.to);
        push('authorization-from', isValidAddressFor(signature.network, auth.from), auth.from);
        if (matched && decimals !== undefined) {
          try {
            const requiredAtomic = decimalToAtomic(matched.maxAmountRequired, decimals);
            const authValue = BigInt(auth.value);
            push('authorization-value', authValue === requiredAtomic,
              `auth=${auth.value} required=${requiredAtomic} (atomic)`);
          } catch (e: any) {
            push('authorization-value', false, String(e?.message ?? e));
          }
        }
        const va = Number(auth.validAfter);
        const vb = Number(auth.validBefore);
        push('authorization-window',
          Number.isFinite(va) && Number.isFinite(vb) && va <= nowSec + 300 && vb > nowSec,
          `valid ${va}..${vb}, now ${nowSec}`);
        push('authorization-nonce', /^[0-9a-fA-F]{32}$/.test(auth.nonce.replace(/^0x/, '')) || auth.nonce.length >= 32, auth.nonce.slice(0, 18) + '…');
      } else {
        push('authorization-present', false, 'no authorization object in payload');
      }
    } else if (ns === 'solana') {
      const txSig = signature.payload.transaction ?? signature.payload.signature;
      push('solana-tx-shape', typeof txSig === 'string' && /^[1-9A-HJ-NP-Za-km-z]{80,90}$/.test(txSig), 'base58 signature');
    }
  }

  return { ok: checks.every((c) => c.ok), checks, matched };
}

/** Sanity-check a facilitator settlement response against what was required. */
export function verifySettlement(
  required: X402Required | X402Requirement | undefined,
  settlement: X402Settlement,
  options: VerifyPaymentOptions = {},
): PaymentVerification {
  const checks: CheckResult[] = [];
  const push = (name: string, ok: boolean, detail?: string) => checks.push({ name, ok, detail });

  push('settlement-success', settlement.success === true,
    settlement.success ? 'ok' : `${settlement.errorReason ?? 'failed'}: ${settlement.errorMessage ?? ''}`.slice(0, 120));
  if (!settlement.success) return { ok: false, checks };

  push('transaction-present', typeof settlement.transaction === 'string' && settlement.transaction.length > 0,
    settlement.transaction?.slice(0, 20));
  if (settlement.payer) {
    const network = settlement.network ?? (Array.isArray((required as X402Required)?.accepts) ? (required as X402Required).accepts[0]?.network : (required as X402Requirement)?.network) ?? '';
    push('payer-valid', isValidAddressFor(network, settlement.payer), settlement.payer);
  }
  if (settlement.network) push('caip2-network', isCaip2(settlement.network), settlement.network);

  // If we know the requirement, confirm network appears in accepts.
  const reqs = Array.isArray((required as X402Required)?.accepts)
    ? (required as X402Required).accepts
    : required ? [required as X402Requirement] : [];
  if (reqs.length && settlement.network) {
    push('network-accepted', reqs.some((r) => r.network === settlement.network), settlement.network);
  }
  return { ok: checks.every((c) => c.ok), checks };
}

/** Convenience: verify signature + settlement together from raw headers. */
export function verifyPaymentFlow(input: {
  paymentRequiredHeader?: string;
  paymentSignatureHeader?: string;
  settlement?: X402Settlement;
  options?: VerifyPaymentOptions;
}): { payment?: PaymentVerification; settlement?: PaymentVerification; ok: boolean } {
  const out: { payment?: PaymentVerification; settlement?: PaymentVerification; ok: boolean } = { ok: true };
  let required: X402Required | undefined;
  let signature: X402Signature | undefined;
  try {
    if (input.paymentRequiredHeader) required = decodePaymentRequired(input.paymentRequiredHeader);
  } catch (e: any) {
    out.ok = false;
    out.payment = { ok: false, checks: [{ name: 'decode-required', ok: false, detail: String(e?.message ?? e) }] };
    return out;
  }
  try {
    if (input.paymentSignatureHeader) signature = decodePaymentSignature(input.paymentSignatureHeader);
  } catch (e: any) {
    out.ok = false;
    out.payment = { ok: false, checks: [{ name: 'decode-signature', ok: false, detail: String(e?.message ?? e) }] };
    return out;
  }
  if (required && signature) {
    out.payment = verifyPayment(required, signature, input.options);
    if (!out.payment.ok) out.ok = false;
  }
  if (input.settlement) {
    out.settlement = verifySettlement(required, input.settlement, input.options);
    if (!out.settlement.ok) out.ok = false;
  }
  return out;
}
