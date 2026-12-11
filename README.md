# x402-receipt

[![npm](https://img.shields.io/npm/v/x402-receipt)](https://www.npmjs.com/package/x402-receipt) [![minzip](https://img.shields.io/bundlephobia/minzip/x402-receipt)](https://bundlephobia.com/package/x402-receipt) [![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](https://www.npmjs.com/package/x402-receipt?activeTab=dependencies)

Verify x402 payment artifacts before you trust them. Decode `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` headers, cross-check scheme, network, amount, and payTo; validate EIP-3009 authorization fields; sanity-check facilitator settlement responses. Zero dependencies, edge-safe.

Built by someone who runs a paid x402 API fleet — this is the check we wish every client ran before treating a `200` as "paid".

```ts
import { verifyPaymentFlow } from 'x402-receipt';

const result = verifyPaymentFlow({
  paymentRequiredHeader: req.headers.get('payment-required') ?? undefined,
  paymentSignatureHeader: req.headers.get('payment-signature') ?? undefined,
  settlement: facilitatorResponse, // what the facilitator returned
});

if (!result.ok) {
  // Don't serve the resource. result.payment.checks / result.settlement.checks
  // tell you exactly which invariant broke.
}
```

## What it checks

| Check | What it catches |
|---|---|
| `requirement-match` | Signature scheme/network isn't in the server's accepts list |
| `caip2-network` | Malformed network identifier |
| `payto-valid` / `authorization-to` | Payment directed at the wrong address |
| `authorization-value` | Atomic value ≠ required amount (catches decimal/atomic confusion) |
| `authorization-window` | Expired or not-yet-valid EIP-3009 authorization |
| `evm-signature-shape` | Truncated/malformed 65-byte signature |
| `settlement-success` + `transaction-present` | Facilitator said no, or returned no tx |
| `payer-valid`, `network-accepted` | Settlement payer/network inconsistent with requirements |

## Honest limits

- **Structural verification, not cryptographic.** The EIP-712/EIP-3009 signature itself is verified by the facilitator during settlement — re-verifying it client-side needs secp256k1 recovery, deliberately out of scope for a zero-dep package. Pair `verifyPayment` (before trusting the payload) with `verifySettlement` (after settlement).
- `exact` scheme on `eip155:*` and `solana:*` is covered; other schemes/networks get generic checks.
- Known-asset decimals table covers major USDC deployments; pass `decimals` for anything else.

## API

```ts
decodePaymentRequired(header) → { x402Version, accepts[] }
decodePaymentSignature(header) → { x402Version, scheme, network, payload }
verifyPayment(required, signature, opts?) → PaymentVerification
verifySettlement(required|accept, settlement, opts?) → PaymentVerification
verifyPaymentFlow({ headers..., settlement? }) → { payment?, settlement?, ok }
decimalToAtomic('0.005', 6) → 5000n
isEvmAddress / isSolanaAddress / isCaip2 / isValidAddressFor
```

## Install

```sh
npm install x402-receipt
```

## Related packages

- [httpsig-js](https://github.com/Kopachelli/httpsig-js) — HTTP message signatures
- [effect-ledger](https://github.com/Kopachelli/effect-ledger) — exactly-once execution

All by the same author; zero dependencies, MIT.
