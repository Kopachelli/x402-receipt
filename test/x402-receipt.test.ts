import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  decodePaymentRequired, decodePaymentSignature, decimalToAtomic,
  verifyPayment, verifySettlement, verifyPaymentFlow,
  isEvmAddress, isCaip2, isValidAddressFor,
} from '../dist/esm/index.js';

const PAY_TO = '0x347e7ac80551F0274dC8D9B94470F27ab147bEa2';
const PAYER = '0xc9c7b38C0942914fC8EA12063BC92dcd3b581670';
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';

function b64(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString('base64');
}

const requiredHeader = b64({
  x402Version: 2,
  accepts: [{
    scheme: 'exact',
    network: 'eip155:8453',
    maxAmountRequired: '0.005',
    asset: USDC_BASE,
    payTo: PAY_TO,
    resource: 'https://api.example.com/v1/x',
  }],
});

function signatureHeader(overrides: Record<string, unknown> = {}) {
  return b64({
    x402Version: 2,
    paymentPayload: {
      x402Version: 2,
      scheme: 'exact',
      network: 'eip155:8453',
      payload: {
        signature: '0x' + 'ab'.repeat(65),
        authorization: {
          from: PAYER,
          to: PAY_TO,
          value: '5000',
          validAfter: '0',
          validBefore: String(Math.floor(Date.now() / 1000) + 3600),
          nonce: 'a'.repeat(32),
        },
        ...overrides,
      },
    },
  });
}

test('decodePaymentRequired normalizes v2 accepts', () => {
  const r = decodePaymentRequired(requiredHeader);
  assert.equal(r.x402Version, 2);
  assert.equal(r.accepts.length, 1);
  assert.equal(r.accepts[0].maxAmountRequired, '0.005');
  assert.equal(r.accepts[0].payTo, PAY_TO);
});

test('decodePaymentSignature unwraps v2 paymentPayload', () => {
  const s = decodePaymentSignature(signatureHeader());
  assert.equal(s.scheme, 'exact');
  assert.equal(s.network, 'eip155:8453');
  assert.ok(s.payload.authorization);
});

test('verifyPayment passes a well-formed exact payment', () => {
  const required = decodePaymentRequired(requiredHeader);
  const sig = decodePaymentSignature(signatureHeader());
  const v = verifyPayment(required, sig);
  assert.equal(v.ok, true, JSON.stringify(v.checks.filter((c) => !c.ok)));
});

test('verifyPayment fails when payTo mismatches', () => {
  const required = decodePaymentRequired(requiredHeader);
  const sig = decodePaymentSignature(signatureHeader({
    authorization: {
      from: PAYER, to: '0x000000000000000000000000000000000000dEaD',
      value: '5000', validAfter: '0',
      validBefore: String(Math.floor(Date.now() / 1000) + 3600), nonce: 'a'.repeat(32),
    },
  }));
  const v = verifyPayment(required, sig);
  assert.equal(v.ok, false);
  assert.ok(v.checks.some((c) => c.name === 'authorization-to' && !c.ok));
});

test('verifyPayment fails when amount exceeds requirement', () => {
  const required = decodePaymentRequired(requiredHeader);
  const sig = decodePaymentSignature(signatureHeader({
    authorization: {
      from: PAYER, to: PAY_TO, value: '5001', validAfter: '0',
      validBefore: String(Math.floor(Date.now() / 1000) + 3600), nonce: 'a'.repeat(32),
    },
  }));
  const v = verifyPayment(required, sig);
  assert.equal(v.ok, false);
  assert.ok(v.checks.some((c) => c.name === 'authorization-value' && !c.ok));
});

test('verifyPayment fails on expired authorization window', () => {
  const required = decodePaymentRequired(requiredHeader);
  const past = Math.floor(Date.now() / 1000) - 7200;
  const sig = decodePaymentSignature(signatureHeader({
    authorization: {
      from: PAYER, to: PAY_TO, value: '5000', validAfter: '0',
      validBefore: String(past), nonce: 'a'.repeat(32),
    },
  }));
  const v = verifyPayment(required, sig);
  assert.equal(v.ok, false);
  assert.ok(v.checks.some((c) => c.name === 'authorization-window' && !c.ok));
});

test('verifyPayment fails on scheme/network mismatch', () => {
  const required = decodePaymentRequired(requiredHeader);
  const sig = decodePaymentSignature(signatureHeader());
  (sig as any).network = 'eip155:1';
  const v = verifyPayment(required, sig);
  assert.equal(v.ok, false);
  assert.ok(v.checks.some((c) => c.name === 'requirement-match' && !c.ok));
});

test('decimalToAtomic handles decimal strings exactly', () => {
  assert.equal(decimalToAtomic('0.005', 6), 5000n);
  assert.equal(decimalToAtomic('1.5', 6), 1500000n);
  assert.equal(decimalToAtomic('0.000001', 6), 1n);
  assert.throws(() => decimalToAtomic('0.0000001', 6));
});

test('verifySettlement checks success shape', () => {
  const required = decodePaymentRequired(requiredHeader);
  const good = verifySettlement(required, {
    success: true, transaction: '0x' + 'cd'.repeat(32), payer: PAYER, network: 'eip155:8453',
  });
  assert.equal(good.ok, true, JSON.stringify(good.checks));
  const bad = verifySettlement(required, { success: false, errorReason: 'insufficient_funds' });
  assert.equal(bad.ok, false);
});

test('verifyPaymentFlow end-to-end from headers', () => {
  const flow = verifyPaymentFlow({
    paymentRequiredHeader: requiredHeader,
    paymentSignatureHeader: signatureHeader(),
    settlement: { success: true, transaction: '0x' + 'ef'.repeat(32), payer: PAYER, network: 'eip155:8453' },
  });
  assert.equal(flow.ok, true, JSON.stringify(flow));
});

test('address validators', () => {
  assert.ok(isEvmAddress(PAY_TO));
  assert.ok(isCaip2('eip155:8453'));
  assert.ok(isValidAddressFor('eip155:8453', PAY_TO));
  assert.ok(!isEvmAddress('not-an-address'));
});
