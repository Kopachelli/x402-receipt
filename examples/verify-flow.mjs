// Server side: build the 402 challenge, then verify what comes back.
import { verifyPaymentFlow, verifySettlement } from '../dist/esm/index.js';

// What your facilitator returned after settlement
const settlement = {
  success: true,
  transaction: '0x' + 'ab'.repeat(32),
  network: 'eip155:8453',
  payer: '0xc9c7b38C0942914fC8EA12063BC92dcd3b581670',
};

// Headers as received on the retried paid request (base64 JSON)
const paymentRequired = Buffer.from(JSON.stringify({
  x402Version: 2,
  accepts: [{
    scheme: 'exact', network: 'eip155:8453', maxAmountRequired: '0.005',
    asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    payTo: '0x347e7ac80551F0274dC8D9B94470F27ab147bEa2',
  }],
})).toString('base64');

const paymentSignature = Buffer.from(JSON.stringify({
  x402Version: 2,
  paymentPayload: {
    x402Version: 2, scheme: 'exact', network: 'eip155:8453',
    payload: {
      signature: '0x' + 'cd'.repeat(65),
      authorization: {
        from: '0xc9c7b38C0942914fC8EA12063BC92dcd3b581670',
        to: '0x347e7ac80551F0274dC8D9B94470F27ab147bEa2',
        value: '5000', validAfter: '0',
        validBefore: String(Math.floor(Date.now() / 1000) + 3600),
        nonce: 'a'.repeat(32),
      },
    },
  },
})).toString('base64');

const result = verifyPaymentFlow({
  paymentRequiredHeader: paymentRequired,
  paymentSignatureHeader: paymentSignature,
  settlement,
});

console.log('ok:', result.ok);
for (const c of [...(result.payment?.checks ?? []), ...(result.settlement?.checks ?? [])]) {
  console.log(` ${c.ok ? '✓' : '✗'} ${c.name}${c.detail ? ` — ${c.detail}` : ''}`);
}
