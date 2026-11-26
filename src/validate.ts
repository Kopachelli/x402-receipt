/** Address/network sanity checks. No crypto — structural validity only. */

const EVM_RE = /^0x[0-9a-fA-F]{40}$/;
const CAIP2_RE = /^[a-z0-9-]+:[a-zA-Z0-9._-]+$/; // eip155:8453, solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp
const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;

export function isEvmAddress(s: string): boolean {
  return EVM_RE.test(s);
}

export function isSolanaAddress(s: string): boolean {
  return BASE58_RE.test(s);
}

export function isCaip2(network: string): boolean {
  return CAIP2_RE.test(network);
}

export function isEvmTxHash(s: string): boolean {
  return TX_HASH_RE.test(s);
}

/** Best-effort address check per CAIP-2 namespace. */
export function isValidAddressFor(network: string, address: string): boolean {
  const ns = network.split(':')[0];
  if (ns === 'eip155') return isEvmAddress(address);
  if (ns === 'solana') return isSolanaAddress(address);
  // Unknown namespace: require non-empty printable string.
  return address.length > 0 && address.length <= 128 && !/\s/.test(address);
}

/** Known token decimals for common x402 assets. */
const KNOWN_DECIMALS: Record<string, number> = {
  '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913': 6, // USDC Base
  '0x036cbd53842c5426634e7929541ec2318f3dcf7e': 6, // USDC Base (checksummed variant)
  '0xaf88d065e77c8cc2239327c5edb3a432268e5831': 6, // USDC Arbitrum
  '0x3c499c542cef5e3811e1192ce70d8cc03d5c3359': 6, // USDC Polygon
  '0xusdceeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee': 6,
};

export function decimalsForAsset(asset?: string): number | undefined {
  if (!asset) return undefined;
  return KNOWN_DECIMALS[asset.toLowerCase()] ?? KNOWN_DECIMALS[asset];
}
