/**
 * QuantumDingo SLH-DSA post-quantum adapter metadata.
 *
 * QuantumDingo (magic 165, Dijkstra era) signs with SLH-DSA (FIPS 205)
 * instead of Ed25519. Witnesses are far larger than Ed25519's 64 bytes
 * (~16–30 KB per signing key set), and no shipping Ledger/Trezor
 * firmware signs SLH-DSA — QD wallets are therefore created and signed
 * by the local SLH-DSA vault in bean-wallet, never by an Ed25519
 * hardware device. This module only carries that honest metadata; it
 * performs no signing itself.
 */
import {
  getNetwork,
  isPostQuantum,
  type NetworkId,
  type NetworkSelection,
} from './NetworkConfig';

export const QUANTUM_DINGO_ID: NetworkId = 'quantum-dingo';
export const QUANTUM_DINGO_MAGIC = 165;
export const PQ_BADGE = 'POST-QUANTUM · SLH-DSA';
export const SLH_DSA_PARAMETER_SET = 'SLH-DSA-SHA2-128s (FIPS 205)';
export const ERA_TAG = 'dijkstra';

/** Per-key witness estimate range in bytes (~16–30 KB). */
export const WITNESS_MIN_BYTES = 16 * 1024;
export const WITNESS_MAX_BYTES = 30 * 1024;
export const ED25519_WITNESS_BYTES = 64;

export const HARDWARE_WALLET_NOTICE =
  'Ledger and Trezor Ed25519 hardware wallets cannot sign SLH-DSA. ' +
  'QuantumDingo uses the local SLH-DSA vault instead.';

export interface PqDescriptor {
  network: NetworkId;
  magic: number;
  badge: string;
  signatureScheme: 'slh-dsa';
  parameterSet: string;
  era: string;
  witnessMinBytes: number;
  witnessMaxBytes: number;
  ed25519WitnessBytes: number;
  ledgerCompatible: boolean;
  trezorCompatible: boolean;
  localVault: boolean;
  hardwareWalletNotice: string;
}

export function isSlhDsaNetwork(id: NetworkId): boolean {
  return isPostQuantum(id);
}

/** SLH-DSA descriptor for QuantumDingo, or null on Ed25519 networks. */
export function getPqDescriptor(id: NetworkId): PqDescriptor | null {
  if (!isSlhDsaNetwork(id)) {
    return null;
  }
  const info = getNetwork(id);
  return {
    network: id,
    magic: info.magic,
    badge: PQ_BADGE,
    signatureScheme: 'slh-dsa',
    parameterSet: SLH_DSA_PARAMETER_SET,
    era: ERA_TAG,
    witnessMinBytes: WITNESS_MIN_BYTES,
    witnessMaxBytes: WITNESS_MAX_BYTES,
    ed25519WitnessBytes: ED25519_WITNESS_BYTES,
    ledgerCompatible: false,
    trezorCompatible: false,
    localVault: true,
    hardwareWalletNotice: HARDWARE_WALLET_NOTICE,
  };
}

/**
 * Estimated witness bytes for `signingKeys` SLH-DSA keys:
 * linear in the key count, clamped to the ~16–30 KB per-key range.
 */
export function estimateWitnessSizeBytes(signingKeys: number): number {
  if (!Number.isInteger(signingKeys) || signingKeys < 1) {
    throw new Error(`signingKeys must be a positive integer, got ${signingKeys}`);
  }
  return signingKeys * WITNESS_MIN_BYTES;
}

export function estimateEd25519WitnessSizeBytes(signingKeys: number): number {
  if (!Number.isInteger(signingKeys) || signingKeys < 1) {
    throw new Error(`signingKeys must be a positive integer, got ${signingKeys}`);
  }
  return signingKeys * ED25519_WITNESS_BYTES;
}

/** Why QD cannot use the usual hardware wallets, in one honest sentence. */
export function hardwareWalletNotice(id: NetworkId): string {
  return isSlhDsaNetwork(id) ? HARDWARE_WALLET_NOTICE : '';
}

/** Status descriptor shown next to the network pill on QuantumDingo. */
export function formatPqStatusDescriptor(id: NetworkId): string {
  const descriptor = getPqDescriptor(id);
  if (!descriptor) {
    return '';
  }
  return (
    `${descriptor.badge} · ${descriptor.parameterSet} · era ${descriptor.era} · ` +
    `witness ~${Math.round(descriptor.witnessMinBytes / 1024)}–` +
    `${Math.round(descriptor.witnessMaxBytes / 1024)} KB (Ed25519: 64 B)`
  );
}

export function formatStatusDescriptor(selection: NetworkSelection): string {
  const info = getNetwork(selection.network);
  const base = `${info.label} · magic ${info.magic}`;
  const pq = formatPqStatusDescriptor(selection.network);
  return pq ? `${base} · ${pq}` : base;
}
