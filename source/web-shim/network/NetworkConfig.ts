/**
 * Multi-network dual-mode configuration for the Daedalus web shim.
 *
 * Four networks, each usable in two modes:
 *   - `full-node`:     sovereign local `cardano-bean@<net>` via its N2C
 *                      Unix socket (zero outbound network from bean-wallet).
 *   - `light-kalxas`:  instant read proxy backed by a Kalxas indexer.
 *
 * Mainnet is the only network whose hot-wallet default is off
 * (hardware/watch-only wallets only); the testnets and QuantumDingo
 * default to hot wallets on. QuantumDingo (magic 165) is the
 * post-quantum SLH-DSA network — see PqSlhDsaAdapter.
 */

export type NetworkId = 'mainnet' | 'preprod' | 'preview' | 'quantum-dingo';
export type NetworkMode = 'full-node' | 'light-kalxas';
export type SignatureScheme = 'ed25519' | 'slh-dsa';

export interface NetworkInfo {
  id: NetworkId;
  label: string;
  magic: number;
  signatureScheme: SignatureScheme;
  hotWalletsDefault: boolean;
  kalxasBase: string;
  faucetApiBase?: string;
  badge?: string;
  nodeService: string;
  nodeSocket: string;
  nodeStatusFile: string;
  beanSocket: string;
  stateDir: string;
  walletDir: string;
}

export interface NetworkSelection {
  network: NetworkId;
  mode: NetworkMode;
}

export const NETWORK_IDS: readonly NetworkId[] = [
  'mainnet',
  'preprod',
  'preview',
  'quantum-dingo',
] as const;

export const NETWORK_MODES: readonly NetworkMode[] = [
  'full-node',
  'light-kalxas',
] as const;

export const DEFAULT_NETWORK: NetworkId = 'mainnet';
export const DEFAULT_MODE: NetworkMode = 'full-node';

/** ROCK Pi 4B budget: 3.7 GiB RAM fits Mainnet + at most one local testnet node. */
export const ROCK_PI_4B_RAM_GIB = 3.7;
export const DEFAULT_MAX_CONCURRENT_LOCAL_NODES = 2;
export const MAX_CONCURRENT_LOCAL_NODES_CEILING = 4;

function defineNetwork(info: NetworkInfo): NetworkInfo {
  return Object.freeze(info);
}

export const NETWORKS: Readonly<Record<NetworkId, NetworkInfo>> = Object.freeze({
  mainnet: defineNetwork({
    id: 'mainnet',
    label: 'Mainnet',
    magic: 764824073,
    signatureScheme: 'ed25519',
    hotWalletsDefault: false,
    kalxasBase: 'https://mainnet.kalxas.rest/api/v1',
    nodeService: 'cardano-bean-mainnet.service',
    nodeSocket: '/run/cardano-bean-mainnet/node.socket',
    nodeStatusFile: '/run/cardano-bean-mainnet/status.json',
    beanSocket: '/run/bean-wallet-mainnet/http.sock',
    stateDir: '/var/lib/cardano-bean/mainnet',
    walletDir: '/var/lib/bean-wallet/mainnet',
  }),
  preprod: defineNetwork({
    id: 'preprod',
    label: 'Preprod',
    magic: 1,
    signatureScheme: 'ed25519',
    hotWalletsDefault: true,
    kalxasBase: 'https://preprod.kalxas.rest/api/v1',
    nodeService: 'cardano-bean-preprod.service',
    nodeSocket: '/run/cardano-bean-preprod/node.socket',
    nodeStatusFile: '/run/cardano-bean-preprod/status.json',
    beanSocket: '/run/bean-wallet-preprod/http.sock',
    stateDir: '/var/lib/cardano-bean/preprod',
    walletDir: '/var/lib/bean-wallet/preprod',
  }),
  preview: defineNetwork({
    id: 'preview',
    label: 'Preview',
    magic: 2,
    signatureScheme: 'ed25519',
    hotWalletsDefault: true,
    kalxasBase: 'https://preview.kalxas.rest/api/v1',
    nodeService: 'cardano-bean-preview.service',
    nodeSocket: '/run/cardano-bean-preview/node.socket',
    nodeStatusFile: '/run/cardano-bean-preview/status.json',
    beanSocket: '/run/bean-wallet-preview/http.sock',
    stateDir: '/var/lib/cardano-bean/preview',
    walletDir: '/var/lib/bean-wallet/preview',
  }),
  'quantum-dingo': defineNetwork({
    id: 'quantum-dingo',
    label: 'QuantumDingo',
    magic: 165,
    signatureScheme: 'slh-dsa',
    hotWalletsDefault: true,
    kalxasBase: 'https://index.kalxas.com/qd-scan/api/v1',
    faucetApiBase: 'https://quantum-dingo.uplc.dev',
    badge: 'POST-QUANTUM · SLH-DSA',
    nodeService: 'cardano-bean-quantum-dingo.service',
    nodeSocket: '/run/cardano-bean-quantum-dingo/node.socket',
    nodeStatusFile: '/run/cardano-bean-quantum-dingo/status.json',
    beanSocket: '/run/bean-wallet-quantum-dingo/http.sock',
    stateDir: '/var/lib/cardano-bean/quantum-dingo',
    walletDir: '/var/lib/bean-wallet/quantum-dingo',
  }),
});

export function isNetworkId(value: unknown): value is NetworkId {
  return (
    typeof value === 'string' &&
    (NETWORK_IDS as readonly string[]).includes(value)
  );
}

export function isNetworkMode(value: unknown): value is NetworkMode {
  return (
    typeof value === 'string' &&
    (NETWORK_MODES as readonly string[]).includes(value)
  );
}

export function getNetwork(id: NetworkId): NetworkInfo {
  return NETWORKS[id];
}

export function modeLabel(mode: NetworkMode): string {
  return mode === 'full-node' ? 'Full Node' : 'Light · Kalxas';
}

export function modeDescription(mode: NetworkMode): string {
  return mode === 'full-node'
    ? 'Full Node (Sovereign)'
    : 'Light Wallet (Kalxas)';
}

export function isPostQuantum(id: NetworkId): boolean {
  return NETWORKS[id].signatureScheme === 'slh-dsa';
}

/**
 * Concurrent-local-node budget for a board of `totalRamGib` GiB.
 * 3.7 GiB (ROCK Pi 4B) allows 2; boards with 8 GiB+ may raise it to 4.
 * Light-kalxas mode runs no local node and never counts against it.
 */
export function resolveMaxConcurrentLocalNodes(totalRamGib: number): number {
  if (!Number.isFinite(totalRamGib) || totalRamGib <= 0) {
    throw new Error(`Invalid total RAM: ${totalRamGib}`);
  }
  if (totalRamGib < 6) {
    return DEFAULT_MAX_CONCURRENT_LOCAL_NODES;
  }
  return MAX_CONCURRENT_LOCAL_NODES_CEILING;
}

export function assertWithinRamBudget(
  selections: readonly NetworkSelection[],
  totalRamGib: number = ROCK_PI_4B_RAM_GIB,
  maxConcurrent: number = resolveMaxConcurrentLocalNodes(totalRamGib)
): number {
  const running = selections.filter((s) => s.mode === 'full-node').length;
  if (running > maxConcurrent) {
    throw new Error(
      `RAM budget exceeded on a ${totalRamGib} GiB board: ` +
        `${running} concurrent full nodes > max ${maxConcurrent}. ` +
        'Use light-kalxas mode for the additional networks.'
    );
  }
  return running;
}

interface EnvLike {
  network?: unknown;
  mode?: unknown;
  networkMode?: unknown;
  defaultMode?: unknown;
  [key: string]: unknown;
}

/** Initial selection from `__BEAN_ENV__` / `window.environment`, else defaults. */
export function initialSelection(env?: EnvLike | null): NetworkSelection {
  const source: EnvLike = env || {};
  const network = isNetworkId(source.network)
    ? source.network
    : DEFAULT_NETWORK;
  const rawMode = source.defaultMode ?? source.networkMode ?? source.mode;
  const mode = isNetworkMode(rawMode) ? rawMode : DEFAULT_MODE;
  return { network, mode };
}

export function validateSelection(selection: NetworkSelection): NetworkSelection {
  if (!isNetworkId(selection?.network)) {
    throw new Error(`Unknown network: ${String(selection?.network)}`);
  }
  if (!isNetworkMode(selection?.mode)) {
    throw new Error(`Unknown mode: ${String(selection?.mode)}`);
  }
  return selection;
}
