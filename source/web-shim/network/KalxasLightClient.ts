/**
 * Kalxas light-wallet read adapter.
 *
 * Adapts the Cardanoscan-compatible Kalxas REST surface
 * (`GET /block/latest`, `GET /epoch`, `GET /address/{addr}`,
 * `GET /transaction/{hash}`, `GET /pool/list`) plus the QuantumDingo
 * `/api/status` endpoint into the network-info/tip shape the web shim
 * consumes. Light mode deliberately reports `syncProgress: 100`: the
 * indexer is always at its own tip, and no Pi RAM is spent syncing.
 *
 * Security: every request URL is checked against a strict per-network
 * allowlist (the network's configured `kalxasBase`, and for
 * QuantumDingo its faucet base) before fetch — there is no way to
 * turn this client into an open proxy. An upstream 503 yields an
 * honest `degraded` network-info instead of fabricated tip data.
 */
import { getNetwork, type NetworkId } from './NetworkConfig';

export const DEFAULT_TIMEOUT_MS = 8000;

export interface LightNetworkInfo {
  network: NetworkId;
  mode: 'light-kalxas';
  syncProgress: number;
  tipSlot: number | null;
  tipBlockNo: number | null;
  epoch: number | null;
  degraded: boolean;
  status: 'ok' | 'degraded';
}

export interface KalxasClientOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  /** Extra allowlisted base (must match the network's configured bases). */
  baseOverride?: string;
}

export class KalxasHttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'KalxasHttpError';
    this.status = status;
  }
}

export class KalxasAllowlistError extends Error {
  constructor(url: string) {
    super(`URL not allowlisted for this network: ${url}`);
    this.name = 'KalxasAllowlistError';
  }
}

type Raw = Record<string, unknown>;

function num(raw: Raw, keys: string[]): number | null {
  for (const key of keys) {
    const value = raw[key];
    if (typeof value === 'number' && Number.isFinite(value)) return value;
    if (typeof value === 'string' && value.trim() !== '') {
      const parsed = Number(value);
      if (Number.isFinite(parsed)) return parsed;
    }
    if (value && typeof value === 'object') {
      const nested = num(value as Raw, keys);
      if (nested !== null) return nested;
    }
  }
  return null;
}

export class KalxasLightClient {
  readonly network: NetworkId;
  readonly base: string;
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;
  private readonly allowedBases: readonly string[];

  constructor(network: NetworkId, options: KalxasClientOptions = {}) {
    const info = getNetwork(network);
    this.network = network;
    this.base = (options.baseOverride || info.kalxasBase).replace(/\/$/, '');
    const bases = [info.kalxasBase, ...(info.faucetApiBase ? [info.faucetApiBase] : [])];
    // A base override is only honoured when it is one of the configured
    // bases (exact origin+path match) — never an arbitrary open proxy.
    if (!bases.includes(this.base)) {
      throw new KalxasAllowlistError(this.base);
    }
    this.allowedBases = bases;
    this.fetchFn = options.fetchFn || ((...args) => fetch(...args));
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isFinite(this.timeoutMs) || this.timeoutMs <= 0) {
      throw new Error(`Invalid timeout: ${this.timeoutMs}`);
    }
  }

  /** Throw unless `url` is under an allowlisted base for this network. */
  assertAllowlisted(url: string): URL {
    const parsed = new URL(url);
    const ok = this.allowedBases.some((base) => {
      const b = new URL(base);
      const basePath = b.pathname.replace(/\/$/, '');
      return (
        parsed.origin === b.origin &&
        (basePath === '' ||
          parsed.pathname === basePath ||
          parsed.pathname.startsWith(`${basePath}/`))
      );
    });
    if (!ok || parsed.protocol !== 'https:') {
      throw new KalxasAllowlistError(url);
    }
    return parsed;
  }

  buildUrl(base: string, path: string): string {
    const url = `${base.replace(/\/$/, '')}/${path.replace(/^\//, '')}`;
    this.assertAllowlisted(url);
    return url;
  }

  private async getJson(url: string): Promise<{ status: number; body: Raw }> {
    this.assertAllowlisted(url);
    const controller =
      typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = controller
      ? setTimeout(() => controller.abort(), this.timeoutMs)
      : null;
    try {
      const response = await this.fetchFn(url, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        credentials: 'omit',
        ...(controller ? { signal: controller.signal } : {}),
      });
      const body = (await response.json().catch(() => ({}))) as Raw;
      return { status: response.status, body: body || {} };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  private async getOrThrow(url: string): Promise<Raw> {
    const { status, body } = await this.getJson(url);
    if (status === 503) {
      throw new KalxasHttpError(503, `Kalxas ${this.network} unavailable (503)`);
    }
    if (status < 200 || status >= 300) {
      throw new KalxasHttpError(status, `Kalxas request failed (${status}): ${url}`);
    }
    return body;
  }

  getLatestBlock(): Promise<Raw> {
    return this.getOrThrow(this.buildUrl(this.base, '/block/latest'));
  }

  getEpoch(): Promise<Raw> {
    return this.getOrThrow(this.buildUrl(this.base, '/epoch'));
  }

  getAddress(address: string): Promise<Raw> {
    if (!address || /[/?#]/.test(address)) {
      throw new Error(`Invalid address: ${address}`);
    }
    return this.getOrThrow(
      this.buildUrl(this.base, `/address/${encodeURIComponent(address)}`)
    );
  }

  getTransaction(hash: string): Promise<Raw> {
    if (!hash || /[/?#]/.test(hash)) {
      throw new Error(`Invalid transaction hash: ${hash}`);
    }
    return this.getOrThrow(
      this.buildUrl(this.base, `/transaction/${encodeURIComponent(hash)}`)
    );
  }

  listPools(): Promise<Raw> {
    return this.getOrThrow(this.buildUrl(this.base, '/pool/list'));
  }

  /** QuantumDingo `/api/status` on the faucet host; throws elsewhere. */
  getQuantumStatus(): Promise<Raw> {
    const faucet = getNetwork(this.network).faucetApiBase;
    if (!faucet) {
      throw new Error(`${this.network} has no QuantumDingo status endpoint`);
    }
    return this.getOrThrow(this.buildUrl(faucet, '/api/status'));
  }

  /**
   * Network-info/tip shape for light mode. Always `syncProgress: 100`
   * and `mode: 'light-kalxas'`; on 503 (or any upstream failure) the
   * tip fields are null and `degraded: true` — never fabricated.
   */
  async getNetworkInfo(): Promise<LightNetworkInfo> {
    const degraded: LightNetworkInfo = {
      network: this.network,
      mode: 'light-kalxas',
      syncProgress: 100,
      tipSlot: null,
      tipBlockNo: null,
      epoch: null,
      degraded: true,
      status: 'degraded',
    };
    try {
      const block = await this.getLatestBlock();
      const tipBlockNo = num(block, ['block_no', 'blockNo', 'block', 'height']);
      const tipSlot = num(block, ['slot', 'slot_no', 'slotNo']);
      let epoch = num(block, ['epoch', 'epoch_no', 'epochNo']);
      if (epoch === null) {
        try {
          epoch = num(await this.getEpoch(), ['epoch', 'epoch_no', 'epochNo', 'no']);
        } catch {
          epoch = null;
        }
      }
      if (tipBlockNo === null && tipSlot === null) {
        return degraded;
      }
      return {
        network: this.network,
        mode: 'light-kalxas',
        syncProgress: 100,
        tipSlot,
        tipBlockNo,
        epoch,
        degraded: false,
        status: 'ok',
      };
    } catch {
      return degraded;
    }
  }
}

export function createKalxasLightClient(
  network: NetworkId,
  options?: KalxasClientOptions
): KalxasLightClient {
  return new KalxasLightClient(network, options);
}
