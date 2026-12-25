/**
 * CIP-30 contract for the Daedalus Bean appliance (`/api/cip30/*`).
 *
 * Single source of truth for the request/response shapes shared by the
 * MV3 extension (`extension/daedalus-bean-bridge/`), the appliance
 * approval page (Cip30ApprovalModal), and the CIP-45 peer-connect handler
 * (Cip45PeerConnect). Pure validators + formatting only — no DOM, no
 * fetch — so every surface enforces identical rules.
 *
 * Error shapes follow CIP-30 exactly:
 *  - APIError:    -1 InternalError, -2 ProofGeneration, -3 UserDeclined, -4 InvalidRequest
 *  - DataSignError: 1 ProofGeneration, 2 UserDeclined
 *  - TxSignError:   1 ProofGeneration, 2 UserDeclined
 *  - TxSendError:   1 ProofGeneration, 2 UserDeclined
 */

export const CIP30_API_VERSION = '0.1.0';

export const CIP30_READ_METHODS = [
  'getNetworkId',
  'getBalance',
  'getUtxos',
  'getCollateral',
  'getUsedAddresses',
  'getUnusedAddresses',
  'getChangeAddress',
  'getRewardAddresses',
] as const;

export const CIP30_SIGNING_METHODS = [
  'enable',
  'signTx',
  'signData',
  'submitTx',
] as const;

export const CIP30_METHODS = [
  ...CIP30_READ_METHODS,
  ...CIP30_SIGNING_METHODS,
] as const;

export type Cip30ReadMethod = (typeof CIP30_READ_METHODS)[number];
export type Cip30SigningMethod = (typeof CIP30_SIGNING_METHODS)[number];
export type Cip30Method = (typeof CIP30_METHODS)[number];

export const API_ERROR_CODES = {
  InternalError: -1,
  ProofGeneration: -2,
  UserDeclined: -3,
  InvalidRequest: -4,
} as const;

export const DATA_SIGN_ERROR_CODES = {
  ProofGeneration: 1,
  UserDeclined: 2,
} as const;

export const TX_SIGN_ERROR_CODES = {
  ProofGeneration: 1,
  UserDeclined: 2,
} as const;

export const TX_SEND_ERROR_CODES = {
  ProofGeneration: 1,
  UserDeclined: 2,
} as const;

export type Cip30ErrorKind =
  | 'APIError'
  | 'DataSignError'
  | 'TxSignError'
  | 'TxSendError';

export type Cip30ErrorPayload = {
  kind: Cip30ErrorKind;
  code: number;
  info: string;
};

export class Cip30Error extends Error {
  readonly kind: Cip30ErrorKind;
  readonly code: number;
  readonly info: string;

  constructor(kind: Cip30ErrorKind, code: number, info: string) {
    super(info);
    this.name = kind;
    this.kind = kind;
    this.code = code;
    this.info = info;
  }

  toPayload(): Cip30ErrorPayload {
    return { kind: this.kind, code: this.code, info: this.info };
  }
}

export function apiError(code: number, info: string): Cip30Error {
  return new Cip30Error('APIError', code, info);
}

export function declinedError(method: string): Cip30Error {
  if (method === 'signTx') {
    return new Cip30Error(
      'TxSignError',
      TX_SIGN_ERROR_CODES.UserDeclined,
      'User declined signing'
    );
  }
  if (method === 'signData') {
    return new Cip30Error(
      'DataSignError',
      DATA_SIGN_ERROR_CODES.UserDeclined,
      'User declined signing'
    );
  }
  if (method === 'submitTx') {
    return new Cip30Error(
      'TxSendError',
      TX_SEND_ERROR_CODES.UserDeclined,
      'User declined submission'
    );
  }
  return new Cip30Error(
    'APIError',
    API_ERROR_CODES.UserDeclined,
    'User declined'
  );
}

export function invalidRequest(info: string): Cip30Error {
  return new Cip30Error('APIError', API_ERROR_CODES.InvalidRequest, info);
}

export function isCip30Method(value: unknown): value is Cip30Method {
  return (
    typeof value === 'string' &&
    (CIP30_METHODS as readonly string[]).includes(value)
  );
}

export function isReadMethod(value: unknown): value is Cip30ReadMethod {
  return (
    typeof value === 'string' &&
    (CIP30_READ_METHODS as readonly string[]).includes(value)
  );
}

export function isSigningMethod(value: unknown): value is Cip30SigningMethod {
  return (
    typeof value === 'string' &&
    (CIP30_SIGNING_METHODS as readonly string[]).includes(value)
  );
}

// ---------------------------------------------------------------------------
// CBOR hex validation
// ---------------------------------------------------------------------------

const HEX_RE = /^[0-9a-fA-F]*$/;

/** Strip an optional `0x` prefix; returns '' for non-strings. */
export function normalizeHex(value: unknown): string {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  return trimmed.startsWith('0x') || trimmed.startsWith('0X')
    ? trimmed.slice(2)
    : trimmed;
}

export function isCborHex(value: unknown): boolean {
  const hex = normalizeHex(value);
  return hex.length > 0 && hex.length % 2 === 0 && HEX_RE.test(hex);
}

export function validateCborHex(value: unknown, field: string): string {
  if (!isCborHex(value)) {
    throw invalidRequest(`Invalid CBOR hex for ${field}`);
  }
  return normalizeHex(value).toLowerCase();
}

// ---------------------------------------------------------------------------
// dApp origin validation (https, http only for localhost dev)
// ---------------------------------------------------------------------------

function isLocalhostHost(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '::1' ||
    hostname === '[::1]'
  );
}

export function validateDAppOrigin(raw: unknown): string {
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw invalidRequest('dApp origin is required');
  }
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw invalidRequest('dApp origin is not a valid URL');
  }
  if (url.username || url.password)
    throw invalidRequest('dApp origin must not contain credentials');
  if (url.protocol === 'https:') return url.origin;
  if (url.protocol === 'http:' && isLocalhostHost(url.hostname))
    return url.origin;
  throw invalidRequest(
    'dApp origin must use https:// (http:// only for localhost)'
  );
}

// ---------------------------------------------------------------------------
// Networks
// ---------------------------------------------------------------------------

export type Cip30NetworkName =
  | 'mainnet'
  | 'preprod'
  | 'preview'
  | 'quantum-dingo'
  | 'testnet';

export type NetworkBadge = {
  /** Display label, e.g. MAINNET / PREPROD / PREVIEW / QUANTUM-DINGO. */
  label: string;
  /** CIP-30 network id: 1 = mainnet, 0 = testnet family. */
  networkId: 0 | 1;
  /** True when the badge must shout (mainnet value at risk). */
  warning: boolean;
  tone: 'danger' | 'warning' | 'neutral';
};

export function normalizeNetworkName(raw: unknown): Cip30NetworkName | null {
  if (typeof raw === 'number') return raw === 1 ? 'mainnet' : 'testnet';
  if (typeof raw !== 'string') return null;
  const name = raw.trim().toLowerCase().replace(/_/g, '-');
  if (name === 'mainnet' || name === '1') return 'mainnet';
  if (name === 'preprod') return 'preprod';
  if (name === 'preview') return 'preview';
  if (name === 'quantum-dingo' || name === 'quantumdingo')
    return 'quantum-dingo';
  if (name === 'testnet' || name === '0') return 'testnet';
  return null;
}

export function networkBadge(network: unknown): NetworkBadge {
  const name = normalizeNetworkName(network);
  switch (name) {
    case 'mainnet':
      return { label: 'MAINNET', networkId: 1, warning: true, tone: 'danger' };
    case 'preprod':
      return {
        label: 'PREPROD',
        networkId: 0,
        warning: false,
        tone: 'neutral',
      };
    case 'preview':
      return {
        label: 'PREVIEW',
        networkId: 0,
        warning: false,
        tone: 'neutral',
      };
    case 'quantum-dingo':
      return {
        label: 'QUANTUM-DINGO',
        networkId: 0,
        warning: false,
        tone: 'warning',
      };
    default:
      return {
        label: 'TESTNET',
        networkId: 0,
        warning: false,
        tone: 'neutral',
      };
  }
}

// ---------------------------------------------------------------------------
// Amounts & transaction summary formatting
// ---------------------------------------------------------------------------

const LOVELACE_PER_ADA = BigInt(1000000);

/** Format lovelace (string | number | bigint, may be negative) as ADA. */
export function formatAda(lovelace: string | number | bigint): string {
  let value: bigint;
  try {
    value = BigInt(
      typeof lovelace === 'number' ? Math.trunc(lovelace) : lovelace
    );
  } catch {
    return '0 ADA';
  }
  const zero = BigInt(0);
  const sign = value < zero ? '-' : '';
  const abs = value < zero ? -value : value;
  const whole = abs / LOVELACE_PER_ADA;
  const fraction = abs % LOVELACE_PER_ADA;
  if (fraction === zero) return `${sign}${whole.toString()} ADA`;
  const frac = fraction.toString().padStart(6, '0').replace(/0+$/, '');
  return `${sign}${whole.toString()}.${frac} ADA`;
}

export type Cip30AssetDelta = {
  policyId: string;
  assetNameHex?: string;
  assetName?: string;
  /** Signed decimal string quantity (negative = leaving the wallet). */
  quantity: string;
};

export type Cip30TxSummary = {
  /** Signed lovelace delta for the wallet (string; may be negative). */
  adaDeltaLovelace?: string;
  /** Absolute lovelace delta, used when no signed delta is supplied. */
  adaAmountLovelace?: string;
  feeLovelace?: string;
  assets?: Cip30AssetDelta[];
  scriptHashes?: string[];
  network?: string | number;
};

export type Cip30SignTxParams = {
  txHex: string;
  partialSign?: boolean;
  summary?: Cip30TxSummary;
};

export type Cip30SignDataParams = {
  addr: string;
  payloadHex: string;
  hash?: boolean;
};

export type Cip30SubmitTxParams = {
  txHex: string;
  summary?: Cip30TxSummary;
};

export type Cip30EnableParams = Record<string, never>;

export type Cip30RequestParams =
  | Cip30SignTxParams
  | Cip30SignDataParams
  | Cip30SubmitTxParams
  | Cip30EnableParams
  | Record<string, unknown>;

export type Cip30ApprovalRequest = {
  id: string;
  method: Cip30SigningMethod;
  dAppOrigin: string;
  params: Cip30RequestParams;
  network?: string | number;
  signingTransport?: string;
  createdAt?: string;
  expiresAt?: string;
};

export type Cip30Resolution =
  | { decision: 'approved'; witness?: unknown; result?: unknown }
  | { decision: 'rejected'; reason?: string };

export function summaryFromRequest(
  request: Cip30ApprovalRequest
): Cip30TxSummary {
  const params = (request.params || {}) as Cip30SignTxParams & {
    summary?: Cip30TxSummary;
  };
  const summary: Cip30TxSummary = { ...(params.summary || {}) };
  if (summary.network === undefined && request.network !== undefined) {
    summary.network = request.network;
  }
  const fee = (params as { fee?: unknown }).fee;
  if (summary.feeLovelace === undefined && fee !== undefined && fee !== null) {
    summary.feeLovelace = String(fee);
  }
  if (!summary.scriptHashes || summary.scriptHashes.length === 0) {
    const hashes = (params as { scriptHashes?: unknown }).scriptHashes;
    if (Array.isArray(hashes)) {
      summary.scriptHashes = hashes.filter(
        (h): h is string => typeof h === 'string'
      );
    }
  }
  return summary;
}

export function formatAssetDelta(asset: Cip30AssetDelta): string {
  const name =
    asset.assetName ||
    (asset.assetNameHex ? hexToUtf8(asset.assetNameHex) : '');
  const label = name
    ? `${asset.policyId.slice(0, 8)}…/${name}`
    : asset.policyId;
  return `${asset.quantity} × ${label}`;
}

function hexToUtf8(hex: string): string {
  try {
    const bytes = Uint8Array.from(
      normalizeHex(hex)
        .match(/../g)
        ?.map((pair) => parseInt(pair, 16)) ?? []
    );
    return new TextDecoder().decode(bytes);
  } catch {
    return '';
  }
}

/** Human-readable lines describing a transaction for the approval UI. */
export function summarizeTx(summary: Cip30TxSummary): string[] {
  const lines: string[] = [];
  if (summary.adaDeltaLovelace !== undefined) {
    lines.push(`ADA balance change: ${formatAda(summary.adaDeltaLovelace)}`);
  } else if (summary.adaAmountLovelace !== undefined) {
    lines.push(`ADA amount: ${formatAda(summary.adaAmountLovelace)}`);
  }
  if (summary.feeLovelace !== undefined) {
    lines.push(`Fee: ${formatAda(summary.feeLovelace)}`);
  }
  (summary.assets || []).forEach((asset) => {
    lines.push(`Asset: ${formatAssetDelta(asset)}`);
  });
  (summary.scriptHashes || []).forEach((hash) => {
    lines.push(`Script hash: ${hash}`);
  });
  return lines;
}

// ---------------------------------------------------------------------------
// Request validation
// ---------------------------------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function validateApprovalRequest(raw: unknown): Cip30ApprovalRequest {
  if (!isRecord(raw))
    throw invalidRequest('Approval request must be an object');
  const id = raw.id ?? raw.requestId;
  if (typeof id !== 'string' || id === '') {
    throw invalidRequest('Approval request id is required');
  }
  if (!isSigningMethod(raw.method)) {
    throw invalidRequest(
      `Approval requires a signing method, got: ${String(raw.method)}`
    );
  }
  const dAppOrigin = validateDAppOrigin(raw.dAppOrigin);
  const params = isRecord(raw.params) ? (raw.params as Cip30RequestParams) : {};

  if (raw.method === 'signTx' || raw.method === 'submitTx') {
    validateCborHex((params as Cip30SignTxParams).txHex, 'txHex');
  }
  if (raw.method === 'signData') {
    const dataParams = params as Cip30SignDataParams;
    if (typeof dataParams.addr !== 'string' || dataParams.addr === '') {
      throw invalidRequest('signData requires an address');
    }
    validateCborHex(dataParams.payloadHex, 'payloadHex');
  }

  const request: Cip30ApprovalRequest = {
    id,
    method: raw.method,
    dAppOrigin,
    params,
  };
  if (typeof raw.network === 'string' || typeof raw.network === 'number') {
    request.network = raw.network;
  }
  if (typeof raw.signingTransport === 'string')
    request.signingTransport = raw.signingTransport;
  if (typeof raw.createdAt === 'string') request.createdAt = raw.createdAt;
  if (typeof raw.expiresAt === 'string') request.expiresAt = raw.expiresAt;
  return request;
}

/** Validate params for any CIP-30 method call (used by CIP-45 dispatch). */
export function validateMethodParams(
  method: Cip30Method,
  params: unknown
): Record<string, unknown> {
  const record = isRecord(params) ? params : {};
  if (method === 'signTx' || method === 'submitTx') {
    record.txHex = validateCborHex(record.txHex, 'txHex');
  }
  if (method === 'signData') {
    if (typeof record.addr !== 'string' || record.addr === '') {
      throw invalidRequest('signData requires an address');
    }
    record.payloadHex = validateCborHex(record.payloadHex, 'payloadHex');
  }
  return record;
}
