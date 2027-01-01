/**
 * CIP-30 contract for the Daedalus Bean appliance (`/api/cip30/*`).
 *
 * Single source of truth for the request/response shapes shared by the
 * MV3 extension (`extension/daedalus-bean-bridge/`), the appliance
 * approval page (Cip30ApprovalModal), and the CIP-45 peer-connect handler
 * (Cip45PeerConnect). Pure validators + formatting only — no DOM, no
 * fetch — so every surface enforces identical rules.
 *
 * Error shapes follow CIP-30 exactly (https://cips.cardano.org/cip/CIP-0030):
 *  - APIError:    -1 InvalidRequest, -2 InternalError, -3 Refused, -4 AccountChange
 *  - DataSignError: 1 ProofGeneration, 2 AddressNotPK, 3 UserDeclined
 *  - TxSignError:   1 ProofGeneration, 2 UserDeclined, 3 DeprecatedCertificate (CIP-95)
 *  - TxSendError:   1 Refused, 2 Failure
 *
 * CIP-30 wallet API version (`apiVersion`) is "1" — independent of this
 * repo's package version. Extensions ride `enable({ extensions })` /
 * `api.getExtensions()`; CIP-95 (cip 95) additionally namespaces its
 * governance endpoints under `api.cip95`.
 *
 * Approval request JSON (`POST /api/cip30/requests` response and
 * `GET /api/cip30/requests/<id>`; `Cip30BridgeService.requestJson`). The
 * appliance emits the fields top-level and again under `request`:
 *
 *   id, requestId      string   same value; the approval id
 *   method             string   enable | signTx | signData | submitTx | cip95.signData
 *   dAppOrigin         string   https origin (http only for localhost)
 *   params             object   dApp params with signingTransport, deviceKind,
 *                               ledgerRequest, trezorRequest, walletId and
 *                               wallet_id already stripped by the appliance
 *   network            string   appliance boot network (authoritative)
 *   signingTransport   string   'vault' (hot wallet, signs appliance-side) |
 *                               'hardware' (watch-only wallet, signs on a device)
 *   deviceKind         string?  only with signingTransport 'hardware':
 *                               'ledger' | 'trezor' | null (unknown → fail closed)
 *   walletId           string   the wallet bound to the origin at enable time
 *   walletName         string   its operator-facing name
 *   summary            object?  signTx/submitTx only; appliance-derived
 *   status             string   pending | approved | rejected | failed | expired
 *   createdAt          string   ISO-8601 instant
 *   expiresAt          string   ISO-8601 instant; the only approval deadline
 *
 * `validateApprovalRequest` carries exactly these fields (plus the CIP-45
 * `peerLabel` and negotiated `extensions`); `status` is consumed by the
 * pending-request poller, not the modal.
 */

export const CIP30_API_VERSION = '1';

/** CIP numbers this shim can carry end to end (appliance + backend + extension). */
export const CIP30_SUPPORTED_EXTENSIONS = [{ cip: 95 }] as const;

export type Cip30Extension = {
  cip: number;
};

export type Cip30EnableOptions = {
  extensions?: Cip30Extension[];
};

export const CIP30_READ_METHODS = [
  'getNetworkId',
  'getBalance',
  'getUtxos',
  'getCollateral',
  'getUsedAddresses',
  'getUnusedAddresses',
  'getChangeAddress',
  'getRewardAddresses',
  'getExtensions',
  'getRegisteredPubStakeKeys',
] as const;

export const CIP95_READ_METHODS = [
  'cip95.getPubDRepKey',
  'cip95.getRegisteredPubStakeKeys',
  'cip95.getUnregisteredPubStakeKeys',
] as const;

export const CIP30_SIGNING_METHODS = [
  'enable',
  'signTx',
  'signData',
  'submitTx',
  'cip95.signData',
] as const;

export const CIP30_METHODS = [
  ...CIP30_READ_METHODS,
  ...CIP95_READ_METHODS,
  ...CIP30_SIGNING_METHODS,
] as const;

export type Cip30ReadMethod = (typeof CIP30_READ_METHODS)[number];
export type Cip95ReadMethod = (typeof CIP95_READ_METHODS)[number];
export type Cip30SigningMethod = (typeof CIP30_SIGNING_METHODS)[number];
export type Cip30Method = (typeof CIP30_METHODS)[number];

export const API_ERROR_CODES = {
  InvalidRequest: -1,
  InternalError: -2,
  Refused: -3,
  AccountChange: -4,
} as const;

export const DATA_SIGN_ERROR_CODES = {
  ProofGeneration: 1,
  AddressNotPK: 2,
  UserDeclined: 3,
} as const;

export const TX_SIGN_ERROR_CODES = {
  ProofGeneration: 1,
  UserDeclined: 2,
  DeprecatedCertificate: 3,
} as const;

export const TX_SEND_ERROR_CODES = {
  Refused: 1,
  Failure: 2,
} as const;

/** CIP-30 pagination error: `{ maxSize: number }` (not a Cip30Error). */
export type Cip30PaginateError = {
  maxSize: number;
};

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
  if (method === 'signData' || method === 'cip95.signData') {
    return new Cip30Error(
      'DataSignError',
      DATA_SIGN_ERROR_CODES.UserDeclined,
      'User declined signing'
    );
  }
  if (method === 'submitTx') {
    return new Cip30Error(
      'TxSendError',
      TX_SEND_ERROR_CODES.Refused,
      'User declined submission'
    );
  }
  return new Cip30Error('APIError', API_ERROR_CODES.Refused, 'User declined');
}

export function invalidRequest(info: string): Cip30Error {
  return new Cip30Error('APIError', API_ERROR_CODES.InvalidRequest, info);
}

export function internalError(info: string): Cip30Error {
  return new Cip30Error('APIError', API_ERROR_CODES.InternalError, info);
}

export function accountChanged(
  info = 'Account has changed; call enable() to reconnect'
): Cip30Error {
  return new Cip30Error('APIError', API_ERROR_CODES.AccountChange, info);
}

/**
 * CIP-30 extension negotiation: the enabled set is the requested subset
 * of the supported extensions. Unknown CIP numbers are dropped, never
 * failed — per the CIP-30 handshake, dApps cope with the returned set.
 */
export function negotiateExtensions(
  requested: unknown,
  supported: readonly Cip30Extension[] = CIP30_SUPPORTED_EXTENSIONS as unknown as Cip30Extension[]
): Cip30Extension[] {
  const list = Array.isArray(requested) ? requested : [];
  const out: Cip30Extension[] = [];
  for (const entry of list) {
    const cip =
      typeof entry === 'object' && entry !== null
        ? (entry as Record<string, unknown>).cip
        : NaN;
    if (
      typeof cip === 'number' &&
      (supported as readonly Cip30Extension[]).some((s) => s.cip === cip) &&
      !out.some((s) => s.cip === cip)
    ) {
      out.push({ cip });
    }
  }
  return out;
}

export function hasCip95(extensions: readonly Cip30Extension[] | undefined): boolean {
  return (extensions || []).some((e) => e && e.cip === 95);
}

/** Extract `{ extensions }` from an `enable()` options argument. */
export function parseEnableOptions(options: unknown): Cip30EnableOptions {
  if (typeof options !== 'object' || options === null) return {};
  const extensions = (options as Record<string, unknown>).extensions;
  if (!Array.isArray(extensions)) return {};
  return {
    extensions: extensions.filter(
      (e): e is Cip30Extension =>
        typeof e === 'object' &&
        e !== null &&
        typeof (e as Record<string, unknown>).cip === 'number'
    ),
  };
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
      /* Unknown networks are explicit — never a silent TESTNET. CIP-30
       * still maps every non-mainnet id to the 0 (testnet family) id. */
      return {
        label: 'UNKNOWN',
        networkId: 0,
        warning: true,
        tone: 'warning',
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

export type Cip30EnableParams = {
  extensions?: Cip30Extension[];
};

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
  /**
   * Peer label for non-web transports (CIP-45 pairing identifier/label),
   * shown alongside the origin so reads and approvals name the same peer.
   */
  peerLabel?: string;
  params: Cip30RequestParams;
  network?: string | number;
  /** Governance extension state negotiated at enable time (CIP-95: cip 95). */
  extensions?: Cip30Extension[];
  /** Appliance-derived: 'vault' | 'hardware' (see the contract block above). */
  signingTransport?: string;
  /**
   * Only when `signingTransport` is 'hardware': the device recorded at
   * wallet creation, exactly 'ledger' | 'trezor', or null when the appliance
   * does not know — the signer then fails closed instead of guessing.
   */
  deviceKind?: Cip30DeviceKind | null;
  /** The wallet bound to the dApp origin (P1-6): shown so the operator knows who signs. */
  walletId?: string;
  walletName?: string;
  createdAt?: string;
  expiresAt?: string;
  /**
   * Appliance-derived transaction summary (signTx/submitTx): inputs resolved
   * against the wallet's UTxOs, own/external outputs, wallet delta, collateral
   * at risk, mint/burn and `is_valid`. Parsed by Cip30ApplianceSummary; the
   * modal cross-checks it against its own decode of `txHex`.
   */
  summary?: Record<string, unknown>;
};

/** Exactly the device kinds the appliance records (`WalletRegistry.DEVICE_KINDS`). */
export type Cip30DeviceKind = 'ledger' | 'trezor';

export function parseDeviceKind(raw: unknown): Cip30DeviceKind | null {
  return raw === 'ledger' || raw === 'trezor' ? raw : null;
}

export type Cip30Resolution =
  | {
      decision: 'approved';
      witness?: unknown;
      result?: unknown;
      /**
       * Spending passphrase for a HOT (vault) wallet signing approval
       * (signTx/signData/cip95.signData): the appliance needs it in the
       * resolve body to unlock the vault witness. Hardware approvals never
       * carry one. Never persisted or logged client-side.
       */
      passphrase?: string;
    }
  | { decision: 'rejected'; reason?: string };

export function summaryFromRequest(
  request: Cip30ApprovalRequest
): Cip30TxSummary {
  const params = (request.params || {}) as Cip30SignTxParams & {
    summary?: Cip30TxSummary;
  };
  const summary: Cip30TxSummary = { ...(params.summary || {}) };
  // The appliance request network is authoritative: a dApp-supplied summary
  // must never move the approval badge to another network. The modal
  // surfaces a conflict warning when the two disagree.
  if (request.network !== undefined) {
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
  if (typeof raw.peerLabel === 'string' && raw.peerLabel !== '') {
    request.peerLabel = raw.peerLabel;
  }
  if (Array.isArray(raw.extensions)) {
    const negotiated = negotiateExtensions(raw.extensions);
    if (negotiated.length > 0) request.extensions = negotiated;
  }
  if (typeof raw.signingTransport === 'string')
    request.signingTransport = raw.signingTransport;
  // deviceKind travels only with hardware transports; anything but the two
  // exact appliance values is null, which the signer refuses (fail closed).
  if (request.signingTransport === 'hardware')
    request.deviceKind = parseDeviceKind(raw.deviceKind);
  if (typeof raw.walletId === 'string' && raw.walletId !== '')
    request.walletId = raw.walletId;
  if (typeof raw.walletName === 'string' && raw.walletName !== '')
    request.walletName = raw.walletName;
  if (typeof raw.createdAt === 'string') request.createdAt = raw.createdAt;
  if (typeof raw.expiresAt === 'string') request.expiresAt = raw.expiresAt;
  if (isRecord(raw.summary)) request.summary = raw.summary;
  return request;
}

/** Validate params for any CIP-30 method call (used by CIP-45 dispatch). */
export function validateMethodParams(
  method: Cip30Method,
  params: unknown
): Record<string, unknown> {
  if (!isCip30Method(method)) {
    throw invalidRequest(`Unknown CIP-30 method: ${String(method)}`);
  }
  const record = isRecord(params) ? params : {};
  if (method === 'signTx' || method === 'submitTx') {
    record.txHex = validateCborHex(record.txHex, 'txHex');
    if (typeof record.partialSign !== 'undefined' && typeof record.partialSign !== 'boolean') {
      throw invalidRequest('signTx partialSign must be a boolean');
    }
  }
  if (method === 'signData' || method === 'cip95.signData') {
    if (typeof record.addr !== 'string' || record.addr === '') {
      throw invalidRequest('signData requires an address');
    }
    record.payloadHex = validateCborHex(record.payloadHex, 'payloadHex');
  }
  if (method === 'enable') {
    const options = parseEnableOptions(record);
    record.extensions = negotiateExtensions(options.extensions);
  }
  return record;
}

/** Narrow an untrusted method string to a known CIP-30 method (CIP-45 dispatch). */
export function toCip30Method(value: unknown): Cip30Method {
  if (!isCip30Method(value)) {
    throw invalidRequest(`Unknown CIP-30 method: ${String(value)}`);
  }
  return value;
}
