/**
 * CIP-45 (`cardano-peer-connect`) pairing for extension-free browsers
 * (Safari / iOS): the dApp shows a QR pairing URI, the wallet scans or
 * pastes it, and CIP-30 RPC rides a WebRTC data channel.
 *
 * Security boundary: incoming frames are validated with Cip30Contract and
 * signing methods are fail-closed — without an explicit approval callback
 * (in the appliance UI this is Cip30ApprovalModal) a sign/submit frame is
 * declined, never executed. Read methods go straight to the injected
 * request handler (the appliance `/api/cip30/*` proxy in production).
 *
 * The transport is injectable (`Cip45Transport`) so unit tests run in Node
 * with a fake channel and no real network; `createWebRtcTransport` wires a
 * real RTCPeerConnection for the browser.
 */

import {
  API_ERROR_CODES,
  Cip30Error,
  internalError,
  declinedError,
  invalidRequest,
  isSigningMethod,
  toCip30Method,
  validateApprovalRequest,
  validateMethodParams,
  type Cip30ApprovalRequest,
  type Cip30Extension,
  type Cip30Method,
  type Cip30PaginateError,
} from '../cip30/Cip30Contract';
import { createWebRtcTransport } from './PeerJsTransport';
import { renderCip30ApprovalModal, resolveCip30Request } from '../cip30/Cip30ApprovalModal';

/**
 * CIP-30 pagination rejection: crosses the RPC boundary as `{ maxSize }`
 * (not a `{kind, code, info}` error), exactly as the appliance reports it.
 */
export class Cip45PaginateRejection extends Error {
  readonly maxSize: number;

  constructor(maxSize: number) {
    super(`Page size exceeds the maximum of ${maxSize}`);
    this.name = 'PaginateError';
    this.maxSize = maxSize;
  }

  toPayload(): Cip30PaginateError {
    return { maxSize: this.maxSize };
  }
}

export type Cip45Pairing = {
  /**
   * CIP-45 peer identifier: the remote Ed25519 public key (hex) from the
   * standard `web+cardano://connect/v1?identifier=<public_key>` URI. Legacy
   * `dAppIdentifier` payloads carry a text label instead (see `label`).
   */
  identifier: string;
  /** Human label for the peer (legacy `dAppIdentifier`), shown to the operator. */
  label?: string;
  /** Optional website origin of the peer dApp, when the dApp declares one. */
  websiteOrigin?: string;
  /** Remote peer id, when the transport assigns one. */
  peerId?: string;
  /** Signaling trackers (ws/wss URLs). */
  tracker: string[];
  /** Shared pairing secret, when present. */
  seed?: string;
  /** Remote public key (hex), when present. */
  pubkey?: string;
};

export type Cip45ConnectionState = 'idle' | 'connecting' | 'connected' | 'closed';

export type Cip45RpcRequest = {
  id: string | number;
  method: Cip30Method;
  params?: Record<string, unknown>;
};

export type Cip45RpcResponse = {
  id: string | number | null;
  result?: unknown;
  error?: { kind: string; code: number; info: string } | Cip30PaginateError;
};

function isPaginatePayload(error: Cip45RpcResponse['error']): error is Cip30PaginateError {
  return error !== undefined && 'maxSize' in error;
}

export type Cip45Channel = {
  send: (data: string) => void;
  onMessage: (listener: (data: string) => void) => void;
  onClose?: (listener: () => void) => void;
  close: () => void;
};

export type Cip45Transport = {
  connect: (pairing: Cip45Pairing) => Promise<Cip45Channel>;
};

export type Cip45Handlers = {
  /** Executes a validated CIP-30 request (reads and approved signing). */
  onRequest: (
    request:
      | Cip30ApprovalRequest
      | {
          method: Cip30Method;
          dAppOrigin: string;
          /** Pairing label/identifier (present on peer transports only). */
          peerLabel?: string;
          params: Record<string, unknown>;
        }
  ) => Promise<unknown>;
  /**
   * Human approval boundary for signing methods. In the appliance UI this
   * renders Cip30ApprovalModal; returning false (or omitting it) declines.
   */
  onApprove?: (request: Cip30ApprovalRequest) => Promise<boolean>;
  onDisconnect?: () => void;
};

const CIP45_URI_PREFIX = 'web+cardano://connect';
const CIP45_URI_VERSIONED_PREFIX = 'web+cardano://connect/v1';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function toTrackerList(value: unknown): string[] {
  const raw: string[] = [];
  if (typeof value === 'string' && value !== '') raw.push(value);
  if (Array.isArray(value)) {
    value.forEach((entry) => {
      if (typeof entry === 'string' && entry !== '') raw.push(entry);
    });
  }
  return raw.map((tracker) => {
    let url: URL;
    try {
      url = new URL(tracker);
    } catch {
      throw invalidRequest(`Invalid CIP-45 tracker: ${tracker}`);
    }
    if (!['ws:', 'wss:', 'https:'].includes(url.protocol)) {
      throw invalidRequest(`Invalid CIP-45 tracker protocol: ${url.protocol}`);
    }
    return tracker;
  });
}

function pairingFromRecord(record: Record<string, unknown>): Cip45Pairing {
  // Standard form first: `identifier` is the remote Ed25519 public key (hex).
  const identifier = record.identifier;
  const label =
    record.dAppIdentifier ?? record.dappIdentifier ?? record.label ?? null;
  const websiteOrigin =
    record.websiteOrigin ?? record.origin ?? record.website ?? null;
  if (typeof identifier === 'string' && identifier.trim() !== '') {
    const pairing: Cip45Pairing = {
      identifier: identifier.trim(),
      tracker: toTrackerList(record.tracker ?? record.trackers),
    };
    if (typeof label === 'string' && label.trim() !== '') pairing.label = label.trim();
    if (typeof websiteOrigin === 'string' && websiteOrigin.trim() !== '') {
      pairing.websiteOrigin = websiteOrigin.trim();
    }
    if (typeof record.peerId === 'string' && record.peerId !== '')
      pairing.peerId = record.peerId;
    if (typeof record.seed === 'string' && record.seed !== '')
      pairing.seed = record.seed;
    if (typeof record.pubkey === 'string' && record.pubkey !== '')
      pairing.pubkey = record.pubkey;
    return pairing;
  }
  // Legacy form: a `dAppIdentifier` text label with no key identifier.
  if (typeof label === 'string' && label.trim() !== '') {
    const pairing: Cip45Pairing = {
      identifier: `label:${label.trim()}`,
      label: label.trim(),
      tracker: toTrackerList(record.tracker ?? record.trackers),
    };
    if (typeof websiteOrigin === 'string' && websiteOrigin.trim() !== '') {
      pairing.websiteOrigin = websiteOrigin.trim();
    }
    if (typeof record.peerId === 'string' && record.peerId !== '')
      pairing.peerId = record.peerId;
    if (typeof record.seed === 'string' && record.seed !== '')
      pairing.seed = record.seed;
    if (typeof record.pubkey === 'string' && record.pubkey !== '')
      pairing.pubkey = record.pubkey;
    return pairing;
  }
  throw invalidRequest(
    'CIP-45 pairing requires an identifier (web+cardano://connect/v1?identifier=<public_key>)'
  );
}

/**
 * Parse a CIP-45 pairing payload: either a `web+cardano://connect?...`
 * URI or a JSON QR payload with `dAppIdentifier` / `tracker` / `seed` /
 * `pubkey` fields.
 */
export function parseCip45PairingUri(input: unknown): Cip45Pairing {
  if (isRecord(input)) return pairingFromRecord(input);
  if (typeof input !== 'string' || input.trim() === '') {
    throw invalidRequest(
      'CIP-45 pairing payload must be a URI string or JSON object'
    );
  }
  const text = input.trim();
  if (text.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw invalidRequest('CIP-45 QR payload is not valid JSON');
    }
    if (!isRecord(parsed))
      throw invalidRequest('CIP-45 QR payload must be a JSON object');
    return pairingFromRecord(parsed);
  }
  if (text.startsWith(CIP45_URI_PREFIX)) {
    // Standard: web+cardano://connect/v1?identifier=<public_key>; legacy
    // unversioned URIs carry dAppIdentifier instead.
    if (!/^web\+cardano:\/\/connect(?:\/v1)?\?/.test(text)) throw invalidRequest('Invalid CIP-45 pairing path');
    const versioned = text.startsWith(CIP45_URI_VERSIONED_PREFIX);
    const prefix = versioned ? CIP45_URI_VERSIONED_PREFIX : CIP45_URI_PREFIX;
    const query = text.slice(prefix.length).replace(/^\?/, '');
    const params = new URLSearchParams(query);
    const record: Record<string, unknown> = {
      identifier: params.get('identifier') ?? undefined,
      dAppIdentifier:
        params.get('dAppIdentifier') ?? params.get('dappIdentifier') ?? undefined,
      websiteOrigin:
        params.get('websiteOrigin') ?? params.get('origin') ?? undefined,
      peerId: params.get('peerId') ?? undefined,
      seed: params.get('seed') ?? undefined,
      pubkey: params.get('pubkey') ?? undefined,
    };
    const trackers = params.getAll('tracker');
    trackers.forEach((t) => {
      if (t !== '')
        (Array.isArray(record.tracker)
          ? (record.tracker as string[])
          : (record.tracker = [])
        ).push(t);
    });
    const single = params.get('tracker');
    if (record.tracker === undefined && single) record.tracker = single;
    return pairingFromRecord(record);
  }
  throw invalidRequest(
    'CIP-45 pairing URI must start with web+cardano://connect'
  );
}

/**
 * Build the standard pairing URI: `web+cardano://connect/v1?identifier=…`.
 * Legacy labels ride `dAppIdentifier`; the declared website origin (when the
 * dApp provides one) rides `websiteOrigin`.
 */
export function buildCip45PairingUri(pairing: Cip45Pairing): string {
  const params = new URLSearchParams();
  if (!pairing.identifier.startsWith('label:')) {
    params.set('identifier', pairing.identifier);
  }
  if (pairing.label) params.set('dAppIdentifier', pairing.label);
  if (pairing.websiteOrigin) params.set('websiteOrigin', pairing.websiteOrigin);
  if (pairing.peerId) params.set('peerId', pairing.peerId);
  pairing.tracker.forEach((tracker) => params.append('tracker', tracker));
  if (pairing.seed) params.set('seed', pairing.seed);
  if (pairing.pubkey) params.set('pubkey', pairing.pubkey);
  return `${CIP45_URI_VERSIONED_PREFIX}?${params.toString()}`;
}

export class Cip45PeerConnect {
  private channel: Cip45Channel | null = null;
  private pairing: Cip45Pairing | null = null;
  private state: Cip45ConnectionState = 'idle';
  /** Generation counter: superseded connect() attempts never attach. */
  private generation = 0;
  private pending = new Set<string | number>();
  private paired = false;
  /** Extensions negotiated for the current pairing (cleared on disconnect). */
  private enabledExtensions: Cip30Extension[] = [];

  constructor(
    private readonly transport: Cip45Transport,
    private readonly handlers: Cip45Handlers
  ) {}

  get isConnected(): boolean {
    return this.state === 'connected' && this.channel !== null;
  }

  get connectionState(): Cip45ConnectionState {
    return this.state;
  }

  get enabledExtensionList(): Cip30Extension[] {
    return [...this.enabledExtensions];
  }

  getPairing(): Cip45Pairing | null {
    return this.pairing
      ? { ...this.pairing, tracker: [...this.pairing.tracker] }
      : null;
  }

  /**
   * The origin attributed to peer frames: the declared website origin when
   * the dApp provided one, otherwise the pairing-scoped fallback. The peer
   * label/identifier is always carried separately (see peerLabelFor) so the
   * operator sees the same peer on reads and on approvals.
   */
  peerOriginFor(pairing: Cip45Pairing): string {
    return pairing.websiteOrigin ?? 'https://cip45.invalid';
  }

  peerLabelFor(pairing: Cip45Pairing): string {
    return pairing.label ?? pairing.identifier;
  }

  async connect(
    input: string | Cip45Pairing | Record<string, unknown>
  ): Promise<Cip45Pairing> {
    const pairing = parseCip45PairingUri(input as string);
    this.disconnect();
    this.pairing = null;
    this.state = 'connecting';
    const generation = ++this.generation;
    let channel: Cip45Channel;
    try {
      channel = await this.transport.connect(pairing);
    } catch (err) {
      if (this.generation === generation) this.state = 'idle';
      throw err;
    }
    if (this.generation !== generation) {
      // A newer connect() superseded this attempt: drop the stale channel.
      try {
        channel.close();
      } catch {
        // Closing twice must stay a no-op.
      }
      throw invalidRequest('CIP-45 connection superseded by a newer attempt');
    }
    this.pairing = pairing;
    this.channel = channel;
    this.enabledExtensions = [];
    this.state = 'connected';
    channel.onMessage((data) => {
      if (this.channel === channel) this.handleIncoming(data).catch(() => undefined);
    });
    if (channel.onClose) {
      channel.onClose(() => {
        if (this.channel === channel) this.disconnect();
      });
    }
    return pairing;
  }

  /** Attach a pre-built channel (used by transports/tests that own setup). */
  attachChannel(channel: Cip45Channel, pairing?: Cip45Pairing): void {
    this.disconnect();
    ++this.generation;
    this.channel = channel;
    this.pairing = pairing ?? this.pairing;
    this.enabledExtensions = [];
    this.state = 'connected';
    channel.onMessage((data) => {
      if (this.channel === channel) this.handleIncoming(data).catch(() => undefined);
    });
    if (channel.onClose) {
      channel.onClose(() => {
        if (this.channel === channel) this.disconnect();
      });
    }
  }

  disconnect(): void {
    ++this.generation;
    this.pending = new Set();
    this.paired = false;
    const channel = this.channel;
    this.channel = null;
    this.enabledExtensions = [];
    if (this.state !== 'idle') this.state = 'closed';
    if (channel) {
      try {
        channel.close();
      } catch {
        // Closing twice must stay a no-op.
      }
      this.handlers.onDisconnect?.();
    }
  }

  /** Disconnect and forget the pairing entirely (user revoke action). */
  revoke(): void {
    this.disconnect();
    this.pairing = null;
    this.state = 'idle';
  }

  /**
   * Validate and dispatch one incoming RPC frame (JSON string). Returns
   * the response frame (also sent on the channel when connected).
   * Signing methods fail closed without an approval callback.
   */
  async handleIncoming(raw: string, send = true): Promise<Cip45RpcResponse> {
    const generation = this.generation;
    const pending = this.pending;
    const respond = (
      id: string | number | null,
      error: Cip30Error | Cip45PaginateRejection | null,
      result?: unknown
    ) => this.respondAndReturn(id, error, result, send ? generation : -1);
    let frame: unknown;
    try {
      frame = JSON.parse(raw);
    } catch {
      return respond(
        null,
        invalidRequest('CIP-45 frame is not valid JSON')
      );
    }
    if (!isRecord(frame) || typeof frame.method !== 'string') {
      const id =
        isRecord(frame) &&
        (typeof frame.id === 'string' || typeof frame.id === 'number')
          ? frame.id
          : null;
      return respond(
        id,
        invalidRequest('CIP-45 frame requires an id and method')
      );
    }
    const id = (
      typeof frame.id === 'string' || typeof frame.id === 'number'
        ? frame.id
        : null
    ) as string | number | null;

    if (id === null || id === '' || (typeof id === 'number' && !Number.isSafeInteger(id)) ||
        (frame.params !== undefined && !isRecord(frame.params)) || pending.has(id)) {
      return respond(id, invalidRequest('Missing or duplicate id, or invalid params'));
    }
    pending.add(id);
    try {
      // Validate the RPC envelope before dispatch: unknown methods are
      // InvalidRequest, never silent no-ops; missing ids stay null so the
      // peer can still correlate the error frame.
      const method = toCip30Method(frame.method);
      const params = validateMethodParams(
        method,
        isRecord(frame.params) ? { ...frame.params } : {}
      );
      const pairing = this.pairing;
      const dAppOrigin = pairing ? this.peerOriginFor(pairing) : 'https://cip45.invalid';
      const peerLabel = pairing ? this.peerLabelFor(pairing) : 'cip45-peer';

      // PeerConnect injects enable() on the dApp side. Its first real RPC
      // must still obtain an explicit operator decision on the wallet side.
      if (!this.paired && method !== 'enable' && dAppOrigin.endsWith('.cip45.invalid')) {
        const grant = await this.handleIncoming(JSON.stringify({
          id: crypto.randomUUID(), method: 'enable', params: { extensions: [{ cip: 95 }] },
        }), false);
        if (grant.error) {
          return respond(
            id,
            isPaginatePayload(grant.error)
              ? internalError('Unexpected pagination error from enable')
              : new Cip30Error(grant.error.kind as Cip30Error['kind'], grant.error.code, grant.error.info)
          );
        }
        if (generation !== this.generation) throw internalError('Peer disconnected');
      }
      if (method === 'getExtensions') {
        return respond(id, null, [...this.enabledExtensions]);
      }
      if (
        method === 'cip95.signData' ||
        method === 'cip95.getPubDRepKey' ||
        method === 'cip95.getRegisteredPubStakeKeys' ||
        method === 'cip95.getUnregisteredPubStakeKeys' ||
        method === 'getRegisteredPubStakeKeys'
      ) {
        if (!this.enabledExtensions.some((e) => e.cip === 95)) {
          return respond(
            id,
            new Cip30Error('APIError', -3, 'CIP-95 extension is not enabled for this peer')
          );
        }
      }

      if (isSigningMethod(method)) {
        const approvalRequest = validateApprovalRequest({
          id: String(id ?? 'cip45-request'),
          method,
          dAppOrigin,
          peerLabel,
          params,
        });
        // The approval callback is the Cip30ApprovalModal boundary in the
        // appliance UI; the validated request carries the pairing label and
        // declared website origin separately so the operator sees the same
        // peer on reads and on approvals.
        if (!this.handlers.onApprove) {
          return respond(id, declinedError(method));
        }
        const approved = await this.handlers.onApprove(approvalRequest);
        if (generation !== this.generation) throw internalError('Peer disconnected');
        if (!approved) return respond(id, declinedError(method));
        const result = await this.handlers.onRequest(approvalRequest);
        if (generation !== this.generation) throw internalError('Peer disconnected');
        if (method === 'enable') {
          this.paired = true;
          // Negotiated extensions take effect only on approval: a declined
          // enable leaves no capabilities behind. validateMethodParams has
          // already reduced the request to the negotiated subset.
          const negotiated = (params as { extensions?: Cip30Extension[] }).extensions;
          this.enabledExtensions = Array.isArray(negotiated)
            ? negotiated.filter((e) => e && typeof e.cip === 'number')
            : [];
        }
        return respond(id, null, result);
      }

      const result = await this.handlers.onRequest({
        method,
        dAppOrigin,
        peerLabel,
        params,
      });
      return respond(id, null, result);
    } catch (err) {
      const cip30Error =
        err instanceof Cip30Error || err instanceof Cip45PaginateRejection
          ? err
          : internalError(
              err instanceof Error ? err.message : 'CIP-45 dispatch failed'
            );
      return respond(id, cip30Error);
    } finally {
      pending.delete(id);
    }
  }

  private respondAndReturn(
    id: string | number | null,
    error: Cip30Error | Cip45PaginateRejection | null,
    result: unknown,
    generation: number
  ): Cip45RpcResponse {
    const response: Cip45RpcResponse = error
      ? { id: id as string | number, error: error.toPayload() }
      : { id: id as string | number, result };
    if (this.channel && generation === this.generation) {
      try {
        this.channel.send(JSON.stringify(response));
      } catch {
        // Channel already closed; the returned frame is the evidence.
      }
    }
    return response;
  }
}

export type ApplianceCip45Deps = {
  fetchFn?: typeof fetch;
  peerOptions?: import('peerjs').PeerOptions;
  onDisconnect?: () => void;
};

/**
 * Appliance-backed CIP-45 peer connect: read methods dispatch to
 * `/api/cip30/<method>`; signing methods create a real appliance
 * approval request, render Cip30ApprovalModal bound to it, and only
 * on approval return the appliance-produced result. Rejection fails
 * closed with the method's UserDeclined error via handleIncoming.
 */
export function createApplianceCip45PeerConnect(
  deps: ApplianceCip45Deps = {}
): Cip45PeerConnect {
  const fetchFn: typeof fetch =
    deps.fetchFn ?? ((...args: Parameters<typeof fetch>) => fetch(...args));
  const results = new Map<string, unknown>();
  let active: ReturnType<typeof renderCip30ApprovalModal> | undefined;
  /** Appliance request ids this peer created that have no decision yet. */
  const openRequests = new Set<string>();
  /** Approvals run one at a time: each waits for the previous decision. */
  let approvalQueue: Promise<unknown> = Promise.resolve();
  /** Bumped on disconnect so queued approvals never create requests for a dead peer. */
  let session = 0;
  /** Revocable CIP-30 grants per dApp origin (memory only; see headersFor). */
  const grantTokens = new Map<string, string>();
  const headersFor = (origin: string): Record<string, string> => {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'X-Daedalus-Request': '1',
      'X-CIP30-DApp-Origin': origin,
    };
    const grant = grantTokens.get(origin);
    if (grant) headers['X-CIP30-Grant-Token'] = grant;
    return headers;
  };
  const rejectRequest = (id: string, reason: string) => {
    openRequests.delete(id);
    resolveCip30Request(id, { decision: 'rejected', reason }, fetchFn).catch(() => undefined);
  };
  const tokenFromBody = (body: unknown, field: string): string | null => {
    if (!body || typeof body !== 'object') return null;
    const record = body as Record<string, unknown>;
    const nested = (record.request ?? record.result) as
      | Record<string, unknown>
      | undefined;
    const value = record[field] ?? nested?.[field];
    return typeof value === 'string' && value ? value : null;
  };
  const captureGrant = (origin: string, body: unknown): void => {
    const token = tokenFromBody(body, 'grantToken');
    if (token) grantTokens.set(origin, token);
  };

  const peer = new Cip45PeerConnect(createWebRtcTransport(deps.peerOptions), {
    onRequest: async (request) => {
      if (isSigningMethod(request.method)) {
        const key = String((request as Cip30ApprovalRequest).id ?? '');
        const result = results.get(key);
        results.delete(key);
        return result;
      }
      const response = await fetchFn(`/api/cip30/${request.method}`, {
        method: 'POST',
        headers: headersFor(request.dAppOrigin),
        credentials: 'same-origin',
        body: JSON.stringify(request.params || {}),
      });
      const body = (await response.json().catch(() => ({}))) as Record<
        string,
        unknown
      >;
      if (!response.ok && (response.status === 401 || response.status === 403)) {
        grantTokens.delete(request.dAppOrigin);
      }
      if (response.ok) captureGrant(request.dAppOrigin, body);
      if (!response.ok) {
        const err = (body.error as Record<string, unknown>) || body;
        // CIP-30 pagination: the appliance answers 400 {maxSize}; relay it
        // as-is so the dApp can re-page instead of seeing an APIError.
        if (Number.isInteger(err.maxSize) && (err.maxSize as number) > 0) {
          throw new Cip45PaginateRejection(err.maxSize as number);
        }
        // Structured CIP-30 errors are relayed verbatim; anything else (a
        // non-JSON 5xx, a code-less body) is an appliance failure, never
        // the dApp's InvalidRequest.
        if (typeof err.code === 'number') {
          throw new Cip30Error(
            (err.kind as Cip30Error['kind']) || 'APIError',
            err.code,
            (err.info as string) || (body.message as string) || 'CIP-30 request failed'
          );
        }
        throw new Cip30Error(
          'APIError',
          API_ERROR_CODES.InternalError,
          (err.info as string) || (body.message as string) || 'CIP-30 request failed'
        );
      }
      return body.result;
    },
    onApprove: async (request) => {
      // Promise-chain queue: a second signing frame waits for the first
      // decision instead of failing on the single-modal guard and leaving
      // an orphaned pending request on the appliance.
      const previous = approvalQueue;
      let release: () => void = () => undefined;
      approvalQueue = new Promise<void>((resolve) => {
        release = resolve;
      });
      const startedSession = session;
      try {
        await previous.catch(() => undefined);
        if (session !== startedSession) throw internalError('Peer disconnected');
        return await approveViaAppliance(request);
      } finally {
        release();
      }
    },
    onDisconnect: () => {
      // Session-scoped results die with the session, and so do the
      // appliance requests this peer created: reject every one still
      // pending so the main-SPA watcher cannot offer them for approval.
      session += 1;
      active?.dispose();
      active = undefined;
      results.clear();
      Array.from(openRequests).forEach((id) => rejectRequest(id, 'Peer disconnected'));
      deps.onDisconnect?.();
    },
  });

  async function approveViaAppliance(request: Cip30ApprovalRequest): Promise<boolean> {
    const createdRes = await fetchFn('/api/cip30/requests', {
      method: 'POST',
      headers: headersFor(request.dAppOrigin),
      credentials: 'same-origin',
      body: JSON.stringify({
        method: request.method,
        dAppOrigin: request.dAppOrigin,
        params: request.params,
      }),
    });
    if (!createdRes.ok) {
      if (createdRes.status === 401 || createdRes.status === 403) {
        grantTokens.delete(request.dAppOrigin);
      }
      throw internalError('Could not create the approval request');
    }
    const createdRaw = (await createdRes.json().catch(() => ({}))) as Record<
      string,
      unknown
    >;
    const pollToken = tokenFromBody(createdRaw, 'pollToken');
    captureGrant(request.dAppOrigin, createdRaw);
    const inner = (createdRaw.request as Record<string, unknown>) ?? createdRaw;
    let created: Cip30ApprovalRequest;
    try {
      created = validateApprovalRequest({
        ...inner,
        peerLabel: request.peerLabel,
        id: (inner.id as string) ?? (createdRaw.id as string) ?? '',
      });
    } catch {
      throw internalError('Malformed approval request');
    }
    openRequests.add(created.id);
    let handle: ReturnType<typeof renderCip30ApprovalModal>;
    try {
      handle = renderCip30ApprovalModal(created, { fetchFn });
    } catch (err) {
      // The appliance request exists but nobody can decide it here:
      // reject it so it does not linger pending for another surface.
      rejectRequest(created.id, 'Approval could not be shown');
      throw internalError(err instanceof Error ? err.message : 'Approval could not be shown');
    }
    active = handle;
    const resolution = await handle.done;
    if (active === handle) active = undefined;
    // A disposed modal (peer gone) is rejected by onDisconnect; a real
    // decision has already been posted by the modal itself.
    if (resolution.decision !== 'rejected' || resolution.reason !== 'disposed') {
      openRequests.delete(created.id);
    }
    if (resolution.decision !== 'approved') return false;
    const detailRes = await fetchFn(
      `/api/cip30/requests/${encodeURIComponent(created.id)}`,
      {
        method: 'GET',
        headers: {
          'X-Daedalus-Request': '1',
          ...(pollToken ? { 'X-CIP30-Poll-Token': pollToken } : {}),
          ...(grantTokens.get(request.dAppOrigin)
            ? { 'X-CIP30-Grant-Token': grantTokens.get(request.dAppOrigin) as string }
            : {}),
        },
        credentials: 'same-origin',
      }
    );
    // A failed detail fetch is a transport failure, never an approval:
    // report it and let the RPC layer surface InternalError.
    if (!detailRes.ok) {
      if (detailRes.status === 401 || detailRes.status === 403) {
        grantTokens.delete(request.dAppOrigin);
      }
      throw internalError('Could not read the approval result');
    }
    const detail = (await detailRes.json().catch(() => ({}))) as Record<
      string,
      unknown
    >;
    captureGrant(request.dAppOrigin, detail);
    if (detail.status === 'approved') {
      results.set(String(request.id), detail.result);
      return true;
    }
    if (detail.status === 'rejected') return false;
    const error = detail.error as ReturnType<Cip30Error['toPayload']> | undefined;
    if (error?.kind && typeof error.code === 'number') {
      throw new Cip30Error(error.kind, error.code, error.info);
    }
    throw internalError('The wallet did not complete the request');
  }

  return peer;
}

/** Standalone pairing page. No signaling traffic occurs before Connect. */
export function mountPeerConnectPage(): void {
  const form = document.createElement('form');
  const label = document.createElement('label');
  label.textContent = 'PeerConnect pairing URI';
  const input = document.createElement('input');
  input.placeholder = 'web+cardano://connect/v1?identifier=…';
  input.required = true;
  input.size = 50;
  label.appendChild(input);
  const button = document.createElement('button');
  button.textContent = 'Connect';
  const status = document.createElement('p');
  status.setAttribute('role', 'status');
  status.textContent = 'Only connect to a dApp you trust. Signaling uses 0.peerjs.com.';
  const peer = createApplianceCip45PeerConnect({
    onDisconnect: () => {
      button.textContent = 'Connect';
      status.textContent = 'Disconnected';
      input.disabled = false;
    },
  });
  form.onsubmit = async (event) => {
    event.preventDefault();
    if (peer.isConnected) {
      peer.revoke();
      return;
    }
    button.disabled = input.disabled = true;
    status.textContent = 'Connecting…';
    try {
      const connected = await peer.connect(input.value);
      status.textContent = 'Connected to ' + peer.peerLabelFor(connected);
      button.textContent = 'Disconnect';
    } catch (error) {
      status.textContent = error instanceof Error ? error.message : 'Connection failed';
      input.disabled = false;
    } finally {
      button.disabled = false;
    }
  };
  form.append(label, button, status);
  document.body.appendChild(form);
  window.addEventListener('pagehide', () => peer.revoke(), { once: true });
}
