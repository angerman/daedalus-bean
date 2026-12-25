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
  Cip30Error,
  declinedError,
  invalidRequest,
  isSigningMethod,
  validateApprovalRequest,
  validateMethodParams,
  type Cip30ApprovalRequest,
  type Cip30Method,
} from '../cip30/Cip30Contract';
import { renderCip30ApprovalModal } from '../cip30/Cip30ApprovalModal';

export type Cip45Pairing = {
  /** dApp identifier from the QR payload (`dAppIdentifier`). */
  dAppIdentifier: string;
  /** Remote peer id, when the transport assigns one. */
  peerId?: string;
  /** Signaling trackers (ws/wss URLs). */
  tracker: string[];
  /** Shared pairing secret, when present. */
  seed?: string;
  /** Remote public key (hex), when present. */
  pubkey?: string;
};

export type Cip45RpcRequest = {
  id: string | number;
  method: Cip30Method;
  params?: Record<string, unknown>;
};

export type Cip45RpcResponse = {
  id: string | number;
  result?: unknown;
  error?: { kind: string; code: number; info: string };
};

export type Cip45Channel = {
  send: (data: string) => void;
  onMessage: (listener: (data: string) => void) => void;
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
  const dAppIdentifier =
    record.dAppIdentifier ?? record.dappIdentifier ?? record.identifier;
  if (typeof dAppIdentifier !== 'string' || dAppIdentifier.trim() === '') {
    throw invalidRequest('CIP-45 pairing requires a dAppIdentifier');
  }
  const pairing: Cip45Pairing = {
    dAppIdentifier: dAppIdentifier.trim(),
    tracker: toTrackerList(record.tracker ?? record.trackers),
  };
  if (typeof record.peerId === 'string' && record.peerId !== '')
    pairing.peerId = record.peerId;
  if (typeof record.seed === 'string' && record.seed !== '')
    pairing.seed = record.seed;
  if (typeof record.pubkey === 'string' && record.pubkey !== '')
    pairing.pubkey = record.pubkey;
  return pairing;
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
    const query = text.slice(CIP45_URI_PREFIX.length).replace(/^\?/, '');
    const params = new URLSearchParams(query);
    const record: Record<string, unknown> = {
      dAppIdentifier:
        params.get('dAppIdentifier') ?? params.get('dappIdentifier'),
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

export function buildCip45PairingUri(pairing: Cip45Pairing): string {
  const params = new URLSearchParams();
  params.set('dAppIdentifier', pairing.dAppIdentifier);
  if (pairing.peerId) params.set('peerId', pairing.peerId);
  pairing.tracker.forEach((tracker) => params.append('tracker', tracker));
  if (pairing.seed) params.set('seed', pairing.seed);
  if (pairing.pubkey) params.set('pubkey', pairing.pubkey);
  return `${CIP45_URI_PREFIX}?${params.toString()}`;
}

/** Minimal structural view of RTCPeerConnection used by the WebRTC adapter. */
export type RtcPeerConnectionLike = {
  createDataChannel: (label: string) => RtcDataChannelLike;
  createOffer: () => Promise<unknown>;
  setLocalDescription: (description: unknown) => Promise<void>;
  close: () => void;
  ondatachannel: ((event: { channel: RtcDataChannelLike }) => void) | null;
};

export type RtcDataChannelLike = {
  send: (data: string) => void;
  close: () => void;
  onmessage: ((event: { data: string }) => void) | null;
  onopen: (() => void) | null;
};

export type RtcPeerConnectionFactory = () => RtcPeerConnectionLike;

/**
 * Real WebRTC transport over an injected RTCPeerConnection factory
 * (defaults to the browser global). Signaling itself (tracker handshake /
 * SDP exchange) is the dApp's CIP-45 tracker concern; this adapter owns
 * the data-channel lifecycle once a peer connection exists.
 */
export function createWebRtcTransport(
  peerConnectionFactory: RtcPeerConnectionFactory = () =>
    new RTCPeerConnection() as unknown as RtcPeerConnectionLike
): Cip45Transport {
  return {
    async connect(): Promise<Cip45Channel> {
      const pc = peerConnectionFactory();
      const channel = pc.createDataChannel('cip45');
      await pc.setLocalDescription(await pc.createOffer());
      return {
        send: (data: string) => channel.send(data),
        onMessage: (listener: (data: string) => void) => {
          channel.onmessage = (event) => listener(String(event.data));
        },
        close: () => {
          try {
            channel.close();
          } finally {
            pc.close();
          }
        },
      };
    },
  };
}

export class Cip45PeerConnect {
  private channel: Cip45Channel | null = null;
  private pairing: Cip45Pairing | null = null;

  constructor(
    private readonly transport: Cip45Transport,
    private readonly handlers: Cip45Handlers
  ) {}

  get isConnected(): boolean {
    return this.channel !== null;
  }

  getPairing(): Cip45Pairing | null {
    return this.pairing
      ? { ...this.pairing, tracker: [...this.pairing.tracker] }
      : null;
  }

  async connect(
    input: string | Cip45Pairing | Record<string, unknown>
  ): Promise<Cip45Pairing> {
    const pairing = parseCip45PairingUri(input as string);
    this.disconnect();
    const channel = await this.transport.connect(pairing);
    this.pairing = pairing;
    this.channel = channel;
    channel.onMessage((data) => {
      this.handleIncoming(data).catch(() => undefined);
    });
    return pairing;
  }

  /** Attach a pre-built channel (used by transports/tests that own setup). */
  attachChannel(channel: Cip45Channel, pairing?: Cip45Pairing): void {
    this.disconnect();
    this.channel = channel;
    this.pairing = pairing ?? this.pairing;
    channel.onMessage((data) => {
      this.handleIncoming(data).catch(() => undefined);
    });
  }

  disconnect(): void {
    const channel = this.channel;
    this.channel = null;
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
  }

  /**
   * Validate and dispatch one incoming RPC frame (JSON string). Returns
   * the response frame (also sent on the channel when connected).
   * Signing methods fail closed without an approval callback.
   */
  async handleIncoming(raw: string): Promise<Cip45RpcResponse> {
    let frame: unknown;
    try {
      frame = JSON.parse(raw);
    } catch {
      return this.respondAndReturn(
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
      return this.respondAndReturn(
        id,
        invalidRequest('CIP-45 frame requires an id and method')
      );
    }
    const id = (
      typeof frame.id === 'string' || typeof frame.id === 'number'
        ? frame.id
        : null
    ) as string | number | null;

    try {
      const method = frame.method as Cip30Method;
      const params = validateMethodParams(
        method,
        isRecord(frame.params) ? { ...frame.params } : {}
      );
      const dAppOrigin = this.pairing?.dAppIdentifier ?? 'cip45-peer';

      if (isSigningMethod(method)) {
        const approvalRequest = validateApprovalRequest({
          id: String(id ?? 'cip45-request'),
          method,
          dAppOrigin: dAppOrigin.startsWith('http')
            ? dAppOrigin
            : 'https://cip45.invalid',
          params,
        });
        // The approval callback is the Cip30ApprovalModal boundary in the
        // appliance UI; peer-supplied frames carry no origin of their own,
        // so the validated request keeps the pairing identifier visible.
        if (!this.handlers.onApprove) {
          return this.respondAndReturn(id, declinedError(method));
        }
        const approved = await this.handlers.onApprove(approvalRequest);
        if (!approved) return this.respondAndReturn(id, declinedError(method));
        const result = await this.handlers.onRequest(approvalRequest);
        return this.respondAndReturn(id, null, result);
      }

      const result = await this.handlers.onRequest({
        method,
        dAppOrigin,
        params,
      });
      return this.respondAndReturn(id, null, result);
    } catch (err) {
      const cip30Error =
        err instanceof Cip30Error
          ? err
          : invalidRequest(
              err instanceof Error ? err.message : 'CIP-45 dispatch failed'
            );
      return this.respondAndReturn(id, cip30Error);
    }
  }

  private respondAndReturn(
    id: string | number | null,
    error: Cip30Error | null,
    result?: unknown
  ): Cip45RpcResponse {
    const response: Cip45RpcResponse = error
      ? { id: id as string | number, error: error.toPayload() }
      : { id: id as string | number, result };
    if (this.channel) {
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
  const headersFor = (origin: string): Record<string, string> => ({
    'Content-Type': 'application/json',
    'X-Daedalus-Request': '1',
    'X-CIP30-DApp-Origin': origin,
  });

  return new Cip45PeerConnect(createWebRtcTransport(), {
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
      if (!response.ok) {
        const err = (body.error as Record<string, unknown>) || body;
        throw new Cip30Error(
          (err.kind as Cip30Error['kind']) || 'APIError',
          typeof err.code === 'number' ? err.code : -1,
          (err.info as string) || (body.message as string) || 'CIP-30 request failed'
        );
      }
      return body.result;
    },
    onApprove: async (request) => {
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
      if (!createdRes.ok) return false;
      const createdRaw = (await createdRes.json().catch(() => ({}))) as Record<
        string,
        unknown
      >;
      const inner = (createdRaw.request as Record<string, unknown>) ?? createdRaw;
      let created: Cip30ApprovalRequest;
      try {
        created = validateApprovalRequest({
          ...inner,
          id: (inner.id as string) ?? (createdRaw.id as string) ?? '',
        });
      } catch {
        return false;
      }
      const handle = renderCip30ApprovalModal(created, { fetchFn });
      const resolution = await handle.done;
      if (resolution.decision !== 'approved') return false;
      const detailRes = await fetchFn(
        `/api/cip30/requests/${encodeURIComponent(created.id)}`,
        {
          method: 'GET',
          headers: { 'X-Daedalus-Request': '1' },
          credentials: 'same-origin',
        }
      );
      const detail = (await detailRes.json().catch(() => ({}))) as Record<
        string,
        unknown
      >;
      results.set(
        String(request.id),
        detail.result ?? (detail.request as Record<string, unknown>)?.result
      );
      return true;
    },
  });
}
