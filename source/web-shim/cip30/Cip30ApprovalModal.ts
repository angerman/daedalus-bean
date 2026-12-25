/**
 * Origin-bound CIP-30 approval modal for the Daedalus Bean appliance.
 *
 * Rendered at `/cip30/approve?req=<id>` (opened by the MV3 extension's
 * background worker, or directly in the Daedalus web app). Shows the
 * requesting dApp origin, network badge, exact ADA/asset delta, fee,
 * script hashes, and signing transport, then posts the human decision to
 * `/api/cip30/requests/<id>/resolve` with the `X-Daedalus-Request: 1`
 * CSRF guard. Signing goes through WebHardwareWalletBridge when the
 * appliance request carries a hardware payload; otherwise the witness is
 * produced appliance-side (testnet vault) on resolve.
 *
 * CSP-safe by construction: DOM built with createElement/textContent
 * only, no inline scripts or handlers (addEventListener throughout).
 */

import { WebHardwareWalletBridge } from '../hw/WebHardwareWalletBridge';
import {
  networkBadge,
  summarizeTx,
  summaryFromRequest,
  validateApprovalRequest,
  type Cip30ApprovalRequest,
  type Cip30Resolution,
} from './Cip30Contract';

export const CIP30_APPROVAL_MODAL_ID = 'bean-cip30-approval-modal';
export const CIP30_APPROVAL_TIMEOUT_MS = 180000;
export const CIP30_PENDING_ENDPOINT = '/api/cip30/pending';

/** Request ids with a modal currently on screen (watcher/CIP-45 dedupe). */
const activeApprovalIds = new Set<string>();

export function hasActiveApprovalModal(id: string): boolean {
  return activeApprovalIds.has(id);
}

export type Cip30SigningTransport = 'ledger' | 'trezor' | 'vault' | 'unknown';

export const SIGNING_TRANSPORT_LABELS: Record<Cip30SigningTransport, string> = {
  ledger: 'WebHID Ledger',
  trezor: 'Trezor',
  vault: 'Testnet Vault',
  unknown: 'Hardware wallet / vault',
};

export function signingTransportLabel(transport: unknown): string {
  const key = String(transport || '').toLowerCase();
  if (key.includes('ledger')) return SIGNING_TRANSPORT_LABELS.ledger;
  if (key.includes('trezor')) return SIGNING_TRANSPORT_LABELS.trezor;
  if (key.includes('vault')) return SIGNING_TRANSPORT_LABELS.vault;
  return SIGNING_TRANSPORT_LABELS.unknown;
}

export type Cip30Signer = (request: Cip30ApprovalRequest) => Promise<unknown>;

export type Cip30ApprovalDeps = {
  fetchFn?: typeof fetch;
  signer?: Cip30Signer;
  timeoutMs?: number;
  onResolved?: (resolution: Cip30Resolution) => void;
};

export type Cip30ApprovalHandle = {
  element: HTMLDivElement;
  /** Promise settling with the posted resolution (approved/rejected). */
  done: Promise<Cip30Resolution>;
  approve: () => Promise<void>;
  reject: (reason?: string) => Promise<void>;
  dispose: () => void;
};

export function parseApprovalRequestId(search: string): string | null {
  try {
    const params = new URLSearchParams(
      search.startsWith('?') ? search.slice(1) : search
    );
    return params.get('req') || params.get('requestId') || params.get('id');
  } catch {
    return null;
  }
}

function defaultFetch(): typeof fetch {
  return fetch;
}

export async function fetchCip30Request(
  id: string,
  fetchFn: typeof fetch = defaultFetch()
): Promise<Cip30ApprovalRequest> {
  const response = await fetchFn(
    `/api/cip30/requests/${encodeURIComponent(id)}`,
    {
      method: 'GET',
      headers: { 'X-Daedalus-Request': '1' },
      credentials: 'same-origin',
    }
  );
  if (!response.ok) {
    throw new Error(`Failed to load CIP-30 request (${response.status})`);
  }
  const body = (await response.json()) as Record<string, unknown>;
  const raw = (body.request as Record<string, unknown>) ?? body;
  return validateApprovalRequest({ ...raw, id: (raw.id as string) ?? id });
}

export async function resolveCip30Request(
  id: string,
  resolution: Cip30Resolution,
  fetchFn: typeof fetch = defaultFetch()
): Promise<void> {
  const response = await fetchFn(
    `/api/cip30/requests/${encodeURIComponent(id)}/resolve`,
    {
      method: 'POST',
      headers: {
        'X-Daedalus-Request': '1',
        'Content-Type': 'application/json',
      },
      credentials: 'same-origin',
      body: JSON.stringify(resolution),
    }
  );
  if (!response.ok) {
    throw new Error(`Failed to resolve CIP-30 request (${response.status})`);
  }
}

/**
 * Default signer: hardware payloads in the appliance request go through
 * WebHardwareWalletBridge; anything else resolves with no witness and the
 * appliance completes signing server-side (testnet vault transports).
 */
export const defaultCip30Signer: Cip30Signer = async (request) => {
  const params = (request.params || {}) as Record<string, unknown>;
  if (params.witness !== undefined) return params.witness;
  if (params.ledgerRequest) {
    return WebHardwareWalletBridge.signTransactionLedger(
      params.ledgerRequest as Parameters<
        typeof WebHardwareWalletBridge.signTransactionLedger
      >[0]
    );
  }
  if (params.trezorRequest) {
    return WebHardwareWalletBridge.signTransactionTrezor(params.trezorRequest);
  }
  return {};
};

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}

const TONE_BACKGROUNDS: Record<string, string> = {
  danger: '#b91c1c',
  warning: '#92400e',
  neutral: '#334155',
};

export function renderCip30ApprovalModal(
  request: Cip30ApprovalRequest,
  deps: Cip30ApprovalDeps = {}
): Cip30ApprovalHandle {
  const fetchFn = deps.fetchFn ?? defaultFetch();
  const signer = deps.signer ?? defaultCip30Signer;
  const timeoutMs = deps.timeoutMs ?? CIP30_APPROVAL_TIMEOUT_MS;
  const summary = summaryFromRequest(request);
  const badge = networkBadge(summary.network ?? request.network);

  let settled = false;
  let timer: number | undefined;
  let resolveDone: ((resolution: Cip30Resolution) => void) | undefined;
  const done = new Promise<Cip30Resolution>((resolve) => {
    resolveDone = resolve;
  });

  const root = el('div');
  root.id = CIP30_APPROVAL_MODAL_ID;
  root.setAttribute('role', 'dialog');
  root.setAttribute('aria-modal', 'true');
  root.setAttribute('aria-labelledby', `${CIP30_APPROVAL_MODAL_ID}-title`);
  root.style.cssText =
    'position:fixed;inset:0;z-index:9000;display:flex;align-items:center;justify-content:center;' +
    'background:rgba(4,10,24,.72);font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#e8ecf3;';

  const card = el('div');
  card.style.cssText =
    'width:min(520px,calc(100vw - 32px));box-sizing:border-box;background:#141720;' +
    'border:1px solid #263049;border-radius:14px;padding:22px 22px 18px;box-shadow:0 16px 48px rgba(0,0,0,.55);';

  const title = el('h2', 'Daedalus Bean — approve request');
  title.id = `${CIP30_APPROVAL_MODAL_ID}-title`;
  title.style.cssText = 'margin:0 0 4px;font-size:18px;';

  const prompt = el(
    'p',
    'A dApp is asking to use your wallet. Check the details below, then approve or reject.'
  );
  prompt.style.cssText = 'margin:0 0 14px;color:#aebadd;';

  const originLabel = el('div', 'Requesting dApp');
  originLabel.style.cssText =
    'font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#8ea3c8;';
  const origin = el('div', request.dAppOrigin);
  origin.dataset.testid = 'cip30-origin';
  origin.style.cssText =
    'font-size:17px;font-weight:700;word-break:break-all;margin-bottom:12px;';

  const badgeEl = el('span', badge.label);
  badgeEl.dataset.testid = 'cip30-network';
  badgeEl.dataset.tone = badge.tone;
  badgeEl.style.cssText =
    `display:inline-block;padding:3px 10px;border-radius:999px;color:#fff;font-weight:700;font-size:12px;` +
    `background:${TONE_BACKGROUNDS[badge.tone]};`;

  const methodEl = el('span', ` · ${request.method}`);
  methodEl.dataset.testid = 'cip30-method';

  const badgeRow = el('div');
  badgeRow.style.cssText = 'margin-bottom:14px;';
  badgeRow.appendChild(badgeEl);
  badgeRow.appendChild(methodEl);

  const detailList = el('ul');
  detailList.dataset.testid = 'cip30-summary';
  detailList.style.cssText = 'margin:0 0 14px;padding-left:18px;';
  const lines = summarizeTx(summary);
  if (request.method === 'signData') {
    const params = request.params as { addr?: string; payloadHex?: string };
    if (params.addr) lines.push(`Sign for address: ${params.addr}`);
    if (params.payloadHex) {
      const hex = params.payloadHex;
      lines.push(
        `Data payload: ${hex.length > 42 ? `${hex.slice(0, 42)}…` : hex}`
      );
    }
  }
  if (request.method === 'enable') {
    lines.push(
      'Connect this dApp to your wallet (read access to addresses, balance and UTxOs).'
    );
  }
  if (lines.length === 0) {
    lines.push('No ADA or asset movement in this request.');
  }
  lines.forEach((line) => {
    const item = el('li', line);
    detailList.appendChild(item);
  });

  const scriptHashes = summary.scriptHashes || [];
  let scriptEl: HTMLDivElement | null = null;
  if (scriptHashes.length > 0) {
    scriptEl = el('div');
    scriptEl.dataset.testid = 'cip30-script-hashes';
    scriptEl.style.cssText =
      'margin:0 0 14px;font-size:12px;color:#fbbf24;word-break:break-all;';
    scriptEl.textContent = `Plutus/UPLC script hashes: ${scriptHashes.join(', ')}`;
  }

  const transportEl = el(
    'div',
    `Signing transport: ${signingTransportLabel(request.signingTransport)}`
  );
  transportEl.dataset.testid = 'cip30-transport';
  transportEl.style.cssText = 'margin:0 0 16px;color:#c6d4ee;';

  const status = el('p');
  status.dataset.testid = 'cip30-status';
  status.style.cssText = 'display:none;margin:0 0 12px;font-size:13px;';
  const setStatus = (message: string, isError: boolean) => {
    status.textContent = message;
    status.style.display = 'block';
    status.style.color = isError ? '#f87171' : '#7dd3a8';
  };

  const actions = el('div');
  actions.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;';

  const rejectButton = el('button', 'Reject');
  rejectButton.type = 'button';
  rejectButton.dataset.testid = 'cip30-reject';
  const approveButton = el('button', 'Approve');
  approveButton.type = 'button';
  approveButton.dataset.testid = 'cip30-approve';
  [rejectButton, approveButton].forEach((button) => {
    button.style.cssText =
      'padding:8px 16px;border-radius:8px;border:1px solid #2c3550;background:transparent;' +
      'color:#fff;font-size:14px;cursor:pointer;';
  });
  approveButton.style.background = '#3d6bff';
  approveButton.style.borderColor = '#3d6bff';

  const setButtonsEnabled = (enabled: boolean) => {
    approveButton.disabled = !enabled;
    rejectButton.disabled = !enabled;
  };

  const finish = (resolution: Cip30Resolution) => {
    if (settled) return;
    settled = true;
    if (timer !== undefined) window.clearTimeout(timer);
    activeApprovalIds.delete(request.id);
    root.remove();
    resolveDone?.(resolution);
    deps.onResolved?.(resolution);
  };

  const reject = async (reason = 'User declined'): Promise<void> => {
    if (settled) return;
    setButtonsEnabled(false);
    const resolution: Cip30Resolution = { decision: 'rejected', reason };
    try {
      await resolveCip30Request(request.id, resolution, fetchFn);
    } catch (err) {
      setStatus(
        err instanceof Error ? err.message : 'Failed to post rejection.',
        true
      );
      if (!settled) setButtonsEnabled(true);
      return;
    }
    finish(resolution);
  };

  const approve = async (): Promise<void> => {
    if (settled) return;
    setButtonsEnabled(false);
    setStatus('Signing…', false);
    let witness: unknown;
    try {
      witness = await signer(request);
    } catch (err) {
      // A signing failure (device error, proof generation) is surfaced and
      // the human may retry or reject — never auto-approve.
      setStatus(err instanceof Error ? err.message : 'Signing failed.', true);
      setButtonsEnabled(true);
      return;
    }
    const resolution: Cip30Resolution = { decision: 'approved', witness };
    try {
      await resolveCip30Request(request.id, resolution, fetchFn);
    } catch (err) {
      setStatus(
        err instanceof Error ? err.message : 'Failed to post approval.',
        true
      );
      setButtonsEnabled(true);
      return;
    }
    finish(resolution);
  };

  approveButton.addEventListener('click', () => {
    approve().catch(() => undefined);
  });
  rejectButton.addEventListener('click', () => {
    reject().catch(() => undefined);
  });

  timer = window.setTimeout(() => {
    reject('Approval timed out').catch(() => undefined);
  }, timeoutMs);

  const dispose = () => {
    if (timer !== undefined) window.clearTimeout(timer);
    activeApprovalIds.delete(request.id);
    root.remove();
  };

  actions.appendChild(rejectButton);
  actions.appendChild(approveButton);
  card.appendChild(title);
  card.appendChild(prompt);
  card.appendChild(originLabel);
  card.appendChild(origin);
  card.appendChild(badgeRow);
  card.appendChild(detailList);
  if (scriptEl) card.appendChild(scriptEl);
  card.appendChild(transportEl);
  card.appendChild(status);
  card.appendChild(actions);
  root.appendChild(card);

  if (document.body) document.body.appendChild(root);
  activeApprovalIds.add(request.id);

  return { element: root, done, approve, reject, dispose };
}

/**
 * One pending-list poll: render the modal for the first request not
 * already shown (by this watcher or any other surface). Returns true
 * when a modal was rendered.
 */
export async function showPendingCip30Request(
  seen: Set<string>,
  fetchFn: typeof fetch = defaultFetch(),
  deps: Cip30ApprovalDeps = {}
): Promise<boolean> {
  const response = await fetchFn(CIP30_PENDING_ENDPOINT, {
    method: 'GET',
    headers: { 'X-Daedalus-Request': '1' },
    credentials: 'same-origin',
  });
  if (!response.ok) return false;
  const body = (await response.json().catch(() => ({}))) as Record<
    string,
    unknown
  >;
  const list = (body.pending ?? body.requests ?? []) as unknown[];
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') continue;
    const record = raw as Record<string, unknown>;
    const inner = (record.request as Record<string, unknown>) ?? record;
    let request: Cip30ApprovalRequest;
    try {
      request = validateApprovalRequest({
        ...inner,
        id: (inner.id as string) ?? '',
      });
    } catch {
      continue;
    }
    if (seen.has(request.id) || activeApprovalIds.has(request.id)) continue;
    seen.add(request.id);
    renderCip30ApprovalModal(request, { ...deps, fetchFn });
    return true;
  }
  return false;
}

/**
 * SPA watcher: polls the operator pending list and pops the approval
 * modal in-page for extension/dApp-originated requests, so no second
 * window is required. Returns a dispose function.
 */
let watcherMounted = false;

export function mountCip30Watcher(
  deps: Cip30ApprovalDeps & { pollMs?: number } = {}
): () => void {
  if (watcherMounted) return () => undefined;
  watcherMounted = true;
  const fetchFn = deps.fetchFn ?? defaultFetch();
  const pollMs = deps.pollMs ?? 1500;
  const seen = new Set<string>();
  let stopped = false;
  const tick = () => {
    if (stopped) return;
    showPendingCip30Request(seen, fetchFn, deps).catch(() => undefined);
  };
  tick();
  const timer = window.setInterval(tick, pollMs);
  return () => {
    stopped = true;
    watcherMounted = false;
    window.clearInterval(timer);
  };
}

/** Page entry point for `/cip30/approve?req=<id>`. */
export async function mountCip30ApprovalPage(
  deps: Cip30ApprovalDeps = {}
): Promise<Cip30ApprovalHandle | null> {
  const id = parseApprovalRequestId(window.location.search);
  if (!id) {
    const message = el('div', 'Missing approval request id (?req=…).');
    message.dataset.testid = 'cip30-error';
    message.style.cssText =
      'padding:24px;font:14px system-ui,sans-serif;color:#f87171;';
    if (document.body) document.body.appendChild(message);
    return null;
  }
  try {
    const request = await fetchCip30Request(id, deps.fetchFn ?? defaultFetch());
    return renderCip30ApprovalModal(request, deps);
  } catch (err) {
    const message = el(
      'div',
      err instanceof Error ? err.message : 'Failed to load approval request.'
    );
    message.dataset.testid = 'cip30-error';
    message.style.cssText =
      'padding:24px;font:14px system-ui,sans-serif;color:#f87171;';
    if (document.body) document.body.appendChild(message);
    return null;
  }
}
