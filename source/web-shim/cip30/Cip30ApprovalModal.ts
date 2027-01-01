/**
 * Origin-bound CIP-30 approval modal for the Daedalus Bean appliance.
 *
 * Rendered at `/cip30/approve?req=<id>` (opened by the MV3 extension's
 * background worker, or directly in the Daedalus web app). Shows the
 * requesting dApp origin, network badge, the bound wallet, exact ADA/asset
 * delta, fee, script hashes, and signing transport, then posts the human
 * decision to `/api/cip30/requests/<id>/resolve` with the
 * `X-Daedalus-Request: 1` CSRF guard. Signing goes through
 * WebHardwareWalletBridge when the appliance request has
 * `signingTransport: 'hardware'` (device from `deviceKind`); otherwise the
 * witness is produced appliance-side (vault) on resolve.
 *
 * CSP-safe by construction: DOM built with createElement/textContent
 * only, no inline scripts or handlers (addEventListener throughout).
 */

import {
  isHardwareTransport,
  requireHardwareDeviceKind,
  signCip30TransactionWithHardwareWallet,
} from '../hw/HardwareCip30Signer';
import {
  networkBadge,
  summarizeTx,
  summaryFromRequest,
  validateApprovalRequest,
  type Cip30ApprovalRequest,
  type Cip30Resolution,
} from './Cip30Contract';
import {
  decodeUtf8Strict,
  hasGovernanceContent,
  inspectTransaction,
  isPreviewableText,
  summarizeInspectedTx,
  type InspectedTx,
} from './Cip95Contract';
import {
  applianceSummaryMismatches,
  parseApplianceSummary,
  summarizeApplianceSummary,
} from './Cip30ApplianceSummary';

export const CIP30_APPROVAL_MODAL_ID = 'bean-cip30-approval-modal';
/** Approval deadline when the appliance request carries no `expiresAt`. */
export const CIP30_APPROVAL_TIMEOUT_MS = 180000;
/**
 * Backstop for the sign-and-post leg when the request carries no
 * `expiresAt`. With `expiresAt` the appliance expiry is the only deadline
 * once signing has started (hardware confirmations can be slow).
 */
export const CIP30_APPROVAL_SIGNING_TIMEOUT_MS = 60000;

/** Milliseconds until the appliance expires the request; null when unknown. */
export function approvalExpiryDelayMs(expiresAt: unknown, now = Date.now()): number | null {
  if (typeof expiresAt !== 'string') return null;
  const at = Date.parse(expiresAt);
  if (!Number.isFinite(at)) return null;
  return Math.max(0, at - now);
}
export const CIP30_PENDING_ENDPOINT = '/api/cip30/pending';

/** Request ids with a modal currently on screen (watcher/CIP-45 dedupe). */
const activeApprovalIds = new Set<string>();

/** True while any approval modal is on screen — at most one decides at a time. */
export function anyActiveApprovalModal(): boolean {
  return activeApprovalIds.size > 0;
}

export function hasActiveApprovalModal(id: string): boolean {
  return activeApprovalIds.has(id);
}

/** Operator-facing labels for the appliance's `signingTransport` / `deviceKind` pair. */
export const SIGNING_TRANSPORT_LABELS = {
  vault: 'vault',
  ledger: 'hardware (Ledger)',
  trezor: 'hardware (Trezor)',
  hardwareUnknown: 'hardware (unknown device)',
  unknown: 'unknown',
} as const;

/**
 * Exact appliance values only: `vault`, or `hardware` qualified by the
 * recorded device (`ledger` / `trezor`, else "unknown device" — which the
 * signer refuses). Any other transport string renders as `unknown`.
 */
export function signingTransportLabel(
  transport: unknown,
  deviceKind?: unknown
): string {
  if (transport === 'vault') return SIGNING_TRANSPORT_LABELS.vault;
  if (!isHardwareTransport(transport)) return SIGNING_TRANSPORT_LABELS.unknown;
  if (deviceKind === 'ledger') return SIGNING_TRANSPORT_LABELS.ledger;
  if (deviceKind === 'trezor') return SIGNING_TRANSPORT_LABELS.trezor;
  return SIGNING_TRANSPORT_LABELS.hardwareUnknown;
}

/** `Wallet: <name> (<id>)` for the wallet the appliance bound to the origin (P1-6). */
export function signingWalletLabel(request: {
  walletId?: string;
  walletName?: string;
}): string {
  const { walletId, walletName } = request;
  if (walletName && walletId) return `${walletName} (${walletId})`;
  if (walletName) return walletName;
  if (walletId) return walletId;
  return 'not reported by the appliance';
}

export type Cip30Signer = (request: Cip30ApprovalRequest) => Promise<unknown>;

export type Cip30ApprovalDeps = {
  fetchFn?: typeof fetch;
  signer?: Cip30Signer;
  timeoutMs?: number;
  onResolved?: (resolution: Cip30Resolution) => void;
  /**
   * Trusted-embedding/programmatic spending passphrase for hot-wallet
   * signing approvals, used only when the modal's passphrase field is
   * empty. Never persisted to storage or logged.
   */
  passphrase?: string;
};

export type Cip30ApprovalHandle = {
  element: HTMLDivElement;
  /** Promise settling with the posted resolution (approved/rejected). */
  done: Promise<Cip30Resolution>;
  /**
   * Approve (signing hot-wallet requests first). An explicit passphrase
   * argument applies to this call only and is never retained.
   */
  // eslint-disable-next-line no-unused-vars
  approve: (passphrase?: string) => Promise<void>;
  reject: (reason?: string) => Promise<void>;
  dispose: () => void;
};

/**
 * Hot-wallet signing approvals (vault) need the wallet spending passphrase
 * in the resolve body so the appliance can unlock the vault witness.
 * Hardware approvals route through the device and never carry one.
 * True for signTx/signData/cip95.signData when the transport is not
 * hardware — `vault`, a `hot` deviceKind spelling, or no device at all.
 */
export function requiresSpendingPassphrase(request: {
  method: string;
  signingTransport?: string;
  deviceKind?: string | null;
}): boolean {
  if (
    request.method !== 'signTx' &&
    request.method !== 'signData' &&
    request.method !== 'cip95.signData'
  ) {
    return false;
  }
  if (isHardwareTransport(request.signingTransport)) return false;
  if (request.deviceKind === 'ledger' || request.deviceKind === 'trezor') {
    return false;
  }
  return true;
}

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
  if (raw.status !== undefined && raw.status !== 'pending') {
    throw new Error('This approval request has already ended.');
  }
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
 * Default signer: for the appliance's `hardware` transport the device is the
 * request's top-level `deviceKind` (`ledger` / `trezor`, recorded by the
 * appliance at wallet creation), the device request is derived from the
 * displayed `txHex` (hw/HardwareCip30Signer) and the witness set is returned
 * as CBOR hex, the only shape the appliance accepts for device transports.
 * A hardware request without a known `deviceKind` fails closed
 * (TxSignError ProofGeneration). Client-supplied `ledgerRequest`,
 * `trezorRequest`, `params.signingTransport`, `params.deviceKind` and
 * `params.walletId` are ignored: the device must sign exactly the bytes the
 * operator approved, for the wallet the appliance bound. Anything else
 * resolves with no witness and the appliance completes signing server-side
 * (vault).
 */
export const defaultCip30Signer: Cip30Signer = async (request) => {
  if (request.method !== 'signTx') return {};
  if (!isHardwareTransport(request.signingTransport)) return {};
  const kind = requireHardwareDeviceKind(request.deviceKind);
  const params = (request.params || {}) as Record<string, unknown>;
  return signCip30TransactionWithHardwareWallet({
    kind,
    txHex: params.txHex,
    partialSign: params.partialSign === true,
    network: request.network,
    walletId: request.walletId,
    dAppOrigin: request.dAppOrigin,
  });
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

const APPROVE_LABELS: Record<string, string> = {
  enable: 'Connect',
  signTx: 'Sign transaction',
  signData: 'Sign message',
  'cip95.signData': 'Sign governance message',
  submitTx: 'Submit transaction',
};

function approveLabelFor(method: string): string {
  return APPROVE_LABELS[method] ?? 'Approve';
}

/** Best-effort signing-key role for a CIP-30/CIP-95 `signData` address. */
export function signDataKeyRole(addr: string): 'payment key' | 'staking key' | 'DRep key' | 'unknown key' {
  const value = addr.trim();
  if (/^drep/i.test(value)) return 'DRep key';
  if (/^stake/i.test(value)) return 'staking key';
  if (/^addr/i.test(value)) return 'payment key';
  const hex = value.toLowerCase().replace(/^0x/, '');
  if (/^[0-9a-f]+$/.test(hex) && hex.length >= 2) {
    const header = parseInt(hex.slice(0, 2), 16);
    if (hex.length === 58 && (header === 0x22 || header === 0x23)) return 'DRep key';
    if (hex.length === 64) return 'unknown key';
    const type = header >> 4;
    if (type === 14 || type === 15) return 'staking key';
    if (type <= 7) return 'payment key';
  }
  return 'unknown key';
}

function utf8Preview(payloadHex: string): string | null {
  const pairs = payloadHex.match(/../g) || [];
  const bytes = new Uint8Array(pairs.length);
  for (let i = 0; i < pairs.length; i++) {
    const v = parseInt(pairs[i] as string, 16);
    if (Number.isNaN(v)) return null;
    bytes[i] = v;
  }
  const text = decodeUtf8Strict(bytes);
  if (text !== null && isPreviewableText(text)) return text;
  return null;
}

export function renderCip30ApprovalModal(
  request: Cip30ApprovalRequest,
  deps: Cip30ApprovalDeps = {}
): Cip30ApprovalHandle {
  // Fail closed on concurrent renders: the operator decides one request at
  // a time, and duplicate DOM ids would confuse assistive tech and tests.
  if (activeApprovalIds.size > 0) {
    throw new Error('Another approval request is already on screen');
  }
  const fetchFn = deps.fetchFn ?? defaultFetch();
  const signer = deps.signer ?? defaultCip30Signer;
  // The appliance expiry is authoritative: a modal that outlives it would
  // let the operator approve a request the appliance has already dropped.
  const timeoutMs =
    deps.timeoutMs ?? approvalExpiryDelayMs(request.expiresAt) ?? CIP30_APPROVAL_TIMEOUT_MS;
  const summary = summaryFromRequest(request);
  const badge = networkBadge(request.network ?? summary.network);
  // summaryFromRequest lets the request network win; compare against the
  // RAW dApp-supplied summary here so a conflicting suggestion is visible
  // instead of silently absorbed.
  const rawSummaryNetwork = (request.params as { summary?: { network?: unknown } })
    .summary?.network;
  const networkConflict =
    request.network !== undefined &&
    rawSummaryNetwork !== undefined &&
    String(request.network) !== String(rawSummaryNetwork);

  // Decode the exact transaction bytes for sign/submit requests. A request
  // whose bytes cannot be decoded shows an explicit warning and cannot be
  // approved — never "No ADA or asset movement".
  let inspected: InspectedTx | null = null;
  let decodeError: string | null = null;
  const txHex =
    request.method === 'signTx' || request.method === 'submitTx'
      ? (request.params as { txHex?: unknown }).txHex
      : undefined;
  if (typeof txHex === 'string') {
    try {
      inspected = inspectTransaction(txHex);
      if (request.network !== undefined && (
        (inspected.networkId !== null && inspected.networkId !== badge.networkId) ||
        inspected.outputs.some(({ addressHex }) => {
          const header = parseInt(addressHex.slice(0, 2), 16);
          return (header >> 4) <= 7 && (header & 15) !== badge.networkId;
        })
      )) throw new Error('Transaction network differs from the wallet network');
    } catch (err) {
      decodeError = err instanceof Error ? err.message : 'Could not decode the transaction.';
    }
  }

  // Build the transaction description and collect every reason approval
  // must stay disabled: the appliance summary disagreeing with the bytes,
  // a malformed summary, or an is_valid=false transaction (the outputs
  // shown would not happen; the collateral would be taken instead).
  const txLines: string[] = [];
  const blockers: string[] = [];
  if (inspected) {
    let applianceLines: string[] | null = null;
    try {
      const appliance = parseApplianceSummary(request.summary);
      if (appliance) {
        const mismatches = applianceSummaryMismatches(appliance, inspected, badge.networkId);
        if (mismatches.length > 0) {
          blockers.push(
            `the appliance summary disagrees with the transaction bytes (${mismatches.join(', ')})`
          );
        } else {
          applianceLines = summarizeApplianceSummary(appliance, inspected);
        }
      }
    } catch (err) {
      blockers.push(err instanceof Error ? err.message : 'Malformed appliance summary');
    }
    if (applianceLines) {
      txLines.push(...applianceLines);
    } else {
      // Shim-only decode: outputs, fee, collateral, mint and is_valid from
      // the exact bytes; ownership and the wallet delta are unknown.
      txLines.push(...summarizeInspectedTx(inspected));
      txLines.push('Wallet balance change is unknown until inputs and change are resolved.');
    }
    if (!inspected.isValid) {
      blockers.push('the transaction is marked is_valid=false and would forfeit its collateral');
    }
  }
  let blockedReason: string | null = null;
  if (decodeError) {
    blockedReason = `the transaction bytes could not be decoded (${decodeError})`;
  } else if (blockers.length > 0) {
    blockedReason = blockers.join('; ');
  }

  let settled = false;
  let posting = false;
  let signing = false;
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

  // CIP-45 peer identity: shown alongside the origin so reads and
  // approvals name the same peer (P1-6).
  let peerEl: HTMLDivElement | null = null;
  if (request.peerLabel && request.peerLabel !== request.dAppOrigin) {
    peerEl = el('div', `Peer: ${request.peerLabel}`);
    peerEl.dataset.testid = 'cip30-peer';
    peerEl.style.cssText =
      'font-size:13px;color:#8ea3c8;word-break:break-all;margin:-8px 0 12px;';
  }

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
  detailList.style.cssText =
    'margin:0 0 14px;padding-left:18px;max-height:240px;overflow-y:auto;' +
    'word-break:break-word;';
  const lines: string[] = [];
  if (inspected) {
    // The decoded bytes are authoritative: outputs, fee, collateral, mint,
    // governance; the appliance summary adds ownership and the delta.
    lines.push(...txLines);
    const claims = summarizeTx(summary);
    if (claims.length) lines.push('Unverified dApp claims', ...claims);
    if (hasGovernanceContent(inspected)) {
      lines.push(
        'Governance content above comes from the decoded transaction body — ' +
          'verify every vote, certificate and proposal before approving.'
      );
    }
  }
  if (decodeError) {
    lines.push(
      `WARNING: the transaction bytes could not be decoded (${decodeError}). ` +
        'Approval is disabled — ask the dApp for a valid transaction.'
    );
  } else if (blockedReason) {
    lines.push(`WARNING: ${blockedReason}. Approval is disabled.`);
  }
  if (request.method === 'signData' || request.method === 'cip95.signData') {
    const params = request.params as { addr?: string; payloadHex?: string };
    if (params.addr) {
      lines.push(
        `Sign with ${signDataKeyRole(params.addr)} for address: ${params.addr}`
      );
    }
    if (typeof params.payloadHex === 'string') {
      const hex = params.payloadHex.toLowerCase().replace(/^0x/, '');
      lines.push(`Data payload: ${hex.length / 2} bytes (shown in full below)`);
      const preview = utf8Preview(hex);
      if (preview !== null && preview !== '') lines.push(`Message text: ${preview}`);
    }
  }
  if (request.method === 'enable') {
    const extensions = (request.params as { extensions?: Array<{ cip?: unknown }> })
      .extensions;
    const wanted = Array.isArray(extensions)
      ? extensions
          .map((e) => (e && typeof e.cip === 'number' ? `cip-${e.cip}` : null))
          .filter((s): s is string => s !== null)
      : [];
    lines.push(
      'Connect this dApp to your wallet (read access to addresses, balance and UTxOs).'
    );
    lines.push(
      wanted.length > 0
        ? `Requested governance extensions: ${wanted.join(', ')}.`
        : 'No governance extensions requested.'
    );
  }
  if (request.method === 'submitTx') {
    lines.push('Submit an externally built transaction to the network as-is.');
  }
  if (networkConflict) {
    lines.push(
      `WARNING: the dApp summary names network ${String(rawSummaryNetwork)} but the ` +
        `request targets ${String(request.network)} — the request network applies.`
    );
  }
  lines.forEach((line) => {
    const item = el('li', line);
    detailList.appendChild(item);
  });

  // Full signData payload in an expandable block: distinct messages must
  // never look identical. textContent only — no HTML interpretation.
  let payloadDetails: HTMLDetailsElement | null = null;
  if (request.method === 'signData' || request.method === 'cip95.signData') {
    const params = request.params as { payloadHex?: unknown };
    if (typeof params.payloadHex === 'string') {
      payloadDetails = document.createElement('details');
      payloadDetails.dataset.testid = 'cip30-payload-full';
      payloadDetails.style.cssText = 'margin:0 0 14px;font-size:12px;color:#c6d4ee;';
      const summaryEl = document.createElement('summary');
      summaryEl.textContent = 'Full payload hex';
      const pre = document.createElement('pre');
      pre.style.cssText = 'white-space:pre-wrap;word-break:break-all;';
      pre.textContent = params.payloadHex.toLowerCase().replace(/^0x/, '');
      payloadDetails.appendChild(summaryEl);
      payloadDetails.appendChild(pre);
    }
  }

  // P1-6: the operator must see which wallet the appliance bound to this
  // origin before approving; the appliance never lets the dApp choose it.
  const walletEl = el('div', `Wallet: ${signingWalletLabel(request)}`);
  walletEl.dataset.testid = 'cip30-wallet';
  walletEl.style.cssText = 'margin:0 0 4px;color:#c6d4ee;word-break:break-all;';

  const transportEl = el(
    'div',
    `Signing transport: ${signingTransportLabel(request.signingTransport, request.deviceKind)}`
  );
  transportEl.dataset.testid = 'cip30-transport';
  transportEl.style.cssText = 'margin:0 0 16px;color:#c6d4ee;';

  // Hot-wallet (vault) signing needs the wallet spending passphrase in
  // the resolve body so the appliance can unlock the vault witness.
  // Hardware approvals sign on the device and never see this field.
  // The value lives only in the DOM input until submit: never persisted
  // to storage or logged, and cleared immediately after it is read.
  let passphraseInput: HTMLInputElement | null = null;
  let passphraseWrap: HTMLDivElement | null = null;
  if (requiresSpendingPassphrase(request)) {
    passphraseWrap = el('div');
    passphraseWrap.style.cssText = 'margin:0 0 14px;';
    const passphraseLabel = el(
      'label',
      'Wallet spending passphrase (hot wallet)'
    );
    passphraseLabel.htmlFor = `${CIP30_APPROVAL_MODAL_ID}-passphrase`;
    passphraseLabel.style.cssText =
      'display:block;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#8ea3c8;margin-bottom:6px;';
    passphraseInput = document.createElement('input');
    passphraseInput.id = `${CIP30_APPROVAL_MODAL_ID}-passphrase`;
    passphraseInput.type = 'password';
    passphraseInput.autocomplete = 'off';
    passphraseInput.dataset.testid = 'cip30-passphrase';
    passphraseInput.style.cssText =
      'width:100%;box-sizing:border-box;padding:8px 10px;border-radius:8px;' +
      'border:1px solid #2c3550;background:#0f1320;color:#fff;font-size:14px;';
    passphraseWrap.appendChild(passphraseLabel);
    passphraseWrap.appendChild(passphraseInput);
  }
  const clearPassphraseInput = (): void => {
    if (passphraseInput) passphraseInput.value = '';
  };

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
  const approveButton = el('button', approveLabelFor(request.method));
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
    approveButton.disabled = !enabled || blockedReason !== null;
    rejectButton.disabled = !enabled;
  };

  const finish = (resolution: Cip30Resolution) => {
    if (settled) return;
    settled = true;
    clearPassphraseInput();
    if (timer !== undefined) window.clearTimeout(timer);
    activeApprovalIds.delete(request.id);
    root.remove();
    resolveDone?.(resolution);
    deps.onResolved?.(resolution);
  };

  const reject = async (reason = 'User declined'): Promise<void> => {
    if (settled || posting) return;
    clearPassphraseInput();
    posting = true;
    setButtonsEnabled(false);
    const resolution: Cip30Resolution = { decision: 'rejected', reason };
    try {
      await resolveCip30Request(request.id, resolution, fetchFn);
    } catch (err) {
      setStatus(
        err instanceof Error ? err.message : 'Failed to post rejection.',
        true
      );
      posting = false;
      if (!settled) setButtonsEnabled(true);
      return;
    }
    finish(resolution);
  };

  const approve = async (passphraseArg?: string): Promise<void> => {
    if (settled || signing || posting) return;
    if (blockedReason !== null) {
      // A blocked request can never be approved, programmatically or by click.
      setStatus(`Approval is disabled: ${blockedReason}.`, true);
      return;
    }
    // Hot-wallet signing: read the passphrase, clear the field at once,
    // and fail closed (no signer call, no resolve POST) when it is missing.
    let passphrase: string | undefined;
    if (requiresSpendingPassphrase(request)) {
      const typed = passphraseInput ? passphraseInput.value : '';
      passphrase = typed || passphraseArg || deps.passphrase || undefined;
      clearPassphraseInput();
      if (!passphrase) {
        setStatus(
          'Enter the wallet spending passphrase to sign with this hot wallet.',
          true
        );
        return;
      }
    }
    setButtonsEnabled(false);
    signing = true;
    setStatus('Signing…', false);
    // The approval countdown stops once signing starts. From here only the
    // appliance expiry ends the request; without one a fixed backstop
    // covers the sign-and-post leg.
    if (timer !== undefined) window.clearTimeout(timer);
    const expiryMs = deps.timeoutMs === undefined ? approvalExpiryDelayMs(request.expiresAt) : null;
    timer = window.setTimeout(
      () => {
        reject(expiryMs !== null ? 'Approval expired' : 'Signing timed out').catch(() => undefined);
      },
      expiryMs !== null ? expiryMs : CIP30_APPROVAL_SIGNING_TIMEOUT_MS
    );
    let witness: unknown;
    try {
      witness = await signer(request);
      if (settled || posting) return;
      posting = true;
      if (timer !== undefined) window.clearTimeout(timer);
    } catch (err) {
      // A signing failure (device error, proof generation) is surfaced and
      // the human may retry or reject — never auto-approve.
      setStatus(err instanceof Error ? err.message : 'Signing failed.', true);
      signing = false;
      posting = false;
      setButtonsEnabled(true);
      return;
    }
    const resolution: Cip30Resolution = passphrase
      ? { decision: 'approved', witness, passphrase }
      : { decision: 'approved', witness };
    try {
      await resolveCip30Request(request.id, resolution, fetchFn);
      passphrase = undefined;
    } catch (err) {
      setStatus(
        err instanceof Error ? err.message : 'Failed to post approval.',
        true
      );
      signing = false;
      posting = false;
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
    clearPassphraseInput();
    if (timer !== undefined) window.clearTimeout(timer);
    activeApprovalIds.delete(request.id);
    root.remove();
    // Settle `done` so waiters never hang on a discarded modal.
    if (!settled) {
      settled = true;
      const resolution: Cip30Resolution = { decision: 'rejected', reason: 'disposed' };
      resolveDone?.(resolution);
      deps.onResolved?.(resolution);
    }
  };

  if (blockedReason !== null) {
    approveButton.disabled = true;
    approveButton.title = `Disabled: ${blockedReason}`;
  }

  actions.appendChild(rejectButton);
  actions.appendChild(approveButton);
  card.appendChild(title);
  card.appendChild(prompt);
  card.appendChild(originLabel);
  card.appendChild(origin);
  if (peerEl) card.appendChild(peerEl);
  card.appendChild(badgeRow);
  card.appendChild(detailList);
  if (payloadDetails) card.appendChild(payloadDetails);
  card.appendChild(walletEl);
  card.appendChild(transportEl);
  if (passphraseWrap) card.appendChild(passphraseWrap);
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
  // One decision at a time: while a modal is on screen the watcher waits
  // instead of stacking a second dialog over it.
  if (anyActiveApprovalModal()) return false;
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
  if (anyActiveApprovalModal()) return false;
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
