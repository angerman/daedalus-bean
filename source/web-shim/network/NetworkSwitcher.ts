/**
 * Collapsible network & mode switcher widget.
 *
 * Unobtrusive bottom-left pill (next to the account badge) showing the
 * active network and mode — `Full Node` or `Light · Kalxas` — with a
 * `POST-QUANTUM · SLH-DSA` accent on QuantumDingo. Clicking opens a
 * compact popover to pick network (`Mainnet | Preprod | Preview |
 * QuantumDingo`) and mode (`Full Node (Sovereign)` vs
 * `Light Wallet (Kalxas)`), then Switch.
 *
 * Switching POSTs `/api/bridge/network` with the `X-Daedalus-Request: 1`
 * CSRF guard. On 200 the environment is updated and the page reloads
 * (or a callback runs). In explicitly requested static preview
 * the selection is applied locally without a reload. DOM-only styling
 * via `style.cssText`, `addEventListener` everywhere: strict-CSP safe.
 */
import {
  NETWORKS,
  NETWORK_IDS,
  NETWORK_MODES,
  getNetwork,
  initialSelection,
  isPostQuantum,
  modeDescription,
  modeLabel,
  validateSelection,
  type NetworkId,
  type NetworkMode,
  type NetworkSelection,
} from './NetworkConfig';
import { formatPqStatusDescriptor } from './PqSlhDsaAdapter';

export const SWITCHER_ID = 'bean-daedalus-network-switcher';
export const SWITCHER_TRIGGER_ID = 'bean-daedalus-network-switcher-trigger';
export const SWITCHER_POPOVER_ID = 'bean-daedalus-network-switcher-popover';
export const NETWORK_BRIDGE_URL = '/api/bridge/network';
export const NETWORK_CHANGED_EVENT = 'bean-daedalus-network-changed';
export const NETWORK_TIP_ID = 'bean-daedalus-network-switcher-tip';
export const BADGE_ID = 'bean-daedalus-user-badge';

export interface SwitchResult {
  selection: NetworkSelection;
  /** True when applied locally in static dev preview (no bridge). */
  preview: boolean;
}

export interface SwitcherOptions {
  // eslint-disable-next-line no-unused-vars
  onSwitch?: (selection: NetworkSelection) => void;
  /** Reload after a bridge-confirmed (200) switch. Default true. */
  reloadOnSwitch?: boolean;
  fetchFn?: typeof fetch;
  initial?: NetworkSelection;
  staticPreview?: boolean;
}

let current: NetworkSelection | null = null;
let mounted = false;
let statusTimer: number | undefined;

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  return node;
}

function envRecord(): Record<string, unknown> {
  const bean = (window as Window & { __BEAN_ENV__?: object }).__BEAN_ENV__ as
    | Record<string, unknown>
    | undefined;
  const win = window as Window & { environment?: object };
  const environment = win.environment as Record<string, unknown> | undefined;
  return { ...(environment || {}), ...(bean || {}) };
}

function isAuthenticated(): boolean {
  const env = envRecord();
  return Boolean(env.authenticated || !env.authRequired);
}

export function getCurrentSelection(): NetworkSelection {
  if (!current) current = initialSelection(envRecord());
  return { ...current };
}

/** Test/embedding helper: set the active selection without mounting. */
export function setCurrentSelection(selection: NetworkSelection): void {
  current = validateSelection(selection);
}

function applySelection(selection: NetworkSelection): void {
  current = validateSelection(selection);
  const win = window as Window & {
    environment?: Record<string, unknown>;
    __BEAN_ENV__?: Record<string, unknown>;
  };
  if (win.environment) {
    win.environment.network = selection.network;
    win.environment.isMainnet = selection.network === 'mainnet';
    win.environment.isPreprod = selection.network === 'preprod';
    win.environment.isPreview = selection.network === 'preview';
  }
  if (win.__BEAN_ENV__) {
    win.__BEAN_ENV__.network = selection.network;
    win.__BEAN_ENV__.mode = selection.mode;
    win.__BEAN_ENV__.defaultMode = selection.mode;
  }
  const globals = globalThis as unknown as Record<string, unknown>;
  const gEnv = globals.environment as Record<string, unknown> | undefined;
  if (gEnv) gEnv.network = selection.network;
  window.dispatchEvent(
    new CustomEvent(NETWORK_CHANGED_EVENT, { detail: { ...selection } })
  );
}

/**
 * POST the switch to the bridge. 200 -> apply + reload/callback.
 * Offline or 404 -> fail unless the caller explicitly requested static preview.
 * Other failures -> throw, leaving the current selection untouched.
 */
export async function switchNetwork(
  selection: NetworkSelection,
  options: SwitcherOptions = {}
): Promise<SwitchResult> {
  const next = validateSelection(selection);
  const fetchFn = options.fetchFn || fetch;
  let preview = false;
  let bridgeError: Error | null = null;
  try {
    const response = await fetchFn(NETWORK_BRIDGE_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Daedalus-Request': '1',
      },
      credentials: 'same-origin',
      body: JSON.stringify({ network: next.network, mode: next.mode }),
    });
    if (response.status === 404) {
      preview = true;
    } else if (!response.ok) {
      const body = (await response.json().catch(() => ({}))) as {
        message?: string;
      };
      bridgeError = new Error(
        body.message || `Network switch failed (${response.status})`
      );
    }
  } catch {
    preview = true; // offline / static dev preview
  }
  if (bridgeError) throw bridgeError;
  if (preview && !options.staticPreview) {
    throw new Error('The appliance did not confirm the network switch.');
  }
  applySelection(next);
  refreshPills();
  if (options.onSwitch) {
    options.onSwitch({ ...next });
  } else if (!preview && options.reloadOnSwitch !== false) {
    window.location.reload();
  }
  return { selection: { ...next }, preview };
}

function refreshPills(): void {
  const trigger = document.getElementById(SWITCHER_TRIGGER_ID);
  if (!trigger) return;
  const sel = getCurrentSelection();
  const info = getNetwork(sel.network);
  const boot = (window as Window & { __BEAN_ENV__?: { effectiveNetwork?: string } })
    .__BEAN_ENV__?.effectiveNetwork;
  const warning = boot && boot !== sel.network ? ` · Wallet paused (service on ${boot})` : '';
  trigger.textContent = `${info.label} · ${modeLabel(sel.mode)}${warning}`;
  trigger.title = formatPqStatusDescriptor(sel.network)
    ? `${info.label} (magic ${info.magic}) — ${formatPqStatusDescriptor(sel.network)}`
    : `${info.label} (magic ${info.magic}) · ${modeDescription(sel.mode)}`;
  trigger.setAttribute(
    'aria-label',
    `Network switcher: ${info.label}, ${modeLabel(sel.mode)}${warning}`
  );
  const badge = document.getElementById(`${SWITCHER_ID}-pq-badge`);
  if (badge) badge.style.display = isPostQuantum(sel.network) ? '' : 'none';
}

function optionButton(
  text: string,
  selected: boolean,
  onPick: () => void
): HTMLButtonElement {
  const button = el('button', text);
  button.type = 'button';
  button.setAttribute('aria-pressed', selected ? 'true' : 'false');
  button.style.cssText =
    'width:100%;text-align:left;border:1px solid #2f496e;' +
    `background:${selected ? '#2f496e' : '#121326'};color:#e8ecf3;` +
    'border-radius:6px;padding:6px 10px;cursor:pointer;font-size:12px;';
  button.addEventListener('click', (event) => {
    // Option clicks re-render the popover (detaching this button), so
    // stop the document-level outside-click handler from resetting it.
    event.stopPropagation();
    onPick();
  });
  return button;
}

export function mountNetworkSwitcher(options: SwitcherOptions = {}): void {
  if (document.getElementById(SWITCHER_ID)) {
    refreshPills();
    return;
  }
  if (!isAuthenticated()) return;
  if (options.initial) setCurrentSelection(options.initial);
  if (!current) current = initialSelection(envRecord());

  const root = el('div');
  root.id = SWITCHER_ID;
  const badgeExists = Boolean(document.getElementById(BADGE_ID));
  root.style.cssText =
    'position:fixed;bottom:14px;z-index:8998;' +
    `left:${badgeExists ? '70px' : '22px'};` +
    'font:13px system-ui,-apple-system,"Segoe UI",sans-serif;display:flex;gap:8px;align-items:center;';

  const pqBadge = el('span', NETWORKS['quantum-dingo'].badge || '');
  pqBadge.id = `${SWITCHER_ID}-pq-badge`;
  pqBadge.style.cssText =
    'display:none;background:#2f496e;color:#fff;border-radius:999px;' +
    'padding:3px 9px;font-size:10px;font-weight:700;letter-spacing:.04em;';

  const trigger = el('button');
  trigger.id = SWITCHER_TRIGGER_ID;
  trigger.type = 'button';
  trigger.setAttribute('aria-expanded', 'false');
  trigger.setAttribute('aria-haspopup', 'true');
  trigger.style.cssText =
    'border:1px solid #2f496e;background:#121326;color:#e8ecf3;' +
    'border-radius:999px;padding:8px 14px;font-size:12px;font-weight:600;' +
    'cursor:pointer;box-shadow:0 4px 14px rgba(0,0,0,.4);';

  const popover = el('div');
  popover.id = SWITCHER_POPOVER_ID;
  popover.setAttribute('role', 'dialog');
  popover.setAttribute('aria-label', 'Switch network and mode');
  popover.style.cssText =
    'display:none;position:absolute;bottom:48px;left:0;min-width:230px;' +
    'background:#121326;border:1px solid #2f496e;border-radius:10px;' +
    'padding:12px;color:#e8ecf3;box-shadow:0 10px 30px rgba(0,0,0,.55);' +
    'flex-direction:column;gap:10px;';

  const heading = el('div', 'Network & Mode');
  heading.style.cssText = 'font-size:12px;font-weight:600;color:#fff;';
  popover.appendChild(heading);

  let pending: NetworkSelection = getCurrentSelection();
  const tipEl = el('p');
  tipEl.id = NETWORK_TIP_ID;
  tipEl.style.cssText =
    'display:none;margin:0;font-size:12px;color:#aeb8cc;word-break:break-all;';

  // Light mode only: show the Kalxas tip advertised by the backend env
  // (`networks[<id>].kalxasBase`, honouring --kalxas-urls overrides)
  // so the popover reflects real indexer sync state. Any failure is
  // honest "degraded" text, never fabricated tip data.
  const refreshTip = () => {
    const sel = getCurrentSelection();
    if (sel.mode !== 'light-kalxas') {
      tipEl.style.display = 'none';
      tipEl.textContent = '';
      return;
    }
    const env = envRecord() as Record<string, unknown>;
    const nets = env.networks as
      | Record<string, Record<string, unknown>>
      | undefined;
    const base =
      (nets?.[sel.network]?.kalxasBase as string) ||
      (env.kalxasBase as string) ||
      getNetwork(sel.network).kalxasBase;
    tipEl.style.display = 'block';
    tipEl.textContent = 'Light · Kalxas tip: syncing…';
    fetch(`${String(base).replace(/\/$/, '')}/block/latest`, {
      credentials: 'omit',
      headers: { Accept: 'application/json' },
    })
      .then(async (response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then((body: Record<string, unknown>) => {
        if (getCurrentSelection().mode !== 'light-kalxas') return;
        const slot = body.slot ?? body.slot_no ?? body.slotNo;
        const blockNo = body.block_no ?? body.blockNo ?? body.block;
        tipEl.textContent =
          slot !== undefined || blockNo !== undefined
            ? `Light · Kalxas tip slot ${String(slot ?? '?')} · block ${String(blockNo ?? '?')} · synced 100%`
            : 'Light · Kalxas tip unavailable (degraded)';
      })
      .catch(() => {
        if (getCurrentSelection().mode === 'light-kalxas') {
          tipEl.textContent = 'Light · Kalxas tip unavailable (degraded)';
        }
      });
  };

  const status = el('p');
  status.style.cssText = 'display:none;margin:0;font-size:12px;';
  const setStatus = (message: string, isError: boolean) => {
    window.clearTimeout(statusTimer);
    status.textContent = message;
    status.style.display = 'block';
    status.style.color = isError ? '#f87171' : '#7dd3a8';
    statusTimer = window.setTimeout(() => {
      status.style.display = 'none';
    }, 4000);
  };

  const renderOptions = () => {
    popover.querySelectorAll('[data-switcher-option]').forEach((n) => n.remove());
    const frag = document.createDocumentFragment();
    NETWORK_IDS.forEach((id: NetworkId) => {
      const info = getNetwork(id);
      const label =
        id === 'quantum-dingo' && info.badge
          ? `${info.label} — ${info.badge}`
          : info.label;
      const btn = optionButton(label, pending.network === id, () => {
        pending = { ...pending, network: id };
        renderOptions();
      });
      btn.dataset.switcherOption = 'network';
      btn.dataset.network = id;
      frag.appendChild(btn);
    });
    NETWORK_MODES.forEach((mode: NetworkMode) => {
      const btn = optionButton(modeDescription(mode), pending.mode === mode, () => {
        pending = { ...pending, mode };
        renderOptions();
      });
      btn.dataset.switcherOption = 'mode';
      btn.dataset.mode = mode;
      frag.appendChild(btn);
    });
    popover.insertBefore(frag, status);
  };

  const switchButton = el('button', 'Switch');
  switchButton.type = 'button';
  switchButton.id = `${SWITCHER_ID}-switch-button`;
  switchButton.style.cssText =
    'width:100%;padding:8px 10px;border-radius:8px;border:1px solid #3d6bff;' +
    'background:#3d6bff;color:#fff;font-size:13px;cursor:pointer;';
  switchButton.addEventListener('click', () => {
    switchButton.disabled = true;
    switchNetwork(pending, options)
      .then((result) => {
        setStatus(
          result.preview
            ? 'Preview mode: selection applied locally (no bridge).'
            : 'Network switched.',
          false
        );
        pending = getCurrentSelection();
        renderOptions();
        refreshTip();
      })
      .catch((err: Error) => setStatus(err.message || 'Switch failed.', true))
      .finally(() => {
        switchButton.disabled = false;
      });
  });
  popover.appendChild(tipEl);
  popover.appendChild(status);
  popover.appendChild(switchButton);
  renderOptions();
  refreshTip();

  let open = false;
  const setOpen = (next: boolean) => {
    open = next;
    pending = getCurrentSelection();
    renderOptions();
    if (next) refreshTip();
    popover.style.display = open ? 'flex' : 'none';
    trigger.setAttribute('aria-expanded', open ? 'true' : 'false');
  };
  trigger.addEventListener('click', (event) => {
    event.stopPropagation();
    setOpen(!open);
  });
  document.addEventListener('click', (event) => {
    if (open && !root.contains(event.target as Node)) setOpen(false);
  });

  root.appendChild(popover);
  root.appendChild(trigger);
  root.appendChild(pqBadge);
  document.body.appendChild(root);
  refreshPills();

  if (!mounted) {
    mounted = true;
    window.addEventListener('bean-daedalus-authenticated', () => {
      mountNetworkSwitcher(options);
    });
  }
}

