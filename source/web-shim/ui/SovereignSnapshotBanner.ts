/**
 * Sovereign Snapshot Mode banner. Shown to authenticated users on wallet
 * transaction history and staking rewards routes, where balances and UTxOs
 * are verified by the local cardano-bean node but history starts at the
 * snapshot epoch. Dismissal lasts for the current browser session only.
 *
 * Rendered as a small fixed card in the bottom-right corner so it never
 * covers or blocks Daedalus controls. Styling follows the Daedalus
 * dark-cardano palette used by the login gate (`#141720` / `#263049` /
 * `#e8ecf3`).
 */

export const BANNER_ID = 'bean-daedalus-sovereign-snapshot-banner';
export const DISMISS_KEY = 'bean-daedalus-sovereign-banner-dismissed';

const STATUS_VISIBLE_MS = 4000;

let dismissedThisSession = false;
let mounted = false;

function readDismissed(): boolean {
  if (dismissedThisSession) {
    return true;
  }
  try {
    return window.sessionStorage.getItem(DISMISS_KEY) === '1';
  } catch {
    return false;
  }
}

function writeDismissed(): void {
  dismissedThisSession = true;
  try {
    window.sessionStorage.setItem(DISMISS_KEY, '1');
  } catch {
    // sessionStorage unavailable; the in-memory flag still applies.
  }
}

function isAuthenticated(): boolean {
  const env = window.__BEAN_ENV__;
  return Boolean(env?.authenticated || !env?.authRequired);
}

/** `#/wallets/<id>/transactions` or `#/staking/rewards` (trailing slash ok). */
export function isSovereignSnapshotHash(hash: string): boolean {
  return (
    /^#\/wallets\/[^/]+\/transactions\/?$/.test(hash) ||
    /^#\/staking\/rewards\/?$/.test(hash)
  );
}

/** Wallet id from `#/wallets/<id>/...`, or null outside a wallet route. */
export function extractWalletIdFromHash(hash: string): string | null {
  const match = /^#\/wallets\/([^/]+)/.exec(hash);
  if (!match) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}

function snapshotEpochLabel(): string {
  const raw = window.__BEAN_ENV__?.snapshotEpoch;
  let epoch = NaN;
  if (typeof raw === 'number') {
    epoch = raw;
  } else if (typeof raw === 'string' && raw.trim() !== '') {
    epoch = Number(raw);
  }
  return Number.isFinite(epoch) ? `Epoch ${epoch} (snapshot point)` : 'snapshot point';
}

export function sovereignSnapshotText(): string {
  return (
    'Sovereign Snapshot Mode: Balances and UTxOs are 100% verified by ' +
    `your local cardano-bean node. Transaction history is recorded from ${snapshotEpochLabel()}.`
  );
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text) {
    node.textContent = text;
  }
  return node;
}

function styleButton(button: HTMLButtonElement, primary: boolean): void {
  button.style.cssText =
    `padding:7px 12px;border-radius:8px;border:1px solid ${primary ? '#3d6bff' : '#2c3550'};` +
    `background:${primary ? '#3d6bff' : 'transparent'};color:#fff;` +
    'font-size:13px;line-height:1.2;cursor:pointer;white-space:nowrap;';
}

function getBanner(): HTMLDivElement | null {
  return document.getElementById(BANNER_ID) as HTMLDivElement | null;
}

function setStatus(
  status: HTMLParagraphElement,
  message: string,
  isError: boolean
): void {
  window.clearTimeout(status.dataset.timer ? Number(status.dataset.timer) : 0);
  status.textContent = message;
  status.style.display = 'block';
  status.style.color = isError ? '#f87171' : '#7dd3a8';
  const timer = window.setTimeout(() => {
    status.style.display = 'none';
    status.textContent = '';
  }, STATUS_VISIBLE_MS);
  status.dataset.timer = String(timer);
}

function hideBanner(): void {
  const banner = getBanner();
  if (banner) {
    banner.remove();
  }
}

function renderBanner(): void {
  hideBanner();
  if (readDismissed() || !isAuthenticated()) {
    return;
  }
  if (!isSovereignSnapshotHash(window.location.hash)) {
    return;
  }
  if (!document.body) {
    return;
  }

  const banner = el('div');
  banner.id = BANNER_ID;
  banner.setAttribute('role', 'status');
  banner.style.cssText =
    'position:fixed;right:16px;bottom:16px;z-index:8000;' +
    'width:min(420px,calc(100vw - 32px));box-sizing:border-box;' +
    'background:#141720;border:1px solid #263049;border-radius:12px;' +
    'padding:14px 16px;color:#e8ecf3;' +
    'font:13px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;' +
    'box-shadow:0 8px 24px rgba(0,0,0,.45);';

  const text = el('p', sovereignSnapshotText());
  text.style.cssText = 'margin:0 0 12px;';

  const actions = el('div');
  actions.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap;';

  const walletId = extractWalletIdFromHash(window.location.hash);
  const scan = el('button', 'Deep Scan +100 Addresses');
  scan.type = 'button';
  styleButton(scan, true);
  if (!walletId) {
    scan.disabled = true;
    scan.title = 'Open a wallet transaction history to run a deep scan';
    scan.style.cursor = 'not-allowed';
    scan.style.opacity = '0.55';
  }

  const status = el('p');
  status.style.cssText = 'display:none;margin:10px 0 0;font-size:12px;';

  scan.addEventListener('click', () => {
    const id = extractWalletIdFromHash(window.location.hash);
    if (!id) {
      setStatus(status, 'No wallet selected in the current route.', true);
      return;
    }
    scan.disabled = true;
    setStatus(status, 'Deep scan running…', false);
    fetch(`/api/bridge/wallets/${encodeURIComponent(id)}/deep-scan`, {
      method: 'POST',
      headers: { 'X-Daedalus-Request': '1' },
      credentials: 'same-origin',
    })
      .then(async (response) => {
        if (!response.ok) {
          const body = (await response.json().catch(() => ({}))) as {
            message?: string;
          };
          throw new Error(body.message || `Deep scan failed (${response.status})`);
        }
        setStatus(
          status,
          'Deep scan complete. Balances refreshed from 100 extra addresses.',
          false
        );
      })
      .catch((err: Error) => {
        setStatus(status, err.message || 'Deep scan failed.', true);
      })
      .finally(() => {
        scan.disabled = false;
      });
  });

  const dismiss = el('button', 'Dismiss');
  dismiss.type = 'button';
  styleButton(dismiss, false);
  dismiss.addEventListener('click', () => {
    writeDismissed();
    hideBanner();
  });

  actions.appendChild(scan);
  actions.appendChild(dismiss);
  banner.appendChild(text);
  banner.appendChild(actions);
  banner.appendChild(status);
  document.body.appendChild(banner);
}

export function mountSovereignSnapshotBanner(): void {
  if (mounted) {
    renderBanner();
    return;
  }
  mounted = true;
  const run = () => renderBanner();
  window.addEventListener('hashchange', run);
  window.addEventListener('bean-daedalus-authenticated', run);
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', run, { once: true });
  } else {
    run();
  }
}
