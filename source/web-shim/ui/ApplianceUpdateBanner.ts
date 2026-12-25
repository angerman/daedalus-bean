/**
 * Appliance OTA update banner. Polls GET /api/appliance/update (the
 * appliance-side status written by daedalus-ota.py --check). A 404 or
 * absent endpoint is a graceful no-op, so this is safe on non-appliance
 * deployments. An update is offered for installation ONLY when the
 * manifest signature verified on the appliance
 * (`signatureVerified === true`); install requires an explicit
 * two-step confirmation click and always sends X-Daedalus-Request: 1.
 * Nothing here ever triggers silently.
 */

export const UPDATE_BANNER_ID = 'bean-daedalus-appliance-update-banner';
export const UPDATE_ENDPOINT = '/api/appliance/update';
export const APPLY_ENDPOINT = '/api/appliance/update/apply';

const POLL_INTERVAL_MS = 60_000;
const STATUS_VISIBLE_MS = 6000;

export interface ApplianceUpdateStatus {
  updateAvailable?: boolean;
  signatureVerified?: boolean;
  version?: string | null;
  channel?: string | null;
  changelog?: string;
  error?: string | null;
}

let mounted = false;
let pollTimer: number | undefined;

function isAuthenticated(): boolean {
  const env = window.__BEAN_ENV__;
  return Boolean(env?.authenticated || !env?.authRequired);
}

/** True only for a cryptographically verified, available update. */
export function canInstallUpdate(status: ApplianceUpdateStatus | null | undefined): boolean {
  return Boolean(
    status && status.updateAvailable === true && status.signatureVerified === true && status.version
  );
}

export function updateBannerText(status: ApplianceUpdateStatus): string {
  return `Appliance Update v${status.version ?? '?'} available · Verified signature ✓ · Boot-count rollback enabled`;
}

export function unverifiedUpdateText(status: ApplianceUpdateStatus): string {
  return (
    `Appliance Update v${status.version ?? '?'} reported but NOT verified ` +
    `(signatureVerified !== true) — install refused.` +
    (status.error ? ` ${status.error}` : '')
  );
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  return node;
}

function styleButton(button: HTMLButtonElement, primary: boolean): void {
  button.style.cssText =
    `padding:7px 12px;border-radius:8px;border:1px solid ${primary ? '#3d6bff' : '#2c3550'};` +
    `background:${primary ? '#3d6bff' : 'transparent'};color:#fff;` +
    'font-size:13px;line-height:1.2;cursor:pointer;white-space:nowrap;';
}

function getBanner(): HTMLDivElement | null {
  return document.getElementById(UPDATE_BANNER_ID) as HTMLDivElement | null;
}

function hideBanner(): void {
  getBanner()?.remove();
}

function setStatus(status: HTMLParagraphElement, message: string, isError: boolean): void {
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

/** Render for a fetched status; returns true if a banner is visible. */
export function renderApplianceUpdateBanner(status: ApplianceUpdateStatus | null): boolean {
  hideBanner();
  if (!status || !isAuthenticated() || !document.body) return false;
  if (status.updateAvailable !== true) return false;

  const verified = canInstallUpdate(status);
  const banner = el('div');
  banner.id = UPDATE_BANNER_ID;
  banner.setAttribute('role', verified ? 'status' : 'alert');
  banner.style.cssText =
    'position:fixed;right:16px;top:16px;z-index:8000;' +
    'width:min(460px,calc(100vw - 32px));box-sizing:border-box;' +
    'background:#141720;border:1px solid #263049;border-radius:12px;' +
    'padding:14px 16px;color:#e8ecf3;' +
    'font:13px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;' +
    'box-shadow:0 8px 24px rgba(0,0,0,.45);';

  const text = el('p', verified ? updateBannerText(status) : unverifiedUpdateText(status));
  text.style.cssText = `margin:0 0 12px;${verified ? '' : 'color:#f87171;'}`;

  const changelog =
    typeof status.changelog === 'string' && status.changelog.trim() !== ''
      ? (() => {
          const line = el('p', status.changelog as string);
          line.dataset.testid = 'appliance-update-changelog';
          line.style.cssText =
            'margin:0 0 12px;font-size:12px;color:#aeb8cc;white-space:pre-wrap;word-break:break-word;';
          return line;
        })()
      : null;

  const actions = el('div');
  actions.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap;align-items:center;';
  const statusLine = el('p');
  statusLine.style.cssText = 'display:none;margin:10px 0 0;font-size:12px;';

  if (!verified) {
    // Fail closed in the UI too: no install affordance at all.
    const note = el('span', 'Install refused — signature not verified.');
    note.style.cssText = 'color:#f87171;font-size:12px;';
    actions.appendChild(note);
  } else {
    const install = el('button', 'Install & Reboot');
    install.type = 'button';
    styleButton(install, true);

    const confirmWrap = el('span');
    confirmWrap.style.cssText = 'display:none;gap:8px;align-items:center;flex-wrap:wrap;';
    const confirmLabel = el('span', 'Install verified update and reboot now?');
    const confirm = el('button', 'Confirm Install & Reboot');
    confirm.type = 'button';
    styleButton(confirm, true);
    const cancel = el('button', 'Cancel');
    cancel.type = 'button';
    styleButton(cancel, false);
    confirmWrap.appendChild(confirmLabel);
    confirmWrap.appendChild(confirm);
    confirmWrap.appendChild(cancel);

    install.addEventListener('click', () => {
      confirmWrap.style.display = 'inline-flex';
      install.disabled = true;
    });
    cancel.addEventListener('click', () => {
      confirmWrap.style.display = 'none';
      install.disabled = false;
    });
    confirm.addEventListener('click', () => {
      install.disabled = true;
      confirm.disabled = true;
      cancel.disabled = true;
      setStatus(statusLine, 'Installing verified update; appliance will reboot…', false);
      fetch(APPLY_ENDPOINT, {
        method: 'POST',
        headers: { 'X-Daedalus-Request': '1' },
        credentials: 'same-origin',
      })
        .then(async (response) => {
          if (!response.ok) {
            const body = (await response.json().catch(() => ({}))) as { message?: string };
            throw new Error(body.message || `Install failed (${response.status})`);
          }
          setStatus(statusLine, 'Update staged. Rebooting into the new generation…', false);
        })
        .catch((err: Error) => {
          setStatus(statusLine, err.message || 'Install failed.', true);
          install.disabled = false;
          confirm.disabled = false;
          cancel.disabled = false;
        });
    });

    const dismiss = el('button', 'Dismiss');
    dismiss.type = 'button';
    styleButton(dismiss, false);
    dismiss.addEventListener('click', hideBanner);

    actions.appendChild(install);
    actions.appendChild(confirmWrap);
    actions.appendChild(dismiss);
  }

  banner.appendChild(text);
  if (changelog) banner.appendChild(changelog);
  banner.appendChild(actions);
  banner.appendChild(statusLine);
  document.body.appendChild(banner);
  return true;
}

async function pollOnce(): Promise<void> {
  let status: ApplianceUpdateStatus | null = null;
  try {
    const response = await fetch(UPDATE_ENDPOINT, {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    });
    if (response.status === 404) return; // graceful no-op off-appliance
    if (!response.ok) return;
    status = (await response.json()) as ApplianceUpdateStatus;
  } catch {
    return; // endpoint absent/offline: no-op
  }
  renderApplianceUpdateBanner(status);
}

export function mountApplianceUpdateBanner(): void {
  if (mounted) {
    void pollOnce();
    return;
  }
  mounted = true;
  const run = () => {
    void pollOnce();
  };
  window.addEventListener('bean-daedalus-authenticated', run);
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', run, { once: true });
  } else {
    run();
  }
  pollTimer = window.setInterval(run, POLL_INTERVAL_MS);
  void pollTimer;
}
