/**
 * Zero-SSH Tailscale onboarding panel (browser pairing path).
 *
 * An unobtrusive "Tailscale" launcher sits with the bottom-left
 * appliance controls; clicking it opens a popover panel driven by
 * GET /api/appliance/tailscale (the public, secret-free status JSON
 * written by daedalus-tailscale.py on the appliance). A 404 or an
 * unauthenticated session is a graceful no-op, so this is safe on
 * non-appliance deployments.
 *
 * Not connected: offer interactive login (approval link) or an
 * auth-key form. The authkey is checked client-side for format,
 * posted once with X-Daedalus-Request: 1, and the input is cleared
 * immediately -- it is never stored in localStorage/sessionStorage,
 * never logged, and never rendered back. Connected: green pill,
 * MagicDNS HTTPS link, Tailscale IP, TLS cert status, and a
 * confirmed Disconnect. No inline handlers (strict CSP): every
 * interaction uses addEventListener and textContent/createElement.
 */

export const PANEL_ID = 'bean-daedalus-tailscale-panel';
export const TAILSCALE_PANEL_ID = PANEL_ID;
export const LAUNCHER_ID = 'bean-daedalus-tailscale-launcher';
export const STATUS_ENDPOINT = '/api/appliance/tailscale';
export const TAILSCALE_ENDPOINT = STATUS_ENDPOINT;
export const LOGIN_ENDPOINT = '/api/appliance/tailscale/login';
export const CONNECT_ENDPOINT = '/api/appliance/tailscale/connect';
export const DISCONNECT_ENDPOINT = '/api/appliance/tailscale/disconnect';

const POLL_INTERVAL_MS = 60_000;

export interface TailscaleStatus {
  connected?: boolean;
  hostname?: string | null;
  fqdn?: string | null;
  tailscaleIp?: string | null;
  certReady?: boolean;
  authUrl?: string | null;
  updatedAt?: string | null;
}

const AUTHKEY_RE = /^tskey-auth-[A-Za-z0-9_-]{16,256}$/;
const HOSTNAME_RE = /^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]?$/;

export function isValidAuthKey(value: string): boolean {
  return AUTHKEY_RE.test(value);
}

export function isValidHostname(value: string): boolean {
  return HOSTNAME_RE.test(value);
}

export function isValidLoginServer(value: string): boolean {
  if (!value.startsWith('https://')) return false;
  try {
    const url = new URL(value);
    return Boolean(url.hostname) && !/\s/.test(value);
  } catch {
    return false;
  }
}

let mounted = false;
let panelOpen = false;
let currentStatus: TailscaleStatus | null = null;

function isAuthenticated(): boolean {
  const env = window.__BEAN_ENV__;
  return Boolean(env?.authenticated || !env?.authRequired);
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

function styleInput(input: HTMLInputElement): void {
  input.style.cssText =
    'width:100%;box-sizing:border-box;padding:8px 10px;border-radius:8px;' +
    'border:1px solid #263049;background:#0d1017;color:#e8ecf3;' +
    'font-size:13px;line-height:1.2;margin:0 0 8px;';
}

function setStatusLine(
  statusLine: HTMLParagraphElement,
  message: string,
  isError: boolean
): void {
  statusLine.textContent = message;
  statusLine.style.display = 'block';
  statusLine.style.color = isError ? '#f87171' : '#7dd3a8';
}

async function postAction(
  endpoint: string,
  body?: Record<string, string>
): Promise<TailscaleStatus> {
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'X-Daedalus-Request': '1',
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    credentials: 'same-origin',
    body: JSON.stringify(body ?? {}),
  });
  const data = (await response.json().catch(() => ({}))) as TailscaleStatus & {
    message?: string;
  };
  if (!response.ok) {
    throw new Error(data.message || `Request failed (${response.status})`);
  }
  return data;
}

function approvalLink(authUrl: string): HTMLAnchorElement {
  const link = el('a', authUrl);
  link.href = authUrl;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  link.style.cssText = 'color:#7dd3a8;word-break:break-all;font-size:12px;';
  return link;
}

function removePanelDom(): void {
  document.getElementById(PANEL_ID)?.remove();
  document.getElementById(LAUNCHER_ID)?.remove();
}

function hidePanel(): void {
  removePanelDom();
  panelOpen = false;
}

function renderConnected(
  panel: HTMLDivElement,
  status: TailscaleStatus,
  statusLine: HTMLParagraphElement
): void {
  const pill = el('span', 'Tailscale Connected');
  pill.style.cssText =
    'display:inline-block;padding:4px 10px;border-radius:999px;' +
    'background:#14532d;color:#7dd3a8;font-size:12px;font-weight:600;';
  panel.appendChild(pill);

  if (status.fqdn) {
    const link = el('a', `https://${status.fqdn}`);
    link.href = `https://${status.fqdn}`;
    link.style.cssText =
      'display:block;margin-top:10px;color:#e8ecf3;font-size:13px;' +
      'word-break:break-all;';
    panel.appendChild(link);
  }
  if (status.tailscaleIp) {
    const ip = el('p', `Tailscale IP: ${status.tailscaleIp}`);
    ip.style.cssText = 'margin:8px 0 0;font-size:12px;color:#aeb8cc;';
    panel.appendChild(ip);
  }
  const cert = el(
    'p',
    status.certReady ? "Let's Encrypt ✓" : 'TLS certificate pending'
  );
  cert.style.cssText = 'margin:8px 0 12px;font-size:12px;color:#aeb8cc;';
  panel.appendChild(cert);

  const actions = el('div');
  actions.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap;align-items:center;';
  const disconnect = el('button', 'Disconnect');
  disconnect.type = 'button';
  styleButton(disconnect, false);

  const confirmWrap = el('span');
  confirmWrap.style.cssText = 'display:none;gap:8px;align-items:center;flex-wrap:wrap;';
  confirmWrap.appendChild(el('span', 'Disconnect Tailscale now?'));
  const confirm = el('button', 'Confirm Disconnect');
  confirm.type = 'button';
  styleButton(confirm, true);
  const cancel = el('button', 'Cancel');
  cancel.type = 'button';
  styleButton(cancel, false);
  confirmWrap.appendChild(confirm);
  confirmWrap.appendChild(cancel);

  disconnect.addEventListener('click', () => {
    confirmWrap.style.display = 'inline-flex';
    disconnect.disabled = true;
  });
  cancel.addEventListener('click', () => {
    confirmWrap.style.display = 'none';
    disconnect.disabled = false;
  });
  confirm.addEventListener('click', () => {
    confirm.disabled = true;
    cancel.disabled = true;
    postAction(DISCONNECT_ENDPOINT)
      .then(async () => {
        disconnect.disabled = false;
        await pollOnce();
      })
      .catch((err: Error) => {
        setStatusLine(statusLine, err.message || 'Disconnect failed.', true);
        confirm.disabled = false;
        cancel.disabled = false;
      });
  });

  actions.appendChild(disconnect);
  actions.appendChild(confirmWrap);
  panel.appendChild(actions);
}

function renderDisconnected(
  panel: HTMLDivElement,
  status: TailscaleStatus,
  statusLine: HTMLParagraphElement
): void {
  const intro = el(
    'p',
    'Remote access is off. Pair this appliance with your tailnet — SSH stays disabled.'
  );
  intro.style.cssText = 'margin:0 0 12px;';
  panel.appendChild(intro);

  if (status.authUrl) {
    const wrap = el('div');
    wrap.style.cssText = 'margin:0 0 12px;';
    wrap.appendChild(
      el('p', 'Approve this device in your browser (or scan the link on the OLED):')
    );
    wrap.appendChild(approvalLink(status.authUrl));
    panel.appendChild(wrap);
  }

  // Choice 1: interactive browser login.
  const login = el('button', 'Pair via Tailscale Login');
  login.type = 'button';
  styleButton(login, true);
  login.addEventListener('click', () => {
    login.disabled = true;
    setStatusLine(statusLine, 'Starting Tailscale login…', false);
    postAction(LOGIN_ENDPOINT, {
      ...(status.hostname ? { hostname: status.hostname } : {}),
    })
      .then((data) => {
        login.disabled = false;
        if (data.authUrl) {
          renderTailscaleSetupPanel({ ...currentStatus, ...data, connected: false });
          const panelNow = document.getElementById(PANEL_ID) as HTMLDivElement | null;
          const line = panelNow?.querySelector('p[data-status-line]') as
            | HTMLParagraphElement
            | null;
          if (line) {
            setStatusLine(line, 'Open the approval link to finish pairing.', false);
          }
        } else {
          pollOnce().catch(() => undefined);
        }
      })
      .catch((err: Error) => {
        login.disabled = false;
        setStatusLine(statusLine, err.message || 'Login failed.', true);
      });
  });
  panel.appendChild(login);

  // Choice 2: auth key (password input, cleared immediately on submit).
  const divider = el('p', '— or connect with an auth key —');
  divider.style.cssText = 'margin:14px 0 8px;font-size:12px;color:#aeb8cc;';
  panel.appendChild(divider);

  const authkeyInput = el('input');
  authkeyInput.type = 'password';
  authkeyInput.placeholder = 'tskey-auth-…';
  authkeyInput.autocomplete = 'off';
  authkeyInput.setAttribute('aria-label', 'Tailscale auth key');
  authkeyInput.dataset.role = 'authkey';
  styleInput(authkeyInput);

  const hostnameInput = el('input');
  hostnameInput.type = 'text';
  hostnameInput.placeholder = `Hostname (optional, default daedalus-bean)`;
  hostnameInput.autocomplete = 'off';
  hostnameInput.setAttribute('aria-label', 'Tailscale hostname (optional)');
  hostnameInput.dataset.role = 'hostname';
  styleInput(hostnameInput);

  const loginServerInput = el('input');
  loginServerInput.type = 'text';
  loginServerInput.placeholder = 'Headscale URL (optional, https://…)';
  loginServerInput.autocomplete = 'off';
  loginServerInput.setAttribute('aria-label', 'Headscale login server (optional)');
  loginServerInput.dataset.role = 'login-server';
  styleInput(loginServerInput);

  const connect = el('button', 'Connect with Auth Key');
  connect.type = 'button';
  styleButton(connect, true);
  connect.addEventListener('click', () => {
    const authKey = authkeyInput.value;
    const hostname = hostnameInput.value.trim();
    const loginServer = loginServerInput.value.trim();
    // Clear the secret from the DOM immediately, whatever happens next.
    authkeyInput.value = '';
    if (!isValidAuthKey(authKey)) {
      setStatusLine(
        statusLine,
        'Invalid auth key format — expected tskey-auth-…',
        true
      );
      return;
    }
    if (hostname && !isValidHostname(hostname)) {
      setStatusLine(statusLine, 'Invalid hostname format.', true);
      return;
    }
    if (loginServer && !isValidLoginServer(loginServer)) {
      setStatusLine(statusLine, 'Headscale URL must be https://…', true);
      return;
    }
    connect.disabled = true;
    setStatusLine(statusLine, 'Connecting to Tailscale…', false);
    postAction(CONNECT_ENDPOINT, {
      authKey,
      ...(hostname ? { hostname } : {}),
      ...(loginServer ? { loginServer } : {}),
    })
      .then(async () => {
        connect.disabled = false;
        await pollOnce();
      })
      .catch((err: Error) => {
        connect.disabled = false;
        setStatusLine(statusLine, err.message || 'Connect failed.', true);
      });
  });

  panel.appendChild(authkeyInput);
  panel.appendChild(hostnameInput);
  panel.appendChild(loginServerInput);
  panel.appendChild(connect);
}

/** Render for a fetched status; returns true if the launcher is shown. */
export function renderTailscaleSetupPanel(
  status: TailscaleStatus | null
): boolean {
  removePanelDom();
  if (!status || !isAuthenticated() || !document.body) return false;
  currentStatus = status;

  const launcher = el('button', 'Tailscale');
  launcher.id = LAUNCHER_ID;
  launcher.type = 'button';
  launcher.title = 'Remote access (Tailscale)';
  launcher.setAttribute('aria-haspopup', 'true');
  launcher.style.cssText =
    'position:fixed;left:16px;bottom:16px;z-index:8000;' +
    'padding:7px 12px;border-radius:8px;border:1px solid #2c3550;' +
    'background:#141720;color:#e8ecf3;' +
    'font:13px/1.2 system-ui,-apple-system,"Segoe UI",sans-serif;cursor:pointer;';

  const panel = el('div');
  panel.id = PANEL_ID;
  panel.setAttribute('role', 'dialog');
  panel.setAttribute('aria-label', 'Tailscale remote access setup');
  panel.style.cssText =
    'position:fixed;left:16px;bottom:60px;z-index:8000;' +
    'width:min(420px,calc(100vw - 32px));box-sizing:border-box;' +
    'background:#141720;border:1px solid #263049;border-radius:12px;' +
    'padding:14px 16px;color:#e8ecf3;' +
    'font:13px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;' +
    'box-shadow:0 8px 24px rgba(0,0,0,.45);' +
    (panelOpen ? '' : 'display:none;');

  const heading = el('h3', 'Remote Access — Tailscale');
  heading.style.cssText = 'margin:0 0 12px;font-size:14px;';
  panel.appendChild(heading);

  const statusLine = el('p');
  statusLine.style.cssText = 'display:none;margin:10px 0 0;font-size:12px;';
  statusLine.dataset.statusLine = '1';

  if (status.connected) {
    renderConnected(panel, status, statusLine);
  } else {
    renderDisconnected(panel, status, statusLine);
  }
  panel.appendChild(statusLine);

  launcher.addEventListener('click', () => {
    panelOpen = !panelOpen;
    panel.style.display = panelOpen ? 'block' : 'none';
    launcher.setAttribute('aria-expanded', String(panelOpen));
  });
  launcher.setAttribute('aria-expanded', String(panelOpen));

  document.body.appendChild(panel);
  document.body.appendChild(launcher);
  return true;
}

async function pollOnce(): Promise<void> {
  let status: TailscaleStatus | null = null;
  try {
    const response = await fetch(STATUS_ENDPOINT, {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    });
    if (response.status === 404) {
      hidePanel();
      return; // graceful no-op off-appliance
    }
    if (!response.ok) return;
    status = (await response.json()) as TailscaleStatus;
  } catch {
    return; // endpoint absent/offline: no-op
  }
  renderTailscaleSetupPanel(status);
}

export function mountTailscaleSetupPanel(): void {
  if (mounted) {
    pollOnce().catch(() => undefined);
    return;
  }
  mounted = true;
  const run = () => {
    pollOnce().catch(() => undefined);
  };
  window.addEventListener('bean-daedalus-authenticated', run);
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', run, { once: true });
  } else {
    run();
  }
  window.setInterval(run, POLL_INTERVAL_MS);
}
