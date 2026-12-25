import {
  CONNECT_ENDPOINT,
  DISCONNECT_ENDPOINT,
  LOGIN_ENDPOINT,
  PANEL_ID,
  STATUS_ENDPOINT,
  isValidAuthKey,
  isValidHostname,
  isValidLoginServer,
} from '../ui/TailscaleSetupPanel';

type PanelModule = typeof import('../ui/TailscaleSetupPanel');

let panel: PanelModule;

async function loadPanel(): Promise<void> {
  jest.resetModules();
  panel = await import('../ui/TailscaleSetupPanel');
}

function setEnv(env: Record<string, unknown>): void {
  (window as Window & { __BEAN_ENV__?: object }).__BEAN_ENV__ = env;
}

function panelEl(): HTMLDivElement | null {
  return document.getElementById(PANEL_ID) as HTMLDivElement | null;
}

function findButton(text: string): HTMLButtonElement | null {
  const el2 = panelEl();
  if (!el2) return null;
  return (Array.from(el2.querySelectorAll('button')).find(
    (b) => b.textContent === text
  ) as HTMLButtonElement | undefined) ?? null;
}

function findInput(role: string): HTMLInputElement | null {
  const el2 = panelEl();
  if (!el2) return null;
  return el2.querySelector(
    `input[data-role="${role}"]`
  ) as HTMLInputElement | null;
}

async function flush(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    // eslint-disable-next-line no-await-in-loop
    await Promise.resolve();
  }
}

const VALID_KEY = `tskey-auth-${'Ab3_'.repeat(8)}`;
const AUTH_URL = 'https://login.tailscale.com/a/abc123XYZ';
const DISCONNECTED = { connected: false, authUrl: null };
const CONNECTED = {
  connected: true,
  hostname: 'daedalus-bean',
  fqdn: 'daedalus-bean.tail1234.ts.net',
  tailscaleIp: '100.64.1.2',
  certReady: true,
  authUrl: null,
};

beforeEach(async () => {
  document.body.innerHTML = '';
  window.localStorage.clear();
  window.sessionStorage.clear();
  global.fetch = jest.fn(() =>
    Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) })
  ) as unknown as typeof fetch;
  await loadPanel();
});

afterEach(() => {
  jest.restoreAllMocks();
  jest.useRealTimers();
});

describe('pure helpers', () => {
  it('validates authkey / hostname / login-server formats', () => {
    expect(isValidAuthKey(VALID_KEY)).toBe(true);
    expect(isValidAuthKey('tskey-auth-short')).toBe(false);
    expect(isValidAuthKey(`${VALID_KEY};rm -rf /`)).toBe(false);
    expect(isValidAuthKey('hunter2')).toBe(false);
    expect(isValidHostname('daedalus-bean')).toBe(true);
    expect(isValidHostname('Bean_Node')).toBe(false);
    expect(isValidLoginServer('https://headscale.example.com')).toBe(true);
    expect(isValidLoginServer('http://headscale.example.com')).toBe(false);
  });
});

describe('rendering', () => {
  it('is a no-op when unauthenticated', () => {
    setEnv({ authRequired: true, authenticated: false });
    expect(panel.renderTailscaleSetupPanel(DISCONNECTED)).toBe(false);
    expect(panelEl()).toBeNull();
  });

  it('disconnected state offers login + auth-key choices', () => {
    setEnv({ authenticated: true });
    expect(panel.renderTailscaleSetupPanel(DISCONNECTED)).toBe(true);
    expect(findButton('Pair via Tailscale Login')).not.toBeNull();
    expect(findButton('Connect with Auth Key')).not.toBeNull();
    const input = findInput('authkey');
    expect(input?.type).toBe('password');
  });

  it('shows a pending approval link when authUrl is present', () => {
    setEnv({ authenticated: true });
    panel.renderTailscaleSetupPanel({ connected: false, authUrl: AUTH_URL });
    const link = Array.from(panelEl()?.querySelectorAll('a') ?? []).find(
      (a) => a.href === AUTH_URL
    );
    expect(link).toBeTruthy();
    expect(link?.textContent).toContain('login.tailscale.com');
  });

  it('connected state shows pill, MagicDNS link, IP, cert, disconnect', () => {
    setEnv({ authenticated: true });
    expect(panel.renderTailscaleSetupPanel(CONNECTED)).toBe(true);
    const text = panelEl()?.textContent ?? '';
    expect(text).toContain('Tailscale Connected');
    expect(text).toContain('100.64.1.2');
    expect(text).toContain("Let's Encrypt ✓");
    const link = Array.from(panelEl()?.querySelectorAll('a') ?? []).find(
      (a) => a.href === 'https://daedalus-bean.tail1234.ts.net/'
    );
    expect(link).toBeTruthy();
    expect(findButton('Disconnect')).not.toBeNull();
  });
});

describe('pairing flows', () => {
  it('login button posts with CSRF header and displays the approval link', async () => {
    setEnv({ authenticated: true });
    (global.fetch as jest.Mock).mockImplementation((url: string) =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: () =>
          Promise.resolve(url === LOGIN_ENDPOINT ? { authUrl: AUTH_URL } : {}),
      })
    );
    panel.renderTailscaleSetupPanel(DISCONNECTED);
    (global.fetch as jest.Mock).mockClear();
    findButton('Pair via Tailscale Login')?.click();
    expect(global.fetch).toHaveBeenCalledWith(
      LOGIN_ENDPOINT,
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ 'X-Daedalus-Request': '1' }),
        credentials: 'same-origin',
      })
    );
    await flush();
    const link = Array.from(panelEl()?.querySelectorAll('a') ?? []).find(
      (a) => a.textContent === AUTH_URL
    );
    expect(link?.href).toBe(AUTH_URL);
  });

  it('invalid authkey: no POST, input cleared, error shown', async () => {
    setEnv({ authenticated: true });
    panel.renderTailscaleSetupPanel(DISCONNECTED);
    (global.fetch as jest.Mock).mockClear();
    const input = findInput('authkey');
    if (input) input.value = 'tskey-auth-tooshort';
    findButton('Connect with Auth Key')?.click();
    expect(input?.value).toBe('');
    expect(global.fetch).not.toHaveBeenCalledWith(
      CONNECT_ENDPOINT,
      expect.anything()
    );
    expect(panelEl()?.textContent).toContain('Invalid auth key format');
  });

  it('valid authkey: CSRF header, body carries key, input cleared at once', async () => {
    setEnv({ authenticated: true });
    (global.fetch as jest.Mock).mockImplementation((url: string) =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: () =>
          Promise.resolve(url === STATUS_ENDPOINT ? DISCONNECTED : {}),
      })
    );
    panel.renderTailscaleSetupPanel(DISCONNECTED);
    (global.fetch as jest.Mock).mockClear();
    const input = findInput('authkey');
    if (input) input.value = VALID_KEY;
    findButton('Connect with Auth Key')?.click();
    // Cleared synchronously on submit -- before the POST resolves.
    expect(input?.value).toBe('');
    expect(global.fetch).toHaveBeenCalledWith(
      CONNECT_ENDPOINT,
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ 'X-Daedalus-Request': '1' }),
        credentials: 'same-origin',
      })
    );
    const [, init] = (global.fetch as jest.Mock).mock.calls[0];
    expect(JSON.parse(init.body).authKey).toBe(VALID_KEY);
    await flush();
    // The secret appears nowhere in storage or rendered DOM text.
    expect(window.localStorage.length).toBe(0);
    expect(panelEl()?.textContent).not.toContain(VALID_KEY);
  });

  it('disconnect requires confirmation, then posts with CSRF header', async () => {
    setEnv({ authenticated: true });
    (global.fetch as jest.Mock).mockImplementation((url: string) =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: () =>
          Promise.resolve(url === STATUS_ENDPOINT ? DISCONNECTED : {}),
      })
    );
    panel.renderTailscaleSetupPanel(CONNECTED);
    (global.fetch as jest.Mock).mockClear();

    findButton('Disconnect')?.click();
    expect(global.fetch).not.toHaveBeenCalledWith(
      DISCONNECT_ENDPOINT,
      expect.anything()
    );
    expect(findButton('Confirm Disconnect')).not.toBeNull();

    findButton('Confirm Disconnect')?.click();
    expect(global.fetch).toHaveBeenCalledWith(
      DISCONNECT_ENDPOINT,
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ 'X-Daedalus-Request': '1' }),
        credentials: 'same-origin',
      })
    );
    await flush();
    expect(findButton('Pair via Tailscale Login')).not.toBeNull();
  });

  it('cancel on disconnect confirmation posts nothing', () => {
    setEnv({ authenticated: true });
    panel.renderTailscaleSetupPanel(CONNECTED);
    (global.fetch as jest.Mock).mockClear();
    findButton('Disconnect')?.click();
    findButton('Cancel')?.click();
    expect(global.fetch).not.toHaveBeenCalledWith(
      DISCONNECT_ENDPOINT,
      expect.anything()
    );
    expect(findButton('Disconnect')?.disabled).toBe(false);
  });
});

describe('polling', () => {
  it('is a graceful no-op when the endpoint 404s', async () => {
    setEnv({ authenticated: true });
    (global.fetch as jest.Mock).mockImplementation(() =>
      Promise.resolve({ ok: false, status: 404, json: () => Promise.resolve({}) })
    );
    panel.mountTailscaleSetupPanel();
    await flush();
    expect(panelEl()).toBeNull();
    expect(document.getElementById('bean-daedalus-tailscale-launcher')).toBeNull();
  });

  it('mount polls status and renders the panel', async () => {
    setEnv({ authenticated: true });
    (global.fetch as jest.Mock).mockImplementation(() =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: () => Promise.resolve(CONNECTED),
      })
    );
    panel.mountTailscaleSetupPanel();
    await flush();
    expect(global.fetch).toHaveBeenCalledWith(
      STATUS_ENDPOINT,
      expect.objectContaining({ method: 'GET' })
    );
    expect(panelEl()?.textContent).toContain('Tailscale Connected');
  });
});
