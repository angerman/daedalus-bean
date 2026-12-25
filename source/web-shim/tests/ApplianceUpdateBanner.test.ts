import {
  APPLY_ENDPOINT,
  UPDATE_BANNER_ID,
  UPDATE_ENDPOINT,
  canInstallUpdate,
  mountApplianceUpdateBanner,
  renderApplianceUpdateBanner,
  updateBannerText,
} from '../ui/ApplianceUpdateBanner';

type BannerModule = typeof import('../ui/ApplianceUpdateBanner');

let banner: BannerModule;

async function loadBanner(): Promise<void> {
  jest.resetModules();
  banner = await import('../ui/ApplianceUpdateBanner');
}

function setEnv(env: Record<string, unknown>): void {
  (window as Window & { __BEAN_ENV__?: object }).__BEAN_ENV__ = env;
}

function findButton(text: string): HTMLButtonElement | null {
  const el2 = document.getElementById(UPDATE_BANNER_ID);
  if (!el2) return null;
  return (Array.from(el2.querySelectorAll('button')).find(
    (b) => b.textContent === text
  ) as HTMLButtonElement | undefined) ?? null;
}

const VERIFIED = {
  updateAvailable: true,
  signatureVerified: true,
  version: '1.2.3',
  channel: 'stable',
};

beforeEach(async () => {
  document.body.innerHTML = '';
  window.sessionStorage.clear();
  global.fetch = jest.fn(() =>
    Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) })
  ) as unknown as typeof fetch;
  await loadBanner();
});

afterEach(() => {
  jest.restoreAllMocks();
  jest.useRealTimers();
});

describe('pure helpers', () => {
  it('canInstallUpdate requires available + verified + version', () => {
    expect(canInstallUpdate(VERIFIED)).toBe(true);
    expect(canInstallUpdate({ ...VERIFIED, signatureVerified: false })).toBe(false);
    expect(canInstallUpdate({ ...VERIFIED, updateAvailable: false })).toBe(false);
    expect(canInstallUpdate({ ...VERIFIED, version: null })).toBe(false);
    expect(canInstallUpdate(null)).toBe(false);
    expect(canInstallUpdate(undefined)).toBe(false);
  });

  it('banner text names version, verified signature and rollback', () => {
    const text = updateBannerText(VERIFIED);
    expect(text).toContain('Appliance Update v1.2.3 available');
    expect(text).toContain('Verified signature ✓');
    expect(text).toContain('Boot-count rollback enabled');
  });
});

describe('rendering', () => {
  it('renders verified update with Install & Reboot button', () => {
    setEnv({ authenticated: true });
    expect(banner.renderApplianceUpdateBanner(VERIFIED)).toBe(true);
    const el2 = document.getElementById(UPDATE_BANNER_ID);
    expect(el2?.textContent).toContain('Appliance Update v1.2.3 available');
    expect(findButton('Install & Reboot')).not.toBeNull();
  });

  it('shows the changelog when the status carries one', () => {
    setEnv({ authenticated: true });
    expect(
      banner.renderApplianceUpdateBanner({
        ...VERIFIED,
        changelog: 'E2E staged update notes',
      })
    ).toBe(true);
    expect(
      document.querySelector('[data-testid="appliance-update-changelog"]')
        ?.textContent
    ).toContain('E2E staged update notes');
  });

  it('refuses unverified update: warning shown, no install button', () => {
    setEnv({ authenticated: true });
    const shown = banner.renderApplianceUpdateBanner({
      ...VERIFIED,
      signatureVerified: false,
      error: 'signature verification failed',
    });
    expect(shown).toBe(true);
    expect(findButton('Install & Reboot')).toBeNull();
    expect(document.getElementById(UPDATE_BANNER_ID)?.textContent).toContain('NOT verified');
    expect(document.getElementById(UPDATE_BANNER_ID)?.textContent).toContain('install refused');
  });

  it('renders nothing when no update is available or unauthenticated', () => {
    setEnv({ authenticated: true });
    expect(banner.renderApplianceUpdateBanner({ updateAvailable: false })).toBe(false);
    expect(document.getElementById(UPDATE_BANNER_ID)).toBeNull();

    setEnv({ authRequired: true, authenticated: false });
    expect(banner.renderApplianceUpdateBanner(VERIFIED)).toBe(false);
    expect(document.getElementById(UPDATE_BANNER_ID)).toBeNull();
  });
});

describe('install flow', () => {
  it('requires explicit confirm click and sends X-Daedalus-Request: 1', async () => {
    setEnv({ authenticated: true });
    banner.renderApplianceUpdateBanner(VERIFIED);
    (global.fetch as jest.Mock).mockClear();

    findButton('Install & Reboot')?.click();
    // First click only reveals confirmation — nothing is posted yet.
    expect(global.fetch).not.toHaveBeenCalledWith(
      APPLY_ENDPOINT,
      expect.anything()
    );
    expect(findButton('Confirm Install & Reboot')).not.toBeNull();

    findButton('Confirm Install & Reboot')?.click();
    expect(global.fetch).toHaveBeenCalledWith(
      APPLY_ENDPOINT,
      expect.objectContaining({
        method: 'POST',
        headers: { 'X-Daedalus-Request': '1' },
        credentials: 'same-origin',
      })
    );
    await Promise.resolve();
  });

  it('cancel after Install & Reboot posts nothing', () => {
    setEnv({ authenticated: true });
    banner.renderApplianceUpdateBanner(VERIFIED);
    (global.fetch as jest.Mock).mockClear();
    findButton('Install & Reboot')?.click();
    findButton('Cancel')?.click();
    expect(global.fetch).not.toHaveBeenCalled();
    expect(findButton('Install & Reboot')?.disabled).toBe(false);
  });
});

describe('polling', () => {
  it('polls the update endpoint and renders a verified update', async () => {
    setEnv({ authenticated: true });
    (global.fetch as jest.Mock).mockImplementation((url: string) =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: () => Promise.resolve(url === UPDATE_ENDPOINT ? VERIFIED : {}),
      })
    );
    banner.mountApplianceUpdateBanner();
    await Promise.resolve();
    await Promise.resolve();
    expect(global.fetch).toHaveBeenCalledWith(
      UPDATE_ENDPOINT,
      expect.objectContaining({ method: 'GET' })
    );
    expect(document.getElementById(UPDATE_BANNER_ID)?.textContent).toContain('v1.2.3');
  });

  it('is a graceful no-op when the endpoint 404s', async () => {
    setEnv({ authenticated: true });
    (global.fetch as jest.Mock).mockImplementation(() =>
      Promise.resolve({ ok: false, status: 404, json: () => Promise.resolve({}) })
    );
    banner.mountApplianceUpdateBanner();
    await Promise.resolve();
    await Promise.resolve();
    expect(document.getElementById(UPDATE_BANNER_ID)).toBeNull();
  });
});
