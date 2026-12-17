import {
  BANNER_ID,
  DISMISS_KEY,
  extractWalletIdFromHash,
  isSovereignSnapshotHash,
  sovereignSnapshotText,
} from '../ui/SovereignSnapshotBanner';

type BannerModule = typeof import('../ui/SovereignSnapshotBanner');

let banner: BannerModule;

async function loadBanner(): Promise<void> {
  jest.resetModules();
  banner = await import('../ui/SovereignSnapshotBanner');
}

function setEnv(env: Record<string, unknown>): void {
  (window as Window & { __BEAN_ENV__?: object }).__BEAN_ENV__ = env;
}

function setHash(hash: string): void {
  window.location.hash = hash;
  window.dispatchEvent(new Event('hashchange'));
}

function findButton(text: string): HTMLButtonElement | null {
  const bannerEl = document.getElementById(BANNER_ID);
  if (!bannerEl) return null;
  return Array.from(bannerEl.querySelectorAll('button')).find(
    (button) => button.textContent === text
  ) as HTMLButtonElement | undefined ?? null;
}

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
});

describe('hash matching and wallet extraction', () => {
  it('matches only wallet transactions and staking rewards routes', () => {
    expect(isSovereignSnapshotHash('#/wallets/abc123/transactions')).toBe(true);
    expect(isSovereignSnapshotHash('#/staking/rewards')).toBe(true);
    expect(isSovereignSnapshotHash('#/wallets/abc123')).toBe(false);
    expect(isSovereignSnapshotHash('#/staking/delegation')).toBe(false);
    expect(isSovereignSnapshotHash('#/wallets')).toBe(false);
    expect(isSovereignSnapshotHash('')).toBe(false);
  });

  it('extracts the wallet id from the hash', () => {
    expect(extractWalletIdFromHash('#/wallets/abc123/transactions')).toBe('abc123');
    expect(extractWalletIdFromHash('#/staking/rewards')).toBeNull();
  });
});

describe('snapshot text', () => {
  it('names the snapshot epoch when provided', () => {
    setEnv({ authenticated: true, snapshotEpoch: 512 });
    expect(sovereignSnapshotText()).toContain('Epoch 512 (snapshot point)');
  });

  it('falls back to snapshot point without an epoch', () => {
    setEnv({ authenticated: true });
    expect(sovereignSnapshotText()).toContain('snapshot point');
    expect(sovereignSnapshotText()).toContain('cardano-bean');
  });
});

describe('rendering', () => {
  it('renders on wallet transactions when authenticated', () => {
    setEnv({ authenticated: true, snapshotEpoch: 512 });
    setHash('#/wallets/wallet-1/transactions');
    banner.mountSovereignSnapshotBanner();
    const bannerEl = document.getElementById(BANNER_ID);
    expect(bannerEl).not.toBeNull();
    expect(bannerEl?.textContent).toContain('Sovereign Snapshot Mode');
    expect(findButton('Deep Scan +100 Addresses')).not.toBeNull();
    expect(findButton('Dismiss')).not.toBeNull();
  });

  it('does not render when unauthenticated or off-route', () => {
    setEnv({ authRequired: true, authenticated: false });
    setHash('#/wallets/wallet-1/transactions');
    banner.mountSovereignSnapshotBanner();
    expect(document.getElementById(BANNER_ID)).toBeNull();

    setEnv({ authenticated: true });
    setHash('#/staking/delegation');
    expect(document.getElementById(BANNER_ID)).toBeNull();
  });

  it('re-renders on hashchange', () => {
    setEnv({ authenticated: true });
    setHash('#/wallets/wallet-1');
    banner.mountSovereignSnapshotBanner();
    expect(document.getElementById(BANNER_ID)).toBeNull();
    setHash('#/staking/rewards');
    expect(document.getElementById(BANNER_ID)).not.toBeNull();
  });
});

describe('deep scan and dismiss', () => {
  it('posts the deep scan for the wallet in the hash', async () => {
    setEnv({ authenticated: true });
    setHash('#/wallets/wallet-1/transactions');
    banner.mountSovereignSnapshotBanner();
    findButton('Deep Scan +100 Addresses')?.click();
    expect(global.fetch).toHaveBeenCalledWith(
      '/api/bridge/wallets/wallet-1/deep-scan',
      expect.objectContaining({
        method: 'POST',
        headers: { 'X-Daedalus-Request': '1' },
      })
    );
    await Promise.resolve();
    expect(document.getElementById(BANNER_ID)?.textContent).toContain(
      'Deep scan complete'
    );
  });

  it('dismiss hides the banner for the session', () => {
    setEnv({ authenticated: true });
    setHash('#/wallets/wallet-1/transactions');
    banner.mountSovereignSnapshotBanner();
    findButton('Dismiss')?.click();
    expect(document.getElementById(BANNER_ID)).toBeNull();
    expect(window.sessionStorage.getItem(DISMISS_KEY)).toBe('1');
    setHash('#/staking/rewards');
    expect(document.getElementById(BANNER_ID)).toBeNull();
  });
});
