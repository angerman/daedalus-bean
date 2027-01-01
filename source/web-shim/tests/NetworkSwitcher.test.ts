import {
  NETWORKS,
  NETWORK_IDS,
  assertWithinRamBudget,
  getNetwork,
  initialSelection,
  isNetworkId,
  modeLabel,
  resolveMaxConcurrentLocalNodes,
  validateSelection,
  ROCK_PI_4B_RAM_GIB,
} from '../network/NetworkConfig';
import {
  KalxasLightClient,
  KalxasAllowlistError,
  DEFAULT_TIMEOUT_MS,
} from '../network/KalxasLightClient';
import {
  getPqDescriptor,
  formatPqStatusDescriptor,
  formatStatusDescriptor,
  estimateWitnessSizeBytes,
  HARDWARE_WALLET_NOTICE,
  PQ_BADGE,
} from '../network/PqSlhDsaAdapter';
import {
  SWITCHER_ID,
  SWITCHER_POPOVER_ID,
  SWITCHER_TRIGGER_ID,
  getCurrentSelection,
  mountNetworkSwitcher,
  switchNetwork,
} from '../network/NetworkSwitcher';

type SwitcherModule = typeof import('../network/NetworkSwitcher');

function jsonResponse(body: object, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: () => Promise.resolve(body),
  } as Response;
}

function setEnv(env: Record<string, unknown>): void {
  (window as Window & { __BEAN_ENV__?: object }).__BEAN_ENV__ = env;
  (window as Window & { environment?: object }).environment = {
    network: (env.network as string) || 'mainnet',
  };
  (globalThis as unknown as Record<string, unknown>).environment = {
    network: (env.network as string) || 'mainnet',
  };
}

async function flush(): Promise<void> {
  for (let i = 0; i < 10; i += 1) {
    // eslint-disable-next-line no-await-in-loop
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

let switcher: SwitcherModule;

beforeEach(async () => {
  document.body.innerHTML = '';
  setEnv({ authenticated: true, network: 'mainnet' });
  const reload = jest.fn();
  Object.defineProperty(window, 'location', {
    value: { ...window.location, reload, hash: '' },
    configurable: true,
    writable: true,
  });
  jest.resetModules();
  switcher = await import('../network/NetworkSwitcher');
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('NetworkConfig — all four networks', () => {
  it('carries exact metadata for every network', () => {
    expect(NETWORK_IDS).toEqual(['mainnet', 'preprod', 'preview', 'quantum-dingo']);
    expect(getNetwork('mainnet')).toMatchObject({
      magic: 764824073, label: 'Mainnet', signatureScheme: 'ed25519',
      hotWalletsDefault: false, kalxasBase: 'https://mainnet.kalxas.rest/api/v1',
    });
    expect(getNetwork('preprod')).toMatchObject({
      magic: 1, label: 'Preprod', signatureScheme: 'ed25519',
      hotWalletsDefault: true, kalxasBase: 'https://preprod.kalxas.rest/api/v1',
    });
    expect(getNetwork('preview')).toMatchObject({
      magic: 2, label: 'Preview', signatureScheme: 'ed25519',
      hotWalletsDefault: true, kalxasBase: 'https://preview.kalxas.rest/api/v1',
    });
    expect(getNetwork('quantum-dingo')).toMatchObject({
      magic: 165, label: 'QuantumDingo', badge: 'POST-QUANTUM · SLH-DSA',
      signatureScheme: 'slh-dsa', hotWalletsDefault: true,
      kalxasBase: 'https://index.kalxas.com/qd-scan/api/v1',
      faucetApiBase: 'https://quantum-dingo.uplc.dev',
    });
    expect(NETWORKS['quantum-dingo'].stateDir).toBe('/var/lib/cardano-bean/quantum-dingo');
    expect(NETWORKS.mainnet.walletDir).toBe('/var/lib/bean-wallet/mainnet');
  });

  it('validates ids, modes and selections', () => {
    expect(isNetworkId('quantum-dingo')).toBe(true);
    expect(isNetworkId('testnet')).toBe(false);
    expect(modeLabel('full-node')).toBe('Full Node');
    expect(modeLabel('light-kalxas')).toBe('Light · Kalxas');
    expect(validateSelection({ network: 'preview', mode: 'light-kalxas' }))
      .toEqual({ network: 'preview', mode: 'light-kalxas' });
    expect(() => validateSelection({ network: 'bogus' as never, mode: 'full-node' }))
      .toThrow(/Unknown network/);
    expect(() => validateSelection({ network: 'mainnet', mode: 'bogus' as never }))
      .toThrow(/Unknown mode/);
  });

  it('derives the initial selection from the environment', () => {
    expect(initialSelection({ network: 'preprod', defaultMode: 'light-kalxas' }))
      .toEqual({ network: 'preprod', mode: 'light-kalxas' });
    expect(initialSelection({ network: 'nope', mode: 'nope' }))
      .toEqual({ network: 'mainnet', mode: 'full-node' });
    expect(initialSelection()).toEqual({ network: 'mainnet', mode: 'full-node' });
  });

  it('enforces the 3.7 GiB RAM budget (max 2 local nodes, 4 on big boards)', () => {
    expect(ROCK_PI_4B_RAM_GIB).toBe(3.7);
    expect(resolveMaxConcurrentLocalNodes(3.7)).toBe(2);
    expect(resolveMaxConcurrentLocalNodes(8)).toBe(4);
    expect(resolveMaxConcurrentLocalNodes(16)).toBe(4);
    const twoFull = [
      { network: 'mainnet' as const, mode: 'full-node' as const },
      { network: 'preprod' as const, mode: 'full-node' as const },
    ];
    expect(assertWithinRamBudget(twoFull)).toBe(2);
    // Light mode never counts against the budget.
    expect(assertWithinRamBudget([
      ...twoFull,
      { network: 'preview' as const, mode: 'light-kalxas' as const },
      { network: 'quantum-dingo' as const, mode: 'light-kalxas' as const },
    ])).toBe(2);
    expect(() => assertWithinRamBudget([
      ...twoFull,
      { network: 'preview' as const, mode: 'full-node' as const },
    ])).toThrow(/RAM budget exceeded/);
    expect(() => resolveMaxConcurrentLocalNodes(0)).toThrow(/Invalid total RAM/);
  });
});

describe('PqSlhDsaAdapter', () => {
  it('describes QuantumDingo SLH-DSA and returns null elsewhere', () => {
    const pq = getPqDescriptor('quantum-dingo');
    expect(pq).toMatchObject({
      magic: 165, badge: PQ_BADGE, signatureScheme: 'slh-dsa', era: 'dijkstra',
      ledgerCompatible: false, trezorCompatible: false, localVault: true,
    });
    expect(pq?.witnessMinBytes).toBeGreaterThanOrEqual(16 * 1024);
    expect(pq?.witnessMaxBytes).toBeLessThanOrEqual(31 * 1024);
    expect(pq?.ed25519WitnessBytes).toBe(64);
    expect(getPqDescriptor('mainnet')).toBeNull();
    expect(getPqDescriptor('preprod')).toBeNull();
  });

  it('notes hardware wallets cannot sign SLH-DSA and estimates witness size', () => {
    expect(HARDWARE_WALLET_NOTICE).toContain('cannot sign SLH-DSA');
    expect(HARDWARE_WALLET_NOTICE).toContain('local SLH-DSA vault');
    expect(estimateWitnessSizeBytes(1)).toBe(16 * 1024);
    expect(estimateWitnessSizeBytes(2)).toBeGreaterThan(estimateWitnessSizeBytes(1));
    expect(() => estimateWitnessSizeBytes(0)).toThrow(/positive integer/);
    expect(formatPqStatusDescriptor('quantum-dingo')).toContain(PQ_BADGE);
    expect(formatPqStatusDescriptor('mainnet')).toBe('');
    expect(formatStatusDescriptor({ network: 'quantum-dingo', mode: 'light-kalxas' }))
      .toContain('magic 165');
    expect(formatStatusDescriptor({ network: 'preprod', mode: 'full-node' }))
      .toBe('Preprod · magic 1');
  });
});

describe('KalxasLightClient', () => {
  const fakeFetch = (handler: (url: string) => Response) =>
    jest.fn(async (url: string) => handler(url)) as unknown as typeof fetch;

  it('maps /block/latest into light network-info (syncProgress 100)', async () => {
    const fetchFn = fakeFetch(() =>
      jsonResponse({ block_no: 12345, slot: 999, epoch_no: 512 })
    );
    const client = new KalxasLightClient('preprod', { fetchFn });
    const info = await client.getNetworkInfo();
    expect(info).toEqual({
      network: 'preprod', mode: 'light-kalxas', syncProgress: 100,
      tipSlot: 999, tipBlockNo: 12345, epoch: 512, degraded: false, status: 'ok',
    });
    expect(fetchFn).toHaveBeenCalledWith(
      'https://preprod.kalxas.rest/api/v1/block/latest',
      expect.objectContaining({ method: 'GET', credentials: 'omit' })
    );
  });

  it('uses the configured base per network and QD /api/status', async () => {
    const fetchFn = fakeFetch((url) =>
      url.includes('/api/status')
        ? jsonResponse({ ok: true })
        : jsonResponse({ block_no: 7, slot: 8, epoch: 1 })
    );
    const qd = new KalxasLightClient('quantum-dingo', { fetchFn });
    expect(qd.base).toBe('https://index.kalxas.com/qd-scan/api/v1');
    await expect(qd.getQuantumStatus()).resolves.toEqual({ ok: true });
    expect(fetchFn).toHaveBeenCalledWith(
      'https://quantum-dingo.uplc.dev/api/status',
      expect.anything()
    );
    await expect(qd.listPools()).resolves.toBeDefined();
    expect(fetchFn).toHaveBeenCalledWith(
      'https://index.kalxas.com/qd-scan/api/v1/pool/list',
      expect.anything()
    );
    const mainnet = new KalxasLightClient('mainnet', { fetchFn });
    expect(() => mainnet.getQuantumStatus()).toThrow(/no QuantumDingo/);
  });

  it('rejects non-allowlisted URLs (no open proxy / SSRF)', () => {
    const fetchFn = fakeFetch(() => jsonResponse({}));
    const client = new KalxasLightClient('mainnet', { fetchFn });
    expect(() => client.assertAllowlisted('https://evil.example/api/v1/block/latest'))
      .toThrow(KalxasAllowlistError);
    expect(() => client.assertAllowlisted('http://mainnet.kalxas.rest/api/v1/block/latest'))
      .toThrow(KalxasAllowlistError);
    expect(() => client.buildUrl('https://evil.example', '/block/latest'))
      .toThrow(KalxasAllowlistError);
    expect(() => new KalxasLightClient('mainnet', {
      fetchFn, baseOverride: 'https://evil.example/api/v1',
    })).toThrow(KalxasAllowlistError);
    expect(client.buildUrl(client.base, '/address/addr1xyz'))
      .toBe('https://mainnet.kalxas.rest/api/v1/address/addr1xyz');
    expect(() => client.getAddress('../escape')).toThrow(/Invalid address/);
    expect(DEFAULT_TIMEOUT_MS).toBe(8000);
  });

  it('reports an honest degraded status on upstream 503', async () => {
    const fetchFn = fakeFetch(() => jsonResponse({ error: 'down' }, 503));
    const client = new KalxasLightClient('preview', { fetchFn });
    const info = await client.getNetworkInfo();
    expect(info).toEqual({
      network: 'preview', mode: 'light-kalxas', syncProgress: 100,
      tipSlot: null, tipBlockNo: null, epoch: null,
      degraded: true, status: 'degraded',
    });
    await expect(client.getLatestBlock()).rejects.toMatchObject({ status: 503 });
  });

  it('throws KalxasHttpError on other non-2xx and validates path inputs', async () => {
    const client = new KalxasLightClient('mainnet', {
      fetchFn: fakeFetch(() => jsonResponse({}, 404)),
    });
    await expect(client.getTransaction('abc')).rejects.toMatchObject({ status: 404 });
    expect(() => client.getTransaction('a/b')).toThrow(/Invalid transaction/);
    expect(() => client.getAddress('')).toThrow(/Invalid address/);
  });
});

describe('switchNetwork bridge call', () => {
  it('POSTs with the CSRF header and updates window.environment on 200', async () => {
    global.fetch = jest.fn(async () => jsonResponse({ ok: true })) as unknown as typeof fetch;
    const result = await switchNetwork(
      { network: 'quantum-dingo', mode: 'light-kalxas' },
      { reloadOnSwitch: false }
    );
    expect(result).toEqual({
      selection: { network: 'quantum-dingo', mode: 'light-kalxas' },
      preview: false,
    });
    expect(global.fetch).toHaveBeenCalledWith('/api/bridge/network', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Daedalus-Request': '1' },
      credentials: 'same-origin',
      body: JSON.stringify({ network: 'quantum-dingo', mode: 'light-kalxas' }),
    });
    const env = (window as Window & { environment?: { network?: string } }).environment;
    expect(env?.network).toBe('quantum-dingo');
    expect(getCurrentSelection()).toEqual({ network: 'quantum-dingo', mode: 'light-kalxas' });
  });

  it('falls back to local preview apply on 404 and on offline fetch', async () => {
    const onSwitch = jest.fn();
    global.fetch = jest.fn(async () => jsonResponse({}, 404)) as unknown as typeof fetch;
    await expect(switchNetwork({ network: 'preview', mode: 'full-node' }, { onSwitch }))
      .rejects.toThrow('did not confirm');
    expect(onSwitch).not.toHaveBeenCalled();
    const notFound = await switchNetwork(
      { network: 'preview', mode: 'full-node' }, { onSwitch, staticPreview: true }
    );
    expect(notFound.preview).toBe(true);
    expect(onSwitch).toHaveBeenCalledWith({ network: 'preview', mode: 'full-node' });

    global.fetch = jest.fn(async () => { throw new Error('offline'); }) as unknown as typeof fetch;
    const offline = await switchNetwork(
      { network: 'preprod', mode: 'light-kalxas' }, { reloadOnSwitch: false, staticPreview: true }
    );
    expect(offline.preview).toBe(true);
    expect(getCurrentSelection().network).toBe('preprod');
  });

  it('rejects bridge errors without changing the selection', async () => {
    global.fetch = jest.fn(async () => jsonResponse({}, 200)) as unknown as typeof fetch;
    await switchNetwork({ network: 'mainnet', mode: 'full-node' }, { reloadOnSwitch: false });
    global.fetch = jest.fn(async () =>
      jsonResponse({ message: 'boom' }, 500)) as unknown as typeof fetch;
    await expect(switchNetwork(
      { network: 'preview', mode: 'full-node' }, { reloadOnSwitch: false }
    )).rejects.toThrow('boom');
    expect(getCurrentSelection().network).toBe('mainnet');
  });
});

describe('NetworkSwitcher DOM', () => {
  it('renders pills and a popover with all networks and both modes', async () => {
    setEnv({ authenticated: true, network: 'mainnet' });
    global.fetch = jest.fn(async () => jsonResponse({ ok: true })) as unknown as typeof fetch;
    switcher.mountNetworkSwitcher({ reloadOnSwitch: false });
    const root = document.getElementById(SWITCHER_ID);
    expect(root).not.toBeNull();
    const trigger = document.getElementById(SWITCHER_TRIGGER_ID);
    expect(trigger?.textContent).toContain('Mainnet');
    expect(trigger?.textContent).toContain('Full Node');
    // Zero inline event handlers (strict CSP).
    root?.querySelectorAll('*').forEach((node) => {
      expect(node.getAttribute('onclick')).toBeNull();
      expect(node.getAttribute('onchange')).toBeNull();
    });

    trigger?.click();
    const popover = document.getElementById(SWITCHER_POPOVER_ID);
    expect(popover?.style.display).toBe('flex');
    expect(popover?.textContent).toContain('Preprod');
    expect(popover?.textContent).toContain('Preview');
    expect(popover?.textContent).toContain('QuantumDingo');
    expect(popover?.textContent).toContain('POST-QUANTUM · SLH-DSA');
    expect(popover?.textContent).toContain('Full Node (Sovereign)');
    expect(popover?.textContent).toContain('Light Wallet (Kalxas)');

    // Pick QuantumDingo + light mode, then Switch (with CSRF header).
    popover?.querySelector<HTMLButtonElement>('[data-network="quantum-dingo"]')?.click();
    popover?.querySelector<HTMLButtonElement>('[data-mode="light-kalxas"]')?.click();
    document.getElementById(`${SWITCHER_ID}-switch-button`)?.dispatchEvent(new Event('click'));
    await flush();
    expect(global.fetch).toHaveBeenCalledWith(
      '/api/bridge/network',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ 'X-Daedalus-Request': '1' }),
        body: JSON.stringify({ network: 'quantum-dingo', mode: 'light-kalxas' }),
      })
    );
    expect(document.getElementById(SWITCHER_TRIGGER_ID)?.textContent)
      .toContain('QuantumDingo');
    expect(document.getElementById(`${SWITCHER_ID}-pq-badge`)?.style.display).toBe('');
    expect(document.getElementById(SWITCHER_ID)?.textContent)
      .toContain('POST-QUANTUM · SLH-DSA');
  });

  it('shows the PQ accent only on QuantumDingo', () => {
    setEnv({ authenticated: true, network: 'quantum-dingo', defaultMode: 'light-kalxas' });
    switcher.mountNetworkSwitcher({ reloadOnSwitch: false });
    expect(document.getElementById(SWITCHER_TRIGGER_ID)?.textContent)
      .toContain('Light · Kalxas');
    expect(document.getElementById(`${SWITCHER_ID}-pq-badge`)?.style.display).toBe('');
  });

  it('does not mount when unauthenticated', () => {
    setEnv({ authRequired: true, authenticated: false, network: 'mainnet' });
    switcher.mountNetworkSwitcher();
    expect(document.getElementById(SWITCHER_ID)).toBeNull();
  });

  it('shows the light-mode Kalxas tip via the same-origin appliance proxy', async () => {
    setEnv({
      authenticated: true,
      network: 'quantum-dingo',
      defaultMode: 'light-kalxas',
    });
    global.fetch = jest.fn(async (url: string) => {
      if (String(url) === '/api/network/kalxas-tip') {
        return jsonResponse({ slot: 424242, block_no: 777 });
      }
      return jsonResponse({ ok: true });
    }) as unknown as typeof fetch;
    switcher.mountNetworkSwitcher({ reloadOnSwitch: false });
    const trigger = document.getElementById(SWITCHER_TRIGGER_ID);
    if (trigger?.getAttribute('aria-expanded') !== 'true') trigger?.click();
    await flush();
    const tip = document.getElementById('bean-daedalus-network-switcher-tip');
    expect(tip?.textContent).toContain('slot 424242');
    expect(tip?.textContent).toContain('block 777');
    expect(tip?.textContent).toContain('synced 100%');
    // CSP-safe: same-origin proxy only, never a cross-origin Kalxas fetch.
    expect(global.fetch).toHaveBeenCalledWith('/api/network/kalxas-tip', {
      credentials: 'include',
      headers: { Accept: 'application/json', 'X-Daedalus-Request': '1' },
    });
    const urls = (global.fetch as unknown as jest.Mock).mock.calls.map((c) => String(c[0]));
    expect(urls.some((u) => u.includes('kalxas.rest') || u.includes('/block/latest'))).toBe(false);
  });

  it('mounting twice is idempotent', () => {
    setEnv({ authenticated: true, network: 'preprod' });
    switcher.mountNetworkSwitcher({ reloadOnSwitch: false });
    switcher.mountNetworkSwitcher({ reloadOnSwitch: false });
    expect(document.querySelectorAll(`#${SWITCHER_ID}`)).toHaveLength(1);
    expect(document.getElementById(SWITCHER_TRIGGER_ID)?.textContent).toContain('Preprod');
  });
});
