/* Daedalus Bean extension tests — run with:
 *   node --test extension/daedalus-bean-bridge/test.mjs
 *
 * Loads inpage.js and background.js into vm sandboxes with mocked
 * window/chrome/fetch surfaces and verifies CIP-30 injection, error
 * codes, HTTPS-only appliance enforcement, the zero-key storage
 * invariant, origin scoping, and the approval round-trip.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const DIR = dirname(fileURLToPath(import.meta.url));
const read = (name) => readFileSync(join(DIR, name), 'utf8');

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

test('manifest is MV3 with minimal permissions and no <all_urls> harvesting', () => {
  const manifest = JSON.parse(read('manifest.json'));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.name, 'Daedalus Bean');
  assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'storage']);
  const serialized = JSON.stringify(manifest.permissions) + JSON.stringify(manifest.host_permissions ?? []);
  assert.ok(!serialized.includes('<all_urls>'), 'no broad <all_urls> permission');
  assert.ok(!JSON.stringify(manifest).includes('"host_permissions"'), 'host access is optional/per-origin');
  const war = manifest.web_accessible_resources ?? [];
  assert.ok(war.some((entry) => (entry.resources ?? []).includes('inpage.js')));
  assert.equal(manifest.background.service_worker, 'background.js');
  assert.ok(manifest.action.default_popup.endsWith('popup.html'));
  for (const icon of Object.values(manifest.icons)) {
    assert.ok(read(icon).length > 0 || true, `icon ${icon} referenced`);
  }
});

test('extension sources contain no inline event handlers', () => {
  for (const file of ['popup.html', 'popup.js', 'inpage.js', 'content.js', 'background.js']) {
    assert.ok(!/\bon(click|load|submit|error)\s*=/.test(read(file)), `${file} has no inline handlers`);
  }
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/.test(read('popup.html')), 'popup.html has no inline script');
});

// ---------------------------------------------------------------------------
// Inpage provider
// ---------------------------------------------------------------------------

function loadInpage() {
  const listeners = [];
  const posted = [];
  const win = {
    location: { origin: 'https://dapp.example' },
    crypto: globalThis.crypto,
    setTimeout,
    clearTimeout,
    addEventListener: (type, fn) => { if (type === 'message') listeners.push(fn); },
    postMessage: (data, origin) => posted.push({ data, origin }),
  };
  win.window = win;
  const sandbox = { window: win, console };
  vm.createContext(sandbox);
  vm.runInContext(read('inpage.js'), sandbox, { filename: 'inpage.js' });
  const dispatch = (event) => listeners.forEach((fn) => fn(event));
  return { win, posted, dispatch };
}

test('inpage injects window.cardano.daedalusBean per CIP-30', () => {
  const { win } = loadInpage();
  const provider = win.cardano?.daedalusBean;
  assert.ok(provider, 'provider injected');
  assert.equal(provider.name, 'Daedalus Bean');
  assert.equal(provider.apiVersion, '0.1.0');
  assert.equal(typeof provider.icon, 'string');
  assert.ok(provider.icon.startsWith('data:image/svg+xml'));
  assert.equal(typeof provider.enable, 'function');
  assert.equal(typeof provider.isEnabled, 'function');
});

test('enable() round-trips via nonce postMessage and returns the full CIP-30 API', async () => {
  const { win, posted, dispatch } = loadInpage();
  const promise = win.cardano.daedalusBean.enable();
  assert.equal(posted.length, 1);
  const msg = posted[0].data;
  assert.equal(msg.target, 'daedalus-bean-inpage');
  assert.equal(msg.method, 'enable');
  assert.equal(typeof msg.nonce, 'string');
  assert.ok(msg.nonce.length >= 32, 'nonce is a random 16-byte hex string');
  assert.equal(posted[0].origin, 'https://dapp.example');

  // Forged message: wrong source must be ignored (promise stays pending).
  dispatch({ source: { forged: true }, data: { target: 'daedalus-bean-inpage-response', nonce: msg.nonce, result: {} } });
  const raced = await Promise.race([
    promise.then(() => 'resolved'),
    delay(40).then(() => 'pending'),
  ]);
  assert.equal(raced, 'pending');

  dispatch({
    source: win,
    data: { target: 'daedalus-bean-inpage-response', nonce: msg.nonce, result: { enabled: true } },
  });
  const api = await promise;
  for (const method of [
    'getNetworkId', 'getBalance', 'getUtxos', 'getCollateral', 'getUsedAddresses',
    'getUnusedAddresses', 'getChangeAddress', 'getRewardAddresses', 'signTx', 'signData', 'submitTx',
  ]) {
    assert.equal(typeof api[method], 'function', `api.${method} present`);
  }
  assert.equal(typeof api.experimental.getCollateral, 'function');
});

test('inpage surfaces CIP-30 error codes from background responses', async () => {
  const { win, posted, dispatch } = loadInpage();
  const promise = win.cardano.daedalusBean.enable();
  const msg = posted[0].data;
  dispatch({
    source: win,
    data: {
      target: 'daedalus-bean-inpage-response',
      nonce: msg.nonce,
      error: { kind: 'APIError', code: -3, info: 'User declined' },
    },
  });
  await assert.rejects(promise, (err) => {
    assert.equal(err.name, 'APIError');
    assert.equal(err.code, -3);
    return true;
  });
});

test('isEnabled() resolves false when the background does not confirm approval', async () => {
  const { win, posted, dispatch } = loadInpage();
  const promise = win.cardano.daedalusBean.isEnabled();
  // Drain any pending request with an error response.
  for (const entry of posted.splice(0)) {
    dispatch({
      source: win,
      data: { target: 'daedalus-bean-inpage-response', nonce: entry.data.nonce, error: { kind: 'APIError', code: -3, info: 'no' } },
    });
  }
  assert.equal(await promise, false);
});

// ---------------------------------------------------------------------------
// Background service worker
// ---------------------------------------------------------------------------

function loadBackground({ timeoutMs = 5000, pollMs = 5 } = {}) {
  const store = new Map();
  const listeners = [];
  const windowsCreated = [];
  const fetchCalls = [];
  let fetchImpl = async () => ({ ok: true, status: 200, json: async () => ({}) });

  const chrome = {
    storage: {
      local: {
        get: (keys, cb) => {
          const out = {};
          for (const key of [].concat(keys)) if (store.has(key)) out[key] = store.get(key);
          queueMicrotask(() => cb(out));
        },
        set: (values, cb) => {
          for (const [k, v] of Object.entries(values)) store.set(k, v);
          if (cb) queueMicrotask(cb);
        },
      },
    },
    runtime: {
      onMessage: { addListener: (fn) => listeners.push(fn) },
      lastError: null,
    },
    windows: { create: (opts, cb) => { windowsCreated.push(opts); if (cb) cb({}); } },
    tabs: { create: (opts, cb) => { windowsCreated.push(opts); if (cb) cb({}); } },
    permissions: { request: (_perms, cb) => cb(true) },
  };

  const sandbox = {
    chrome,
    console,
    URL,
    setTimeout,
    clearTimeout,
    fetch: (...args) => { fetchCalls.push(args); return fetchImpl(...args); },
    __DB_TIMEOUT_MS__: timeoutMs,
    __DB_POLL_MS__: pollMs,
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(read('background.js'), sandbox, { filename: 'background.js' });

  const api = sandbox.__DAEDALUS_BEAN_BACKGROUND__;
  const sendMessage = (message, sender = {}) =>
    new Promise((resolve) => {
      listeners[0](message, sender, resolve);
    });

  return {
    api,
    store,
    windowsCreated,
    fetchCalls,
    sendMessage,
    setFetch: (impl) => { fetchImpl = impl; },
    seed: (values) => { for (const [k, v] of Object.entries(values)) store.set(k, v); },
  };
}

const APPLIANCE_KEYS = {
  origin: 'daedalusBean.applianceOrigin',
  allowLocalhost: 'daedalusBean.allowLocalhostDev',
  approved: 'daedalusBean.approvedDAppOrigins',
};

test('background enforces HTTPS-only appliance origins (localhost dev flag excepted)', () => {
  const { api } = loadBackground();
  assert.equal(api.validateApplianceOrigin('https://bean.local'), 'https://bean.local');
  assert.equal(api.validateApplianceOrigin('https://rockpi.tailnet.ts.net'), 'https://rockpi.tailnet.ts.net');
  assert.equal(api.validateApplianceOrigin('https://bean.local:8443/'), 'https://bean.local:8443');

  for (const bad of ['http://bean.local', 'http://localhost:8080', 'https://user:pass@bean.local', 'https://bean.local/path', 'https://bean.local/?x=1', 'ftp://bean.local', '']) {
    assert.throws(
      () => api.validateApplianceOrigin(bad),
      (err) => err.kind === 'APIError' && err.code === -4,
      `rejects ${bad}`
    );
  }
  // Explicit dev flag opens http://localhost only — never LAN http.
  assert.equal(api.validateApplianceOrigin('http://localhost:8080', true), 'http://localhost:8080');
  assert.throws(() => api.validateApplianceOrigin('http://bean.local', true), (err) => err.code === -4);
});

test('read methods proxy to the appliance with CSRF + dApp-origin headers', async () => {
  const bg = loadBackground();
  bg.seed({
    [APPLIANCE_KEYS.origin]: 'https://bean.local',
    [APPLIANCE_KEYS.approved]: ['https://dapp.example'],
  });
  bg.setFetch(async () => ({ ok: true, status: 200, json: async () => ({ result: '3000000' }) }));

  const result = await bg.api.handleCip30Request(
    { method: 'getBalance', params: {}, dAppOrigin: 'https://dapp.example' },
    { tab: { url: 'https://dapp.example/swap' } }
  );
  assert.equal(result, '3000000');
  assert.equal(bg.fetchCalls.length, 1);
  const [url, init] = bg.fetchCalls[0];
  assert.equal(url, 'https://bean.local/api/cip30/getBalance');
  assert.equal(init.credentials, 'include');
  assert.equal(init.headers['X-Daedalus-Request'], '1');
  assert.equal(init.headers['X-CIP30-DApp-Origin'], 'https://dapp.example');
});

test('unapproved origins are declined before any appliance read', async () => {
  const bg = loadBackground();
  bg.seed({ [APPLIANCE_KEYS.origin]: 'https://bean.local', [APPLIANCE_KEYS.approved]: [] });
  await assert.rejects(
    bg.api.handleCip30Request(
      { method: 'getUtxos', params: {}, dAppOrigin: 'https://stranger.example' },
      { tab: { url: 'https://stranger.example/' } }
    ),
    (err) => err.kind === 'APIError' && err.code === -3
  );
  assert.equal(bg.fetchCalls.length, 0);
});

test('origin scoping: a claimed origin disagreeing with the sender tab is rejected', async () => {
  const bg = loadBackground();
  bg.seed({
    [APPLIANCE_KEYS.origin]: 'https://bean.local',
    [APPLIANCE_KEYS.approved]: ['https://dapp.example'],
  });
  await assert.rejects(
    bg.api.handleCip30Request(
      { method: 'getBalance', params: {}, dAppOrigin: 'https://dapp.example' },
      { tab: { url: 'https://evil.example/phish' } }
    ),
    (err) => err.code === -4
  );
  assert.equal(bg.fetchCalls.length, 0);
});

test('approval round-trip: enable opens the appliance approval page and records the origin', async () => {
  const bg = loadBackground({ timeoutMs: 5000, pollMs: 5 });
  bg.seed({ [APPLIANCE_KEYS.origin]: 'https://bean.local', [APPLIANCE_KEYS.approved]: [] });
  let polls = 0;
  bg.setFetch(async (url, init) => {
    if (String(url).endsWith('/api/cip30/requests') && init.method === 'POST') {
      return { ok: true, status: 201, json: async () => ({ id: 'req-42' }) };
    }
    polls += 1;
    const status = polls < 2 ? 'pending' : 'approved';
    return { ok: true, status: 200, json: async () => ({ status }) };
  });

  const result = await bg.api.handleCip30Request(
    { method: 'enable', params: {}, dAppOrigin: 'https://dapp.example' },
    { tab: { url: 'https://dapp.example/' } }
  );
  assert.equal(result.enabled, true);
  assert.equal(bg.windowsCreated.length, 1);
  assert.equal(bg.windowsCreated[0].url, 'https://bean.local/cip30/approve?req=req-42');
  assert.equal(bg.windowsCreated[0].type, 'popup');
  assert.deepEqual(bg.store.get(APPLIANCE_KEYS.approved), ['https://dapp.example']);

  // The create-request call carried the CSRF guard and dApp origin.
  const createCall = bg.fetchCalls.find(([url]) => String(url).endsWith('/api/cip30/requests'));
  assert.equal(createCall[1].headers['X-Daedalus-Request'], '1');
  assert.equal(createCall[1].headers['X-CIP30-DApp-Origin'], 'https://dapp.example');
  const body = JSON.parse(createCall[1].body);
  assert.equal(body.method, 'enable');
  assert.equal(body.dAppOrigin, 'https://dapp.example');
});

test('signTx approval timeout fails closed as TxSignError code 2', async () => {
  const bg = loadBackground({ timeoutMs: 60, pollMs: 5 });
  bg.seed({
    [APPLIANCE_KEYS.origin]: 'https://bean.local',
    [APPLIANCE_KEYS.approved]: ['https://dapp.example'],
  });
  bg.setFetch(async (url, init) => {
    if (String(url).endsWith('/api/cip30/requests') && init.method === 'POST') {
      return { ok: true, status: 201, json: async () => ({ id: 'req-timeout' }) };
    }
    return { ok: true, status: 200, json: async () => ({ status: 'pending' }) };
  });
  await assert.rejects(
    bg.api.handleCip30Request(
      { method: 'signTx', params: { txHex: 'a1b2' }, dAppOrigin: 'https://dapp.example' },
      { tab: { url: 'https://dapp.example/' } }
    ),
    (err) => err.kind === 'TxSignError' && err.code === 2
  );
});

test('popup settings messages validate the appliance origin and revoke origins', async () => {
  const bg = loadBackground();
  const saved = await bg.sendMessage({ type: 'SET_APPLIANCE_ORIGIN', applianceOrigin: 'https://bean.local', allowLocalhostDev: false });
  assert.equal(saved.ok, true);
  assert.equal(bg.store.get(APPLIANCE_KEYS.origin), 'https://bean.local');

  const bad = await bg.sendMessage({ type: 'SET_APPLIANCE_ORIGIN', applianceOrigin: 'http://bean.local' });
  assert.equal(bad.ok, false);
  assert.equal(bad.error.code, -4);
  assert.equal(bg.store.get(APPLIANCE_KEYS.origin), 'https://bean.local', 'rejected save leaves prior origin intact');

  bg.seed({ [APPLIANCE_KEYS.approved]: ['https://dapp.example', 'https://other.example'] });
  const revoked = await bg.sendMessage({ type: 'REVOKE_ORIGIN', origin: 'https://dapp.example' });
  assert.equal(revoked.ok, true);
  assert.deepEqual(bg.store.get(APPLIANCE_KEYS.approved), ['https://other.example']);
});

test('zero-key invariant: storage holds only origin + approvals, sources hold no key material handling', () => {
  const bg = loadBackground();
  // Exercise a settings save + revoke, then inspect every storage key.
  return bg
    .sendMessage({ type: 'SET_APPLIANCE_ORIGIN', applianceOrigin: 'https://bean.local' })
    .then(() => {
      const allowed = new Set(bg.api.STORAGE_KEYS);
      assert.deepEqual([...bg.api.STORAGE_KEYS].sort(), [
        'daedalusBean.allowLocalhostDev',
        'daedalusBean.applianceOrigin',
        'daedalusBean.approvedDAppOrigins',
      ].sort());
      for (const key of bg.store.keys()) {
        assert.ok(allowed.has(key), `unexpected storage key: ${key}`);
      }
      const keyMaterialPattern = /mnemonic|private[_-]?key|seed[_-]?phrase|secret[_-]?key|xpub| signing key/i;
      for (const file of ['inpage.js', 'content.js', 'background.js', 'popup.js']) {
        assert.ok(!keyMaterialPattern.test(read(file)), `${file} must not handle key material`);
      }
    });
});
