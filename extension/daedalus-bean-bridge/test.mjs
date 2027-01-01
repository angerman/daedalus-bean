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

const DAPP = 'https://dapp.example';
const REWARDS = ['e0' + '11'.repeat(28)];
const CONTEXT = JSON.stringify([0, REWARDS]);
const ok = (result) => ({ ok: true, status: 200, json: async () => ({ result }) });
const withAccount = (handler, network = 0, rewards = REWARDS) => async (url, init) => {
  if (url.endsWith('/getNetworkId')) return ok(network);
  if (url.endsWith('/getRewardAddresses')) return ok(rewards);
  return handler(url, init);
};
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
    assert.ok(read(icon).length > 0, `icon ${icon} referenced`);
  }
});

test('firefox manifest uses background scripts + gecko id (no service worker)', () => {
  const manifest = JSON.parse(read('manifest.firefox.json'));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.version, JSON.parse(read('manifest.json')).version);
  assert.ok(
    Array.isArray(manifest.background.scripts) && manifest.background.scripts.includes('background.js'),
    'firefox background.scripts must include background.js'
  );
  assert.ok(!('service_worker' in (manifest.background ?? {})), 'firefox must not declare a service worker');
  assert.equal(typeof manifest.browser_specific_settings?.gecko?.id, 'string');
  assert.ok(!JSON.stringify(manifest.permissions).includes('<all_urls>'));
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
  assert.equal(provider.apiVersion, '1');
  assert.deepEqual(JSON.parse(JSON.stringify(provider.supportedExtensions)), [{ cip: 95 }]);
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
  // JSON round-trip: inpage.js runs in a vm realm with its own Array prototype.
  assert.deepEqual(JSON.parse(JSON.stringify(msg.params)), { extensions: [] });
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
    data: { target: 'daedalus-bean-inpage-response', nonce: msg.nonce, result: { enabled: true, accountContext: CONTEXT, extensions: [] } },
  });
  const api = await promise;
  for (const method of [
    'getNetworkId', 'getBalance', 'getUtxos', 'getCollateral', 'getUsedAddresses',
    'getUnusedAddresses', 'getChangeAddress', 'getRewardAddresses', 'getExtensions',
    'getRegisteredPubStakeKeys', 'signTx', 'signData', 'submitTx',
  ]) {
    assert.equal(typeof api[method], 'function', `api.${method} present`);
  }
  assert.equal(typeof api.experimental.getCollateral, 'function');
  await assert.rejects(api.signTx('ab', 'false'), (err) => err.code === -1);
  assert.equal(posted.length, 1);
  assert.equal(api.cip95, undefined, 'no cip95 namespace without a negotiated extension');
  assert.deepEqual(JSON.parse(JSON.stringify(await api.getExtensions())), []);
});

test('enable({extensions}) negotiates CIP-95 and exposes api.cip95', async () => {
  const { win, posted, dispatch } = loadInpage();
  const promise = win.cardano.daedalusBean.enable({ extensions: [{ cip: 95 }, { cip: 9999 }] });
  const msg = posted[0].data;
  assert.equal(msg.method, 'enable');
  assert.deepEqual(JSON.parse(JSON.stringify(msg.params)), { extensions: [{ cip: 95 }, { cip: 9999 }] });
  dispatch({
    source: win,
    data: {
      target: 'daedalus-bean-inpage-response',
      nonce: msg.nonce,
      result: { enabled: true, accountContext: CONTEXT, extensions: [{ cip: 95 }] },
    },
  });
  const api = await promise;
  assert.deepEqual(JSON.parse(JSON.stringify(await api.getExtensions())), [{ cip: 95 }]);
  assert.equal(typeof api.cip95, 'object');
  for (const method of [
    'getPubDRepKey', 'getRegisteredPubStakeKeys', 'getUnregisteredPubStakeKeys', 'signData',
  ]) {
    assert.equal(typeof api.cip95[method], 'function', `api.cip95.${method} present`);
  }
  // Top-level CIP-95 alias from the CIP-95 text (names getRegisteredPubStakeKeys bare).
  assert.equal(typeof api.getRegisteredPubStakeKeys, 'function');
});

test('inpage maps approval timeouts to spec error codes', async () => {
  const { win, posted, dispatch } = loadInpage();
  const apiPromise = win.cardano.daedalusBean.enable();
  dispatch({
    source: win,
    data: {
      target: 'daedalus-bean-inpage-response',
      nonce: posted[0].data.nonce,
      result: { enabled: true, accountContext: CONTEXT, extensions: [] },
    },
  });
  const api = await apiPromise;
  // A codeless (truthy) error envelope takes the same path as an expired
  // approval timer: connection errors must never report a user decision.
  const cases = [
    ['signTx', 'APIError', -2],
    ['signData', 'APIError', -2],
    ['submitTx', 'APIError', -2],
    ['getBalance', 'APIError', -2],
  ];
  for (const [method, kind, code] of cases) {
    const pending = method === 'signTx'
      ? api.signTx('ab', false)
      : method === 'signData'
        ? api.signData('addr', 'ab')
        : method === 'submitTx'
          ? api.submitTx('ab')
          : api.getBalance();
    const entry = posted[posted.length - 1];
    assert.equal(entry.data.method, method);
    dispatch({
      source: win,
      data: {
        target: 'daedalus-bean-inpage-response',
        nonce: entry.data.nonce,
        error: { info: 'Request timed out waiting for approval' },
      },
    });
    await assert.rejects(
      pending,
      (err) => err.name === kind && err.code === code,
      `${method} times out as ${kind} ${code}`
    );
  }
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
  const sessionStore = new Map();
  const listeners = [];
  const windowsCreated = [];
  const fetchCalls = [];
  let fetchImpl = async () => ({ ok: true, status: 200, json: async () => ({}) });

  const area = (backing) => ({
    get: (keys, cb) => {
      const out = {};
      for (const key of [].concat(keys)) if (backing.has(key)) out[key] = backing.get(key);
      queueMicrotask(() => cb(out));
    },
    set: (values, cb) => {
      for (const [k, v] of Object.entries(values)) backing.set(k, v);
      if (cb) queueMicrotask(cb);
    },
    remove: (keys, cb) => {
      for (const key of [].concat(keys)) backing.delete(key);
      if (cb) queueMicrotask(cb);
    },
  });

  const chrome = {
    storage: {
      local: area(store),
      session: area(sessionStore),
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
    sessionStore,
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
      (err) => err.kind === 'APIError' && err.code === -1,
      `rejects ${bad}`
    );
  }
  // Explicit dev flag opens http://localhost only — never LAN http.
  assert.equal(api.validateApplianceOrigin('http://localhost:8080', true), 'http://localhost:8080');
  assert.throws(() => api.validateApplianceOrigin('http://bean.local', true), (err) => err.code === -1);
});

test('read methods proxy to the appliance with CSRF + dApp-origin headers', async () => {
  const bg = loadBackground();
  bg.seed({
    [APPLIANCE_KEYS.origin]: 'https://bean.local',
    [APPLIANCE_KEYS.approved]: ['https://dapp.example'],
  });
  bg.setFetch(withAccount(() => ok('1a002dc6c0')));

  const result = await bg.api.handleCip30Request(
    { method: 'getBalance', accountContext: CONTEXT, params: {}, dAppOrigin: 'https://dapp.example' },
    { tab: { url: 'https://dapp.example/swap' } }
  );
  assert.equal(result, '1a002dc6c0');
  assert.equal(bg.fetchCalls.length, 3);
  const [url, init] = bg.fetchCalls[2];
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
      { method: 'getBalance', accountContext: CONTEXT, params: {}, dAppOrigin: 'https://dapp.example' },
      { tab: { url: 'https://evil.example/phish' } }
    ),
    (err) => err.kind === 'APIError' && err.code === -1
  );
  assert.equal(bg.fetchCalls.length, 0);
});

test('approval round-trip: enable opens the appliance approval page and records the origin', async () => {
  const bg = loadBackground({ timeoutMs: 5000, pollMs: 5 });
  bg.seed({ [APPLIANCE_KEYS.origin]: 'https://bean.local', [APPLIANCE_KEYS.approved]: [] });
  let polls = 0;
  bg.setFetch(withAccount(async (url, init) => {
    if (String(url).endsWith('/api/cip30/requests') && init.method === 'POST') {
      return { ok: true, status: 201, json: async () => ({ id: 'req-42' }) };
    }
    polls += 1;
    const status = polls < 2 ? 'pending' : 'approved';
    return { ok: true, status: 200, json: async () => ({
      status, result: { enabled: true, extensions: [{ cip: 95 }] },
    }) };
  }));

  const result = await bg.api.handleCip30Request(
    { method: 'enable', params: { extensions: [{ cip: 95 }, { cip: 9999 }] }, dAppOrigin: 'https://dapp.example' },
    { tab: { url: 'https://dapp.example/' } }
  );
  assert.equal(result.enabled, true);
  assert.equal(result.accountContext, CONTEXT);
  // Unknown extensions are dropped, never failed.
  // (JSON round-trip: background.js runs in a vm realm with its own Array prototype.)
  assert.deepEqual(JSON.parse(JSON.stringify(result.extensions)), [{ cip: 95 }]);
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

test('getExtensions returns the negotiated set; cip95 reads fail fast without it', async () => {
  const bg = loadBackground({ timeoutMs: 5000, pollMs: 5 });
  bg.seed({
    [APPLIANCE_KEYS.origin]: 'https://bean.local',
    [APPLIANCE_KEYS.approved]: ['https://dapp.example', 'https://bare.example'],
  });
  bg.setFetch(withAccount(() => { throw new Error('Unexpected method'); }));
  // bare.example never negotiated: empty set, and cip95 reads are refused (-3), not declined-signed.
  // (JSON round-trip: background.js runs in a vm realm with its own Array prototype.)
  const bareExtensions = await bg.api.handleCip30Request(
    { method: 'getExtensions', accountContext: CONTEXT, params: {}, dAppOrigin: 'https://bare.example' },
    { tab: { url: 'https://bare.example/' } }
  );
  assert.deepEqual(JSON.parse(JSON.stringify(bareExtensions)), []);
  await assert.rejects(
    bg.api.handleCip30Request(
      { method: 'cip95.getPubDRepKey', accountContext: CONTEXT, params: {}, dAppOrigin: 'https://bare.example' },
      { tab: { url: 'https://bare.example/' } }
    ),
    (err) => err.kind === 'APIError' && err.code === -3
  );
  // dapp.example negotiated cip 95 via enable; reads proxy to the appliance.
  bg.setFetch(withAccount((url) => {
    if (url.endsWith('/requests')) return { ok: true, json: async () => ({ id: 'upgrade' }) };
    if (url.endsWith('/requests/upgrade')) {
      return { ok: true, json: async () => ({ status: 'approved', result: { enabled: true, extensions: [{ cip: 95 }] } }) };
    }
    return ok('ab'.repeat(32));
  }));
  await bg.api.handleCip30Request(
    { method: 'enable', params: { extensions: [{ cip: 95 }] }, dAppOrigin: 'https://dapp.example' },
    { tab: { url: 'https://dapp.example/' } }
  );
  const negotiated = await bg.api.handleCip30Request(
    { method: 'getExtensions', accountContext: CONTEXT, params: {}, dAppOrigin: 'https://dapp.example' },
    { tab: { url: 'https://dapp.example/' } }
  );
  assert.deepEqual(JSON.parse(JSON.stringify(negotiated)), [{ cip: 95 }]);
  const drepKey = await bg.api.handleCip30Request(
    { method: 'cip95.getPubDRepKey', accountContext: CONTEXT, params: {}, dAppOrigin: 'https://dapp.example' },
    { tab: { url: 'https://dapp.example/' } }
  );
  assert.equal(drepKey, 'ab'.repeat(32));
  const [url, init] = bg.fetchCalls[bg.fetchCalls.length - 1];
  assert.equal(url, 'https://bean.local/api/cip30/cip95.getPubDRepKey');
  assert.equal(init.headers['X-CIP30-DApp-Origin'], 'https://dapp.example');
});

test('cip95.signData opens the appliance approval page (governance signing)', async () => {
  const bg = loadBackground({ timeoutMs: 5000, pollMs: 5 });
  bg.seed({
    [APPLIANCE_KEYS.origin]: 'https://bean.local',
    [APPLIANCE_KEYS.approved]: ['https://gov.example'],
  });
  bg.seed({ 'daedalusBean.enabledExtensions': { 'https://gov.example': [{ cip: 95 }] } });
  bg.setFetch(withAccount((url) => {
    assert.ok(url.endsWith('/enable'));
    return ok({ enabled: true, extensions: [{ cip: 95 }] });
  }));
  await bg.api.handleCip30Request(
    { method: 'enable', params: { extensions: [{ cip: 95 }] }, dAppOrigin: 'https://gov.example' },
    { tab: { url: 'https://gov.example/' } }
  );
  let polls = 0;
  bg.setFetch(withAccount(async (url, init) => {
    if (String(url).endsWith('/api/cip30/requests') && init.method === 'POST') {
      const body = JSON.parse(init.body);
      assert.equal(body.method, 'cip95.signData');
      return { ok: true, status: 201, json: async () => ({ id: 'req-drep' }) };
    }
    polls += 1;
    const status = polls < 2 ? 'pending' : 'approved';
    return {
      ok: true,
      status: 200,
      json: async () => (status === 'approved'
        ? { status, result: { signature: 'aa', key: 'bb' } }
        : { status }),
    };
  }));
  const result = await bg.api.handleCip30Request(
    { method: 'cip95.signData', accountContext: CONTEXT, params: { addr: 'drep1abc', payloadHex: 'ab' }, dAppOrigin: 'https://gov.example' },
    { tab: { url: 'https://gov.example/' } }
  );
  assert.deepEqual(result, { signature: 'aa', key: 'bb' });
  assert.equal(bg.windowsCreated[0].url, 'https://bean.local/cip30/approve?req=req-drep');
});

test('signTx approval timeout is distinct from a user decline', async () => {
  const bg = loadBackground({ timeoutMs: 60, pollMs: 5 });
  bg.seed({
    [APPLIANCE_KEYS.origin]: 'https://bean.local',
    [APPLIANCE_KEYS.approved]: ['https://dapp.example'],
  });
  bg.setFetch(withAccount(async (url, init) => {
    if (String(url).endsWith('/api/cip30/requests') && init.method === 'POST') {
      return { ok: true, status: 201, json: async () => ({ id: 'req-timeout' }) };
    }
    return { ok: true, status: 200, json: async () => ({ status: 'pending' }) };
  }));
  await assert.rejects(
    bg.api.handleCip30Request(
      { method: 'signTx', accountContext: CONTEXT, params: { txHex: 'a1b2' }, dAppOrigin: 'https://dapp.example' },
      { tab: { url: 'https://dapp.example/' } }
    ),
    (err) => err.kind === 'APIError' && err.code === -2 && /timed out/.test(err.info)
  );
});

test('popup settings messages validate the appliance origin and revoke origins', async () => {
  const bg = loadBackground();
  const saved = await bg.sendMessage({ type: 'SET_APPLIANCE_ORIGIN', applianceOrigin: 'https://bean.local', allowLocalhostDev: false });
  assert.equal(saved.ok, true);
  assert.equal(bg.store.get(APPLIANCE_KEYS.origin), 'https://bean.local');

  const bad = await bg.sendMessage({ type: 'SET_APPLIANCE_ORIGIN', applianceOrigin: 'http://bean.local' });
  assert.equal(bad.ok, false);
  assert.equal(bad.error.code, -1);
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
        'daedalusBean.enabledExtensions',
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

function connectedBackground() {
  const bg = loadBackground();
  bg.seed({ [APPLIANCE_KEYS.origin]: 'https://bean.local', [APPLIANCE_KEYS.approved]: [DAPP] });
  const rpc = (method, params = {}, accountContext = CONTEXT) => bg.sendMessage({
    type: 'CIP30_REQUEST', method, params, dAppOrigin: DAPP, accountContext,
  }, { tab: { url: DAPP } });
  return { bg, rpc };
}

test('a connected API reports AccountChange until the dApp re-enables', async () => {
  const { bg, rpc } = connectedBackground();
  const handle = (url) => url.endsWith('/enable') ? ok({ enabled: true, extensions: [] }) : ok('01');
  for (const [network, rewards] of [[1, REWARDS], [0, ['e0' + '22'.repeat(28)]]]) {
    bg.setFetch(withAccount(handle, network, rewards));
    const stale = await rpc('signTx', { txHex: 'a0' });
    assert.equal(stale.error.code, -4);
    assert.equal(bg.windowsCreated.length, 0);
    const fresh = await rpc('enable');
    assert.equal(fresh.result.accountContext, JSON.stringify([network, rewards]));
    assert.equal((await rpc('getBalance', {}, fresh.result.accountContext)).result, '01');
  }
  assert.ok(!JSON.stringify([...bg.store.values()]).includes(REWARDS[0]));
});

test('pagination maxSize reaches the page and null remains an insufficient UTxO result', async () => {
  const { bg, rpc } = connectedBackground();
  bg.setFetch(withAccount(() => ({ ok: false, status: 400, json: async () => ({ maxSize: 50 }) })));
  const response = await rpc('getUtxos', { paginate: { page: 0, limit: 51 } });
  assert.equal(response.error.maxSize, 50);
  const { win, posted, dispatch } = loadInpage();
  const emit = (body) => dispatch({ source: win, data: {
    target: 'daedalus-bean-inpage-response', nonce: posted.at(-1).data.nonce, ...body,
  } });
  const connecting = win.cardano.daedalusBean.enable();
  emit({ result: { enabled: true, extensions: [], accountContext: CONTEXT } });
  const api = await connecting;
  const page = api.getUtxos(undefined, { page: 0, limit: 51 });
  assert.equal(posted.at(-1).data.accountContext, CONTEXT);
  emit({ error: response.error });
  await assert.rejects(page, (err) => err.maxSize === 50 && !('code' in err));
  bg.setFetch(withAccount(() => ok(null)));
  assert.equal((await rpc('getUtxos')).result, null);
});

test('missing, malformed and unreadable results are internal errors', async () => {
  const { bg, rpc } = connectedBackground();
  for (const [method, result] of [
    ['getBalance', undefined], ['getBalance', 'f'], ['getUsedAddresses', ['not-hex']],
    ['getUtxos', [undefined]], ['getChangeAddress', {}],
  ]) {
    bg.setFetch(withAccount(() => ok(result)));
    assert.equal((await rpc(method)).error.code, -2, method);
  }
  bg.setFetch(() => ok('0'));
  assert.equal((await rpc('getNetworkId')).error.code, -2);
  bg.setFetch(() => ({ ok: true, json: async () => { throw new Error('invalid JSON'); } }));
  assert.equal((await rpc('getNetworkId')).error.code, -2);
});

test('failed requests preserve the original error and only explicit rejection means decline', async () => {
  const { bg, rpc } = connectedBackground();
  const proof = { kind: 'TxSignError', code: 1, info: 'No matching key' };
  for (const [method, detail, kind, code] of [
    ['signTx', { status: 'failed', error: proof }, 'TxSignError', 1],
    ['signTx', { status: 'rejected' }, 'TxSignError', 2],
    ['signData', { status: 'expired' }, 'APIError', -2],
    ['signData', { status: 'rejected' }, 'DataSignError', 3],
    ['signData', { status: 'approved', result: { signature: 'aa' } }, 'APIError', -2],
    ['signTx', { status: 'approved' }, 'APIError', -2],
    ['submitTx', { status: 'approved', result: 'ff' }, 'APIError', -2],
  ]) {
    bg.setFetch(withAccount((url) => ({
      ok: true, json: async () => url.endsWith('/requests') ? { id: 'approval' } : detail,
    })));
    const { error } = await rpc(method);
    assert.equal(error.kind, kind);
    assert.equal(error.code, code);
    if (detail.error) assert.equal(error.info, proof.info);
  }
});

test('changing appliances clears old grants and negotiated extensions', async () => {
  const { bg, rpc } = connectedBackground();
  bg.seed({ 'daedalusBean.enabledExtensions': { [DAPP]: [{ cip: 95 }] } });
  await bg.sendMessage({ type: 'SET_APPLIANCE_ORIGIN', applianceOrigin: 'https://new.local' });
  assert.equal((await rpc('isEnabled')).result.enabled, false);
  assert.equal((await rpc('getExtensions')).error.code, -3);
  assert.equal(bg.store.get('daedalusBean.enabledExtensions')[DAPP], undefined);
});

test('enable grantToken is kept in session storage only and sent on later RPC calls', async () => {
  const bg = loadBackground({ timeoutMs: 5000, pollMs: 5 });
  bg.seed({ [APPLIANCE_KEYS.origin]: 'https://bean.local', [APPLIANCE_KEYS.approved]: [] });
  let polls = 0;
  bg.setFetch(withAccount(async (url, init) => {
    if (String(url).endsWith('/api/cip30/requests') && init && init.method === 'POST') {
      return { ok: true, status: 201, json: async () => ({ id: 'req-grant', pollToken: 'poll-1' }) };
    }
    if (String(url).includes('/api/cip30/requests/')) {
      polls += 1;
      return { ok: true, status: 200, json: async () => ({
        status: polls < 2 ? 'pending' : 'approved',
        result: { enabled: true, extensions: [] },
        grantToken: 'grant-1',
      }) };
    }
    if (String(url).endsWith('/enable')) return ok({ enabled: true, extensions: [] });
    return ok('ab');
  }));
  const enabled = await bg.api.handleCip30Request(
    { method: 'enable', params: {}, dAppOrigin: DAPP },
    { tab: { url: DAPP + '/' } }
  );
  assert.equal(enabled.enabled, true);
  // Polling carried the poll token captured at request creation.
  const pollCall = bg.fetchCalls.find(([url]) => String(url).includes('/api/cip30/requests/req-grant'));
  assert.ok(pollCall, 'approval was polled');
  assert.equal(pollCall[1].headers['X-CIP30-Poll-Token'], 'poll-1');
  // The grant token from the approved enable poll is in session storage
  // under the (origin, network) key — and nowhere in local storage.
  const grantKey = bg.api.GRANT_TOKEN_STORAGE_KEY;
  assert.equal(bg.sessionStore.get(grantKey)[`${DAPP}|0`], 'grant-1');
  assert.ok(![...bg.store.values()].some((v) => JSON.stringify(v).includes('grant-1')));
  assert.equal(await bg.api.getGrantToken(DAPP, 0), 'grant-1');

  // A subsequent read (with the account context from enable) sends the grant.
  // The mock backend STRICTLY enforces X-CIP30-Grant-Token on the initial
  // network lookup (getNetworkId), which runs before the network is known
  // (promoteGrantToken moved the token to the DAPP|0 key during enable).
  // A missing token on that first call must be rejected with 403.
  bg.fetchCalls.length = 0;
  bg.setFetch(async (url, init) => {
    if (String(url).endsWith('/getNetworkId')) {
      if (!init || !init.headers || init.headers['X-CIP30-Grant-Token'] !== 'grant-1') {
        return { ok: false, status: 403, json: async () => ({ error: { kind: 'APIError', code: -3, info: 'missing grant token' } }) };
      }
      return ok(0);
    }
    if (String(url).endsWith('/getRewardAddresses')) return ok(REWARDS);
    if (String(url).endsWith('/getBalance')) return ok('1a002dc6c0');
    return ok('ab');
  });
  const balance = await bg.api.handleCip30Request(
    { method: 'getBalance', accountContext: enabled.accountContext, params: {}, dAppOrigin: DAPP },
    { tab: { url: DAPP + '/' } }
  );
  assert.equal(balance, '1a002dc6c0');
  const networkCall = bg.fetchCalls.find(([url]) => String(url).endsWith('/api/cip30/getNetworkId'));
  assert.ok(networkCall, 'initial getNetworkId lookup was made');
  assert.equal(networkCall[1].headers['X-CIP30-Grant-Token'], 'grant-1',
    'initial network lookup before network is known carries the grant token');
  const balanceCall = bg.fetchCalls.find(([url]) => String(url).endsWith('/api/cip30/getBalance'));
  assert.equal(balanceCall[1].headers['X-CIP30-Grant-Token'], 'grant-1');
});

test('a 401 on a later call clears the cached grant token for that origin', async () => {
  const { bg, rpc } = connectedBackground();
  bg.setFetch(withAccount(async (url) => {
    if (String(url).endsWith('/enable')) {
      return { ok: true, status: 200, json: async () => ({ result: { enabled: true, extensions: [] }, grantToken: 'grant-dead' }) };
    }
    return ok('ab');
  }));
  const fresh = await rpc('enable');
  assert.equal(fresh.ok, true);
  assert.equal(await bg.api.getGrantToken(DAPP, 0), 'grant-dead');

  bg.setFetch(withAccount(async (url) => {
    if (String(url).endsWith('/getBalance')) {
      return { ok: false, status: 401, json: async () => ({ error: { kind: 'APIError', code: -3, info: 'grant revoked' } }) };
    }
    return ok('ab');
  }));
  const denied = await rpc('getBalance', {}, fresh.result.accountContext);
  assert.equal(denied.ok, false);
  assert.equal(await bg.api.getGrantToken(DAPP, 0), null);
  const tokens = bg.sessionStore.get(bg.api.GRANT_TOKEN_STORAGE_KEY) || {};
  assert.ok(!Object.values(tokens).includes('grant-dead'));
});
