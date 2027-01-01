#!/usr/bin/env node
/**
 * Appliance full-stack E2E: real headless Chrome (CDP, zero Playwright)
 * against the REAL compiled `bean-wallet serve` + REAL appliance helper
 * scripts (`nix/appliance/images/scripts/daedalus-tailscale.py` /
 * `daedalus-ota.py`) with hermetic stubs for `tailscale`, `network-ctl`,
 * and the Kalxas indexer.
 *
 * Flows:
 *  1. Auth & security gate (401 unauth, LoginGate DOM sign-in, CSRF 403)
 *  2. Multi-network dual-mode switcher (DOM pills, light tip, persist)
 *  3. Zero-key CIP-30 + CIP-45 bridge (modal approve/reject in DOM),
 *     CIP-95 extension negotiation + governance reads + DRep message
 *     signing, and signTx fail-closed ProofGeneration vs partialSign
 *  4. Tailscale Option A (pre-boot drop-file shred + Connected panel)
 *  5. Tailscale Option B (disconnect, login URL, authkey via env only)
 *  6. Atomic OTA banner (signed manifest, Install -> staged)
 *
 * Usage: node source/web-shim/tests/appliance-e2e-full.mjs [--rebuild]
 * Env: BEAN_WALLET_BIN, CHROME_BIN, KEEP_TMP=1
 */
import { spawn, spawnSync, execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  readFileSync,
  chmodSync,
  rmSync,
} from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createHash, generateKeyPairSync, sign, createPublicKey, verify } from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../../..');
const DIST_WEB = join(ROOT, 'dist/web');
const BIN =
  process.env.BEAN_WALLET_BIN ||
  '/Users/angerman/Projects/bitgongjakso/bean-ops-daedalus-wallet/bean-wallet/build/install/bean-wallet/bin/bean-wallet';
const TAILSCALE_PY = join(
  ROOT,
  'nix/appliance/images/scripts/daedalus-tailscale.py'
);
const OTA_PY = join(ROOT, 'nix/appliance/images/scripts/daedalus-ota.py');
const USERNAME = 'alice';
const PASSWORD = 'CorrectHorseBatteryStaple1!';
const WALLET_PASSPHRASE = 'StrongTestPassphrase123!';
const DAPP_ORIGIN = 'https://dapp.example';
const AUTHKEY_A = `tskey-auth-${'A'.repeat(20)}`;
const AUTHKEY_B = `tskey-auth-${'B'.repeat(20)}`;
const HEADSCALE_URL = 'https://headscale.example.com';
// Minimal well-formed unsigned tx (body {inputs,outputs,fee,ttl} + empty
// witness set) that the appliance vault signer accepts.
const CRAFTED_TX =
  '84a40081825820' +
  '11'.repeat(32) +
  '000181a200581d' +
  '61' + '00'.repeat(28) +
  '011a000f4240021a00029920031a3b9ac9ffa0f5f6';
const KALXAS_SLOT = 555000111;
const KALXAS_BLOCK = 424242;
const OTA_VERSION = '99.2.0';

function firstExisting(candidates) {
  return candidates.find((c) => c && existsSync(c)) || null;
}

function javaEnv() {
  const candidates = [
    process.env.JAVA_HOME,
    '/nix/store/p0fy6lv6h3f4sbax86n6mh08fpzw34hf-temurin-bin-25.0.3',
  ];
  const javaHome = firstExisting(candidates) || process.env.JAVA_HOME || '';
  const env = { ...process.env };
  if (javaHome) {
    env.JAVA_HOME = javaHome;
    env.PATH = `${javaHome}/bin:${env.PATH || ''}`;
  }
  if (process.platform === 'darwin') {
    const sodiumDir =
      '/nix/store/9wp71p8zasg9j84d6r9pr45vdir66gs1-libsodium-vrf-1.0.18/lib';
    const extraDirs = [
      sodiumDir,
      '/nix/store/5hy5ffwjzxprrbvpz6vjribh60m274k8-secp256k1-0.3.2/lib',
      '/nix/store/5n9iiqf7k4j9xvikinca13zjp0n9f4xh-blst-0.3.16/lib',
    ].filter((d) => existsSync(d));
    if (extraDirs.length > 0) {
      env.DYLD_FALLBACK_LIBRARY_PATH = extraDirs.join(':');
    }
    const sodium = join(sodiumDir, 'libsodium.dylib');
    if (existsSync(sodium)) {
      env.JAVA_OPTS = [
        env.JAVA_OPTS || '',
        `-Dcardano.bean.libsodium.path=${sodium}`,
      ]
        .join(' ')
        .trim();
    }
    const blstDir = '/nix/store/8yg797mdqdicds2h2wyw6pqr6gpf9vkk-blst-0.3.16/lib';
    const blst = join(blstDir, 'libblst.dylib');
    if (existsSync(blst)) {
      env.JAVA_OPTS = [
        env.JAVA_OPTS || '',
        `-Dcardano.bean.libblst.path=${blst}`,
      ]
        .join(' ')
        .trim();
    }
  }
  return env;
}

function freePort() {
  return new Promise((res, rej) => {
    const srv = createHttpServer();
    srv.once('error', rej);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => res(port));
    });
  });
}

const flowResults = [];
function flow(name) {
  return {
    name,
    failures: [],
    check(cond, message) {
      if (!cond) this.failures.push(message);
      console.log(
        `  ${cond ? 'ok' : 'FAIL'}  ${message}${cond ? '' : ''}`
      );
      return cond;
    },
  };
}

async function waitFor(label, timeoutMs, fn) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastErr = err;
    }
    await sleep(300);
  }
  throw new Error(
    `Timed out waiting for ${label}${lastErr ? ` (last error: ${lastErr.message})` : ''}`
  );
}

// ---------------------------------------------------------------------------
// Setup: temp workspace, stubs, wrappers, mock Kalxas, real bean-wallet
// ---------------------------------------------------------------------------

if (!existsSync(BIN)) {
  console.error(`bean-wallet binary not found at ${BIN} (set BEAN_WALLET_BIN)`);
  process.exit(2);
}
if (process.argv.includes('--rebuild') || !existsSync(join(DIST_WEB, 'main.js'))) {
  console.log('[setup] building dist/web via webpack.web.config.js ...');
  const build = spawnSync(
    join(ROOT, 'node_modules/.bin/webpack'),
    ['-c', 'source/renderer/webpack.web.config.js'],
    { cwd: ROOT, env: { ...process.env, NODE_ENV: 'production' }, stdio: 'inherit' }
  );
  if (build.status !== 0) {
    console.error('[setup] webpack build failed');
    process.exit(2);
  }
}

const tmp = mkdtempSync(join(tmpdir(), 'bean-appliance-e2e-'));
const vaultDir = join(tmp, 'vault');
mkdirSync(vaultDir, { recursive: true });
console.log(`[setup] temp workspace ${tmp}`);
const env = javaEnv();

// --- mock Kalxas (hermetic light-mode tip/address/tx responses) ---
const kalxasLog = [];
const kalxas = createHttpServer((req, res) => {
  kalxasLog.push(req.url);
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Access-Control-Allow-Origin', '*');
  const url = req.url || '';
  if (url.includes('/block/latest')) {
    res.end(
      JSON.stringify({ slot: KALXAS_SLOT, block_no: KALXAS_BLOCK, epoch: 42 })
    );
  } else if (url.includes('/epoch')) {
    res.end(JSON.stringify({ epoch: 42, epoch_no: 42 }));
  } else if (url.includes('/address/')) {
    res.end(JSON.stringify({ address: url.split('/address/')[1], balance: '0' }));
  } else if (url.includes('/transaction/')) {
    res.end(JSON.stringify({ hash: url.split('/transaction/')[1] }));
  } else if (url.includes('/pool/list')) {
    res.end(JSON.stringify([]));
  } else {
    res.end(JSON.stringify({ ok: true, url }));
  }
});
await new Promise((r) => kalxas.listen(0, '127.0.0.1', r));
const kalxasBase = `http://127.0.0.1:${kalxas.address().port}/api/v1`;

// --- stub `tailscale` binary ---
const tsLog = join(tmp, 'tailscale-stub.log');
const tsState = join(tmp, 'tailscale-stub-state.json');
writeFileSync(tsState, JSON.stringify({ connected: false }));
const stubTailscale = join(tmp, 'tailscale');
writeFileSync(
  stubTailscale,
  `#!/usr/bin/env python3
import sys, os, json, hashlib
log = ${JSON.stringify(tsLog)}
state_path = ${JSON.stringify(tsState)}
args = sys.argv[1:]
env_key = os.environ.get('TS_AUTHKEY', '')
with open(log, 'a') as fh:
    fh.write(json.dumps({
        'argv': args,
        'env_authkey_sha256': hashlib.sha256(env_key.encode()).hexdigest() if env_key else None,
    }) + '\\n')
def load():
    try: return json.load(open(state_path))
    except Exception: return {'connected': False}
def save(s): json.dump(s, open(state_path, 'w'))
if args[:1] == ['status']:
    s = load()
    if s.get('connected'):
        print(json.dumps({'BackendState': 'Running', 'Self': {'HostName': 'daedalus-bean', 'DNSName': 'daedalus-bean.example.ts.net.', 'TailscaleIPs': ['100.101.102.103']}}))
    else:
        print(json.dumps({'BackendState': 'NeedsLogin', 'AuthURL': s.get('authUrl', 'https://login.tailscale.com/a/abc123XYZ'), 'Self': {}}))
    sys.exit(0)
if args[:1] == ['up']:
    if env_key or any(a.startswith('--authkey=') for a in args):
        save({'connected': True}); print('ok'); sys.exit(0)
    print('To authenticate, visit: https://login.tailscale.com/a/abc123XYZ'); sys.exit(0)
if args[:1] == ['cert']:
    cert = None; key = None; i = 1
    while i < len(args):
        if args[i] == '--cert-file': cert = args[i+1]; i += 2
        elif args[i] == '--key-file': key = args[i+1]; i += 2
        else: i += 1
    if cert: open(cert, 'w').write('CERT')
    if key: open(key, 'w').write('KEY')
    sys.exit(0)
if args[:1] in (['logout'], ['down']):
    save({'connected': False}); sys.exit(0)
sys.exit(0)
`
);
chmodSync(stubTailscale, 0o755);

// --- wrappers invoking the REAL appliance python helpers ---
const tsStatusFile = join(tmp, 'tailscale-status.json');
const tsCertFile = join(tmp, 'tailscale.crt');
const tsKeyFile = join(tmp, 'tailscale.key');
const tailscaleWrapper = join(tmp, 'daedalus-tailscale');
writeFileSync(
  tailscaleWrapper,
  `#!/bin/sh\nexec python3 '${TAILSCALE_PY}' --status-file '${tsStatusFile}' --cert-file '${tsCertFile}' --key-file '${tsKeyFile}' --tailscale-bin '${stubTailscale}' "$@"\n`
);
chmodSync(tailscaleWrapper, 0o755);

// Independent Ed25519 signer for the real Python OTA verifier.
const otaStatusFile = join(tmp, 'ota-status.json');
const otaStateFile = join(tmp, 'ota-state.json');
const otaManifest = join(tmp, 'ota-manifest.json');
const otaSig = join(tmp, 'ota-manifest.sig');
const otaStageLog = join(tmp, 'ota-staged.log');
const otaStageStub = join(tmp, 'ota-stage');
writeFileSync(otaStageStub, `#!/bin/sh\necho "$@" >> '${otaStageLog}'\n`);
chmodSync(otaStageStub, 0o755);
const manifestBytes = Buffer.from(
  JSON.stringify(
    {
      version: OTA_VERSION,
      release_date: new Date().toISOString(),
      channel: 'stable',
      nix_store_path: '/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-daedalus-web-99.2.0',
      sha256: createHash('sha256').update('appliance-e2e-full').digest('hex'),
      min_ram_mb: 512,
      changelog: 'E2E staged update: appliance-e2e-full verification build.',
    },
    null,
    2
  ) + '\n'
);
writeFileSync(otaManifest, manifestBytes);
const otaKeys = generateKeyPairSync('ed25519');
writeFileSync(otaSig, sign(null, manifestBytes, otaKeys.privateKey));
const otaPubkey = Buffer.from(otaKeys.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('hex');

const otaWrapperLog = join(tmp, 'ota-wrapper.log');
const otaWrapper = join(tmp, 'daedalus-ota');
writeFileSync(
  otaWrapper,
  `#!/bin/bash
echo "$@" >> '${otaWrapperLog}'
mode=check
for a in "$@"; do if [ "$a" = "--apply" ]; then mode=apply; fi; done
args=(--manifest '${otaManifest}' --signature '${otaSig}' --pubkey ${otaPubkey} --current-version 11.3.0 --available-ram-mb 4096 --status-file '${otaStatusFile}' --state-file '${otaStateFile}')
if [ "$mode" = "apply" ]; then
  exec python3 '${OTA_PY}' "\${args[@]}" --stage-command '${otaStageStub} {path}' --previous-generation-file '${join(tmp, 'previous-generation')}' --no-reboot --apply --confirm
fi
exec python3 '${OTA_PY}' "\${args[@]}" --check
`
);
chmodSync(otaWrapper, 0o755);

// --- network-ctl stub + node status ---
const ctlLog = join(tmp, 'network-ctl.log');
const networkCtl = join(tmp, 'network-ctl');
writeFileSync(networkCtl, `#!/bin/sh\necho "$@" >> '${ctlLog}'\n`);
chmodSync(networkCtl, 0o755);
const nodeStatusFile = join(tmp, 'node-status.json');
writeFileSync(
  nodeStatusFile,
  JSON.stringify({
    nodeStartupPhase: 'ready',
    blockSyncProgress: 1.0,
    hasChain: true,
    sync_progress: { status: 'ready' },
  })
);

// --- test user + real bean-wallet serve ---
execFileSync(
  BIN,
  ['user', 'add', '--vault-dir', vaultDir, '--username', USERNAME, '--password', PASSWORD, '--role', 'admin'],
  { env, encoding: 'utf8' }
);
const mnemonic = execFileSync(BIN, ['mnemonic-gen'], { env, encoding: 'utf8' })
  .split('\n')[0]
  .trim();
if (mnemonic.split(' ').length < 12) throw new Error('mnemonic-gen failed');

const serverPort = await freePort();
const base = `http://127.0.0.1:${serverPort}`;
let serverLog = '';
const server = spawn(
  BIN,
  [
    'serve',
    '--listen', `127.0.0.1:${serverPort}`,
    '--static-dir', DIST_WEB,
    '--vault-dir', vaultDir,
    '--node-status-file', nodeStatusFile,
    '--mock-node',
    '--require-auth',
    '--argon2-memory-kib', '4096',
    '--allow-hot-wallets',
    '--network', 'mainnet',
    '--allowed-hosts', '127.0.0.1,localhost',
    '--ota-status-file', otaStatusFile,
    '--ota-bin', otaWrapper,
    '--tailscale-status-file', tsStatusFile,
    '--tailscale-bin', tailscaleWrapper,
    '--network-ctl-bin', networkCtl,
    '--kalxas-urls', `mainnet=${kalxasBase},preprod=${kalxasBase},preview=${kalxasBase},quantum-dingo=${kalxasBase}`,
  ],
  { env, stdio: ['ignore', 'pipe', 'pipe'] }
);
server.stdout.on('data', (d) => { serverLog = (serverLog + d).slice(-200000); });
server.stderr.on('data', (d) => { serverLog = (serverLog + d).slice(-200000); });

await waitFor('bean-wallet serve ready', 60000, async () => {
  const res = await fetch(`${base}/api/bridge/env.js`);
  return res.ok;
});
console.log(`[setup] bean-wallet serving ${base}`);

// ---------------------------------------------------------------------------
// Headless Chrome via CDP (same proven pattern as gate-e2e-full.mjs)
// ---------------------------------------------------------------------------

const CHROME =
  process.env.CHROME_BIN ||
  firstExisting([
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ]) ||
  'google-chrome';
const cdpPort = await freePort();
const chromeProfile = process.env.BEAN_CHROME_PROFILE || join(tmp, 'chrome-profile');
mkdirSync(chromeProfile, { recursive: true });
const chrome = spawn(
  CHROME,
  [
    '--headless=new',
    '--disable-gpu',
    `--remote-debugging-port=${cdpPort}`,
    `--user-data-dir=${chromeProfile}`,
    'about:blank',
  ],
  { stdio: ['ignore', 'pipe', 'pipe'] }
);
let chromeLog = '';
chrome.stderr.on('data', (d) => { chromeLog = (chromeLog + d).slice(-50000); });

function connectCdp(wsUrl) {
  return new Promise((resolveCdp, rejectCdp) => {
    const ws = new WebSocket(wsUrl);
    let id = 0;
    const pending = new Map();
    const listeners = new Map();
    ws.addEventListener('open', () => {
      resolveCdp({
        send(method, params = {}) {
          const msgId = ++id;
          return new Promise((res, rej) => {
            pending.set(msgId, { res, rej });
            ws.send(JSON.stringify({ id: msgId, method, params }));
          });
        },
        on(event, fn) {
          if (!listeners.has(event)) listeners.set(event, []);
          listeners.get(event).push(fn);
        },
        close() { ws.close(); },
      });
    });
    ws.addEventListener('error', rejectCdp);
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data.toString());
      if (msg.id && pending.has(msg.id)) {
        const { res, rej } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(msg.error.message));
        else res(msg.result);
      } else if (msg.method && listeners.has(msg.method)) {
        for (const fn of listeners.get(msg.method)) fn(msg.params);
      }
    });
  });
}

const wsUrl = await waitFor('Chrome CDP', 30000, async () => {
  const res = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
  if (!res.ok) return null;
  const list = await res.json();
  const page = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
  return page?.webSocketDebuggerUrl || null;
});
const cdp = await connectCdp(wsUrl);
await cdp.send('Page.enable');
await cdp.send('Runtime.enable');
try { await cdp.send('Network.enable'); } catch {}
const fatalErrors = [];
cdp.on('Runtime.exceptionThrown', (p) => {
  const text =
    p.exceptionDetails?.exception?.description ||
    p.exceptionDetails?.text ||
    'unknown';
  if (!String(text).startsWith('ApiError')) fatalErrors.push(String(text));
});

async function evalJs(expression) {
  const res = await cdp.send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (res.exceptionDetails) {
    throw new Error(
      `JS exception: ${res.exceptionDetails.text} ${JSON.stringify(res.exceptionDetails.exception)}`
    );
  }
  return res.result?.value;
}

const PILL_ID = 'bean-daedalus-network-switcher-trigger';
async function waitForBoot(pillMustInclude, timeoutMs = 90000, previousPage = null) {
  return waitFor(`boot pill "${pillMustInclude}"`, timeoutMs, async () => {
    const state = await evalJs(
      `({
        page: performance.timeOrigin,
        auth: Boolean(window.__BEAN_ENV__?.authenticated),
        gate: Boolean(document.getElementById('bean-daedalus-login-gate')),
        pill: document.getElementById('${PILL_ID}')?.textContent || '',
        phase: window.daedalus?.stores?.backend?.loadingPhase || '',
      })`
    );
    return state?.auth && state.page !== previousPage && !state.gate && state.pill.includes(pillMustInclude)
      ? state
      : null;
  });
}

async function reloadAndBoot(pillMustInclude) {
  const previousPage = await evalJs('performance.timeOrigin');
  await cdp.send('Page.reload', { ignoreCache: false }).catch(() => undefined);
  return waitForBoot(pillMustInclude, 90000, previousPage);
}

// ---------------------------------------------------------------------------
// Flow 1 — Auth & security gate
// ---------------------------------------------------------------------------

const cip30Bodies = [];
let walletId = null;

try {
  const f1 = flow('Flow 1 — Auth & Security Gate');
  for (const path of [
    '/api/appliance/tailscale',
    '/api/appliance/update',
    '/api/bridge/network',
    '/api/cip30/pending',
  ]) {
    const res = await fetch(base + path);
    f1.check(res.status === 401, `unauthenticated GET ${path} -> 401 (got ${res.status})`);
  }
  const noSessionPost = await fetch(base + '/api/bridge/network', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Daedalus-Request': '1' },
    body: JSON.stringify({ network: 'preprod', mode: 'light-kalxas' }),
  });
  f1.check(noSessionPost.status === 401, `unauthenticated POST /api/bridge/network (CSRF header, no session) -> 401 (got ${noSessionPost.status})`);

  await cdp.send('Page.navigate', { url: `${base}/` });
  await waitFor('LoginGate visible', 30000, async () =>
    evalJs(`Boolean(document.getElementById('bean-daedalus-login-gate'))`)
  );
  f1.check(true, 'LoginGate DOM appears in Chrome');
  await evalJs(
    `(() => {
      const u = document.querySelector('#bean-daedalus-login-gate input[type="text"]');
      const p = document.querySelector('#bean-daedalus-login-gate input[type="password"]');
      const b = document.querySelector('#bean-daedalus-login-gate button[type="submit"]');
      u.value = ${JSON.stringify(USERNAME)};
      p.value = ${JSON.stringify(PASSWORD)};
      b.click();
    })()`
  );
  const boot = await waitForBoot('Mainnet', 90000);
  f1.check(true, `signed in via LoginGate DOM form, pill="${boot.pill}" loadingPhase=${boot.phase}`);

  try {
    const cookies = await cdp.send('Network.getAllCookies');
    const session = (cookies.cookies || []).find((c) => c.name === 'bean_session');
    f1.check(Boolean(session?.httpOnly), 'bean_session cookie is HttpOnly');
    f1.check(!session?.value?.includes(PASSWORD), 'session cookie carries no password material');
  } catch (err) {
    f1.check(false, `reading cookies via CDP failed: ${err.message}`);
  }

  const csrf = await evalJs(
    `(async () => {
      const res = await fetch('/api/bridge/network', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ network: 'preprod', mode: 'light-kalxas' }),
      });
      return res.status;
    })()`
  );
  f1.check(csrf === 403, `authenticated POST without X-Daedalus-Request -> 403 (got ${csrf})`);
  flowResults.push(f1);

  // -------------------------------------------------------------------------
  // Flow 2 — Multi-network dual-mode switcher (UI + backend)
  // -------------------------------------------------------------------------
  const f2 = flow('Flow 2 — Multi-Network Dual-Mode Switcher');
  async function switchViaUi(networkId, mode, pillMustInclude) {
    // The old document updates its pill before reloading. Wait for the
    // new document so subsequent clicks cannot land on the outgoing page.
    const previousPage = await evalJs('performance.timeOrigin');
    await evalJs(
      `(() => {
        const trigger = document.getElementById('${PILL_ID}');
        const popover = document.getElementById('bean-daedalus-network-switcher-popover');
        if (!popover || popover.style.display !== 'flex') trigger?.click();
        document.querySelector('[data-network="${networkId}"]')?.click();
        document.querySelector('[data-mode="${mode}"]')?.click();
        document.getElementById('bean-daedalus-network-switcher-switch-button')?.click();
      })()`
    );
    return waitForBoot(pillMustInclude, 90000, previousPage);
  }
  async function openPopoverAndTip() {
    await evalJs(
      `(() => {
        const trigger = document.getElementById('${PILL_ID}');
        const popover = document.getElementById('bean-daedalus-network-switcher-popover');
        if (!popover || popover.style.display !== 'flex') trigger?.click();
      })()`
    );
    return waitFor('light tip text', 20000, async () =>
      evalJs(
        `document.getElementById('bean-daedalus-network-switcher-tip')?.textContent || ''`
      ).then((t) => (t && !t.endsWith('syncing…') ? t : null))
    );
  }

  try {
    const kalxasBefore = kalxasLog.length;
    let bootState = await switchViaUi('preprod', 'light-kalxas', 'Preprod');
    f2.check(bootState.pill.includes('Light'), `Mainnet -> Preprod (light): pill="${bootState.pill}"`);
    const tip1 = await openPopoverAndTip();
    f2.check(
      tip1.includes(`slot ${KALXAS_SLOT}`) && tip1.includes(`block ${KALXAS_BLOCK}`),
      `light-mode tip in DOM from mock Kalxas: "${tip1}"`
    );
    f2.check(kalxasLog.length > kalxasBefore, 'mock Kalxas received /block/latest from the browser');

    bootState = await switchViaUi('preview', 'light-kalxas', 'Preview');
    f2.check(bootState.pill.includes('Light'), `-> Preview (light): pill="${bootState.pill}"`);

    bootState = await switchViaUi('quantum-dingo', 'light-kalxas', 'QuantumDingo');
    f2.check(bootState.pill.includes('Light'), `-> QuantumDingo (light, magic 165): pill="${bootState.pill}"`);
    const pq = await evalJs(
      `(() => {
        const env = window.__BEAN_ENV__;
        const badge = document.getElementById('bean-daedalus-network-switcher-pq-badge');
        return { magic: env?.magic, net: env?.network, badgeDisplay: badge?.style.display || '' };
      })()`
    );
    f2.check(pq.magic === 165 && pq.net === 'quantum-dingo', `env reports quantum-dingo magic 165 (got magic=${pq.magic} net=${pq.net})`);
    f2.check(pq.badgeDisplay !== 'none', 'POST-QUANTUM · SLH-DSA badge visible on QuantumDingo');

    bootState = await switchViaUi('preprod', 'full-node', 'Preprod');
    f2.check(bootState.pill.includes('Full Node'), `-> Preprod (full-node): pill="${bootState.pill}"`);
    const ctl = existsSync(ctlLog) ? readFileSync(ctlLog, 'utf8') : '';
    f2.check(
      ctl.includes('--network preprod') && ctl.includes('--mode full-node'),
      `network-ctl stub invoked for full-node switch (log: ${ctl.trim().split('\n').pop() || 'empty'})`
    );

    bootState = await reloadAndBoot('Preprod');
    f2.check(
      bootState.pill.includes('Preprod') && bootState.pill.includes('Full Node'),
      `selection persists across page reload: pill="${bootState.pill}"`
    );
    const paused = await evalJs("fetch('/v2/wallets').then(r => r.status)");
    f2.check(paused === 409 && bootState.pill.includes('Wallet paused'),
      'a different service network pauses wallet operations and labels the switcher');
    await switchViaUi('mainnet', 'full-node', 'Mainnet');
  } catch (err) {
    f2.check(false, `Flow 2 exception: ${err.message}`);
  }
  flowResults.push(f2);

  // -------------------------------------------------------------------------
  // Flow 3 — Zero-key CIP-30 + CIP-45 bridge (UI + backend)
  // -------------------------------------------------------------------------
  const f3 = flow('Flow 3 — Zero-Key CIP-30 + CIP-45 Bridge');
  try {
    const created = await evalJs(
      `(async () => {
        const resp = await fetch('/v2/wallets', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-Daedalus-Request': '1' },
          body: JSON.stringify({
            name: 'E2E Appliance Wallet',
            mnemonic_sentence: ${JSON.stringify(mnemonic.split(' '))},
            passphrase: ${JSON.stringify(WALLET_PASSPHRASE)},
            address_pool_gap: 20,
          }),
        });
        const body = await resp.json().catch(() => ({}));
        return { status: resp.status, id: body.id || null, body };
      })()`
    );
    walletId = created.id;
    f3.check(created.status === 200 && Boolean(walletId), `live wallet created via /v2/wallets (status ${created.status}, id ${walletId})`);

    async function startRpc(method, params) {
      await evalJs(
        `(() => {
          window.__e2e = { result: null, error: null };
          fetch('/api/cip30/${method}', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
              'Content-Type': 'application/json',
              'X-Daedalus-Request': '1',
              'X-CIP30-DApp-Origin': ${JSON.stringify(DAPP_ORIGIN)},
            },
            body: JSON.stringify(${JSON.stringify(params)}),
          })
            .then(async (r) => {
              const body = await r.json().catch(() => ({}));
              window.__e2e.result = { status: r.status, body };
            })
            .catch((e) => { window.__e2e.error = String(e); });
        })()`
      );
    }
    async function awaitRpcResult(label) {
      const result = await waitFor(label, 30000, async () => {
        const state = await evalJs(
          `window.__e2e && window.__e2e.result ? window.__e2e.result : (window.__e2e?.error ? { error: window.__e2e.error } : null)`
        );
        return state && !state.error ? state : null;
      });
      cip30Bodies.push(JSON.stringify(result.body));
      return result;
    }
    async function waitModal() {
      await waitFor('Cip30ApprovalModal', 30000, async () =>
        evalJs(
          `Boolean(document.querySelector('[data-testid="cip30-approve"]'))`
        )
      );
    }
    async function clickModal(testid) {
      if (testid === 'cip30-approve') {
        // Hot-wallet signing approvals prompt for the spending passphrase.
        await evalJs(
          `(() => { const input = document.querySelector('[data-testid="cip30-passphrase"]'); if (input) input.value = ${JSON.stringify(WALLET_PASSPHRASE)}; return true; })()`
        );
      }
      await evalJs(
        `document.querySelector('[data-testid="${testid}"]')?.click()`
      );
    }

    // enable -> approve
    await startRpc('enable', {});
    await waitModal();
    const originText = await evalJs(
      `document.querySelector('[data-testid="cip30-origin"]')?.textContent || ''`
    );
    f3.check(originText === DAPP_ORIGIN, `enable modal shows dApp origin ${originText}`);
    await clickModal('cip30-approve');
    const enableRes = await awaitRpcResult('enable result');
    f3.check(
      enableRes.status === 200 && enableRes.body?.result?.enabled === true,
      `enable resolves after Approve (status ${enableRes.status})`
    );

    // reads
    for (const [method, params] of [
      ['getNetworkId', {}],
      ['getBalance', {}],
      ['getUsedAddresses', {}],
    ]) {
      await startRpc(method, params);
      const res = await awaitRpcResult(`${method} result`);
      f3.check(res.status === 200 && res.body?.result !== undefined, `${method} succeeds (status ${res.status}, result=${JSON.stringify(res.body?.result)?.slice(0, 60)})`);
    }

    // signTx -> reject (UserDeclined)
    await startRpc('signTx', { txHex: CRAFTED_TX });
    await waitModal();
    await clickModal('cip30-reject');
    const rejectRes = await awaitRpcResult('signTx reject result');
    const rejErr = rejectRes.body?.error || rejectRes.body || {};
    f3.check(
      rejectRes.status === 403 && rejErr.kind === 'TxSignError' && rejErr.code === 2,
      `signTx Reject -> TxSignError UserDeclined (status ${rejectRes.status}, kind=${rejErr.kind} code=${rejErr.code})`
    );

    // signTx -> approve WITHOUT partialSign against an unknown input must fail
    // closed with ProofGeneration: the crafted input is not in the wallet, so
    // complete signing is unsatisfiable and no key may be guessed.
    await startRpc('signTx', { txHex: CRAFTED_TX });
    await waitModal();
    await clickModal('cip30-approve');
    const proofRes = await awaitRpcResult('signTx approve result');
    const proofErr = proofRes.body?.error || {};
    f3.check(
      proofRes.status === 502 && proofErr.kind === 'TxSignError' && proofErr.code === 1,
      `signTx Approve w/o partialSign -> TxSignError ProofGeneration (status ${proofRes.status}, kind=${proofErr.kind} code=${proofErr.code})`
    );

    // signTx -> approve WITH partialSign returns exactly what the wallet has
    // (no input witnesses here: an empty witness set a10080).
    await startRpc('signTx', { txHex: CRAFTED_TX, partialSign: true });
    await waitModal();
    await clickModal('cip30-approve');
    const partialRes = await awaitRpcResult('signTx partial result');
    f3.check(
      partialRes.status === 200 && partialRes.body?.result === 'a10080',
      `signTx Approve partialSign -> empty witness set (status ${partialRes.status}, result=${JSON.stringify(partialRes.body?.result)})`
    );

    // The optional reference implementation runs inside Chrome. Both ends
    // use a local PeerServer and negotiate an actual WebRTC data channel.
    if (process.env.BEAN_PEER_CONNECT_JS && process.env.BEAN_PEER_SERVER) {
      const { PeerServer } = require(process.env.BEAN_PEER_SERVER);
      const port = await freePort();
      const signaling = await new Promise((resolve) =>
        PeerServer({ host: '127.0.0.1', port }, resolve));
      try {
        await evalJs(readFileSync(process.env.BEAN_PEER_CONNECT_JS, 'utf8') + '\n;true');
        await evalJs(`(() => {
          const options = {host: '127.0.0.1', port: ${port}, secure: false, config: {iceServers: []}};
          window.__dapp = new CardanoPeerConnect.DAppPeerConnect({
            dAppInfo: {name: 'Bean integration', url: location.origin},
            peerJsConfig: options, peerId: 'bean-e2e-peer'
          });
          window.__cip45Peer = window.__beanCip45.createAppliancePeerConnect({peerOptions: options});
        })()`);
        await waitFor('PeerServer registration', 15000, () => evalJs('window.__dapp.peer.open'));
        const connected = await evalJs(`(async () => {
          const peer = window.__cip45Peer;
          await peer.connect('web+cardano://connect/v1?identifier=bean-e2e-peer');
          window.__peerApi = await window.cardano.daedalusbeanp2p.enable();
          window.__peerApi.getNetworkId().then(id => window.__peerNetwork = id);
          return peer.isConnected;
        })()`);
        f3.check(connected, 'PeerConnect registers the wallet API on an open WebRTC channel');
        await waitModal();
        await clickModal('cip30-approve');
        await waitFor('PeerConnect network', 15000, () => evalJs('window.__peerNetwork === 1'));
        f3.check(true, 'PeerConnect getNetworkId resolves on the approved connection');
        await evalJs(`window.__peerApi.signTx('${CRAFTED_TX}', true).then(ws => window.__peerWitness = ws); void 0`);
        await waitModal();
        await clickModal('cip30-approve');
        const witness = await waitFor('PeerConnect witness', 15000, () => evalJs('window.__peerWitness'));
        f3.check(witness === 'a10080', 'PeerConnect partial signing returns the exact empty witness set');
        await evalJs('window.__cip45Peer.revoke(); window.__dapp.destroy(); void 0');
      } finally {
        signaling.close();
      }
    } else {
      f3.check(false, 'Set BEAN_PEER_CONNECT_JS and BEAN_PEER_SERVER to run real PeerConnect');
    }

    // CIP-95: extension negotiation + governance reads + DRep message signing.
    // The origin is already approved: re-enable negotiates extensions without
    // a second modal and returns the granted set directly.
    await startRpc('enable', { extensions: [{ cip: 95 }] });
    const enable95 = await awaitRpcResult('enable+extensions result');
    const granted = enable95.body?.result?.extensions || [];
    f3.check(
      enable95.status === 200 && granted.some((e) => e && e.cip === 95),
      `enable with extensions -> CIP-95 granted (status ${enable95.status}, extensions=${JSON.stringify(granted)})`
    );

    await startRpc('getExtensions', {});
    const extRes = await awaitRpcResult('getExtensions result');
    f3.check(
      extRes.status === 200 && Array.isArray(extRes.body?.result) && extRes.body.result.some((e) => e && e.cip === 95),
      `getExtensions reports CIP-95 (status ${extRes.status}, result=${JSON.stringify(extRes.body?.result)})`
    );

    await startRpc('cip95.getPubDRepKey', {});
    const drepRes = await awaitRpcResult('cip95.getPubDRepKey result');
    const drepKey = drepRes.body?.result;
    f3.check(
      drepRes.status === 200 && typeof drepKey === 'string' && /^[0-9a-f]{64}$/.test(drepKey),
      `cip95.getPubDRepKey -> 32-byte hex (status ${drepRes.status})`
    );

    const csl = require('@emurgo/cardano-serialization-lib-nodejs');
    const drepHash = csl.PublicKey.from_hex(drepKey).hash().to_hex();
    const votingTx = CRAFTED_TX.replace('84a4', '84a5').replace(/a0f5f6$/,
      '13a18202581c' + drepHash + 'a1825820' + '33'.repeat(32) + '008201f6a0f5f6');
    await startRpc('signTx', { txHex: votingTx, partialSign: true });
    await waitModal();
    const voteSummary = await evalJs(`document.querySelector('[data-testid="cip30-summary"]').textContent`);
    f3.check(voteSummary.includes(drepHash) && voteSummary.includes('YES'), 'DRep yes vote appears in approval');
    await clickModal('cip30-approve');
    const voteResult = await awaitRpcResult('DRep voting witness');
    const witness = csl.TransactionWitnessSet.from_bytes(Buffer.from(voteResult.body.result, 'hex')).vkeys();
    f3.check(witness.len() === 1 && witness.get(0).vkey().public_key().to_hex() === drepKey,
      'CSL decodes a single DRep witness for the vote');

    for (const m of ['cip95.getRegisteredPubStakeKeys', 'cip95.getUnregisteredPubStakeKeys']) {
      await startRpc(m, {});
      const res = await awaitRpcResult(`${m} result`);
      f3.check(
        res.status === 200 && Array.isArray(res.body?.result),
        `${m} -> stake-key array (status ${res.status}, result=${JSON.stringify(res.body?.result)?.slice(0, 80)})`
      );
      if (m === 'cip95.getUnregisteredPubStakeKeys') {
        f3.check(
          res.body.result.length === 1 && /^[0-9a-f]{64}$/.test(res.body.result[0]),
          'fresh wallet stake key is unregistered (single 32-byte hex)'
        );
      }
    }

    await startRpc('getRewardAddresses', {});
    const rewRes = await awaitRpcResult('getRewardAddresses result');
    const stakeAddr = rewRes.body?.result?.[0];
    f3.check(
      rewRes.status === 200 && typeof stakeAddr === 'string' && stakeAddr.length > 10,
      `getRewardAddresses -> stake address (status ${rewRes.status})`
    );

    await startRpc('cip95.signData', { addr: stakeAddr, payloadHex: 'aabbcc' });
    await waitModal();
    const summaryText = await evalJs(
      `document.querySelector('[data-testid="cip30-summary"]')?.textContent || ''`
    );
    f3.check(
      /staking key/i.test(summaryText),
      `cip95.signData modal names the staking key (summary="${summaryText.slice(0, 80)}...")`
    );
    await clickModal('cip30-approve');
    const dataSigRes = await awaitRpcResult('cip95.signData result');
    const dataSig = dataSigRes.body?.result || {};
    const cbor = require('cbor');
    const [protectedBytes, , payload, signature] = cbor.decodeFirstSync(Buffer.from(dataSig.signature, 'hex'));
    const key = cbor.decodeFirstSync(Buffer.from(dataSig.key, 'hex'));
    const headers = cbor.decodeFirstSync(protectedBytes);
    const publicKey = createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: key.get(-2).toString('base64url') }, format: 'jwk',
    });
    const signedBytes = cbor.encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]);
    f3.check(
      dataSigRes.status === 200 && headers.get(1) === -8 && key.get(3) === -8
        && headers.get('address').toString('hex') === stakeAddr
        && payload.toString('hex') === 'aabbcc' && signature.length === 64
        && verify(null, signedBytes, publicKey, signature),
      'cip95.signData returns a COSE signature verified with Node Ed25519'
    );
    cip30Bodies.push(JSON.stringify(dataSigRes.body || {}));

    const everything = cip30Bodies.join('\n');
    f3.check(!everything.includes(WALLET_PASSPHRASE), 'ZERO passphrases in any CIP-30 response');
    f3.check(!everything.includes(mnemonic), 'ZERO mnemonic material in any CIP-30 response');
  } catch (err) {
    f3.check(false, `Flow 3 exception: ${err.message}`);
  }
  flowResults.push(f3);

  // -------------------------------------------------------------------------
  // Flow 4 — Tailscale Option A (pre-boot drop-file)
  // -------------------------------------------------------------------------
  const f4 = flow('Flow 4 — Tailscale Option A (Drop-File)');
  const panelText = () =>
    evalJs(
      `document.getElementById('bean-daedalus-tailscale-panel')?.textContent || ''`
    );
  async function waitPanel(substr, timeoutMs = 30000) {
    return waitFor(`tailscale panel "${substr}"`, timeoutMs, async () => {
      const text = await panelText();
      return text.includes(substr) ? text : null;
    });
  }
  async function openTailscalePanel() {
    await evalJs(
      `(() => {
        const panel = document.getElementById('bean-daedalus-tailscale-panel');
        const launcher = document.getElementById('bean-daedalus-tailscale-launcher');
        if (panel && panel.style.display === 'none') launcher?.click();
      })()`
    );
  }
  try {
    const dropfile = join(tmp, 'daedalus-tailscale.env');
    writeFileSync(
      dropfile,
      `TS_AUTHKEY=${AUTHKEY_A}\nTS_HOSTNAME=daedalus-bean\n`
    );
    const run = spawnSync(tailscaleWrapper, ['--bootstrap-dropfile', dropfile], {
      encoding: 'utf8',
      env: { ...process.env },
    });
    f4.check(run.status === 0, `real daedalus-tailscale.py --bootstrap-dropfile exits 0 (got ${run.status}: ${String(run.stderr || '').trim().slice(0, 200)})`);
    f4.check(!existsSync(dropfile), 'drop-file shredded/deleted after consumption');
    const statusText = existsSync(tsStatusFile) ? readFileSync(tsStatusFile, 'utf8') : '';
    f4.check(!statusText.includes(AUTHKEY_A), 'status.json contains ZERO authkey material');
    const statusJson = statusText ? JSON.parse(statusText) : {};
    f4.check(
      statusJson.connected === true && statusJson.certReady === true,
      `status.json connected+certReady (fqdn=${statusJson.fqdn})`
    );

    await reloadAndBoot('Mainnet');
    await openTailscalePanel();
    const connectedText = await waitPanel('Tailscale Connected');
    f4.check(connectedText.includes('daedalus-bean.example.ts.net'), 'panel shows FQDN');
    f4.check(connectedText.includes('100.101.102.103'), 'panel shows Tailscale IP');
    f4.check(connectedText.includes("Let's Encrypt"), 'panel shows Cert Ready (Let\'s Encrypt ✓)');
  } catch (err) {
    f4.check(false, `Flow 4 exception: ${err.message}`);
  }
  flowResults.push(f4);

  // -------------------------------------------------------------------------
  // Flow 5 — Tailscale Option B (in-browser pairing)
  // -------------------------------------------------------------------------
  const f5 = flow('Flow 5 — Tailscale Option B (In-Browser Pairing)');
  try {
    await openTailscalePanel();
    await evalJs(
      `(() => {
        const panel = document.getElementById('bean-daedalus-tailscale-panel');
        const btn = Array.from(panel?.querySelectorAll('button') || []).find((b) => b.textContent === 'Disconnect');
        btn?.click();
      })()`
    );
    await evalJs(
      `(() => {
        const panel = document.getElementById('bean-daedalus-tailscale-panel');
        const btn = Array.from(panel?.querySelectorAll('button') || []).find((b) => b.textContent === 'Confirm Disconnect');
        btn?.click();
      })()`
    );
    const discText = await waitPanel('Pair via Tailscale Login', 30000);
    f5.check(discText.includes('Remote access is off'), 'Disconnect in panel DOM -> disconnected UI');

    await evalJs(
      `(() => {
        const panel = document.getElementById('bean-daedalus-tailscale-panel');
        const btn = Array.from(panel?.querySelectorAll('button') || []).find((b) => b.textContent === 'Pair via Tailscale Login');
        btn?.click();
      })()`
    );
    const authUrl = await waitFor('login approval URL link', 30000, async () =>
      evalJs(
        `document.querySelector('#bean-daedalus-tailscale-panel a[href^="https://login.tailscale.com/a/"]')?.getAttribute('href') || null`
      )
    );
    f5.check(
      String(authUrl).startsWith('https://login.tailscale.com/a/'),
      `Start Login renders approval URL in DOM (${authUrl})`
    );

    await evalJs(
      `(() => {
        const panel = document.getElementById('bean-daedalus-tailscale-panel');
        panel.querySelector('[data-role="authkey"]').value = ${JSON.stringify(AUTHKEY_B)};
        panel.querySelector('[data-role="hostname"]').value = 'daedalus-bean';
        panel.querySelector('[data-role="login-server"]').value = ${JSON.stringify(HEADSCALE_URL)};
        const btn = Array.from(panel.querySelectorAll('button')).find((b) => b.textContent === 'Connect with Auth Key');
        btn?.click();
      })()`
    );
    const connText = await waitPanel('Tailscale Connected', 40000);
    f5.check(connText.includes('daedalus-bean.example.ts.net'), 'Connect with Auth Key -> panel Connected');

    const stubEntries = existsSync(tsLog)
      ? readFileSync(tsLog, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l))
      : [];
    const upEntries = stubEntries.filter((e) => e.argv?.[0] === 'up');
    const keySha = createHash('sha256').update(AUTHKEY_B).digest('hex');
    const bEntry = upEntries.find((e) => e.env_authkey_sha256 === keySha);
    f5.check(Boolean(bEntry), 'stub tailscale received AUTHKEY_B via TS_AUTHKEY env (sha256 match)');
    const lastLogoutIdx = stubEntries
      .map((e, i) => (e.argv?.[0] === 'logout' ? i : -1))
      .reduce((a, b) => Math.max(a, b), -1);
    const optionBEntries = stubEntries
      .slice(lastLogoutIdx + 1)
      .filter((e) => e.argv?.[0] === 'up');
    f5.check(
      optionBEntries.length > 0 &&
        optionBEntries.every((e) =>
          e.argv.every((a) => !String(a).includes('tskey-auth'))
        ),
      'authkey NEVER appears in tailscale CLI argv (Option B, after disconnect)'
    );
    f5.check(
      upEntries.some((e) => e.argv.includes('--ssh=false')),
      'tailscale up enforced --ssh=false'
    );
    f5.check(
      upEntries.some((e) => e.argv.includes(`--login-server=${HEADSCALE_URL}`)),
      'Headscale loginServer passed through to tailscale up'
    );

    const statusAfter = existsSync(tsStatusFile) ? readFileSync(tsStatusFile, 'utf8') : '';
    const domText = await panelText();
    f5.check(!statusAfter.includes(AUTHKEY_B), 'authkey absent from status.json');
    f5.check(!serverLog.includes(AUTHKEY_B), 'authkey absent from bean-wallet stdout/stderr');
    f5.check(!domText.includes(AUTHKEY_B), 'authkey absent from panel DOM');
  } catch (err) {
    f5.check(false, `Flow 5 exception: ${err.message}`);
  }
  flowResults.push(f5);

  // -------------------------------------------------------------------------
  // Flow 6 — Atomic OTA update banner
  // -------------------------------------------------------------------------
  const f6 = flow('Flow 6 — Atomic OTA Update Banner');
  try {
    const checkRun = spawnSync(otaWrapper, ['--check'], { encoding: 'utf8' });
    const stagedStatus = existsSync(otaStatusFile)
      ? JSON.parse(readFileSync(otaStatusFile, 'utf8'))
      : {};
    f6.check(
      checkRun.status === 0 && stagedStatus.signatureVerified === true && stagedStatus.updateAvailable === true,
      `real daedalus-ota.py --check writes verified status (exit ${checkRun.status}, version=${stagedStatus.version})`
    );

    await reloadAndBoot('Mainnet');
    const bannerText = await waitFor('OTA banner', 30000, async () =>
      evalJs(
        `document.getElementById('bean-daedalus-appliance-update-banner')?.textContent || null`
      )
    );
    f6.check(bannerText.includes(`v${OTA_VERSION}`), `banner shows update version (text: ${bannerText.slice(0, 90)}...)`);
    f6.check(bannerText.includes('E2E staged update'), 'banner shows changelog');

    await evalJs(
      `(() => {
        const banner = document.getElementById('bean-daedalus-appliance-update-banner');
        const btn = Array.from(banner?.querySelectorAll('button') || []).find((b) => b.textContent === 'Install & Reboot');
        btn?.click();
      })()`
    );
    await evalJs(
      `(() => {
        const banner = document.getElementById('bean-daedalus-appliance-update-banner');
        const btn = Array.from(banner?.querySelectorAll('button') || []).find((b) => b.textContent === 'Confirm Install & Reboot');
        btn?.click();
      })()`
    );
    const staged = await waitFor('ota staged state', 60000, async () => {
      const state = existsSync(otaStateFile)
        ? JSON.parse(readFileSync(otaStateFile, 'utf8'))
        : null;
      return state?.status?.startsWith('staged') ? state : null;
    });
    f6.check(staged.version === OTA_VERSION, `apply staged new generation (state version=${staged.version} status=${staged.status})`);
    // Rollback bookkeeping (P0-2/P0-3): this host has no /run/current-system,
    // so no previous generation can be recorded and the post-boot healthcheck
    // must stay up unhealthy instead of rebooting blindly. The persistence
    // path itself is covered by test_appliance_scripts.py with a stubbed
    // current system.
    f6.check(
      staged.previousGeneration == null && !existsSync(join(tmp, 'previous-generation')),
      'no rollback target recorded without a booted generation (fail-closed, no blind reboot)'
    );
    // daedalus-ota.py records `staged` before it runs --stage-command, so the
    // stub log can land a moment after the state flip: wait for it.
    const stageLogSeen = await waitFor('ota stage stub log', 15000, async () =>
      existsSync(otaStageLog) ? true : null
    ).catch(() => false);
    f6.check(stageLogSeen === true, 'stage command stub executed by real daedalus-ota.py --apply');
    const wrapperArgv = existsSync(otaWrapperLog) ? readFileSync(otaWrapperLog, 'utf8') : '';
    f6.check(wrapperArgv.includes('--apply') && wrapperArgv.includes('--confirm'), 'backend invoked OTA helper with --apply --confirm');
    const appliedText = await waitFor('banner applied status', 15000, async () =>
      evalJs(
        `document.getElementById('bean-daedalus-appliance-update-banner')?.textContent || ''`
      ).then((t) => (t.includes('Update staged') ? t : null))
    ).catch(() => null);
    f6.check(Boolean(appliedText), 'banner transitions to applied/reboot-ready state after Apply');
  } catch (err) {
    f6.check(false, `Flow 6 exception: ${err.message}`);
  }
  flowResults.push(f6);

  if (fatalErrors.length > 0) {
    console.log(`[E2E] non-ApiError JS exceptions observed (${fatalErrors.length}):`);
    for (const e of fatalErrors.slice(0, 5)) console.log(`  - ${String(e).slice(0, 300)}`);
  }
} catch (err) {
  console.error(`[E2E] FATAL: ${err.message}`);
  flowResults.push({ name: 'Fatal', failures: [err.message] });
} finally {
  try { cdp.close(); } catch {}
  chrome.kill('SIGTERM');
  server.kill('SIGTERM');
  kalxas.close();
  await sleep(800);
  try { chrome.kill('SIGKILL'); } catch {}
  try { server.kill('SIGKILL'); } catch {}
  if (!process.env.KEEP_TMP) {
    rmSync(tmp, { recursive: true, force: true });
    console.log(`[cleanup] removed temp workspace ${tmp}`);
  } else {
    console.log(`[cleanup] KEEP_TMP set, kept ${tmp}`);
  }
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------
console.log('');
console.log('[E2E] ===== appliance-e2e-full summary =====');
let totalFailures = 0;
for (const result of flowResults) {
  const pass = result.failures.length === 0;
  totalFailures += result.failures.length;
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${result.name}${pass ? '' : ` (${result.failures.length} failures)`}`);
  for (const failure of result.failures) console.log(`       - ${failure}`);
}
if (totalFailures > 0) {
  console.log(`[E2E] server log tail:\n${serverLog.slice(-3000)}`);
  console.log(`[E2E] chrome log tail:\n${chromeLog.slice(-1500)}`);
}
console.log(
  totalFailures === 0
    ? '[E2E] PASS — all 6 appliance browser flows verified in real headless Chrome'
    : `[E2E] FAIL — ${totalFailures} check(s) failed`
);
process.exit(totalFailures === 0 ? 0 : 1);
