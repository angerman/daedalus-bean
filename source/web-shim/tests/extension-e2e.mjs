#!/usr/bin/env node
/**
 * Chrome MV3 extension E2E: the REAL packaged Daedalus Bean bridge
 * (extension/daedalus-bean-bridge/dist/daedalus-bean-bridge-chrome.zip,
 * unpacked to a temp dir) loaded into the REAL Google Chrome binary in
 * headless mode, driven over raw CDP, against the REAL compiled
 * `bean-wallet serve --mock-node`. No Playwright/puppeteer, no mocks of the
 * service worker, content script or in-page provider.
 *
 * Checks (in order):
 *  a) service worker registration + manifest v3 + zero SW errors
 *  b) popup configuration (appliance origin, dev-only plain http) and the
 *     popup "Test connection" path against the live /api/cip30/ping
 *  c) CIP-30 injection on a locally served dApp page
 *  d) bridge round trips against the live backend: enable() approval via the
 *     appliance approval page, reads compared with direct fetch(), pagination
 *     error shape, CIP-95 negotiation, signData approve/decline, signTx and
 *     submitTx fail-closed negatives, revoke from the popup
 *  e) CIP-45 advertisement (reported, out of scope for the extension)
 *
 * Usage: node source/web-shim/tests/extension-e2e.mjs
 * Env: BEAN_WALLET_BIN, CHROME_BIN, KEEP_TMP=1
 *
 * Chrome notes (verified on Google Chrome 159):
 *  - Branded Chrome ignores --load-extension (since 137) and, combined with
 *    --disable-extensions-except, keeps a CDP-loaded extension's service
 *    worker from starting, so neither flag is passed. The extension is loaded
 *    from the unpacked ZIP bytes with the CDP Extensions.loadUnpacked command
 *    (requires --enable-unsafe-extension-debugging). The id is checked against
 *    the id Chrome derives from the unpacked path, so an impostor (e.g. the
 *    bundled "Gemini in Chrome" component extension, whose background is also
 *    background.js) can never satisfy the checks.
 *  - chrome.permissions.request() opens a native prompt that headless Chrome
 *    cannot show or accept, so the popup's Save button cannot complete here.
 *    The appliance settings are pre-set in chrome.storage.local (the exact keys
 *    background.js reads) and the popup's real GET_SETTINGS / TEST_CONNECTION
 *    paths are then exercised through the popup DOM.
 */
import { spawn, spawnSync, execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  realpathSync,
  readFileSync,
  rmSync,
} from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';

const require = createRequire(import.meta.url);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../../..');
const DIST_WEB = join(ROOT, 'dist/web');
const EXT_DIR = join(ROOT, 'extension/daedalus-bean-bridge');
const EXT_ZIP = join(EXT_DIR, 'dist/daedalus-bean-bridge-chrome.zip');
const BIN =
  process.env.BEAN_WALLET_BIN ||
  '/Users/angerman/Projects/bitgongjakso/bean-ops-daedalus-wallet/bean-wallet/build/install/bean-wallet/bin/bean-wallet';
const USERNAME = 'alice';
const PASSWORD = 'CorrectHorseBatteryStaple1!';
const WALLET_PASSPHRASE = 'StrongTestPassphrase123!';
const TOTAL_TIMEOUT_MS = 10 * 60 * 1000;
// Minimal well-formed unsigned tx (body {inputs,outputs,fee,ttl} + empty
// witness set) whose input is not in the wallet: complete signing must fail
// closed with ProofGeneration, partial signing yields an empty witness set.
const CRAFTED_TX =
  '84a40081825820' +
  '11'.repeat(32) +
  '000181a200581d' +
  '61' + '00'.repeat(28) +
  '011a000f4240021a00029920031a3b9ac9ffa0f5f6';

// Storage keys + message types are the wire contract of background.js.
const STORAGE_APPLIANCE_ORIGIN = 'daedalusBean.applianceOrigin';
const STORAGE_ALLOW_LOCALHOST = 'daedalusBean.allowLocalhostDev';
const STORAGE_APPROVED_ORIGINS = 'daedalusBean.approvedDAppOrigins';
const STORAGE_ENABLED_EXTENSIONS = 'daedalusBean.enabledExtensions';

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
      env.JAVA_OPTS = [env.JAVA_OPTS || '', `-Dcardano.bean.libsodium.path=${sodium}`]
        .join(' ')
        .trim();
    }
    const blst = '/nix/store/8yg797mdqdicds2h2wyw6pqr6gpf9vkk-blst-0.3.16/lib/libblst.dylib';
    if (existsSync(blst)) {
      env.JAVA_OPTS = [env.JAVA_OPTS || '', `-Dcardano.bean.libblst.path=${blst}`]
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
    await sleep(250);
  }
  throw new Error(
    `Timed out waiting for ${label}${lastErr ? ` (last error: ${lastErr.message})` : ''}`
  );
}

/* Chrome derives an unpacked extension id from the SHA-256 of its absolute
 * (symlink-resolved) path: first 32 hex digits mapped onto a-p. */
function unpackedExtensionId(path) {
  const hex = createHash('sha256').update(path).digest('hex').slice(0, 32);
  return [...hex].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join('');
}

// ---------------------------------------------------------------------------
// Check bookkeeping: one PASS/FAIL line per check, final count, non-zero exit
// ---------------------------------------------------------------------------
const results = [];
function check(cond, name) {
  const ok = Boolean(cond);
  results.push({ ok, name });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`);
  return ok;
}
function info(message) {
  console.log(`INFO  ${message}`);
}
function short(value, n = 80) {
  const s = typeof value === 'string' ? value : JSON.stringify(value);
  return s === undefined ? 'undefined' : s.length > n ? `${s.slice(0, n)}…` : s;
}

// ---------------------------------------------------------------------------
// Setup: extension bytes, wallet, dApp page, Chrome
// ---------------------------------------------------------------------------
if (!existsSync(BIN)) {
  console.error(`bean-wallet binary not found at ${BIN} (set BEAN_WALLET_BIN)`);
  process.exit(2);
}
if (!existsSync(join(DIST_WEB, 'main.js'))) {
  console.error(`dist/web is not built (${DIST_WEB}); run the web build first`);
  process.exit(2);
}
if (!existsSync(EXT_ZIP)) {
  console.log('[setup] packaging extension via package.mjs (dist ZIP missing) ...');
  const pkg = spawnSync(process.execPath, [join(EXT_DIR, 'package.mjs')], { cwd: ROOT, stdio: 'inherit' });
  if (pkg.status !== 0 || !existsSync(EXT_ZIP)) {
    console.error('[setup] extension packaging failed');
    process.exit(2);
  }
}
const CHROME =
  process.env.CHROME_BIN ||
  firstExisting([
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
  ]);
if (!CHROME) {
  console.error('Chrome binary not found (set CHROME_BIN)');
  process.exit(2);
}

const tmp = realpathSync(mkdtempSync(join(tmpdir(), 'bean-ext-e2e-')));
const unpackedDir = join(tmp, 'extension');
const chromeProfile = join(tmp, 'chrome-profile');
const vaultDir = join(tmp, 'vault');
mkdirSync(unpackedDir, { recursive: true });
mkdirSync(chromeProfile, { recursive: true });
mkdirSync(vaultDir, { recursive: true });
console.log(`[setup] temp workspace ${tmp}`);

const unzip = spawnSync('unzip', ['-q', '-o', EXT_ZIP, '-d', unpackedDir], { encoding: 'utf8' });
if (unzip.status !== 0) {
  console.error(`[setup] unzip failed: ${unzip.stderr}`);
  process.exit(2);
}
const zipSha = createHash('sha256').update(readFileSync(EXT_ZIP)).digest('hex');
console.log(`[setup] unpacked ${EXT_ZIP} (sha256 ${zipSha}) -> ${unpackedDir}`);
const expectedExtId = unpackedExtensionId(unpackedDir);

const env = javaEnv();
const dappServer = createHttpServer((req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(
    '<!doctype html><html><head><meta charset="utf-8"><title>E2E dApp</title></head>' +
    '<body><h1>Daedalus Bean E2E dApp</h1><p id="state">idle</p></body></html>'
  );
});
await new Promise((r) => dappServer.listen(0, '127.0.0.1', r));
const DAPP_ORIGIN = `http://127.0.0.1:${dappServer.address().port}`;
console.log(`[setup] dApp page served at ${DAPP_ORIGIN}/`);

// --- test user + real bean-wallet serve (mock node, hot wallets allowed) ---
execFileSync(
  BIN,
  ['user', 'add', '--vault-dir', vaultDir, '--username', USERNAME, '--password', PASSWORD, '--role', 'admin'],
  { env, encoding: 'utf8' }
);
const mnemonic = execFileSync(BIN, ['mnemonic-gen'], { env, encoding: 'utf8' }).split('\n')[0].trim();
if (mnemonic.split(' ').length < 12) throw new Error('mnemonic-gen failed');

const nodeStatusFile = join(tmp, 'node-status.json');
require('node:fs').writeFileSync(
  nodeStatusFile,
  JSON.stringify({ nodeStartupPhase: 'ready', blockSyncProgress: 1.0, hasChain: true, sync_progress: { status: 'ready' } })
);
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
  ],
  { env, stdio: ['ignore', 'pipe', 'pipe'] }
);
server.stdout.on('data', (d) => { serverLog = (serverLog + d).slice(-200000); });
server.stderr.on('data', (d) => { serverLog = (serverLog + d).slice(-200000); });

// --- real Chrome, headless, CDP over the browser websocket ---
const cdpPort = await freePort();
const chrome = spawn(
  CHROME,
  [
    '--headless=new',
    '--disable-gpu',
    '--no-first-run',
    '--enable-unsafe-extension-debugging',
    `--remote-debugging-port=${cdpPort}`,
    `--user-data-dir=${chromeProfile}`,
    'about:blank',
  ],
  { stdio: ['ignore', 'pipe', 'pipe'] }
);
let chromeLog = '';
chrome.stderr.on('data', (d) => { chromeLog = (chromeLog + d).slice(-50000); });

let cleanedUp = false;
async function cleanup() {
  if (cleanedUp) return;
  cleanedUp = true;
  try { cdp?.close(); } catch {}
  try { chrome.kill('SIGTERM'); } catch {}
  try { server.kill('SIGTERM'); } catch {}
  try { dappServer.close(); } catch {}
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
process.on('exit', () => {
  try { chrome.kill('SIGKILL'); } catch {}
  try { server.kill('SIGKILL'); } catch {}
});
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => { cleanup().then(() => process.exit(130)); });
}
const watchdog = setTimeout(() => {
  console.log(`FAIL  overall timeout after ${TOTAL_TIMEOUT_MS / 1000}s`);
  results.push({ ok: false, name: 'overall timeout' });
  cleanup().then(() => summaryAndExit());
}, TOTAL_TIMEOUT_MS);
watchdog.unref();

/* Browser-level CDP client with flattened sessions: send(method, params,
 * sessionId) and on(event, fn(params, sessionId)). */
function connectCdp(wsUrl) {
  return new Promise((resolveCdp, rejectCdp) => {
    const ws = new WebSocket(wsUrl);
    let id = 0;
    const pending = new Map();
    const listeners = new Map();
    ws.addEventListener('open', () => {
      resolveCdp({
        send(method, params = {}, sessionId) {
          const msgId = ++id;
          return new Promise((res, rej) => {
            pending.set(msgId, { res, rej, method });
            ws.send(JSON.stringify({ id: msgId, method, params, sessionId }));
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
        const { res, rej, method } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(`${method}: ${msg.error.message}`));
        else res(msg.result);
      } else if (msg.method && listeners.has(msg.method)) {
        for (const fn of listeners.get(msg.method)) fn(msg.params, msg.sessionId);
      }
    });
  });
}

let cdp = null;
const swErrors = [];
const sessionErrors = new Map();

async function attach(targetId) {
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Runtime.enable', {}, sessionId);
  try { await cdp.send('Page.enable', {}, sessionId); } catch {}
  return sessionId;
}

/* Evaluate in a session; rejects on JS exceptions with the description. */
async function evalIn(sessionId, expression, extra = {}) {
  const res = await cdp.send(
    'Runtime.evaluate',
    { expression, awaitPromise: true, returnByValue: true, ...extra },
    sessionId
  );
  if (res.exceptionDetails) {
    const d = res.exceptionDetails;
    throw new Error(`JS exception: ${d.exception?.description || d.text}`);
  }
  return res.result?.value;
}

async function openPage(url) {
  const { targetId } = await cdp.send('Target.createTarget', { url });
  const sessionId = await attach(targetId);
  return { targetId, sessionId };
}

async function closeTarget(targetId) {
  try { await cdp.send('Target.closeTarget', { targetId }); } catch {}
}

async function targets() {
  return (await cdp.send('Target.getTargets')).targetInfos;
}

/* Provider calls run inside the dApp page. Each call stores its settled
 * outcome under window.__e2e[key] so approvals can be handled meanwhile. */
function startCall(sessionId, key, expression) {
  return evalIn(
    sessionId,
    `(() => {
      window.__e2e = window.__e2e || {};
      window.__e2e[${JSON.stringify(key)}] = { done: false };
      Promise.resolve().then(() => (${expression})).then(
        (value) => { window.__e2e[${JSON.stringify(key)}] = { done: true, value: value === undefined ? null : value }; },
        (err) => {
          window.__e2e[${JSON.stringify(key)}] = {
            done: true,
            error: Number.isInteger(err && err.maxSize)
              ? { maxSize: err.maxSize }
              : { name: err && err.name, code: err && err.code, info: err && err.info, message: err && err.message },
          };
        }
      );
      return true;
    })()`
  );
}
async function awaitCall(sessionId, key, timeoutMs = 60000) {
  return waitFor(`call ${key}`, timeoutMs, async () => {
    const state = await evalIn(sessionId, `window.__e2e && window.__e2e[${JSON.stringify(key)}]`);
    return state && state.done ? state : null;
  });
}
async function callApi(sessionId, key, expression, timeoutMs) {
  await startCall(sessionId, key, expression);
  return awaitCall(sessionId, key, timeoutMs);
}

/* Direct backend call from Node (no extension involved) for comparisons.
 * Cookie-less, so it must present the revocable grantToken issued at
 * enable time (captured from enable/request-status responses below). */
let directGrantToken = '';
const directPollTokens = new Map();
function captureDirectTokens(body, requestId) {
  if (!body || typeof body !== 'object') return;
  const grant = body.grantToken || body.result?.grantToken || body.request?.grantToken;
  if (typeof grant === 'string' && grant) directGrantToken = grant;
  const poll = body.pollToken || body.request?.pollToken;
  if (typeof poll === 'string' && poll && requestId) directPollTokens.set(requestId, poll);
}
async function direct(method, params = {}) {
  const res = await fetch(`${base}/api/cip30/${method}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Daedalus-Request': '1',
      'X-CIP30-DApp-Origin': DAPP_ORIGIN,
      ...(directGrantToken ? { 'X-CIP30-Grant-Token': directGrantToken } : {}),
    },
    body: JSON.stringify(params),
  });
  const body = await res.json().catch(() => ({}));
  captureDirectTokens(body);
  return { status: res.status, body };
}

const seenApprovalTargets = new Set();
/* Wait for the approval page the service worker opens
 * (${base}/cip30/approve?req=<id>), attach, wait for the modal DOM. */
async function waitApprovalPage(label, timeoutMs = 30000) {
  const target = await waitFor(`approval page for ${label}`, timeoutMs, async () =>
    (await targets()).find(
      (t) => t.type === 'page' && t.url.startsWith(`${base}/cip30/approve?req=`) && !seenApprovalTargets.has(t.targetId)
    ) || null
  );
  seenApprovalTargets.add(target.targetId);
  const sessionId = await attach(target.targetId);
  await waitFor(`approval modal DOM for ${label}`, 30000, async () =>
    evalIn(sessionId, `Boolean(document.querySelector('[data-testid="cip30-approve"]')) || Boolean(document.querySelector('[data-testid="cip30-error"]'))`)
  );
  const requestId = new URL(target.url).searchParams.get('req');
  const dom = await evalIn(
    sessionId,
    `({
      origin: document.querySelector('[data-testid="cip30-origin"]')?.textContent || '',
      method: document.querySelector('[data-testid="cip30-method"]')?.textContent || '',
      summary: document.querySelector('[data-testid="cip30-summary"]')?.textContent || '',
      error: document.querySelector('[data-testid="cip30-error"]')?.textContent || '',
      gate: Boolean(document.getElementById('bean-daedalus-login-gate')),
    })`
  );
  return { targetId: target.targetId, sessionId, requestId, url: target.url, dom };
}
async function decide(page, testid) {
  if (testid === 'cip30-approve') {
    // Hot-wallet signing approvals prompt for the spending passphrase.
    await evalIn(
      page.sessionId,
      `(() => { const input = document.querySelector('[data-testid="cip30-passphrase"]'); if (input) input.value = ${JSON.stringify(WALLET_PASSPHRASE)}; return true; })()`
    );
  }
  await evalIn(page.sessionId, `document.querySelector('[data-testid="${testid}"]')?.click(); true`);
  // Let the resolve POST land before the popup window goes away.
  await sleep(600);
  await closeTarget(page.targetId);
}
let operatorCookie = '';
async function requestStatus(requestId) {
  const res = await fetch(`${base}/api/cip30/requests/${encodeURIComponent(requestId)}`, {
    headers: {
      'X-Daedalus-Request': '1',
      'X-CIP30-DApp-Origin': DAPP_ORIGIN,
      ...(operatorCookie ? { Cookie: operatorCookie } : {}),
      ...(directGrantToken ? { 'X-CIP30-Grant-Token': directGrantToken } : {}),
      ...(directPollTokens.get(requestId)
        ? { 'X-CIP30-Poll-Token': directPollTokens.get(requestId) }
        : {}),
    },
  });
  const body = await res.json().catch(() => ({}));
  captureDirectTokens(body, requestId);
  return body;
}

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------
let extId = null;
let swTargetUrl = null;
try {
  await waitFor('bean-wallet serve ready', 90000, async () => {
    const res = await fetch(`${base}/api/bridge/env.js`);
    return res.ok;
  });
  console.log(`[setup] bean-wallet serving ${base}`);

  const browserWs = await waitFor('Chrome CDP', 30000, async () => {
    const res = await fetch(`http://127.0.0.1:${cdpPort}/json/version`);
    if (!res.ok) return null;
    const v = await res.json();
    info(`Chrome ${v.Browser} (${CHROME})`);
    return v.webSocketDebuggerUrl || null;
  });
  cdp = await connectCdp(browserWs);
  cdp.on('Runtime.exceptionThrown', (p, sessionId) => {
    const text = p.exceptionDetails?.exception?.description || p.exceptionDetails?.text || 'unknown';
    if (!sessionErrors.has(sessionId)) sessionErrors.set(sessionId, []);
    sessionErrors.get(sessionId).push(String(text));
  });
  cdp.on('Log.entryAdded', (p, sessionId) => {
    if (p.entry?.level === 'error') {
      if (!sessionErrors.has(sessionId)) sessionErrors.set(sessionId, []);
      sessionErrors.get(sessionId).push(`[log] ${p.entry.source}: ${p.entry.text}`);
    }
  });

  // -------------------------------------------------------------------------
  // a) Service worker registration
  // -------------------------------------------------------------------------
  const loaded = await cdp.send('Extensions.loadUnpacked', { path: unpackedDir });
  extId = loaded.id;
  check(extId === expectedExtId, `Extensions.loadUnpacked id ${extId} matches the id Chrome derives from the unpacked ZIP dir (${expectedExtId})`);

  const swTarget = await waitFor('extension service worker target', 15000, async () =>
    (await targets()).find((t) => t.type === 'service_worker' && t.url === `chrome-extension://${extId}/background.js`) || null
  );
  swTargetUrl = swTarget.url;
  check(Boolean(swTarget), `service_worker target registered at ${swTargetUrl}`);
  const swSession = await attach(swTarget.targetId);
  try { await cdp.send('Log.enable', {}, swSession); } catch {}
  const manifest = await evalIn(swSession, `(() => { const m = chrome.runtime.getManifest(); return { mv: m.manifest_version, name: m.name, version: m.version, sw: m.background && m.background.service_worker, id: chrome.runtime.id }; })()`);
  check(manifest.mv === 3, `chrome.runtime.getManifest().manifest_version === 3 (got ${manifest.mv})`);
  check(manifest.name === 'Daedalus Bean' && manifest.version === '0.1.0' && manifest.sw === 'background.js' && manifest.id === extId,
    `SW manifest is Daedalus Bean 0.1.0 with background.js (name=${manifest.name} version=${manifest.version} id=${manifest.id})`);
  const swApi = await evalIn(swSession, `typeof globalThis.__DAEDALUS_BEAN_BACKGROUND__ === 'object' && Array.isArray(globalThis.__DAEDALUS_BEAN_BACKGROUND__.ALL_METHODS) && globalThis.__DAEDALUS_BEAN_BACKGROUND__.ALL_METHODS.length`);
  check(swApi > 0, `real background.js executed in the SW (ALL_METHODS=${swApi})`);
  const impostors = (await targets()).filter((t) => t.type === 'service_worker' && t.url.endsWith('/background.js') && !t.url.includes(extId));
  if (impostors.length) info(`other background.js service workers present (component extensions, ignored): ${impostors.map((t) => t.url).join(', ')}`);
  await sleep(500);
  const swStartupErrors = sessionErrors.get(swSession) || [];
  check(swStartupErrors.length === 0, `no SW startup exceptions or error log entries (${swStartupErrors.length ? short(swStartupErrors[0], 160) : 'none'})`);

  // -------------------------------------------------------------------------
  // b) Configuration via the popup
  // -------------------------------------------------------------------------
  let popup = await openPage(`chrome-extension://${extId}/popup.html`);
  await waitFor('popup DOM', 15000, async () =>
    evalIn(popup.sessionId, `Boolean(document.getElementById('appliance-origin') && document.getElementById('test-button'))`)
  );
  const popupHref = await evalIn(popup.sessionId, 'location.href');
  check(popupHref === `chrome-extension://${extId}/popup.html`, `popup.html loads from the unpacked extension (${popupHref})`);
  const hostPermBefore = await evalIn(popup.sessionId, `chrome.permissions.contains({ origins: ['http://127.0.0.1/*'] })`);
  info(`optional host permission http://127.0.0.1/* granted before configuration: ${hostPermBefore}`);
  info('chrome.permissions.request() needs a native prompt headless Chrome cannot accept; pre-setting the storage keys background.js reads instead of clicking Save');
  const stored = await evalIn(
    popup.sessionId,
    `chrome.storage.local.set(${JSON.stringify({ [STORAGE_APPLIANCE_ORIGIN]: base, [STORAGE_ALLOW_LOCALHOST]: true })}).then(() => chrome.storage.local.get(null))`
  );
  check(stored[STORAGE_APPLIANCE_ORIGIN] === base && stored[STORAGE_ALLOW_LOCALHOST] === true,
    `chrome.storage.local holds applianceOrigin=${base} allowLocalhostDev=true`);
  await cdp.send('Page.reload', {}, popup.sessionId);
  await waitFor('popup settings rendered', 15000, async () =>
    evalIn(popup.sessionId, `document.getElementById('appliance-origin')?.value === ${JSON.stringify(base)}`)
  );
  const rendered = await evalIn(popup.sessionId, `({ origin: document.getElementById('appliance-origin').value, dev: document.getElementById('allow-localhost').checked, empty: document.getElementById('no-origins').style.display })`);
  check(rendered.origin === base && rendered.dev === true, `popup GET_SETTINGS renders origin + dev-only http checkbox (origin=${rendered.origin} dev=${rendered.dev})`);
  check(rendered.empty !== 'none', 'popup shows no approved dApps yet');
  const pingDirect = await fetch(`${base}/api/cip30/ping`).then((r) => r.json());
  check(pingDirect.ok === true && pingDirect.apiVersion === '1', `live /api/cip30/ping answers ok apiVersion 1 (direct)`);
  await evalIn(popup.sessionId, `document.getElementById('test-button').click(); true`);
  const testStatus = await waitFor('popup Test connection status', 20000, async () => {
    const t = await evalIn(popup.sessionId, `document.getElementById('status').textContent`);
    return t && t !== 'Testing…' ? t : null;
  });
  check(testStatus === `Appliance reachable at ${base}`, `popup "Test connection" -> SW fetch /api/cip30/ping succeeds against the live wallet ("${testStatus}")`);
  const hostPermAfter = await evalIn(popup.sessionId, `chrome.permissions.contains({ origins: ['http://127.0.0.1/*'] })`);
  info(`optional host permission http://127.0.0.1/* granted after Test connection: ${hostPermAfter}`);
  await closeTarget(popup.targetId);

  // -------------------------------------------------------------------------
  // c) CIP-30 injection on the dApp page
  // -------------------------------------------------------------------------
  const dapp = await openPage(`${DAPP_ORIGIN}/`);
  await waitFor('dApp page + provider', 15000, async () =>
    evalIn(dapp.sessionId, `Boolean(window.cardano && window.cardano.daedalusBean)`)
  );
  const provider = await evalIn(
    dapp.sessionId,
    `(() => { const p = window.cardano.daedalusBean; return {
      name: p.name, icon: typeof p.icon === 'string' && p.icon.startsWith('data:image/svg+xml'), apiVersion: p.apiVersion,
      supportedExtensions: p.supportedExtensions, enable: typeof p.enable, isEnabled: typeof p.isEnabled,
      frozen: Object.isFrozen(p), keys: Object.keys(p).sort(), injectedFlag: window.__daedalusBeanInjected === true,
    }; })()`
  );
  check(provider.name === 'Daedalus Bean' && provider.icon && provider.apiVersion === '1',
    `window.cardano.daedalusBean has name/icon/apiVersion (name=${provider.name} apiVersion=${provider.apiVersion})`);
  check(Array.isArray(provider.supportedExtensions) && provider.supportedExtensions.some((e) => e && e.cip === 95),
    `supportedExtensions contains {cip:95} (${JSON.stringify(provider.supportedExtensions)})`);
  check(provider.enable === 'function' && provider.isEnabled === 'function', 'enable and isEnabled are functions');
  check(provider.frozen && provider.injectedFlag, 'provider object is frozen and inpage.js ran in the page world');
  const notEnabled = await callApi(dapp.sessionId, 'isEnabled0', 'window.cardano.daedalusBean.isEnabled()', 15000);
  check(notEnabled.value === false, `isEnabled() is false before approval (${JSON.stringify(notEnabled.value ?? notEnabled.error)})`);

  // -------------------------------------------------------------------------
  // d) Round trips against the live backend
  // -------------------------------------------------------------------------
  // Operator session: log into the wallet UI in this profile so the
  // appliance approval page can load and resolve requests.
  const wallet = await openPage(`${base}/`);
  await waitFor('LoginGate visible', 30000, async () =>
    evalIn(wallet.sessionId, `Boolean(document.getElementById('bean-daedalus-login-gate'))`)
  );
  await evalIn(
    wallet.sessionId,
    `(() => {
      const u = document.querySelector('#bean-daedalus-login-gate input[type="text"]');
      const p = document.querySelector('#bean-daedalus-login-gate input[type="password"]');
      const b = document.querySelector('#bean-daedalus-login-gate button[type="submit"]');
      u.value = ${JSON.stringify(USERNAME)}; p.value = ${JSON.stringify(PASSWORD)}; b.click();
    })()`
  );
  const boot = await waitFor('wallet UI booted after login', 120000, async () => {
    const state = await evalIn(
      wallet.sessionId,
      `({ auth: Boolean(window.__BEAN_ENV__?.authenticated), gate: Boolean(document.getElementById('bean-daedalus-login-gate')), pill: document.getElementById('bean-daedalus-network-switcher-trigger')?.textContent || '' })`
    );
    return state.auth && !state.gate && state.pill.includes('Mainnet') ? state : null;
  });
  check(Boolean(boot), `operator signed in via LoginGate DOM (pill="${boot.pill}")`);
  const cookies = await cdp.send('Storage.getCookies');
  const sessionCookie = (cookies.cookies || []).find((c) => c.name === 'bean_session');
  check(Boolean(sessionCookie?.httpOnly), 'bean_session cookie exists in the Chrome profile (HttpOnly)');
  const created = await evalIn(
    wallet.sessionId,
    `(async () => {
      const resp = await fetch('/v2/wallets', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-Daedalus-Request': '1' },
        body: JSON.stringify({ name: 'E2E Extension Wallet', mnemonic_sentence: ${JSON.stringify(mnemonic.split(' '))}, passphrase: ${JSON.stringify(WALLET_PASSPHRASE)}, address_pool_gap: 20 }),
      });
      const body = await resp.json().catch(() => ({}));
      return { status: resp.status, id: body.id || null };
    })()`
  );
  check(created.status === 200 && Boolean(created.id), `live wallet created via /v2/wallets (status ${created.status}, id ${created.id})`);
  // Park the wallet tab: its CIP-30 watcher would otherwise render a second
  // modal for every pending request; the approval page is what we verify.
  await cdp.send('Page.navigate', { url: 'about:blank' }, wallet.sessionId);

  // Also establish a Node-side operator cookie for harness-only requestStatus() inspection.
  const loginRes = await fetch(`${base}/api/bridge/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Daedalus-Request': '1' },
    body: JSON.stringify({ username: USERNAME, password: PASSWORD }),
  });
  const setCookie = loginRes.headers.get('set-cookie') || '';
  operatorCookie = setCookie.split(';')[0] || '';

  // enable() -> SW creates /api/cip30/requests entry + opens the approval page
  await startCall(dapp.sessionId, 'enable1', 'window.cardano.daedalusBean.enable().then((api) => { window.__api = api; return { ok: true, keys: Object.keys(api).sort(), hasCip95: Boolean(api.cip95) }; })');
  const approval1 = await waitApprovalPage('enable');
  check(approval1.url.startsWith(`${base}/cip30/approve?req=`) && Boolean(approval1.requestId), `SW opened the appliance approval page ${short(approval1.url, 100)}`);
  check(!approval1.dom.gate && !approval1.dom.error, `approval page loaded with the operator session (gate=${approval1.dom.gate} error="${approval1.dom.error}")`);
  check(approval1.dom.origin === DAPP_ORIGIN, `approval page shows the dApp origin (${approval1.dom.origin})`);
  check(/enable/i.test(approval1.dom.method), `approval page shows method enable ("${approval1.dom.method}")`);
  const pendingReq = await requestStatus(approval1.requestId);
  check(pendingReq.status === 'pending' && pendingReq.method === 'enable' && pendingReq.dAppOrigin === DAPP_ORIGIN,
    `GET /api/cip30/requests/<id> shows the SW-created pending enable request (status=${pendingReq.status} method=${pendingReq.method})`);
  await decide(approval1, 'cip30-approve');
  const enable1 = await awaitCall(dapp.sessionId, 'enable1');
  check(enable1.value?.ok === true, `enable() resolves with the API object after Approve (${short(enable1.value ?? enable1.error)})`);
  check(enable1.value?.hasCip95 === false, 'API without requested extensions carries no cip95 namespace');
  const approvedReq = await requestStatus(approval1.requestId);
  check(approvedReq.status === 'approved' && approvedReq.result?.enabled === true, `request ${approval1.requestId.slice(0, 8)}… is approved on the appliance`);
  const enabledNow = await callApi(dapp.sessionId, 'isEnabled1', 'window.cardano.daedalusBean.isEnabled()', 15000);
  check(enabledNow.value === true, 'isEnabled() is true after approval');
  // Approved enable returns a revocable grantToken that later cookie-less
  // direct() calls present as X-CIP30-Grant-Token.
  check(Boolean(directGrantToken),
    `approved enable issued a revocable grantToken for cookie-less calls (captured=${Boolean(directGrantToken)})`);

  // enable({extensions:[{cip:95}]}) -> upgrade needs a fresh approval
  await startCall(dapp.sessionId, 'enable95', 'window.cardano.daedalusBean.enable({ extensions: [{ cip: 95 }] }).then((api) => { window.__api = api; return { ok: true, hasCip95: Boolean(api.cip95), cip95Keys: api.cip95 ? Object.keys(api.cip95).sort() : [] }; })');
  const approval95 = await waitApprovalPage('enable cip95');
  check(/enable/i.test(approval95.dom.method) && approval95.dom.origin === DAPP_ORIGIN, `CIP-95 upgrade opened a second enable approval (${approval95.dom.method})`);
  await decide(approval95, 'cip30-approve');
  const enable95 = await awaitCall(dapp.sessionId, 'enable95');
  check(enable95.value?.ok === true && enable95.value.hasCip95 === true, `enable({extensions:[{cip:95}]}) resolves with api.cip95 (${short(enable95.value ?? enable95.error)})`);
  check(JSON.stringify(enable95.value?.cip95Keys) === JSON.stringify(['getPubDRepKey', 'getRegisteredPubStakeKeys', 'getUnregisteredPubStakeKeys', 'signData']),
    `api.cip95 exposes getPubDRepKey/getRegisteredPubStakeKeys/getUnregisteredPubStakeKeys/signData`);
  const extensions = await callApi(dapp.sessionId, 'getExtensions', 'window.__api.getExtensions()');
  const extDirect = await direct('getExtensions', {});
  check(JSON.stringify(extensions.value) === JSON.stringify([{ cip: 95 }]) && JSON.stringify(extDirect.body.result) === JSON.stringify([{ cip: 95 }]),
    `getExtensions -> [{cip:95}] via extension and direct fetch (${JSON.stringify(extensions.value)} / ${JSON.stringify(extDirect.body.result)})`);

  // Reads: extension vs direct fetch()
  const reads = [
    ['getNetworkId', 'window.__api.getNetworkId()', 'getNetworkId', {}],
    ['getUsedAddresses', 'window.__api.getUsedAddresses()', 'getUsedAddresses', { paginate: null }],
    ['getUnusedAddresses', 'window.__api.getUnusedAddresses()', 'getUnusedAddresses', {}],
    ['getChangeAddress', 'window.__api.getChangeAddress()', 'getChangeAddress', {}],
    ['getRewardAddresses', 'window.__api.getRewardAddresses()', 'getRewardAddresses', {}],
    ['getBalance', 'window.__api.getBalance()', 'getBalance', { cbor: null }],
    ['getUtxos', 'window.__api.getUtxos()', 'getUtxos', { amount: null, paginate: null }],
    ['getUtxos(paginate)', 'window.__api.getUtxos(undefined, { page: 0, limit: 5 })', 'getUtxos', { amount: null, paginate: { page: 0, limit: 5 } }],
    ['getCollateral', 'window.__api.getCollateral()', 'getCollateral', {}],
    ['cip95.getPubDRepKey', 'window.__api.cip95.getPubDRepKey()', 'cip95.getPubDRepKey', {}],
    ['cip95.getUnregisteredPubStakeKeys', 'window.__api.cip95.getUnregisteredPubStakeKeys()', 'cip95.getUnregisteredPubStakeKeys', {}],
    ['cip95.getRegisteredPubStakeKeys', 'window.__api.cip95.getRegisteredPubStakeKeys()', 'cip95.getRegisteredPubStakeKeys', {}],
  ];
  const readValues = {};
  for (const [label, expr, method, params] of reads) {
    const viaExt = await callApi(dapp.sessionId, `read:${label}`, expr, 30000);
    const viaFetch = await direct(method, params);
    readValues[label] = viaExt.value;
    const same = viaExt.error === undefined && viaFetch.status === 200 && JSON.stringify(viaExt.value) === JSON.stringify(viaFetch.body.result ?? null);
    check(same, `${label} via extension equals direct fetch (${short(viaExt.error ?? viaExt.value, 60)} vs ${short(viaFetch.body.result ?? viaFetch.body, 60)})`);
  }
  check(readValues.getNetworkId === 1, `getNetworkId is 1 on mainnet (${readValues.getNetworkId})`);
  check(Array.isArray(readValues.getUsedAddresses) && typeof readValues.getChangeAddress === 'string' && /^[0-9a-f]+$/.test(readValues.getChangeAddress),
    `address reads are hex (change address ${short(readValues.getChangeAddress, 24)})`);
  check(typeof readValues['cip95.getPubDRepKey'] === 'string' && /^[0-9a-f]{64}$/.test(readValues['cip95.getPubDRepKey']), 'cip95.getPubDRepKey is a 32-byte hex key');
  check(readValues.getUtxos === null && readValues['getUtxos(paginate)'] === null, 'getUtxos is null on the empty mock-node wallet (with and without paginate)');
  info('mock node holds no UTxOs, so getUtxos returns null before pagination; the {maxSize} pagination error is exercised on getUsedAddresses');
  const pageErr = await callApi(dapp.sessionId, 'paginateErr', 'window.__api.getUsedAddresses({ page: 0, limit: 101 })');
  const pageErrDirect = await direct('getUsedAddresses', { paginate: { page: 0, limit: 101 } });
  check(pageErr.error && pageErr.error.maxSize === 100 && pageErrDirect.status === 400 && pageErrDirect.body.maxSize === 100,
    `out-of-range paginate rejects with {maxSize:100} via extension and direct (${short(pageErr.error)} / ${pageErrDirect.status} ${short(pageErrDirect.body)})`);
  const pageOk = await callApi(dapp.sessionId, 'paginateOk', 'window.__api.getUsedAddresses({ page: 0, limit: 1 })');
  check(Array.isArray(pageOk.value) && pageOk.value.length <= 1, `paginate {page:0,limit:1} returns at most one address (${pageOk.value?.length})`);

  // signData via approval -> COSE {signature, key}
  const stakeAddr = readValues.getRewardAddresses?.[0];
  await startCall(dapp.sessionId, 'signData1', `window.__api.signData(${JSON.stringify(stakeAddr)}, 'aabbcc')`);
  const approvalSign = await waitApprovalPage('signData');
  check(/signData/i.test(approvalSign.dom.method) && /staking key/i.test(approvalSign.dom.summary), `signData approval names the staking key ("${short(approvalSign.dom.summary, 70)}")`);
  await decide(approvalSign, 'cip30-approve');
  const signData1 = await awaitCall(dapp.sessionId, 'signData1');
  const sig = signData1.value || {};
  let coseOk = false;
  try {
    const cbor = require('cbor');
    const [protectedBytes, , payload, signature] = cbor.decodeFirstSync(Buffer.from(sig.signature, 'hex'));
    const key = cbor.decodeFirstSync(Buffer.from(sig.key, 'hex'));
    const headers = cbor.decodeFirstSync(protectedBytes);
    const publicKey = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.get(-2).toString('base64url') }, format: 'jwk' });
    const signedBytes = cbor.encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]);
    coseOk = headers.get(1) === -8 && key.get(3) === -8 && headers.get('address').toString('hex') === stakeAddr &&
      payload.toString('hex') === 'aabbcc' && signature.length === 64 && verify(null, signedBytes, publicKey, signature);
  } catch (err) {
    info(`COSE decode failed: ${err.message}`);
  }
  check(typeof sig.signature === 'string' && typeof sig.key === 'string' && coseOk, `signData resolves {signature, key} as a COSE_Sign1 over aabbcc verified with Node Ed25519 (${short(signData1.error ?? Object.keys(sig))})`);
  await startCall(dapp.sessionId, 'signData2', `window.__api.signData(${JSON.stringify(stakeAddr)}, 'ddeeff')`);
  const approvalDecline = await waitApprovalPage('signData decline');
  await decide(approvalDecline, 'cip30-reject');
  const signData2 = await awaitCall(dapp.sessionId, 'signData2');
  check(signData2.error?.name === 'DataSignError' && signData2.error?.code === 3, `rejecting signData yields DataSignError UserDeclined code 3 (${short(signData2.error ?? signData2.value)})`);

  // signTx / submitTx negatives must fail closed with CIP-30 codes
  const badHex = await callApi(dapp.sessionId, 'signTxBadHex', `window.__api.signTx('zz')`);
  check(badHex.error?.name === 'APIError' && badHex.error?.code === -1, `signTx('zz') fails closed with APIError InvalidRequest -1 before any approval (${short(badHex.error ?? badHex.value)})`);
  const badPartial = await callApi(dapp.sessionId, 'signTxBadPartial', `window.__api.signTx(${JSON.stringify(CRAFTED_TX)}, 'yes')`);
  check(badPartial.error?.name === 'APIError' && badPartial.error?.code === -1, `signTx(tx, 'yes') rejects non-boolean partialSign with APIError -1 (${short(badPartial.error ?? badPartial.value)})`);
  await startCall(dapp.sessionId, 'signTxProof', `window.__api.signTx(${JSON.stringify(CRAFTED_TX)})`);
  const approvalTx = await waitApprovalPage('signTx');
  check(/signTx/i.test(approvalTx.dom.method), `signTx approval page opened (${approvalTx.dom.method})`);
  await decide(approvalTx, 'cip30-approve');
  const signTxProof = await awaitCall(dapp.sessionId, 'signTxProof');
  check(signTxProof.error?.name === 'TxSignError' && signTxProof.error?.code === 1, `approved signTx on a foreign input fails closed with TxSignError ProofGeneration 1 (${short(signTxProof.error ?? signTxProof.value)})`);
  const submitBad = await callApi(dapp.sessionId, 'submitBad', `window.__api.submitTx('nothex')`);
  check(submitBad.error?.name === 'APIError' && submitBad.error?.code === -1, `submitTx('nothex') fails closed with APIError -1 (${short(submitBad.error ?? submitBad.value)})`);
  await startCall(dapp.sessionId, 'submitDecline', `window.__api.submitTx(${JSON.stringify(CRAFTED_TX)})`);
  const approvalSubmit = await waitApprovalPage('submitTx');
  check(/submitTx/i.test(approvalSubmit.dom.method), `submitTx approval page opened (${approvalSubmit.dom.method})`);
  await decide(approvalSubmit, 'cip30-reject');
  const submitDecline = await awaitCall(dapp.sessionId, 'submitDecline');
  check(submitDecline.error?.name === 'TxSendError' && submitDecline.error?.code === 1, `rejected submitTx yields TxSendError Refused 1 (${short(submitDecline.error ?? submitDecline.value)})`);
  info('TxSendError Failure (2) is unreachable with --mock-node: the mock ledger accepts every submission');

  // Negative: spoofed origin header with no grantToken and no operator
  // cookie (Node fetch has no jar) must be rejected 401/403.
  {
    const spoofRes = await fetch(`${base}/api/cip30/getBalance`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Daedalus-Request': '1',
        'X-CIP30-DApp-Origin': 'https://spoofed-extension-e2e.example',
      },
      body: '{}',
    });
    check(spoofRes.status === 401 || spoofRes.status === 403,
      `spoofed X-CIP30-DApp-Origin without grantToken/cookie is rejected (${spoofRes.status})`);
  }

  // Revoke from the popup
  popup = await openPage(`chrome-extension://${extId}/popup.html`);
  await waitFor('popup lists the dApp origin', 15000, async () =>
    evalIn(popup.sessionId, `Array.from(document.querySelectorAll('#approved-origins li span')).some((s) => s.textContent === ${JSON.stringify(DAPP_ORIGIN)})`)
  );
  check(true, `popup lists ${DAPP_ORIGIN} under Connected dApps`);
  await evalIn(popup.sessionId, `Array.from(document.querySelectorAll('#approved-origins li')).find((li) => li.querySelector('span')?.textContent === ${JSON.stringify(DAPP_ORIGIN)})?.querySelector('button.revoke')?.click(); true`);
  const revokeStatus = await waitFor('revoke status', 15000, async () => {
    const t = await evalIn(popup.sessionId, `document.getElementById('status').textContent`);
    return t.startsWith('Revoked') ? t : null;
  });
  check(revokeStatus === `Revoked ${DAPP_ORIGIN}`, `popup Revoke -> "${revokeStatus}"`);
  const storageAfter = await evalIn(popup.sessionId, `chrome.storage.local.get(null)`);
  check(Array.isArray(storageAfter[STORAGE_APPROVED_ORIGINS]) && !storageAfter[STORAGE_APPROVED_ORIGINS].includes(DAPP_ORIGIN) &&
    JSON.stringify(storageAfter[STORAGE_ENABLED_EXTENSIONS]?.[DAPP_ORIGIN]) === '[]',
    `storage no longer approves the origin and its extensions are cleared`);
  await closeTarget(popup.targetId);
  const enabledAfter = await callApi(dapp.sessionId, 'isEnabledRevoked', 'window.cardano.daedalusBean.isEnabled()', 15000);
  check(enabledAfter.value === false, 'isEnabled() is false after revoke');
  const readAfter = await callApi(dapp.sessionId, 'readRevoked', 'window.__api.getNetworkId()');
  check(readAfter.error?.name === 'APIError' && readAfter.error?.code === -3, `read after revoke errors with APIError Refused -3 (${short(readAfter.error ?? readAfter.value)})`);

  // Zero-key invariant on the wire: nothing secret in any approval result.
  const allReqs = await Promise.all([approval1, approval95, approvalSign, approvalTx].map((a) => requestStatus(a.requestId)));
  const everything = JSON.stringify(allReqs) + JSON.stringify(readValues);
  check(!everything.includes(WALLET_PASSPHRASE) && !everything.includes(mnemonic), 'no passphrase or mnemonic material in any CIP-30 response');

  // -------------------------------------------------------------------------
  // e) CIP-45
  // -------------------------------------------------------------------------
  const extSources = ['manifest.json', 'background.js', 'content.js', 'inpage.js', 'popup.js', 'popup.html']
    .map((f) => readFileSync(join(unpackedDir, f), 'utf8')).join('\n');
  const advertisesCip45 = /cip[-_ ]?45|peerconnect|peerjs|web\+cardano/i.test(extSources) || provider.supportedExtensions.some((e) => e && e.cip === 45);
  check(!advertisesCip45, 'packaged extension does not advertise CIP-45 (README: CIP-30 only; PeerConnect lives in the appliance web app)');
  info('CIP-45 is out of scope for the extension; the appliance /cip45/connect page is covered by appliance-e2e-full.mjs');

  // SW health over the whole run
  const swErrorsAll = sessionErrors.get(swSession) || [];
  check(swErrorsAll.length === 0, `no service-worker exceptions or error logs during the run (${swErrorsAll.length ? short(swErrorsAll[0], 160) : 'none'})`);
  swErrors.push(...swErrorsAll);
} catch (err) {
  check(false, `fatal: ${err.message}`);
} finally {
  clearTimeout(watchdog);
  await cleanup();
}

function summaryAndExit() {
  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;
  console.log('');
  console.log(`[E2E] extension id: ${extId || 'n/a'}  SW target: ${swTargetUrl || 'n/a'}`);
  if (failed > 0) {
    for (const r of results.filter((x) => !x.ok)) console.log(`  - ${r.name}`);
    console.log(`[E2E] server log tail:\n${serverLog.slice(-2500)}`);
    console.log(`[E2E] chrome log tail:\n${chromeLog.split('\n').filter((l) => !/CVDisplayLink|trust_store_mac/.test(l)).join('\n').slice(-1200)}`);
  }
  console.log(`[E2E] ${passed} passed, ${failed} failed, ${results.length} total`);
  console.log(failed === 0 ? '[E2E] PASS — Chrome MV3 extension verified end to end in real headless Chrome' : `[E2E] FAIL — ${failed} check(s) failed`);
  process.exit(failed === 0 ? 0 : 1);
}
summaryAndExit();
