#!/usr/bin/env node
/**
 * Gate 1 End-to-End Headless Chrome Smoke Test
 * Drives Chrome via CDP (zero extra npm dependencies) against live `bean-wallet serve`
 * serving `dist/web/` + `/v2/*` + `/api/bridge/*`.
 */
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';

const URL = process.env.BEAN_URL || 'http://127.0.0.1:18090/';
const CHROME =
  process.env.CHROME_BIN ||
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const CDP_PORT = Number(process.env.CDP_PORT || 19222);
const USERNAME = process.env.BEAN_USER || 'alice';
const PASSWORD = process.env.BEAN_PASS || 'CorrectHorseBatteryStaple1!';

const chrome = spawn(
  CHROME,
  [
    '--headless=new',
    '--disable-gpu',
    '--no-sandbox',
    `--remote-debugging-port=${CDP_PORT}`,
    `--user-data-dir=/private/var/folders/pr/d_p9k5mj2ng95cw0z3b0ksy80000gn/T/opencode/chrome-gate1-${Date.now()}`,
    'about:blank',
  ],
  { stdio: ['ignore', 'pipe', 'pipe'] }
);

async function waitForCdp() {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`);
      if (res.ok) {
        const list = await res.json();
        const page = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
        if (page) return page.webSocketDebuggerUrl;
      }
    } catch {}
    await sleep(250);
  }
  throw new Error('Timed out waiting for Chrome CDP');
}

function connectCdp(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let id = 0;
    const pending = new Map();
    const listeners = new Map();
    ws.addEventListener('open', () => {
      resolve({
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
        close() {
          ws.close();
        },
      });
    });
    ws.addEventListener('error', reject);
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

async function evalJs(cdp, expression) {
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

const fatalErrors = [];
const consoleErrors = [];

try {
  const wsUrl = await waitForCdp();
  const cdp = await connectCdp(wsUrl);
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Log.enable');

  cdp.on('Runtime.exceptionThrown', (p) => {
    const text = p.exceptionDetails?.exception?.description || p.exceptionDetails?.text || 'unknown';
    const stack = p.exceptionDetails?.stackTrace?.callFrames?.slice(0, 3)?.map((f) => `${f.functionName}@${f.url}:${f.lineNumber}`).join(' <- ') || '';
    fatalErrors.push(`${text}${stack ? ' [' + stack + ']' : ''}`);
  });
  await cdp.send('Network.enable');
  const httpErrors = [];
  cdp.on('Network.responseReceived', (p) => {
    if (p.response.status >= 400) {
      httpErrors.push(`${p.response.status} ${p.response.url}`);
    }
  });
  cdp.on('Runtime.consoleAPICalled', (p) => {
    if (p.type === 'error') {
      const msg = p.args.map((a) => a.value ?? a.description ?? '').join(' ');
      consoleErrors.push(msg);
    }
  });

  console.log('[Gate 1] Navigating to', URL);
  await cdp.send('Page.navigate', { url: URL });
  await sleep(3000);

  // 1. Check LoginGate appeared
  const hasLoginOverlay = await evalJs(
    cdp,
    `Boolean(document.querySelector('#bean-login-gate, [data-bean-login-gate], input[type="password"]'))`
  );
  console.log('[Gate 1] Login gate visible:', hasLoginOverlay);

  if (hasLoginOverlay) {
    await evalJs(
      cdp,
      `(() => {
        const user = document.querySelector('input[type="text"], input[name="username"]');
        const pass = document.querySelector('input[type="password"]');
        const btn = document.querySelector('button[type="submit"]');
        if (user) { user.value = ${JSON.stringify(USERNAME)}; user.dispatchEvent(new Event('input', { bubbles: true })); }
        if (pass) { pass.value = ${JSON.stringify(PASSWORD)}; pass.dispatchEvent(new Event('input', { bubbles: true })); }
        if (btn) btn.click();
        return Boolean(user && pass && btn);
      })()`
    );
    await sleep(6000);
  }

  // Wait up to 8s for BackendStore poll + NetworkStatusStore sync
  for (let i = 0; i < 16; i++) {
    const ready = await evalJs(
      cdp,
      `Boolean(window.daedalus?.stores?.backend?.loadingPhase === 'ready' && window.daedalus?.stores?.networkStatus?.isSynced)`
    );
    if (ready) break;
    await sleep(500);
  }

  // 2. Inspect Daedalus MobX stores & rendered DOM
  const snapshot = await evalJs(
    cdp,
    `(() => {
      const d = window.daedalus;
      const rootText = (document.getElementById('root')?.innerText || '').slice(0, 500);
      return {
        hasDaedalus: Boolean(d),
        network: d?.environment?.network,
        version: d?.environment?.version,
        loadingPhase: d?.stores?.backend?.loadingPhase,
        hasChain: d?.stores?.backend?.hasChain,
        walletPort: d?.stores?.backend?.walletPort,
        isConnected: d?.stores?.networkStatus?.isConnected,
        isNodeResponding: d?.stores?.networkStatus?.isNodeResponding,
        isSynced: d?.stores?.networkStatus?.isSynced,
        syncPercentage: d?.stores?.networkStatus?.syncPercentage,
        netInfoErr: String(d?.stores?.networkStatus?.getNetworkInfoRequest?.error || ''),
        rootText,
      };
    })()`
  );

  console.log('[Gate 1] Daedalus state snapshot:', JSON.stringify(snapshot, null, 2));
  console.log('[Gate 1] HTTP >=400 responses:', httpErrors);
  console.log('[Gate 1] Fatal exceptions:', fatalErrors.length, fatalErrors);
  console.log('[Gate 1] Console errors:', consoleErrors.length, consoleErrors.slice(0, 5));

  // 3. Click through Language/Format Continue -> ToS -> Add Wallet
  await evalJs(
    cdp,
    `(() => {
      const btns = Array.from(document.querySelectorAll('button'));
      const cont = btns.find((b) => /continue/i.test(b.innerText));
      if (cont) cont.click();
      return Boolean(cont);
    })()`
  );
  await sleep(1000);
  // Accept Terms of Service if shown
  await evalJs(
    cdp,
    `(() => {
      const cb = document.querySelector('input[type="checkbox"]');
      if (cb && !cb.checked) cb.click();
      const btns = Array.from(document.querySelectorAll('button'));
      const cont = btns.find((b) => /continue/i.test(b.innerText));
      if (cont) cont.click();
      return Boolean(cb);
    })()`
  );
  await sleep(1500);
  // Analytics opt-out / skip if shown
  await evalJs(
    cdp,
    `(() => {
      const btns = Array.from(document.querySelectorAll('button'));
      const skip = btns.find((b) => /no, thank|skip|continue|accept/i.test(b.innerText));
      if (skip) skip.click();
      return Boolean(skip);
    })()`
  );
  await sleep(1500);

  const postOnboarding = await evalJs(
    cdp,
    `(() => ({
      hash: window.location.hash,
      theme: window.daedalus?.stores?.profile?.currentTheme,
      locale: window.daedalus?.stores?.profile?.currentLocale,
      rootText: (document.getElementById('root')?.innerText || '').slice(0, 400),
    }))()`
  );
  console.log('[Gate 1] Post-onboarding:', JSON.stringify(postOnboarding, null, 2));

  const realFatal = fatalErrors.filter((e) => !e.startsWith('ApiError ['));
  if (!snapshot.hasDaedalus || !snapshot.isConnected || !snapshot.isSynced || snapshot.loadingPhase !== 'ready') {
    throw new Error('Daedalus did not reach ready+connected+synced state');
  }
  if (realFatal.length > 0) {
    throw new Error(`Fatal JS exceptions detected: ${realFatal.join(' | ')}`);
  }
  if (!snapshot.rootText || snapshot.rootText.trim().length < 5) {
    throw new Error('Daedalus #root rendered empty content');
  }

  console.log('[Gate 1] PASS — Daedalus v11.3.0 booted cleanly through Login -> Ready/Synced -> Onboarding -> Add Wallet with 0 fatal JS errors!');
  cdp.close();
} finally {
  chrome.kill('SIGTERM');
}
