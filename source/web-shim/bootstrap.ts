import type { Environment } from '../common/types/environment.types';
import logger from './logger-shim';
import { ipcRenderer } from './electron-mock';
import { startSseBridge } from './ipc/webIpcRouter';
import { mountIfNeeded, showUserBadge } from './auth/LoginGate';
import { mountSovereignSnapshotBanner } from './ui/SovereignSnapshotBanner';
import { mountNetworkSwitcher } from './network/NetworkSwitcher';
import {
  mountCip30ApprovalPage,
  mountCip30Watcher,
} from './cip30/Cip30ApprovalModal';
import {
  Cip45PeerConnect,
  mountPeerConnectPage,
  buildCip45PairingUri,
  createApplianceCip45PeerConnect,
  parseCip45PairingUri,
} from './cip45/Cip45PeerConnect';
import { mountApplianceUpdateBanner } from './ui/ApplianceUpdateBanner';
import { mountTailscaleSetupPanel } from './ui/TailscaleSetupPanel';

/**
 * Synchronous browser bootstrap for the Daedalus web SPA. Must be the
 * first entry in the webpack bundle so `global.*` is populated before
 * MobX stores and AdaApi instantiate.
 */

function environmentDefaults(): Environment {
  return {
    network: 'mainnet',
    apiVersion: '1.0.0',
    nodeVersion: 'dev',
    current: 'production',
    isDev: false,
    isTest: false,
    isProduction: true,
    isMainnet: true,
    isStaging: false,
    isTestnet: false,
    isAlonzoPurple: false,
    isVasilDev: false,
    isPreprod: false,
    isPreview: false,
    isShelleyQA: false,
    isSelfnode: false,
    isDevelopment: false,
    build: 'web',
    buildNumber: 'web',
    platform: 'linux',
    platformVersion: '',
    mainProcessID: '',
    rendererProcessID: '',
    os: 'Linux',
    system: '',
    cpu: [],
    ram: 0,
    hasMetHardwareRequirements: true,
    installerVersion: 'web',
    version: '11.3.0',
    isWindows: false,
    isMacOS: false,
    isLinux: true,
    isAppleSilicon: false,
    isBlankScreenFixActive: false,
    keepLocalClusterRunning: false,
    analyticsFeatureEnabled: true,
    votingVisibleOverride: true,
  };
}

class HttpsAgentStub {
  constructor() {
    // Browser has no TLS sockets; fetch() handles transport.
  }
}

function nodeRequestStub(_options?: unknown, cb?: (res: unknown) => void) {
  const listeners = new Map<string, Array<(...args: unknown[]) => void>>();
  const emit = (event: string, ...args: unknown[]) => {
    const fns = listeners.get(event) || [];
    fns.forEach((fn) => {
      try {
        fn(...args);
      } catch {}
    });
  };
  const req = {
    on(event: string, fn: (...args: unknown[]) => void) {
      const list = listeners.get(event) || [];
      list.push(fn);
      listeners.set(event, list);
      return req;
    },
    write() {
      return true;
    },
    abort() {},
    destroy() {},
    setTimeout() {
      return req;
    },
    end() {
      const resListeners = new Map<string, Array<(...args: unknown[]) => void>>();
      const res = {
        statusCode: 200,
        statusMessage: 'OK',
        headers: { 'content-type': 'application/json' },
        on(event: string, fn: (...args: unknown[]) => void) {
          const list = resListeners.get(event) || [];
          list.push(fn);
          resListeners.set(event, list);
          return res;
        },
        setEncoding() {},
      };
      Promise.resolve().then(() => {
        if (typeof cb === 'function') cb(res);
        emit('response', res);
        (resListeners.get('data') || []).forEach((fn) => fn('{}'));
        (resListeners.get('end') || []).forEach((fn) => fn());
      });
    },
  };
  return req;
}

function bootstrap(): void {
  const serverEnv = (window as Window & { __BEAN_ENV__?: object })
    .__BEAN_ENV__ as
    | Partial<Environment> & { buildLabel?: string }
    | undefined;

  const environment: Environment = {
    ...environmentDefaults(),
    ...(serverEnv || {}),
  };

  const globals = globalThis as unknown as Record<string, unknown>;
  globals.environment = environment;
  globals.os = { platform: 'linux' };
  globals.isFlight = false;
  globals.legacyStateDir = '';
  globals.smashUrl = '';
  globals.buildLabel =
    serverEnv?.buildLabel || 'Bean Daedalus Web 11.3.0';
  globals.electronLog = logger;
  globals.ipcRenderer = ipcRenderer;
  globals.https = { Agent: HttpsAgentStub, request: nodeRequestStub };
  globals.http = { Agent: HttpsAgentStub, request: nodeRequestStub };

  const env = (window as Window & { __BEAN_ENV__?: object }).__BEAN_ENV__ as
    | { authRequired?: boolean; authenticated?: boolean }
    | undefined;
  const isAuthenticated = Boolean(
    env?.authenticated || !env?.authRequired
  );

  if (window.location.pathname === '/cip45/connect') {
    if (isAuthenticated) mountPeerConnectPage();
    else mountIfNeeded();
    return;
  }
  if (window.location.pathname === '/cip30/approve') {
    if (isAuthenticated) void mountCip30ApprovalPage();
    else mountIfNeeded(); // Successful login reloads this exact URL.
    return;
  }

  if (isAuthenticated) {
    startSseBridge();
    mountCip30Watcher();
    if (env?.authenticated) {
      showUserBadge();
    }
  }
  // CIP-45 peer-connect surface for extension-free browsers (Safari/iOS):
  // pairing helpers + appliance-backed peer factory, no keys involved.
  (window as Window & { __beanCip45?: unknown }).__beanCip45 = {
    Cip45PeerConnect,
    buildPairingUri: buildCip45PairingUri,
    parsePairingUri: parseCip45PairingUri,
    createAppliancePeerConnect: createApplianceCip45PeerConnect,
  };
  mountIfNeeded();
  mountSovereignSnapshotBanner();
  mountNetworkSwitcher();
  mountApplianceUpdateBanner();
  mountTailscaleSetupPanel();

  window.addEventListener('bean-daedalus-authenticated', () => {
    startSseBridge();
    mountCip30Watcher();
  });
}

bootstrap();
if (!['/cip30/approve', '/cip45/connect'].includes(window.location.pathname)) {
  require('../renderer/index');
}
