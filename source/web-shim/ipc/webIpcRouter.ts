import {
  COMPRESS_LOGS_CHANNEL,
  DOWNLOAD_LOGS_CHANNEL,
  ELECTRON_STORE_CHANNEL,
  GENERATE_ADDRESS_PDF_CHANNEL,
  GENERATE_CSV_CHANNEL,
  GENERATE_FILE_META_CHANNEL,
  GENERATE_PAPER_WALLET_CHANNEL,
  GENERATE_QRCODE_CHANNEL,
  GENERATE_VOTING_PDF_CHANNEL,
  GENERATE_WALLET_MIGRATION_REPORT_CHANNEL,
  GET_CARDANO_ADA_APP_CHANNEL,
  GET_CACHED_BACKEND_STATUS_CHANNEL,
  GET_DESKTOP_DIRECTORY_PATH_CHANNEL,
  GET_DISK_SPACE_STATUS_CHANNEL,
  GET_EXTENDED_PUBLIC_KEY_CHANNEL,
  GET_GPU_STATUS_CHANNEL,
  GET_HARDWARE_WALLET_CONNECTION_CHANNEL,
  GET_HARDWARE_WALLET_TRANSPORT_CHANNEL,
  GET_INIT_LEDGER_CONNECT_CHANNEL,
  GET_INIT_TREZOR_CONNECT_CHANNEL,
  GET_LOGS_CHANNEL,
  GET_STATE_DIRECTORY_PATH_CHANNEL,
  GET_SYSTEM_LOCALE_CHANNEL,
  GET_WASM_BINARY_CHANNEL,
  DERIVE_ADDRESS_CHANNEL,
  DERIVE_XPUB_CHANNEL,
  RESET_ACTION_TREZOR_CHANNEL,
  SHOW_ADDRESS_CHANNEL,
  SIGN_TRANSACTION_LEDGER_CHANNEL,
  SIGN_TRANSACTION_TREZOR_CHANNEL,
  WAIT_FOR_LEDGER_DEVICES,
  GOVERNANCE_DREP_ANCHOR_CHANNEL,
  INTROSPECT_ADDRESS_CHANNEL,
  MITHRIL_COMMAND_CHANNEL,
  OPEN_EXTERNAL_URL_CHANNEL,
  SHOW_OPEN_DIALOG_CHANNEL,
  SHOW_SAVE_DIALOG_CHANNEL,
} from '../../common/ipc/api';
import { handleStoreMessage } from '../storage/browserStorage';
import { shell } from '../electron-mock';
import {
  downloadLogsTarball,
  downloadText,
  exportAddressPdf,
  exportCsv,
  exportPaperWalletPdf,
  exportQrCode,
  exportVotingPdf,
  openFileViaDialog,
} from '../clientExport';
import { WebHardwareWalletBridge } from '../hw/WebHardwareWalletBridge';

type Handler = (payload: unknown) => Promise<unknown> | unknown;
type Subscriber = (payload: unknown) => Promise<unknown> | unknown;

const handlers = new Map<string, Handler>();
const subscribers = new Map<string, Set<Subscriber>>();

async function bridgeFetch(
  path: string,
  init: RequestInit = {}
): Promise<Response> {
  const headers: Record<string, string> = {
    'X-Daedalus-Request': '1',
    ...(init.headers as Record<string, string> | undefined),
  };
  const response = await fetch(path, {
    ...init,
    headers,
    credentials: 'same-origin',
  });
  if (response.status === 401) {
    window.dispatchEvent(
      new CustomEvent('bean-daedalus-auth-required')
    );
  }
  return response;
}

async function bridgeJson(path: string, init: RequestInit = {}): Promise<unknown> {
  const response = await bridgeFetch(path, init);
  if (!response.ok) {
    throw new Error(`Bridge request failed (${response.status}) ${path}`);
  }
  const text = await response.text();
  return text ? JSON.parse(text) : null;
}

const DISK_SPACE_FALLBACK = {
  isNotEnoughDiskSpace: false,
  diskSpaceRequired: '',
  diskSpaceMissing: '',
  diskSpaceRecommended: '',
  diskSpaceAvailable: '',
  hadNotEnoughSpaceLeft: false,
  diskSpaceAvailableRaw: 0,
  diskTotalSpaceRaw: 0,
  isError: false,
};

function register(channel: string, handler: Handler): void {
  handlers.set(channel, handler);
}

register(GET_CACHED_BACKEND_STATUS_CHANNEL, () =>
  bridgeJson('/api/bridge/status')
);

register(GET_DISK_SPACE_STATUS_CHANNEL, async () => {
  try {
    const data = await bridgeJson('/api/bridge/disk-space');
    return { ...DISK_SPACE_FALLBACK, ...(data as object) };
  } catch {
    return DISK_SPACE_FALLBACK;
  }
});

register(GET_LOGS_CHANNEL, () => ({ files: [], path: '' }));

register(COMPRESS_LOGS_CHANNEL, async () => {
  await downloadLogsTarball();
  return 'logs.tar.gz';
});

register(DOWNLOAD_LOGS_CHANNEL, async () => {
  await downloadLogsTarball();
  return undefined;
});

register(GET_GPU_STATUS_CHANNEL, () => ({
  '2d_canvas': 'enabled',
  flash_3d: 'enabled',
  flash_stage3d: 'enabled',
  flash_stage3d_baseline: 'enabled',
  gpu_compositing: 'enabled',
  multiple_raster_threads: 'enabled',
  native_gpu_memory_buffers: 'enabled',
  rasterization: 'enabled',
  video_decode: 'enabled',
  video_encode: 'enabled',
  vpx_decode: 'enabled',
  webgl: 'enabled',
  webgl2: 'enabled',
}));

register(GET_SYSTEM_LOCALE_CHANNEL, () =>
  navigator.language && navigator.language.toLowerCase().startsWith('ja')
    ? 'ja-JP'
    : 'en-US'
);

register(OPEN_EXTERNAL_URL_CHANNEL, async (payload) => {
  await shell.openExternal(String(payload));
  return undefined;
});

register(ELECTRON_STORE_CHANNEL, (payload) =>
  handleStoreMessage(payload as Parameters<typeof handleStoreMessage>[0])
);

register(INTROSPECT_ADDRESS_CHANNEL, async (payload) => {
  const input = (payload as { input: string }).input || '';
  return bridgeJson(`/v2/addresses/${encodeURIComponent(input)}`);
});

register(GOVERNANCE_DREP_ANCHOR_CHANNEL, (payload) =>
  bridgeJson('/api/bridge/anchor-fetch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  })
);

register(MITHRIL_COMMAND_CHANNEL, async (payload) => {
  await bridgeFetch('/api/bridge/commands', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return undefined;
});

register(GENERATE_CSV_CHANNEL, async (payload) => {
  await exportCsv(payload as Parameters<typeof exportCsv>[0]);
  return undefined;
});

register(GENERATE_QRCODE_CHANNEL, async (payload) => {
  await exportQrCode(payload as Parameters<typeof exportQrCode>[0]);
  return undefined;
});

register(GENERATE_ADDRESS_PDF_CHANNEL, async (payload) => {
  await exportAddressPdf(payload as Parameters<typeof exportAddressPdf>[0]);
  return undefined;
});

register(GENERATE_VOTING_PDF_CHANNEL, async (payload) => {
  await exportVotingPdf(payload as Parameters<typeof exportVotingPdf>[0]);
  return undefined;
});

register(GENERATE_PAPER_WALLET_CHANNEL, async (payload) => {
  await exportPaperWalletPdf(
    payload as Parameters<typeof exportPaperWalletPdf>[0]
  );
  return undefined;
});

register(GENERATE_WALLET_MIGRATION_REPORT_CHANNEL, async (payload) => {
  downloadText('wallet-migration-report.txt', JSON.stringify(payload ?? {}));
  return undefined;
});

register(SHOW_OPEN_DIALOG_CHANNEL, async (payload) => {
  return openFileViaDialog(
    (payload || {}) as Parameters<typeof openFileViaDialog>[0]
  );
});

register(SHOW_SAVE_DIALOG_CHANNEL, async (payload) => {
  const defaultPath = (payload as { defaultPath?: string } | undefined)
    ?.defaultPath;
  return { canceled: false, filePath: defaultPath || 'download' };
});

register(GENERATE_FILE_META_CHANNEL, (payload) => ({
  filePath: (payload as { filePath?: string } | undefined)?.filePath || '',
}));

register(GET_HARDWARE_WALLET_TRANSPORT_CHANNEL, (payload) =>
  WebHardwareWalletBridge.getTransport(
    payload as Parameters<typeof WebHardwareWalletBridge.getTransport>[0]
  )
);

register(GET_EXTENDED_PUBLIC_KEY_CHANNEL, (payload) =>
  WebHardwareWalletBridge.getExtendedPublicKey(
    payload as Parameters<
      typeof WebHardwareWalletBridge.getExtendedPublicKey
    >[0]
  )
);

register(GET_CARDANO_ADA_APP_CHANNEL, (payload) =>
  WebHardwareWalletBridge.getCardanoApp(
    payload as Parameters<typeof WebHardwareWalletBridge.getCardanoApp>[0]
  )
);

register(GET_HARDWARE_WALLET_CONNECTION_CHANNEL, () =>
  WebHardwareWalletBridge.connect()
);

register(SIGN_TRANSACTION_LEDGER_CHANNEL, (payload) =>
  WebHardwareWalletBridge.signTransactionLedger(
    payload as Parameters<
      typeof WebHardwareWalletBridge.signTransactionLedger
    >[0]
  )
);

register(SIGN_TRANSACTION_TREZOR_CHANNEL, (payload) =>
  WebHardwareWalletBridge.signTransactionTrezor(payload)
);

register(GET_INIT_TREZOR_CONNECT_CHANNEL, () =>
  WebHardwareWalletBridge.initTrezor()
);

register(GET_INIT_LEDGER_CONNECT_CHANNEL, () =>
  WebHardwareWalletBridge.initLedger()
);

register(DERIVE_XPUB_CHANNEL, (payload) =>
  WebHardwareWalletBridge.deriveXpub(
    payload as Parameters<typeof WebHardwareWalletBridge.deriveXpub>[0]
  )
);

register(DERIVE_ADDRESS_CHANNEL, (payload) =>
  WebHardwareWalletBridge.deriveAddress(
    payload as Parameters<typeof WebHardwareWalletBridge.deriveAddress>[0]
  )
);

register(SHOW_ADDRESS_CHANNEL, async (payload) => {
  await WebHardwareWalletBridge.showAddress(
    payload as Parameters<typeof WebHardwareWalletBridge.showAddress>[0]
  );
  return undefined;
});

register(RESET_ACTION_TREZOR_CHANNEL, async () => {
  await WebHardwareWalletBridge.resetTrezorAction();
  return undefined;
});

register(WAIT_FOR_LEDGER_DEVICES, () =>
  WebHardwareWalletBridge.waitForDevices()
);

register(GET_STATE_DIRECTORY_PATH_CHANNEL, () => '');
register(GET_DESKTOP_DIRECTORY_PATH_CHANNEL, () => '');
register(GET_WASM_BINARY_CHANNEL, () => '');
register('SHOW_UI_PART_CHANNEL', () => undefined);
register('TOGGLE_UI_PART_CHANNEL', () => undefined);
register('OPEN_LOCAL_DIRECTORY_CHANNEL', () => undefined);
register('SUBMIT_BUG_REPORT_REQUEST_CHANNEL', () => undefined);
register('REBUILD_APP_MENU_CHANNEL', () => undefined);
register('EXPORT_WALLETS_CHANNEL', () => ({ wallets: [], errors: '' }));
register('REQUEST_DOWNLOAD', () => ({}));
register('RESUME_DOWNLOAD', () => undefined);
register('DELETE_DOWNLOADED_FILE', () => undefined);
register('GET_DOWNLOAD_LOCAL_DATA', () => ({}));
register('GET_DOWNLOADS_LOCAL_DATA', () => ({}));
register('CLEAR_DOWNLOAD_LOCAL_DATA', () => ({}));
register('CHECK_FILE_EXISTS', () => false);
register('MANAGE_APP_UPDATE', () => ({
  status: 'error',
  data: { message: 'App self-update is not supported in the browser' },
}));
register('SET_STATE_SNAPSHOT_LOG_CHANNEL', () => undefined);
register('LOAD_ASSET_CHANNEL', () => '');
register('TOGGLE_RTS_FLAGS_MODE_CHANNEL', () => undefined);
register('DEVICE_NOT_CONNECTED', () => undefined);
register('VALIDATE_CHAIN_STORAGE_CHANNEL', () => ({
  isValid: false,
  reason: 'unknown',
}));
register('CONFIRM_CHAIN_STORAGE_CHANNEL', () => undefined);
register('MITHRIL_PROGRESS_CHANNEL', () => undefined);
register('MITHRIL_STATUS_CHANNEL', () => undefined);

export async function invoke(channel: string, payload: unknown): Promise<unknown> {
  const handler = handlers.get(channel);
  if (!handler) {
    return undefined;
  }
  return handler(payload);
}

const lastEvents = new Map<string, unknown>();

export function subscribe(channel: string, handler: Subscriber): () => void {
  const set = subscribers.get(channel) || new Set();
  set.add(handler);
  subscribers.set(channel, set);
  if (lastEvents.has(channel)) {
    const cached = lastEvents.get(channel);
    Promise.resolve()
      .then(() => handler(cached))
      .catch(() => {});
  } else if (channel === 'WALLET_PORT_CHANNEL') {
    const port =
      Number(window.location.port) ||
      (window.location.protocol === 'https:' ? 443 : 80);
    const synthetic = { port, ca: [], cert: [], key: [] };
    lastEvents.set(channel, synthetic);
    Promise.resolve()
      .then(() => handler(synthetic))
      .catch(() => {});
  }
  return () => {
    set.delete(handler);
  };
}

export function dispatch(channel: string, payload: unknown): void {
  lastEvents.set(channel, payload);
  const set = subscribers.get(channel);
  if (!set) {
    return;
  }
  set.forEach((handler) => {
    try {
      const result = handler(payload);
      if (result instanceof Promise) {
        result.catch(() => {});
      }
    } catch {
      // Subscriber errors must not break SSE dispatch.
    }
  });
}

let eventSource: EventSource | null = null;

export function startSseBridge(): void {
  if (eventSource) {
    return;
  }
  eventSource = new EventSource('/api/bridge/events', {
    withCredentials: true,
  });
  eventSource.addEventListener('wallet_port', (event) => {
    try {
      const data = JSON.parse((event as MessageEvent).data) as {
        port?: number;
        walletPort?: number;
        ca?: number[];
        cert?: number[];
        key?: number[];
      };
      const port =
        data.port ||
        data.walletPort ||
        Number(window.location.port) ||
        (window.location.protocol === 'https:' ? 443 : 80);
      dispatch('WALLET_PORT_CHANNEL', {
        port,
        ca: data.ca || [],
        cert: data.cert || [],
        key: data.key || [],
      });
    } catch {
      // Ignore malformed SSE frames.
    }
  });
  eventSource.addEventListener('node_startup_status', (event) => {
    try {
      const data = JSON.parse((event as MessageEvent).data) as {
        phase?: string;
        nodeStartupPhase?: string;
      };
      dispatch('NODE_STARTUP_STATUS_CHANNEL', {
        phase: data.phase || data.nodeStartupPhase || 'ready',
      });
    } catch {
      // Ignore malformed SSE frames.
    }
  });
  eventSource.addEventListener('node_block_sync_progress', (event) => {
    try {
      const data = JSON.parse((event as MessageEvent).data) as {
        kind?: string;
        progress?: number;
      };
      if (data.kind) {
        dispatch('NODE_BLOCK_SYNC_PROGRESS_CHANNEL', {
          kind: data.kind,
          progress: data.progress ?? 0,
        });
      }
    } catch {
      // Ignore malformed SSE frames.
    }
  });
  eventSource.addEventListener('watchdog_stopped', () => {
    dispatch('WATCHDOG_STOPPED_CHANNEL', undefined);
  });
  eventSource.onmessage = (event) => {
    try {
      const parsed = JSON.parse(event.data) as {
        channel: string;
        payload: unknown;
      };
      if (parsed && typeof parsed.channel === 'string') {
        dispatch(parsed.channel, parsed.payload);
      }
    } catch {
      // Ignore malformed SSE frames.
    }
  };
}

export function stopSseBridge(): void {
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }
}
