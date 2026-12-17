/**
 * Clean browser hardware-wallet bridge (Phase 1: capability detection +
 * explicit stubs; Phase 4: real Ledger / Trezor transports).
 *
 * Ledger: requires Chromium WebHID/WebUSB. Safari and Firefox have no
 * WebHID, so the bridge reports an explicit hint instead of failing silently.
 * Trezor: reached through @trezor/connect-web (Trezor Suite / Bridge on the
 * client machine); hook points below are wired in Phase 4.
 */

export type HardwareWalletKind = 'ledger' | 'trezor';

export type HardwareWalletCapabilities = {
  ledger: {
    supported: boolean;
    transport: 'webhid' | 'webusb' | null;
    hint?: string;
  };
  trezor: {
    supported: boolean;
    hint?: string;
  };
};

function detectLedgerTransport(): 'webhid' | 'webusb' | null {
  const nav = navigator as Navigator & {
    hid?: unknown;
    usb?: unknown;
  };
  if ('hid' in nav && nav.hid) {
    return 'webhid';
  }
  if ('usb' in nav && nav.usb) {
    return 'webusb';
  }
  return null;
}

function isChromiumHint(): string {
  const ua = navigator.userAgent || '';
  if (/Safari\//.test(ua) && !/Chrome\//.test(ua)) {
    return 'Ledger requires Chromium (Chrome/Edge/Brave) with WebHID enabled. Safari is not supported.';
  }
  if (/Firefox\//.test(ua)) {
    return 'Ledger requires Chromium (Chrome/Edge/Brave) with WebHID enabled. Firefox is not supported.';
  }
  return 'Ledger requires Chromium with WebHID or WebUSB support.';
}

export function getHardwareWalletCapabilities(): HardwareWalletCapabilities {
  const transport = detectLedgerTransport();
  const ledgerSupported = transport !== null;

  const trezorSupported =
    typeof window !== 'undefined' &&
    (window as Window & { TrezorConnect?: unknown }).TrezorConnect !==
      undefined;

  return {
    ledger: {
      supported: ledgerSupported,
      transport,
      hint: ledgerSupported ? undefined : isChromiumHint(),
    },
    trezor: {
      supported: trezorSupported,
      hint: trezorSupported
        ? undefined
        : 'Trezor Connect Web not loaded; enable Trezor Suite / Bridge in the browser (Phase 4).',
    },
  };
}

export const WEB_HARDWARE_WALLET_CHANNELS = [
  'GET_HARDWARE_WALLET_TRANSPORT_CHANNEL',
  'GET_EXTENDED_PUBLIC_KEY_CHANNEL',
  'GET_CARDANO_ADA_APP_CHANNEL',
  'GET_HARDWARE_WALLET_CONNECTION_CHANNEL',
  'SIGN_TRANSACTION_LEDGER_CHANNEL',
  'SIGN_TRANSACTION_TREZOR_CHANNEL',
  'GET_INIT_TREZOR_CONNECT_CHANNEL',
  'GET_INIT_LEDGER_CONNECT_CHANNEL',
  'DERIVE_XPUB_CHANNEL',
  'RESET_ACTION_TREZOR_CHANNEL',
  'DERIVE_ADDRESS_CHANNEL',
  'SHOW_ADDRESS_CHANNEL',
  'WAIT_FOR_LEDGER_DEVICES',
] as const;

function notAvailable(message: string): never {
  throw new Error(message);
}

export const WebHardwareWalletBridge = {
  getCapabilities: getHardwareWalletCapabilities,

  async initLedger(): Promise<void> {
    const capabilities = getHardwareWalletCapabilities();
    if (!capabilities.ledger.supported) {
      notAvailable(capabilities.ledger.hint || 'Ledger not supported');
    }
    // Phase 4: instantiate @ledgerhq/hw-transport-webhid / webusb here.
  },

  async initTrezor(): Promise<void> {
    const capabilities = getHardwareWalletCapabilities();
    if (!capabilities.trezor.supported) {
      notAvailable(capabilities.trezor.hint || 'Trezor not supported');
    }
    // Phase 4: initialize @trezor/connect-web here.
  },

  async getTransport(): Promise<never> {
    return notAvailable('Hardware wallet transport is not available in Phase 1');
  },

  async getExtendedPublicKey(): Promise<never> {
    return notAvailable('Hardware wallet is not available in Phase 1');
  },

  async getCardanoApp(): Promise<never> {
    return notAvailable('Hardware wallet is not available in Phase 1');
  },

  async connect(): Promise<never> {
    return notAvailable('Hardware wallet is not available in Phase 1');
  },

  async signTransactionLedger(): Promise<never> {
    return notAvailable('Hardware wallet signing is not available in Phase 1');
  },

  async signTransactionTrezor(): Promise<never> {
    return notAvailable('Hardware wallet signing is not available in Phase 1');
  },

  async deriveXpub(): Promise<never> {
    return notAvailable('Hardware wallet is not available in Phase 1');
  },

  async deriveAddress(): Promise<never> {
    return notAvailable('Hardware wallet is not available in Phase 1');
  },

  async showAddress(): Promise<void> {
    // Phase 4: confirm address on device.
  },

  async resetTrezorAction(): Promise<void> {
    // Phase 4: reset Trezor Connect state.
  },

  async waitForDevices(): Promise<never> {
    return notAvailable('Hardware wallet is not available in Phase 1');
  },
};
