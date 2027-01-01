/**
 * Browser hardware-wallet bridge (Phase 4).
 *
 * Ledger runs browser-locally over WebHID (preferred) or WebUSB against the
 * device plugged into the workstation. Trezor runs through TrezorConnect
 * (window.TrezorConnect, or a dynamic import) talking to the local Trezor
 * Suite / Bridge on the client machine. Nothing touches USB on the ROCK Pi:
 * the Pi only ever sees wallet RPC over the authenticated bridge.
 *
 * Ledger framing: HID packets are 64 bytes — channel 0x0101 (2 bytes),
 * tag 0x05 (1 byte), payload length (2 bytes, big-endian), then up to
 * 59 bytes of APDU per packet.
 */

import type {
  deriveAddressRendererRequest,
  showAddressRendererRequest,
} from '../../common/ipc/api';
import type {
  HardwareWalletCardanoAdaAppResponse,
  HardwareWalletExtendedPublicKeyRequest,
  HardwareWalletExtendedPublicKeyResponse,
  HardwareWalletTransportDeviceRequest,
  HardwareWalletTransportDeviceResponse,
  LedgerDevicePayload,
  LedgerSignTransactionRequest,
  LedgerSignTransactionResponse,
} from '../../common/types/hardware-wallets.types';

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

export const LEDGER_VENDOR_ID = 0x2c97;
export const LEDGER_HID_CHANNEL = 0x0101;
export const LEDGER_HID_TAG = 0x05;
export const LEDGER_HID_PACKET_SIZE = 64;
export const LEDGER_HID_HEADER_SIZE = 5;

const CLA_CARDANO = 0xd7;
const INS_GET_VERSION = 0x00;
const INS_GET_EXTENDED_PUBLIC_KEY = 0x10;
const INS_DERIVE_ADDRESS = 0x11;
const P1_DERIVE_ADDRESS_RETURN = 0x00;
const P1_DERIVE_ADDRESS_DISPLAY = 0x01;
const SW_OK = 0x9000;
const HARDENED = 0x80000000;

type NavigatorWithHw = Navigator & {
  hid?: WebHidLike;
  usb?: WebUsbLike;
};

type WebHidLike = {
  getDevices: () => Promise<Array<HidDeviceLike>>;
  /* WebHID resolves requestDevice to the picked devices (empty when the
   * picker is dismissed). Single-device resolutions are tolerated for
   * test doubles that predate the array shape. */
  requestDevice: (options: {
    filters: Array<{ vendorId: number }>;
  }) => Promise<Array<HidDeviceLike> | HidDeviceLike | null>;
  addEventListener?: (type: string, listener: (event: unknown) => void) => void;
  removeEventListener?: (
    type: string,
    listener: (event: unknown) => void
  ) => void;
};

type WebUsbLike = {
  getDevices: () => Promise<Array<UsbDeviceLike>>;
  requestDevice: (options: {
    filters: Array<{ vendorId: number }>;
  }) => Promise<UsbDeviceLike>;
  addEventListener?: (type: string, listener: (event: unknown) => void) => void;
  removeEventListener?: (
    type: string,
    listener: (event: unknown) => void
  ) => void;
};

export type HidDeviceLike = {
  vendorId: number;
  productId: number;
  productName?: string;
  opened?: boolean;
  open: () => Promise<unknown>;
  close: () => Promise<unknown>;
  sendReport: (reportId: number, data: Uint8Array) => Promise<unknown>;
  addEventListener: (
    type: string,
    listener: (event: { data: DataView }) => void
  ) => void;
  removeEventListener?: (
    type: string,
    listener: (event: { data: DataView }) => void
  ) => void;
};

export type UsbDeviceLike = {
  vendorId: number;
  productId: number;
  productName?: string;
  opened?: boolean;
  open: () => Promise<unknown>;
  close: () => Promise<unknown>;
  selectConfiguration?: (configurationValue: number) => Promise<unknown>;
  claimInterface?: (interfaceNumber: number) => Promise<unknown>;
  transferOut: (
    endpointNumber: number,
    data: BufferSource
  ) => Promise<unknown>;
  transferIn: (
    endpointNumber: number,
    transferLength: number
  ) => Promise<{ data?: DataView | null }>;
  addEventListener?: (type: string, listener: (event: unknown) => void) => void;
  removeEventListener?: (
    type: string,
    listener: (event: unknown) => void
  ) => void;
};

function getNavigator(): NavigatorWithHw | undefined {
  return typeof navigator === 'undefined'
    ? undefined
    : (navigator as NavigatorWithHw);
}

function detectLedgerTransport(): 'webhid' | 'webusb' | null {
  const nav = getNavigator();
  if (!nav) return null;
  if (nav.hid) return 'webhid';
  if (nav.usb) return 'webusb';
  return null;
}

function ledgerUnsupportedHint(): string {
  const ua = getNavigator()?.userAgent || '';
  let browser = 'This browser';
  if (/Firefox\//.test(ua)) {
    browser = 'Firefox';
  } else if (
    /Safari\//.test(ua) &&
    !/Chrome\//.test(ua) &&
    !/Chromium/.test(ua)
  ) {
    browser = 'Safari';
  }
  return (
    `${browser} does not expose WebHID or WebUSB, so Ledger cannot be reached from it. ` +
    'Use a Chromium browser (Chrome, Brave, or Edge) for Ledger. ' +
    'Trezor works in any browser through Trezor Suite / Bridge on this machine.'
  );
}

type TrezorConnectLike = {
  init: (options: Record<string, unknown>) => Promise<unknown>;
  cancel: (...args: Array<unknown>) => unknown;
  getFeatures: (params?: Record<string, unknown>) => Promise<unknown>;
  cardanoGetPublicKey: (params: Record<string, unknown>) => Promise<unknown>;
  cardanoGetAddress: (params: Record<string, unknown>) => Promise<unknown>;
  cardanoSignTransaction: (params: unknown) => Promise<unknown>;
  [key: string]: unknown;
};

function getWindowTrezorConnect(): TrezorConnectLike | undefined {
  if (typeof window === 'undefined') return undefined;
  return (window as Window & { TrezorConnect?: TrezorConnectLike })
    .TrezorConnect;
}

export function getHardwareWalletCapabilities(): HardwareWalletCapabilities {
  const transport = detectLedgerTransport();
  const ledgerSupported = transport !== null;
  const trezorSupported = getWindowTrezorConnect() !== undefined;

  return {
    ledger: {
      supported: ledgerSupported,
      transport,
      hint: ledgerSupported ? undefined : ledgerUnsupportedHint(),
    },
    trezor: {
      supported: trezorSupported,
      hint: trezorSupported
        ? undefined
        : 'Trezor Connect is not loaded yet. Install/enable Trezor Suite or Trezor Bridge on this machine; it works in any browser, no Chromium required.',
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

// ---------------------------------------------------------------------------
// Ledger HID framing (pure helpers, exercised directly by unit tests)
// ---------------------------------------------------------------------------

/**
 * Frame one APDU into 64-byte HID packets using the Ledger layout
 * (@ledgerhq/devices `hid-framing`): every block carries
 * `[channel(2 BE), tag 0x05, sequence(2 BE)]`; block 0 additionally carries
 * the APDU length `[len(2 BE), apdu...]` before the payload. Continuation
 * blocks carry sequence numbers — never a repeated length.
 */
export function frameApdu(apdu: Uint8Array): Array<Uint8Array> {
  const prefixed = new Uint8Array(2 + apdu.length);
  prefixed[0] = (apdu.length >> 8) & 0xff;
  prefixed[1] = apdu.length & 0xff;
  prefixed.set(apdu, 2);
  const capacity = LEDGER_HID_PACKET_SIZE - LEDGER_HID_HEADER_SIZE;
  const blockCount = Math.max(1, Math.ceil(prefixed.length / capacity));
  const padded = new Uint8Array(blockCount * capacity);
  padded.set(prefixed);
  const frames: Array<Uint8Array> = [];
  for (let sequence = 0; sequence < blockCount; sequence += 1) {
    const frame = new Uint8Array(LEDGER_HID_PACKET_SIZE);
    frame[0] = (LEDGER_HID_CHANNEL >> 8) & 0xff;
    frame[1] = LEDGER_HID_CHANNEL & 0xff;
    frame[2] = LEDGER_HID_TAG;
    frame[3] = (sequence >> 8) & 0xff;
    frame[4] = sequence & 0xff;
    frame.set(
      padded.slice(sequence * capacity, (sequence + 1) * capacity),
      LEDGER_HID_HEADER_SIZE
    );
    frames.push(frame);
  }
  return frames;
}

export type DeframedHidFrame = {
  channel: number;
  tag: number;
  sequence: number;
  /** Total response length, announced by the first frame only. */
  totalLength: number | null;
  payload: Uint8Array;
};

/**
 * Validate one response block against its expected sequence number.
 * The first block announces the total length at bytes 5-6 with payload from
 * byte 7; continuation blocks carry payload from byte 5.
 */
export function deframeHidFrame(
  frame: Uint8Array,
  expectedSequence: number,
  isFirst: boolean
): DeframedHidFrame {
  if (frame.length < LEDGER_HID_HEADER_SIZE + 2) {
    throw new Error('Ledger HID frame too short');
  }
  const channel = (frame[0] << 8) | frame[1];
  if (channel !== LEDGER_HID_CHANNEL) {
    throw new Error('Ledger HID frame has an unexpected channel');
  }
  const tag = frame[2];
  if (tag !== LEDGER_HID_TAG) {
    throw new Error('Ledger HID frame has an unexpected tag');
  }
  const sequence = (frame[3] << 8) | frame[4];
  if (sequence !== expectedSequence) {
    throw new Error(
      `Ledger HID frame has sequence ${sequence}, expected ${expectedSequence}`
    );
  }
  if (isFirst) {
    return {
      channel,
      tag,
      sequence,
      totalLength: (frame[5] << 8) | frame[6],
      payload: frame.slice(LEDGER_HID_HEADER_SIZE + 2),
    };
  }
  return {
    channel,
    tag,
    sequence,
    totalLength: null,
    payload: frame.slice(LEDGER_HID_HEADER_SIZE),
  };
}

/**
 * Reassemble one APDU response (payload + 2-byte status word) from its HID
 * frames. Trailing zero padding in the final frame is dropped using the
 * length announced in the first frame's header.
 */
export function reassembleHidFrames(frames: Array<Uint8Array>): Uint8Array {
  if (frames.length === 0) return new Uint8Array(0);
  const first = deframeHidFrame(frames[0], 0, true);
  if (first.totalLength === null) {
    throw new Error('Ledger HID response is missing its length prefix');
  }
  const totalLength = first.totalLength;
  const parts: Array<Uint8Array> = [first.payload];
  for (let sequence = 1; sequence < frames.length; sequence += 1) {
    parts.push(deframeHidFrame(frames[sequence], sequence, false).payload);
  }
  const joined = new Uint8Array(
    parts.reduce((sum, p) => sum + p.length, 0)
  );
  let offset = 0;
  parts.forEach((part) => {
    joined.set(part, offset);
    offset += part.length;
  });
  if (joined.length < totalLength) {
    throw new Error('Ledger HID response is shorter than announced');
  }
  return joined.slice(0, totalLength);
}

export function buildApdu(
  cla: number,
  ins: number,
  p1: number,
  p2: number,
  data: Uint8Array = new Uint8Array(0)
): Uint8Array {
  const apdu = new Uint8Array(4 + (data.length > 0 ? 1 + data.length : 0));
  apdu[0] = cla;
  apdu[1] = ins;
  apdu[2] = p1;
  apdu[3] = p2;
  if (data.length > 0) {
    apdu[4] = data.length;
    apdu.set(data, 5);
  }
  return apdu;
}

export function parseApduResponse(response: Uint8Array): Uint8Array {
  if (response.length < 2) {
    throw new Error('Ledger APDU response too short');
  }
  const sw = (response[response.length - 2] << 8) | response[response.length - 1];
  if (sw !== SW_OK) {
    throw new Error(
      `Ledger APDU error SW=0x${sw.toString(16).padStart(4, '0')}`
    );
  }
  return response.slice(0, response.length - 2);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Parse "1852'/1815'/0'/0/0" into a BIP32 path with hardened indices. */
export function strToPath(path: string): Array<number> {
  const trimmed = path.trim().replace(/^m\//, '');
  if (!trimmed) return [];
  return trimmed.split('/').map((part) => {
    const hardened = part.endsWith("'") || part.endsWith('h');
    const index = parseInt(part.replace(/['h]$/, ''), 10);
    if (Number.isNaN(index)) throw new Error(`Invalid BIP32 path: ${path}`);
    return hardened ? index + HARDENED : index;
  });
}

function pathToBuf(path: Array<number>): Uint8Array {
  const out = new Uint8Array(1 + path.length * 4);
  out[0] = path.length;
  const view = new DataView(out.buffer);
  path.forEach((index, i) => view.setUint32(1 + i * 4, index >>> 0, false));
  return out;
}

function concatBytes(parts: Array<Uint8Array>): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  parts.forEach((p) => {
    out.set(p, offset);
    offset += p.length;
  });
  return out;
}

// ---------------------------------------------------------------------------
// Ledger transport over WebHID (preferred) or WebUSB
// ---------------------------------------------------------------------------

export type LedgerDeviceMetadata = {
  vendorId: number;
  productId: number;
  productName: string;
  path: string;
};

export function ledgerDevicePath(device: {
  vendorId: number;
  productId: number;
}): string {
  return `ledger-webhid:${device.vendorId}:${device.productId}`;
}

function deviceMetadata(
  device: HidDeviceLike | UsbDeviceLike
): LedgerDeviceMetadata {
  return {
    vendorId: device.vendorId,
    productId: device.productId,
    productName: device.productName || 'Ledger',
    path: ledgerDevicePath(device),
  };
}

function ledgerModel(metadata: LedgerDeviceMetadata): string {
  const name = metadata.productName.toLowerCase();
  if (name.includes('nano') && name.includes('x')) return 'nanoX';
  if (name.includes('plus') || name.includes('s plus')) return 'nanoSP';
  return 'nanoS';
}

function frameToBytes(frame: Uint8Array): Uint8Array {
  return frame;
}

export class WebLedgerTransport {
  constructor(
    readonly device: HidDeviceLike | UsbDeviceLike,
    readonly kind: 'webhid' | 'webusb',
    private readonly timeoutMs = 60000
  ) {}

  private pendingFrames: Array<Uint8Array> = [];
  private waiters: Array<{
    resolve: (frame: Uint8Array) => void;
    reject: (error: Error) => void;
  }> = [];

  private readonly onInputReport = (event: { data: DataView }): void => {
    const frame = new Uint8Array(
      event.data.buffer,
      event.data.byteOffset,
      event.data.byteLength
    );
    const waiter = this.waiters.shift();
    if (waiter) waiter.resolve(new Uint8Array(frame));
    else this.pendingFrames.push(new Uint8Array(frame));
  };

  async open(): Promise<void> {
    if (!this.device.opened) {
      await this.device.open();
    }
    if (this.kind === 'webhid') {
      (this.device as HidDeviceLike).addEventListener(
        'inputreport',
        this.onInputReport
      );
    } else {
      const usb = this.device as UsbDeviceLike;
      if (usb.selectConfiguration) {
        try {
          await usb.selectConfiguration(1);
        } catch {
          // Already configured / not required on this device.
        }
      }
      if (usb.claimInterface) {
        try {
          await usb.claimInterface(0);
        } catch {
          // Interface may already be claimed by the browser HID driver path.
        }
      }
    }
  }

  async close(): Promise<void> {
    if (this.kind === 'webhid') {
      const hid = this.device as HidDeviceLike;
      if (hid.removeEventListener) {
        hid.removeEventListener('inputreport', this.onInputReport);
      }
    }
    if (this.device.opened) {
      await this.device.close();
    }
    this.pendingFrames = [];
  }

  setScrambleKey(_key?: string): void {
    // Scramble keys are a node-hid transport concern; WebHID needs none.
    void _key;
  }

  private appApiLock: string | null = null;

  /**
   * @ledgerhq/hw-transport interface required by the
   * @cardano-foundation Ada class: serializes app API calls so APDU
   * sequences from concurrent callers cannot interleave on the wire.
   */
  decorateAppAPIMethods(
    self: Record<string, unknown>,
    methods: Array<string>,
    scrambleKey?: string
  ): void {
    for (const methodName of methods) {
      const original = self[methodName];
      if (typeof original !== 'function') continue;
      const transport = this;
      self[methodName] = async function (...args: Array<unknown>) {
        if (transport.appApiLock) {
          throw new Error(
            `Ledger device is busy (lock ${transport.appApiLock})`
          );
        }
        transport.appApiLock = methodName;
        try {
          transport.setScrambleKey(scrambleKey);
          return await (
            original as (...callArgs: Array<unknown>) => Promise<unknown>
          ).apply(self, args);
        } finally {
          transport.appApiLock = null;
        }
      };
    }
  }

  private async writeFrame(frame: Uint8Array): Promise<void> {
    if (this.kind === 'webhid') {
      await (this.device as HidDeviceLike).sendReport(0, frame);
    } else {
      await (this.device as UsbDeviceLike).transferOut(0x01, frame);
    }
  }

  private readFrame(): Promise<Uint8Array> {
    const buffered = this.pendingFrames.shift();
    if (buffered) return Promise.resolve(buffered);
    if (this.kind === 'webusb') {
      const usb = this.device as UsbDeviceLike;
      return (async () => {
        const deadline = Date.now() + this.timeoutMs;
        // Poll the bulk-IN endpoint until a full packet arrives.
        for (;;) {
          const result = await usb.transferIn(0x81, LEDGER_HID_PACKET_SIZE);
          if (result.data && result.data.byteLength > 0) {
            return new Uint8Array(
              result.data.buffer,
              result.data.byteOffset,
              result.data.byteLength
            );
          }
          if (Date.now() > deadline) {
            throw new Error('Ledger WebUSB read timed out');
          }
        }
      })();
    }
    return new Promise<Uint8Array>((resolve, reject) => {
      const waiter = {
        resolve: (frame: Uint8Array) => {
          clearTimeout(timer);
          resolve(frame);
        },
        reject: (error: Error) => {
          clearTimeout(timer);
          reject(error);
        },
      };
      const timer = setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w !== waiter);
        reject(new Error('Ledger WebHID read timed out'));
      }, this.timeoutMs);
      this.waiters.push(waiter);
    });
  }

  /**
   * Send one APDU and return the raw response: payload followed by the
   * 2-byte status word, exactly as the device answered.
   */
  async exchangeRaw(apdu: Uint8Array): Promise<Uint8Array> {
    for (const frame of frameApdu(apdu)) {
      await this.writeFrame(frameToBytes(frame));
    }
    const frames: Array<Uint8Array> = [];
    let totalLength = -1;
    let received = 0;
    let sequence = 0;
    while (totalLength < 0 || received < totalLength) {
      const frame = await this.readFrame();
      const deframed = deframeHidFrame(frame, sequence, sequence === 0);
      if (sequence === 0) {
        if (deframed.totalLength === null) {
          throw new Error('Ledger HID response is missing its length prefix');
        }
        totalLength = deframed.totalLength;
      }
      frames.push(frame);
      received += deframed.payload.length;
      sequence += 1;
    }
    return reassembleHidFrames(frames);
  }

  /** Send one APDU, return response payload with the status word stripped. */
  async exchange(apdu: Uint8Array): Promise<Uint8Array> {
    return parseApduResponse(await this.exchangeRaw(apdu));
  }

  /**
   * `@ledgerhq/hw-transport`-shaped `send` so the @cardano-foundation Ada
   * class can drive this transport unchanged:
   *  - an arrow-function field, because Ada calls it detached
   *    (`wrapConvertDeviceStatusError(this.transport.send)(...)`);
   *  - returns payload + status word as a Buffer, because Ada's
   *    `stripRetcodeFromResponse` checks and strips the status word itself
   *    (a payload-only return made it read the last two payload bytes as
   *    the status word, "Invalid retcode");
   *  - throws a `TransportStatusError`-shaped error (`statusCode`) when the
   *    status word is not in `statusList`, which Ada converts into its
   *    `DeviceStatusError` (e.g. 0x6e09 "Action rejected by user").
   */
  send = async (
    cla: number,
    ins: number,
    p1: number,
    p2: number,
    data: Uint8Array = new Uint8Array(0),
    statusList: Array<number> = [SW_OK]
  ): Promise<Buffer> => {
    const response = await this.exchangeRaw(buildApdu(cla, ins, p1, p2, data));
    if (response.length < 2) {
      throw new Error('Ledger APDU response too short');
    }
    const sw =
      (response[response.length - 2] << 8) | response[response.length - 1];
    if (!statusList.includes(sw)) {
      const statusCodeStr = sw.toString(16).padStart(4, '0');
      throw Object.assign(
        new Error(`Ledger device: UNKNOWN_ERROR (0x${statusCodeStr})`),
        { name: 'TransportStatusError', statusCode: sw, statusText: 'UNKNOWN_ERROR' }
      );
    }
    const BufferCtor = (
      globalThis as { Buffer?: typeof Buffer }
    ).Buffer;
    if (!BufferCtor) {
      throw new Error('Buffer is not available for the Ledger Ada transport');
    }
    return BufferCtor.from(response);
  };
}

type CachedLedger = {
  metadata: LedgerDeviceMetadata;
  transport: WebLedgerTransport;
};

let cachedLedger: CachedLedger | null = null;
let ledgerListenersRegistered = false;

async function listLedgerDevices(): Promise<
  Array<HidDeviceLike | UsbDeviceLike>
> {
  const nav = getNavigator();
  if (!nav) return [];
  if (nav.hid) {
    const devices = await nav.hid.getDevices();
    return devices.filter((d) => d.vendorId === LEDGER_VENDOR_ID);
  }
  if (nav.usb) {
    const devices = await nav.usb.getDevices();
    return devices.filter((d) => d.vendorId === LEDGER_VENDOR_ID);
  }
  return [];
}

async function openLedgerDevice(
  device: HidDeviceLike | UsbDeviceLike,
  kind: 'webhid' | 'webusb'
): Promise<CachedLedger> {
  const transport = new WebLedgerTransport(device, kind);
  await transport.open();
  cachedLedger = { metadata: deviceMetadata(device), transport };
  return cachedLedger;
}

async function ensureLedgerTransport(request?: {
  devicePath?: string | null;
}): Promise<CachedLedger> {
  const nav = getNavigator();
  if (!nav || (!nav.hid && !nav.usb)) {
    throw new Error(ledgerUnsupportedHint());
  }
  const kind: 'webhid' | 'webusb' = nav.hid ? 'webhid' : 'webusb';

  if (
    cachedLedger &&
    (!request?.devicePath ||
      request.devicePath === cachedLedger.metadata.path)
  ) {
    return cachedLedger;
  }

  const paired = await listLedgerDevices();
  const wanted = request?.devicePath
    ? paired.find((d) => ledgerDevicePath(d) === request.devicePath)
    : paired[0];
  if (wanted) {
    return openLedgerDevice(wanted, kind);
  }

  // User-gesture pairing (must be called from a click/activation handler).
  // WebHID requestDevice resolves to an ARRAY of picked devices (possibly
  // empty when the picker is dismissed); WebUSB resolves to one device.
  if (nav.hid) {
    const picked = await nav.hid.requestDevice({
      filters: [{ vendorId: LEDGER_VENDOR_ID }],
    });
    const devices = Array.isArray(picked) ? picked : picked ? [picked] : [];
    const device = devices[0];
    if (!device) {
      throw new Error('No Ledger device selected');
    }
    return openLedgerDevice(device, kind);
  }
  const device = await (nav.usb as WebUsbLike).requestDevice({
    filters: [{ vendorId: LEDGER_VENDOR_ID }],
  });
  if (!device) {
    throw new Error('No Ledger device selected');
  }
  return openLedgerDevice(device, kind);
}

function toLedgerDevicePayload(
  metadata: LedgerDeviceMetadata
): LedgerDevicePayload {
  return {
    disconnected: false,
    deviceType: 'ledger',
    deviceId: null,
    deviceModel: ledgerModel(metadata),
    deviceName: metadata.productName,
    path: metadata.path,
    product: metadata.productName,
  };
}

function serializeDeriveAddressParams(
  request: deriveAddressRendererRequest
): Uint8Array {
  const spending = pathToBuf(strToPath(request.spendingPathStr));
  const staking = request.stakingPathStr
    ? concatBytes([
        Uint8Array.of(0x22),
        pathToBuf(strToPath(request.stakingPathStr)),
      ])
    : Uint8Array.of(0x11);
  const header = new Uint8Array(request.addressType === 8 ? 5 : 2);
  header[0] = request.addressType;
  if (request.addressType === 8) {
    new DataView(header.buffer).setUint32(1, request.protocolMagic >>> 0, false);
  } else {
    header[1] = request.networkId & 0xff;
  }
  return concatBytes([header, spending, staking]);
}

// ---------------------------------------------------------------------------
// Trezor Connect (window global or dynamic import; Suite/Bridge locally)
// ---------------------------------------------------------------------------

let cachedTrezorConnect: TrezorConnectLike | null = null;
let trezorInitialized = false;

function trezorManifest(): Record<string, unknown> {
  const origin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : 'https://daedaluswallet.io/';
  return {
    appName: 'Daedalus',
    email: 'support@iohk.io',
    appUrl: origin,
  };
}

async function loadTrezorConnect(): Promise<TrezorConnectLike | null> {
  const fromWindow = getWindowTrezorConnect();
  if (fromWindow) {
    cachedTrezorConnect = fromWindow;
    return fromWindow;
  }
  if (cachedTrezorConnect) return cachedTrezorConnect;

  // Bundled at build time: the Connect core entry of the installed
  // '@trezor/connect' (its `browser` field would otherwise swap in a stub
  // that throws Method_InvalidPackage; webpack.web.config.js rewrites that
  // file, see hw/trezorConnectResolution.js). '@trezor/connect-web' is not
  // a dependency and must not be referenced.
  try {
    const mod = (await import('./trezorConnectCore')) as unknown as {
      default?: TrezorConnectLike;
    } & TrezorConnectLike;
    const candidate = (mod.default || mod) as TrezorConnectLike;
    if (candidate && typeof candidate.init === 'function') {
      cachedTrezorConnect = candidate;
      return candidate;
    }
  } catch {
    // Fall through to null: Suite/Bridge injection remains the primary path.
  }
  return null;
}

async function requireTrezorConnect(): Promise<TrezorConnectLike> {
  const trezor = await loadTrezorConnect();
  if (!trezor) {
    throw new Error(
      'Trezor Connect is not loaded. Install/enable Trezor Suite or Trezor Bridge on this machine first.'
    );
  }
  return trezor;
}

function assertTrezorSuccess<T>(result: T, operation: string): T {
  const r = result as {
    success?: boolean;
    payload?: { error?: string; code?: string };
  };
  if (r && r.success === false) {
    // Keep the Connect error code (e.g. Failure_ActionCancelled) so callers
    // can tell a device-side cancel from a proof-generation failure.
    throw Object.assign(
      new Error(
        r.payload?.error
          ? `${operation} failed: ${r.payload.error}`
          : `${operation} failed`
      ),
      { code: r.payload?.code }
    );
  }
  return result;
}

/**
 * Transports the in-page Connect core may use, in order: Trezor Bridge /
 * Suite on this machine (CSP `http://127.0.0.1:21325`, gated by
 * `enableTrezorConnect`), then WebUSB in Chromium browsers.
 */
export const TREZOR_CONNECT_TRANSPORTS = ['BridgeTransport', 'WebUsbTransport'] as const;

async function initTrezorImpl(): Promise<void> {
  try {
    const trezor = await loadTrezorConnect();
    if (!trezor || trezorInitialized) return;
    await trezor.init({
      popup: false,
      debug: false,
      lazyLoad: false,
      transports: [...TREZOR_CONNECT_TRANSPORTS],
      manifest: trezorManifest(),
    });
    trezorInitialized = true;
  } catch {
    // Startup must never throw: Trezor may simply not be installed yet.
    trezorInitialized = false;
  }
}

async function getTrezorFeatures(
  devicePath?: string | null
): Promise<Record<string, unknown>> {
  const trezor = await requireTrezorConnect();
  await initTrezorImpl();
  const result = assertTrezorSuccess(
    await trezor.getFeatures(
      devicePath ? { device: { path: devicePath } } : {}
    ),
    'TrezorConnect.getFeatures()'
  ) as { payload: Record<string, unknown> };
  return result.payload;
}

/** Test/state reset hook (also used when a device disconnects). */
export function resetHardwareWalletBridgeState(): void {
  cachedLedger = null;
  cachedTrezorConnect = null;
  trezorInitialized = false;
  ledgerListenersRegistered = false;
}

// ---------------------------------------------------------------------------
// Bridge surface (consumed by webIpcRouter)
// ---------------------------------------------------------------------------

export type GetTransportResponse = HardwareWalletTransportDeviceResponse & {
  vendorId?: number;
  productId?: number;
  productName?: string;
};

type GetCardanoAppResponse = HardwareWalletCardanoAdaAppResponse & {
  flags?: number;
};

async function initLedgerImpl(): Promise<void> {
  try {
    const nav = getNavigator();
    if (!nav || (!nav.hid && !nav.usb)) return;
    // Auto-reconnect: drop the cached transport when the device goes away so
    // the next call re-pairs via getDevices()/requestDevice().
    if (!ledgerListenersRegistered) {
      ledgerListenersRegistered = true;
      const onDisconnect = (): void => {
        cachedLedger = null;
      };
      nav.hid?.addEventListener?.('disconnect', onDisconnect);
      nav.usb?.addEventListener?.('disconnect', onDisconnect);
    }
    const paired = await listLedgerDevices();
    if (paired.length > 0 && !cachedLedger) {
      const kind: 'webhid' | 'webusb' = nav.hid ? 'webhid' : 'webusb';
      await openLedgerDevice(paired[0], kind);
    }
  } catch {
    // Already-paired check must cleanly no-op when nothing is paired.
  }
}

async function ledgerGetExtendedPublicKey(
  request: HardwareWalletExtendedPublicKeyRequest
): Promise<HardwareWalletExtendedPublicKeyResponse> {
  const { transport } = await ensureLedgerTransport({
    devicePath: request.devicePath,
  });
  const data = await transport.exchange(
    buildApdu(
      CLA_CARDANO,
      INS_GET_EXTENDED_PUBLIC_KEY,
      0x00,
      0x00,
      pathToBuf(strToPath(request.path))
    )
  );
  if (data.length < 64) {
    throw new Error(
      `Ledger GET_EXTENDED_PUBLIC_KEY returned ${data.length} bytes, expected 64`
    );
  }
  return {
    publicKeyHex: bytesToHex(data.slice(0, 32)),
    chainCodeHex: bytesToHex(data.slice(32, 64)),
  };
}

async function trezorGetExtendedPublicKey(
  request: HardwareWalletExtendedPublicKeyRequest
): Promise<HardwareWalletExtendedPublicKeyResponse> {
  const trezor = await requireTrezorConnect();
  await initTrezorImpl();
  const result = assertTrezorSuccess(
    await trezor.cardanoGetPublicKey({
      path: `m/${request.path}`,
      showOnTrezor: true,
    }),
    'TrezorConnect.cardanoGetPublicKey()'
  ) as {
    payload: { node: { public_key: string; chain_code: string } };
  };
  return {
    publicKeyHex: result.payload.node.public_key,
    chainCodeHex: result.payload.node.chain_code,
  };
}

async function trezorDeriveAddress(
  request: deriveAddressRendererRequest,
  showOnTrezor: boolean
): Promise<string> {
  const trezor = await requireTrezorConnect();
  await initTrezorImpl();
  const result = assertTrezorSuccess(
    await trezor.cardanoGetAddress({
      showOnTrezor,
      addressParameters: {
        addressType: request.addressType,
        path: `m/${request.spendingPathStr}`,
        stakingPath: request.stakingPathStr
          ? `m/${request.stakingPathStr}`
          : null,
      },
      protocolMagic: request.protocolMagic,
      networkId: request.networkId,
    }),
    'TrezorConnect.cardanoGetAddress()'
  ) as { payload: { address: string } };
  return result.payload.address;
}

async function ledgerDeriveOrShowAddress(
  request: deriveAddressRendererRequest,
  display: boolean
): Promise<string> {
  const { transport } = await ensureLedgerTransport({
    devicePath: request.devicePath,
  });
  const data = await transport.exchange(
    buildApdu(
      CLA_CARDANO,
      INS_DERIVE_ADDRESS,
      display ? P1_DERIVE_ADDRESS_DISPLAY : P1_DERIVE_ADDRESS_RETURN,
      0x00,
      serializeDeriveAddressParams(request)
    )
  );
  if (display) return '';
  // Renderer expects a bech32 address (same as Electron main), not raw hex.
  try {
    const mod = (await import('bech32')) as {
      bech32?: {
        toWords: (data: Uint8Array) => Array<number>;
        encode: (
          hrp: string,
          words: Array<number>,
          limit?: number
        ) => string;
      };
    };
    if (mod.bech32 && data.length > 0) {
      const addressType = (data[0] >> 4) & 0xf;
      const hrpBase =
        addressType === 14 || addressType === 15 ? 'stake' : 'addr';
      // CIP-5 prefixes: mainnet `addr`/`stake`, testnets `addr_test`/`stake_test`.
      const hrp = (data[0] & 0x0f) === 0 ? `${hrpBase}_test` : hrpBase;
      return mod.bech32.encode(hrp, mod.bech32.toWords(data), 150);
    }
  } catch {
    // Fall through to raw hex.
  }
  return bytesToHex(data);
}

/**
 * Run `Ada.signTransaction` with an already ledgerjs-shaped request
 * (`SignTransactionRequest`: `{ tx, signingMode, additionalWitnessPaths?,
 * options? }`) on the paired device. Used by the CIP-30 hardware signer,
 * which derives the request from the approved transaction bytes.
 */
async function signTransactionLedgerRawImpl(
  params: unknown,
  devicePath?: string | null
): Promise<unknown> {
  const { transport } = await ensureLedgerTransport({ devicePath });
  let AdaClass: unknown;
  try {
    const mod = (await import(
      '@cardano-foundation/ledgerjs-hw-app-cardano'
    )) as { default?: unknown };
    AdaClass = mod.default;
  } catch {
    throw new Error(
      'Ledger Cardano app library (@cardano-foundation/ledgerjs-hw-app-cardano) could not be loaded'
    );
  }
  if (typeof AdaClass !== 'function') {
    throw new Error('Ledger Cardano app library did not expose the Ada class');
  }
  const AdaCtor = AdaClass as new (
    transport: WebLedgerTransport
  ) => {
    signTransaction: (params: unknown) => Promise<unknown>;
  };
  const ada = new AdaCtor(transport);
  return ada.signTransaction(params);
}

async function signTransactionLedgerImpl(
  request: LedgerSignTransactionRequest
): Promise<LedgerSignTransactionResponse> {
  const signed = (await signTransactionLedgerRawImpl({
    signingMode: request.signingMode,
    additionalWitnessPaths: request.additionalWitnessPaths,
    tx: {
      network: {
        networkId: request.networkId,
        protocolMagic: request.protocolMagic,
      },
      inputs: request.inputs,
      outputs: request.outputs,
      fee: request.fee,
      ttl: request.ttl,
      certificates: request.certificates,
      withdrawals: request.withdrawals,
      auxiliaryData: request.auxiliaryData,
      validityIntervalStartStr: request.validityIntervalStartStr,
    },
  }, request.devicePath)) as LedgerSignTransactionResponse;
  return {
    txHashHex: signed.txHashHex,
    witnesses: signed.witnesses,
    ...(signed.auxiliaryDataSupplement
      ? { auxiliaryDataSupplement: signed.auxiliaryDataSupplement }
      : {}),
  };
}

export const WebHardwareWalletBridge = {
  getCapabilities: getHardwareWalletCapabilities,

  async initLedger(): Promise<void> {
    await initLedgerImpl();
  },

  async initTrezor(): Promise<void> {
    await initTrezorImpl();
  },

  async getTransport(
    request: HardwareWalletTransportDeviceRequest
  ): Promise<GetTransportResponse> {
    if (request?.isTrezor) {
      const features = await getTrezorFeatures(request.devicePath);
      const major = features.major_version as number | undefined;
      const minor = features.minor_version as number | undefined;
      const patch = features.patch_version as number | undefined;
      return {
        deviceId: (features.device_id as string) || null,
        deviceType: 'trezor',
        deviceModel: (features.model as string) || '',
        deviceName: (features.label as string) || '',
        path: request.devicePath ?? null,
        firmwareVersion:
          major !== undefined
            ? `${major}.${minor ?? 0}.${patch ?? 0}`
            : null,
      };
    }
    const { metadata } = await ensureLedgerTransport({
      devicePath: request?.devicePath,
    });
    return {
      deviceId: null,
      deviceType: 'ledger',
      deviceModel: ledgerModel(metadata),
      deviceName: metadata.productName,
      path: metadata.path,
      vendorId: metadata.vendorId,
      productId: metadata.productId,
      productName: metadata.productName,
    };
  },

  async getExtendedPublicKey(
    request: HardwareWalletExtendedPublicKeyRequest
  ): Promise<HardwareWalletExtendedPublicKeyResponse> {
    if (!request) throw new Error('getExtendedPublicKey request is required');
    return request.isTrezor
      ? trezorGetExtendedPublicKey(request)
      : ledgerGetExtendedPublicKey(request);
  },

  async getCardanoApp(request?: {
    path?: string | null;
    product?: string;
  }): Promise<GetCardanoAppResponse> {
    const { transport } = await ensureLedgerTransport({
      devicePath: request?.path ?? null,
    });
    const data = await transport.exchange(
      buildApdu(CLA_CARDANO, INS_GET_VERSION, 0x00, 0x00)
    );
    if (data.length < 4) {
      throw new Error(
        `Ledger GET_VERSION returned ${data.length} bytes, expected 4`
      );
    }
    return {
      major: String(data[0]),
      minor: String(data[1]),
      patch: String(data[2]),
      flags: data[3],
      deviceId: '',
    };
  },

  async connect(): Promise<LedgerDevicePayload> {
    const { metadata } = await ensureLedgerTransport();
    return toLedgerDevicePayload(metadata);
  },

  async signTransactionLedger(
    request: LedgerSignTransactionRequest
  ): Promise<LedgerSignTransactionResponse> {
    if (!request) throw new Error('signTransactionLedger request is required');
    return signTransactionLedgerImpl(request);
  },

  /**
   * Sign with an already ledgerjs-shaped `SignTransactionRequest` (used by
   * the CIP-30 hardware signer, which derives it from the approved bytes).
   */
  async signTransactionLedgerRaw(
    params: unknown,
    devicePath?: string | null
  ): Promise<unknown> {
    if (!params) throw new Error('signTransactionLedgerRaw params are required');
    return signTransactionLedgerRawImpl(params, devicePath);
  },

  async signTransactionTrezor(request: unknown): Promise<unknown> {
    const trezor = await requireTrezorConnect();
    await initTrezorImpl();
    return assertTrezorSuccess(
      await trezor.cardanoSignTransaction(request),
      'TrezorConnect.cardanoSignTransaction()'
    );
  },

  async deriveXpub(request: {
    parentXpubHex: string;
    lastIndex: number;
    derivationScheme: number;
  }): Promise<string> {
    try {
      const mod = (await import('cardano-crypto.js')) as {
        derivePublic?: (
          parent: unknown,
          lastIndex: number,
          scheme: number
        ) => Uint8Array;
      };
      if (typeof mod.derivePublic !== 'function') {
        throw new Error('derivePublic unavailable');
      }
      const BufferCtor = (globalThis as { Buffer?: typeof Buffer }).Buffer;
      const parent = BufferCtor
        ? BufferCtor.from(hexToBytes(request.parentXpubHex))
        : hexToBytes(request.parentXpubHex);
      const child = mod.derivePublic(
        parent,
        request.lastIndex,
        request.derivationScheme
      );
      return bytesToHex(child as Uint8Array);
    } catch (error) {
      throw new Error(
        `deriveXpub is unavailable in the browser bridge: ${
          error instanceof Error ? error.message : String(error)
        }`
      );
    }
  },

  async deriveAddress(
    request: deriveAddressRendererRequest
  ): Promise<string> {
    if (!request) throw new Error('deriveAddress request is required');
    return request.isTrezor
      ? trezorDeriveAddress(request, false)
      : ledgerDeriveOrShowAddress(request, false);
  },

  async showAddress(request: showAddressRendererRequest): Promise<void> {
    if (!request) throw new Error('showAddress request is required');
    if (request.isTrezor) {
      await trezorDeriveAddress(request, true);
      return;
    }
    await ledgerDeriveOrShowAddress(request, true);
  },

  async resetTrezorAction(): Promise<void> {
    const trezor = await loadTrezorConnect().catch(() => null);
    if (!trezor) return;
    try {
      trezor.cancel();
    } catch {
      // Resetting a non-started action is a no-op.
    }
  },

  async waitForDevices(timeoutMs?: number): Promise<LedgerDevicePayload> {
    const nav = getNavigator();
    if (!nav || (!nav.hid && !nav.usb)) {
      throw new Error(ledgerUnsupportedHint());
    }
    const init = (): Promise<LedgerDevicePayload | null> =>
      listLedgerDevices().then(async (devices) => {
        if (devices.length === 0) return null;
        const kind: 'webhid' | 'webusb' = nav.hid ? 'webhid' : 'webusb';
        const { metadata } =
          cachedLedger?.metadata.path ===
          ledgerDevicePath(devices[0])
            ? cachedLedger
            : await openLedgerDevice(devices[0], kind);
        return toLedgerDevicePayload(metadata);
      });
    const paired = await init();
    if (paired) return paired;
    return new Promise<LedgerDevicePayload>((resolve, reject) => {
      const hidLike = nav.hid || nav.usb;
      const onConnect = (): void => {
        cleanup();
        init().then((payload) => {
          if (payload) resolve(payload);
          else reject(new Error('Ledger device not connected'));
        }, reject);
      };
      const timer =
        timeoutMs !== undefined
          ? setTimeout(() => {
              cleanup();
              reject(
                Object.assign(new Error('Ledger device not connected'), {
                  code: 'DEVICE_NOT_CONNECTED',
                })
              );
            }, timeoutMs)
          : undefined;
      const cleanup = (): void => {
        if (timer) clearTimeout(timer);
        hidLike?.removeEventListener?.('connect', onConnect);
      };
      hidLike?.addEventListener?.('connect', onConnect);
    });
  },
};




