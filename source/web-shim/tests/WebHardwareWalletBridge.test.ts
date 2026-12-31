import { bech32 } from 'bech32';

type BridgeModule = typeof import('../hw/WebHardwareWalletBridge');

const VENDOR_ID = 0x2c97;
const PUBKEY_HEX = 'aa'.repeat(32);
const CHAIN_CODE_HEX = 'bb'.repeat(32);
// Shelley enterprise address bytes: header 0x61 (type 6, mainnet) + 56 bytes.
const ADDRESS_BYTES = Uint8Array.from(
  [0x61, ...Array.from({ length: 56 }, (_, i) => (i * 7 + 3) & 0xff)]
);

function hex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Independent (test-side) reference Ledger HID framing, mirroring
 * @ledgerhq/devices `hid-framing` exactly: `[channel(2), 0x05, seq(2)]`
 * headers, `[len(2 BE), payload...]` prefix on the first block, payload
 * from byte 7 on block 0 and byte 5 afterwards.
 */
function frameReference(payload: Uint8Array): Array<Uint8Array> {
  const prefixed = new Uint8Array(2 + payload.length);
  prefixed[0] = (payload.length >> 8) & 0xff;
  prefixed[1] = payload.length & 0xff;
  prefixed.set(payload, 2);
  const frames: Array<Uint8Array> = [];
  const blockCount = Math.max(1, Math.ceil(prefixed.length / 59));
  for (let seq = 0; seq < blockCount; seq += 1) {
    const frame = new Uint8Array(64);
    frame[0] = 0x01;
    frame[1] = 0x01;
    frame[2] = 0x05;
    frame[3] = (seq >> 8) & 0xff;
    frame[4] = seq & 0xff;
    frame.set(prefixed.slice(seq * 59, seq * 59 + 59), 5);
    frames.push(frame);
  }
  return frames;
}

/** Reassemble incoming request blocks; announces the bare APDU length. */
function reassembleReferenceRequest(frames: Array<Uint8Array>): Uint8Array {
  const totalLength = (frames[0][5] << 8) | frames[0][6];
  const parts: Array<Uint8Array> = [frames[0].slice(7)];
  for (let i = 1; i < frames.length; i += 1) {
    parts.push(frames[i].slice(5));
  }
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const joined = new Uint8Array(total);
  let offset = 0;
  parts.forEach((part) => {
    joined.set(part, offset);
    offset += part.length;
  });
  // The length prefix lives in the frame header (bytes 5-6), not in the
  // payload: the joined bytes ARE the APDU plus zero padding.
  return joined.slice(0, totalLength);
}

/** Payload bytes delivered so far (first block contributes from byte 7). */
function receivedReferenceBytes(frames: Array<Uint8Array>): number {
  if (frames.length === 0) return 0;
  let received = Math.max(0, frames[0].length - 7);
  for (let i = 1; i < frames.length; i += 1) {
    received += Math.max(0, frames[i].length - 5);
  }
  return received;
}

function announcedReferenceLength(first: Uint8Array): number {
  return (first[5] << 8) | first[6];
}

function responsePayloadFor(apdu: Uint8Array): Uint8Array {
  const ins = apdu[1];
  const p1 = apdu[2];
  let payload = new Uint8Array(0);
  if (ins === 0x00) {
    payload = Uint8Array.of(6, 1, 4, 0);
  } else if (ins === 0x10) {
    payload = Uint8Array.from([
      ...Array.from({ length: 32 }, () => 0xaa),
      ...Array.from({ length: 32 }, () => 0xbb),
    ]);
  } else if (ins === 0x11 && p1 === 0x00) {
    payload = ADDRESS_BYTES;
  }
  return Uint8Array.from([...payload, 0x90, 0x00]);
}

class MockHidDevice {
  vendorId = VENDOR_ID;
  productId = 0x1011;
  productName = 'Ledger Nano S';
  opened = false;
  receivedApdus: Array<Uint8Array> = [];
  dispatchedFrames = 0;
  private listeners = new Map<string, Set<(event: never) => void>>();
  private pending: Array<Uint8Array> = [];

  open = jest.fn(async () => {
    this.opened = true;
  });

  close = jest.fn(async () => {
    this.opened = false;
  });

  addEventListener = jest.fn(
    (type: string, listener: (event: never) => void) => {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type)!.add(listener);
    }
  );

  removeEventListener = jest.fn(
    (type: string, listener: (event: never) => void) => {
      this.listeners.get(type)?.delete(listener);
    }
  );

  sendReport = jest.fn(async (_reportId: number, data: Uint8Array) => {
    this.pending.push(new Uint8Array(data));
    const totalLength = announcedReferenceLength(this.pending[0]);
    if (receivedReferenceBytes(this.pending) >= totalLength) {
      const apdu = reassembleReferenceRequest(this.pending);
      this.receivedApdus.push(apdu);
      this.pending = [];
      const response = responsePayloadFor(apdu);
      frameReference(response).forEach((frame) => {
        this.dispatchedFrames += 1;
        const event = {
          data: new DataView(frame.buffer, frame.byteOffset, frame.length),
        };
        this.listeners
          .get('inputreport')
          ?.forEach((listener) => listener(event as never));
      });
    }
  });
}

class MockUsbDevice {
  vendorId = VENDOR_ID;
  productId = 0x1011;
  productName = 'Ledger Nano S';
  opened = false;
  receivedApdus: Array<Uint8Array> = [];
  selectConfiguration = jest.fn(async () => undefined);
  claimInterface = jest.fn(async () => undefined);
  private pending: Array<Uint8Array> = [];
  private inbound: Array<Uint8Array> = [];

  open = jest.fn(async () => {
    this.opened = true;
  });

  close = jest.fn(async () => {
    this.opened = false;
  });

  transferOut = jest.fn(async (_endpoint: number, data: BufferSource) => {
    const frame = new Uint8Array(data as ArrayBuffer);
    this.pending.push(frame);
    const totalLength = announcedReferenceLength(this.pending[0]);
    if (receivedReferenceBytes(this.pending) >= totalLength) {
      const apdu = reassembleReferenceRequest(this.pending);
      this.receivedApdus.push(apdu);
      this.pending = [];
      this.inbound = frameReference(responsePayloadFor(apdu));
    }
    return { bytesWritten: frame.length };
  });

  transferIn = jest.fn(async () => {
    const frame = this.inbound.shift();
    return {
      data: frame
        ? new DataView(frame.buffer, frame.byteOffset, frame.length)
        : new DataView(new ArrayBuffer(0)),
    };
  });
}

function setNavigatorProp(name: string, value: unknown): void {
  Object.defineProperty(navigator, name, {
    value,
    configurable: true,
  });
}

function setUserAgent(ua: string): void {
  Object.defineProperty(navigator, 'userAgent', {
    value: ua,
    configurable: true,
  });
}

const SAFARI_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15';
const FIREFOX_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0';
const CHROME_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36';

let bridge: BridgeModule;

async function loadBridge(): Promise<BridgeModule> {
  jest.resetModules();
  return import('../hw/WebHardwareWalletBridge');
}

function makeHidNavigator(device: MockHidDevice | null) {
  return {
    getDevices: jest.fn(async () => (device ? [device] : [])),
    // WebHID resolves requestDevice to an array of picked devices.
    requestDevice: jest.fn(async () => (device ? [device] : [])),
    addEventListener: jest.fn(),
    removeEventListener: jest.fn(),
  };
}

const DERIVE_REQUEST = {
  devicePath: undefined,
  addressType: 6,
  networkId: 1,
  protocolMagic: 764824073,
  spendingPathStr: "1852'/1815'/0'/0/0",
  stakingPathStr: undefined,
  isTrezor: false,
};

beforeEach(async () => {
  delete (window as Window & { TrezorConnect?: unknown }).TrezorConnect;
  setNavigatorProp('hid', undefined);
  setNavigatorProp('usb', undefined);
  setUserAgent(CHROME_UA);
  bridge = await loadBridge();
});

afterEach(() => {
  jest.restoreAllMocks();
  jest.dontMock('@cardano-foundation/ledgerjs-hw-app-cardano');
});

describe('browser capability detection', () => {
  it('detects Chromium WebHID as the preferred Ledger transport', () => {
    setNavigatorProp('hid', makeHidNavigator(new MockHidDevice()));
    const caps = bridge.getHardwareWalletCapabilities();
    expect(caps.ledger).toEqual({
      supported: true,
      transport: 'webhid',
      hint: undefined,
    });
  });

  it('prefers WebHID over WebUSB when both exist', () => {
    setNavigatorProp('hid', makeHidNavigator(new MockHidDevice()));
    setNavigatorProp('usb', { getDevices: jest.fn(async () => []) });
    expect(bridge.getHardwareWalletCapabilities().ledger.transport).toBe(
      'webhid'
    );
  });

  it('falls back to WebUSB when WebHID is absent', () => {
    setNavigatorProp('hid', undefined);
    setNavigatorProp('usb', { getDevices: jest.fn(async () => []) });
    const caps = bridge.getHardwareWalletCapabilities();
    expect(caps.ledger.supported).toBe(true);
    expect(caps.ledger.transport).toBe('webusb');
  });

  it('gives Safari an explicit Chromium/Trezor hint', () => {
    setUserAgent(SAFARI_UA);
    const caps = bridge.getHardwareWalletCapabilities();
    expect(caps.ledger.supported).toBe(false);
    expect(caps.ledger.transport).toBeNull();
    expect(caps.ledger.hint).toMatch(/Safari/);
    expect(caps.ledger.hint).toMatch(/Chromium/);
    expect(caps.ledger.hint).toMatch(/Chrome/);
    expect(caps.ledger.hint).toMatch(/Trezor Suite/);
  });

  it('gives Firefox an explicit Chromium hint', () => {
    setUserAgent(FIREFOX_UA);
    const hint = bridge.getHardwareWalletCapabilities().ledger.hint || '';
    expect(hint).toMatch(/Firefox/);
    expect(hint).toMatch(/Chromium/);
  });

  it('reports Trezor support only when TrezorConnect is loaded', () => {
    expect(bridge.getHardwareWalletCapabilities().trezor.supported).toBe(
      false
    );
    (window as Window & { TrezorConnect?: unknown }).TrezorConnect = {};
    expect(bridge.getHardwareWalletCapabilities().trezor.supported).toBe(
      true
    );
  });

  it('rejects Ledger transport access with the hint on Safari', async () => {
    setUserAgent(SAFARI_UA);
    await expect(
      bridge.WebHardwareWalletBridge.getTransport({
        isTrezor: false,
        devicePath: null,
      })
    ).rejects.toThrow(/Chromium/);
  });
});

describe('Ledger HID framing', () => {
  it('frames a short APDU into one 64-byte packet with sequence 0', () => {
    const apdu = bridge.buildApdu(0xd7, 0x00, 0x00, 0x00);
    expect(hex(apdu)).toBe('d7000000');
    const frames = bridge.frameApdu(apdu);
    expect(frames).toHaveLength(1);
    expect(frames[0]).toHaveLength(64);
    // Header: channel 0x0101, tag 0x05, sequence 0.
    expect(Array.from(frames[0].slice(0, 5))).toEqual([
      0x01, 0x01, 0x05, 0x00, 0x00,
    ]);
    // First block carries the APDU length, then the APDU.
    expect(hex(frames[0].slice(5, 11))).toBe('0004d7000000');
  });

  it('numbers continuation blocks with increasing sequences, not lengths', () => {
    const data = Uint8Array.from({ length: 200 }, (_, i) => i & 0xff);
    const apdu = bridge.buildApdu(0xd7, 0x11, 0x00, 0x00, data);
    const frames = bridge.frameApdu(apdu);
    expect(frames.length).toBe(Math.ceil((apdu.length + 2) / 59));
    frames.forEach((frame, seq) => {
      expect(frame).toHaveLength(64);
      expect(Array.from(frame.slice(0, 3))).toEqual([0x01, 0x01, 0x05]);
      expect((frame[3] << 8) | frame[4]).toBe(seq);
    });
    expect(hex(bridge.reassembleHidFrames(frames))).toBe(hex(apdu));
  });

  it('rejects responses with a wrong channel, tag, or sequence', () => {
    const apdu = bridge.buildApdu(0xd7, 0x00, 0x00, 0x00);
    const frames = bridge.frameApdu(apdu);
    const tamperedChannel = Uint8Array.from(frames[0]);
    tamperedChannel[0] = 0x02;
    expect(() => bridge.deframeHidFrame(tamperedChannel, 0, true)).toThrow(
      /channel/
    );
    const tamperedSeq = Uint8Array.from(frames[0]);
    tamperedSeq[4] = 0x01;
    expect(() => bridge.deframeHidFrame(tamperedSeq, 0, true)).toThrow(
      /sequence/
    );
    const tamperedTag = Uint8Array.from(frames[0]);
    tamperedTag[2] = 0x06;
    expect(() => bridge.deframeHidFrame(tamperedTag, 0, true)).toThrow(/tag/);
  });

  it('round-trips a response through the reference layout', () => {
    const payload = Uint8Array.from(
      { length: 100 },
      (_, i) => (i * 3 + 1) & 0xff
    );
    const frames = frameReference(payload);
    expect(frames.length).toBeGreaterThan(1);
    expect(hex(bridge.reassembleHidFrames(frames))).toBe(hex(payload));
  });

  it('strips the 0x9000 status word and rejects error status words', () => {
    expect(
      hex(bridge.parseApduResponse(Uint8Array.of(1, 2, 3, 0x90, 0x00)))
    ).toBe('010203');
    expect(() =>
      bridge.parseApduResponse(Uint8Array.of(1, 0x69, 0x85))
    ).toThrow(/0x6985/);
  });

  it('parses BIP32 path strings with hardening', () => {
    expect(bridge.strToPath("1852'/1815'/0'/0/0")).toEqual([
      1852 + 0x80000000,
      1815 + 0x80000000,
      0x80000000,
      0,
      0,
    ]);
    expect(bridge.strToPath("m/44'/0'/0'")).toEqual([
      44 + 0x80000000,
      0x80000000,
      0x80000000,
    ]);
  });
});

describe('Ledger WebHID flow (mocked device)', () => {
  let device: MockHidDevice;

  beforeEach(async () => {
    device = new MockHidDevice();
    setNavigatorProp('hid', makeHidNavigator(device));
    bridge = await loadBridge();
  });

  it('initLedger opens the already-paired device without throwing', async () => {
    await bridge.WebHardwareWalletBridge.initLedger();
    expect(device.open).toHaveBeenCalled();
    expect(device.opened).toBe(true);
  });

  it('initLedger resolves cleanly when nothing is paired', async () => {
    setNavigatorProp('hid', makeHidNavigator(null));
    bridge = await loadBridge();
    await expect(
      bridge.WebHardwareWalletBridge.initLedger()
    ).resolves.toBeUndefined();
  });

  it('getTransport returns Ledger device metadata', async () => {
    const transport = await bridge.WebHardwareWalletBridge.getTransport({
      isTrezor: false,
      devicePath: null,
    });
    expect(transport).toMatchObject({
      deviceType: 'ledger',
      deviceName: 'Ledger Nano S',
      vendorId: VENDOR_ID,
      productId: 0x1011,
      productName: 'Ledger Nano S',
    });
    expect(transport.path).toBe(
      bridge.ledgerDevicePath({ vendorId: VENDOR_ID, productId: 0x1011 })
    );
  });

  it('getCardanoApp sends GET_VERSION and parses major/minor/patch/flags', async () => {
    const app = await bridge.WebHardwareWalletBridge.getCardanoApp({
      path: null,
    });
    expect(app).toMatchObject({
      major: '6',
      minor: '1',
      patch: '4',
      flags: 0,
      deviceId: '',
    });
    expect(hex(device.receivedApdus[0])).toBe('d7000000');
  });

  it('getExtendedPublicKey splits the 64-byte response into key + chain code', async () => {
    const result = await bridge.WebHardwareWalletBridge.getExtendedPublicKey({
      path: "1852'/1815'/0'",
      devicePath: null,
      isTrezor: false,
    });
    expect(result.publicKeyHex).toBe(PUBKEY_HEX);
    expect(result.chainCodeHex).toBe(CHAIN_CODE_HEX);
    // APDU: CLA D7 INS 10 P1 00 P2 00 Lc=13 path(1 count + 3*4 BE hardened)
    expect(hex(device.receivedApdus[0])).toBe(
      'd7100000' +
        '0d' +
        '03' +
        '8000073c' +
        '80000717' +
        '80000000'
    );
    // 66-byte response (64 + SW) arrives as two HID frames.
    expect(device.dispatchedFrames).toBeGreaterThanOrEqual(2);
  });

  it('deriveAddress uses P1=0x00 and returns a bech32 addr1 address', async () => {
    const address = await bridge.WebHardwareWalletBridge.deriveAddress(
      DERIVE_REQUEST
    );
    expect(address.startsWith('addr1')).toBe(true);
    const decoded = bech32.decode(address, 150);
    expect(decoded.prefix).toBe('addr');
    expect(hex(Uint8Array.from(bech32.fromWords(decoded.words)))).toBe(
      hex(ADDRESS_BYTES)
    );
    const apdu = device.receivedApdus[0];
    expect(apdu[0]).toBe(0xd7);
    expect(apdu[1]).toBe(0x11);
    expect(apdu[2]).toBe(0x00);
  });

  it('showAddress uses P1=0x01 (display on device)', async () => {
    await bridge.WebHardwareWalletBridge.showAddress(DERIVE_REQUEST);
    const apdu = device.receivedApdus[0];
    expect(apdu[1]).toBe(0x11);
    expect(apdu[2]).toBe(0x01);
  });

  it('waitForDevices resolves with the paired device payload', async () => {
    const payload = await bridge.WebHardwareWalletBridge.waitForDevices();
    expect(payload).toMatchObject({
      deviceType: 'ledger',
      disconnected: false,
      deviceName: 'Ledger Nano S',
    });
    expect(payload.path).toBe(
      bridge.ledgerDevicePath({ vendorId: VENDOR_ID, productId: 0x1011 })
    );
  });

  it('requests pairing with the Ledger vendor filter when unpaired', async () => {
    const hid = makeHidNavigator(null);
    (hid.requestDevice as jest.Mock).mockResolvedValue([device]);
    setNavigatorProp('hid', hid);
    bridge = await loadBridge();
    await bridge.WebHardwareWalletBridge.getTransport({
      isTrezor: false,
      devicePath: null,
    });
    expect(hid.requestDevice).toHaveBeenCalledWith({
      filters: [{ vendorId: VENDOR_ID }],
    });
  });

  it('tolerates a single-device requestDevice resolution', async () => {
    const hid = makeHidNavigator(null);
    (hid.requestDevice as jest.Mock).mockResolvedValue(device);
    setNavigatorProp('hid', hid);
    bridge = await loadBridge();
    const transport = await bridge.WebHardwareWalletBridge.getTransport({
      isTrezor: false,
      devicePath: null,
    });
    expect(transport.deviceType).toBe('ledger');
  });

  it('fails closed when the picker is dismissed with no device', async () => {
    const hid = makeHidNavigator(null);
    (hid.requestDevice as jest.Mock).mockResolvedValue([]);
    setNavigatorProp('hid', hid);
    bridge = await loadBridge();
    await expect(
      bridge.WebHardwareWalletBridge.getTransport({
        isTrezor: false,
        devicePath: null,
      })
    ).rejects.toThrow(/No Ledger device selected/);
  });

  it('decorateAppAPIMethods serializes concurrent app calls', async () => {
    const transport = new bridge.WebLedgerTransport(
      new MockHidDevice() as never,
      'webhid'
    );
    const calls: Array<string> = [];
    const self: Record<string, unknown> = {
      getVersion: async () => {
        calls.push('version');
        return 'v';
      },
    };
    transport.decorateAppAPIMethods(self, ['getVersion', 'missing'], 'ADA');
    await (self.getVersion as () => Promise<unknown>)();
    expect(calls).toEqual(['version']);
  });
});

describe('Ledger WebUSB fallback', () => {
  it('works end-to-end over transferOut/transferIn', async () => {
    const device = new MockUsbDevice();
    setNavigatorProp('hid', undefined);
    setNavigatorProp('usb', {
      getDevices: jest.fn(async () => [device]),
      requestDevice: jest.fn(async () => device),
      addEventListener: jest.fn(),
      removeEventListener: jest.fn(),
    });
    bridge = await loadBridge();
    const xpub = await bridge.WebHardwareWalletBridge.getExtendedPublicKey({
      path: "1852'/1815'/0'",
      devicePath: null,
      isTrezor: false,
    });
    expect(xpub.publicKeyHex).toBe(PUBKEY_HEX);
    expect(device.transferOut).toHaveBeenCalled();
    expect(device.transferIn).toHaveBeenCalled();
  });
});

describe('Ledger signTransaction via Ada class', () => {
  it('delegates to @cardano-foundation Ada and returns txHashHex + witnesses', async () => {
    const device = new MockHidDevice();
    setNavigatorProp('hid', makeHidNavigator(device));

    const seen: { transport?: unknown; params?: unknown } = {};
    const fakeWitnesses = [
      { path: [1852 + 0x80000000, 0], witnessSignatureHex: 'ef'.repeat(64) },
    ];
    jest.resetModules();
    jest.doMock('@cardano-foundation/ledgerjs-hw-app-cardano', () => ({
      __esModule: true,
      default: class MockAda {
        constructor(transport: unknown) {
          seen.transport = transport;
        }

        signTransaction = jest.fn(async (params: unknown) => {
          seen.params = params;
          return {
            txHashHex: 'cd'.repeat(32),
            witnesses: fakeWitnesses,
          };
        });
      },
    }));
    const fresh = await import('../hw/WebHardwareWalletBridge');
    const result = await fresh.WebHardwareWalletBridge.signTransactionLedger({
      inputs: [{ txHashHex: 'ab'.repeat(32), outputIndex: 1, path: [] }],
      outputs: [],
      fee: '170000',
      ttl: '12345',
      networkId: 1,
      protocolMagic: 764824073,
      certificates: [],
      withdrawals: [],
      signingMode: 'ordinary',
      auxiliaryData: null,
      additionalWitnessPaths: [],
      devicePath: null,
    } as never);
    expect(result.txHashHex).toBe('cd'.repeat(32));
    expect(result.witnesses).toEqual(fakeWitnesses);
    expect(seen.transport).toBeDefined();
    expect(
      (seen.transport as { send?: unknown }).send
    ).toBeInstanceOf(Function);
    expect(seen.params).toMatchObject({
      signingMode: 'ordinary',
      tx: { network: { networkId: 1, protocolMagic: 764824073 }, fee: '170000' },
    });
  });
});

function makeTrezorConnectMock() {
  return {
    init: jest.fn(async () => undefined),
    cancel: jest.fn(() => undefined),
    getFeatures: jest.fn(async () => ({
      success: true,
      payload: {
        major_version: 2,
        minor_version: 6,
        patch_version: 4,
        device_id: 'trezor-device-id',
        model: 'T',
        label: 'My Trezor',
      },
    })),
    cardanoGetPublicKey: jest.fn(async () => ({
      success: true,
      payload: {
        node: { public_key: PUBKEY_HEX, chain_code: CHAIN_CODE_HEX },
      },
    })),
    cardanoGetAddress: jest.fn(async () => ({
      success: true,
      payload: { address: 'addr1trezormockaddress' },
    })),
    cardanoSignTransaction: jest.fn(async () => ({
      success: true,
      payload: { txHash: 'ab'.repeat(32), witnesses: [] },
    })),
  };
}

describe('Trezor Connect flow (mocked window.TrezorConnect)', () => {
  let trezor: ReturnType<typeof makeTrezorConnectMock>;

  beforeEach(async () => {
    trezor = makeTrezorConnectMock();
    (window as Window & { TrezorConnect?: unknown }).TrezorConnect = trezor;
    bridge = await loadBridge();
  });

  it('initTrezor initializes with a manifest and never throws', async () => {
    await bridge.WebHardwareWalletBridge.initTrezor();
    expect(trezor.init).toHaveBeenCalledWith(
      expect.objectContaining({
        manifest: expect.objectContaining({
          appName: 'Daedalus',
          email: expect.any(String),
          appUrl: expect.any(String),
        }),
      })
    );
  });

  it('getExtendedPublicKey (isTrezor) returns node public key + chain code', async () => {
    const result = await bridge.WebHardwareWalletBridge.getExtendedPublicKey({
      path: "1852'/1815'/0'",
      devicePath: null,
      isTrezor: true,
    });
    expect(result).toEqual({
      publicKeyHex: PUBKEY_HEX,
      chainCodeHex: CHAIN_CODE_HEX,
    });
    expect(trezor.cardanoGetPublicKey).toHaveBeenCalledWith({
      path: "m/1852'/1815'/0'",
      showOnTrezor: true,
    });
  });

  it('getTransport (isTrezor) maps getFeatures to a transport device', async () => {
    const transport = await bridge.WebHardwareWalletBridge.getTransport({
      isTrezor: true,
      devicePath: 'trezor-path-1',
    });
    expect(transport).toMatchObject({
      deviceType: 'trezor',
      deviceId: 'trezor-device-id',
      deviceModel: 'T',
      deviceName: 'My Trezor',
      path: 'trezor-path-1',
      firmwareVersion: '2.6.4',
    });
  });

  it('deriveAddress (isTrezor) calls cardanoGetAddress', async () => {
    const address = await bridge.WebHardwareWalletBridge.deriveAddress({
      ...DERIVE_REQUEST,
      isTrezor: true,
      stakingPathStr: "1852'/1815'/0'/2/0",
    });
    expect(address).toBe('addr1trezormockaddress');
    expect(trezor.cardanoGetAddress).toHaveBeenCalledWith(
      expect.objectContaining({
        addressParameters: {
          addressType: 6,
          path: "m/1852'/1815'/0'/0/0",
          stakingPath: "m/1852'/1815'/0'/2/0",
        },
        networkId: 1,
        protocolMagic: 764824073,
      })
    );
  });

  it('showAddress (isTrezor) calls cardanoGetAddress with showOnTrezor', async () => {
    await bridge.WebHardwareWalletBridge.showAddress({
      ...DERIVE_REQUEST,
      isTrezor: true,
    });
    expect(trezor.cardanoGetAddress).toHaveBeenCalledWith(
      expect.objectContaining({ showOnTrezor: true })
    );
  });

  it('signTransactionTrezor forwards the request verbatim', async () => {
    const request = { inputs: [], outputs: [], fee: '1' };
    const result = await bridge.WebHardwareWalletBridge.signTransactionTrezor(
      request
    );
    expect(trezor.cardanoSignTransaction).toHaveBeenCalledWith(request);
    expect(result).toMatchObject({ success: true });
  });

  it('signTransactionTrezor surfaces a failed sign payload', async () => {
    trezor.cardanoSignTransaction.mockResolvedValueOnce({
      success: false,
      payload: { error: 'user cancelled' },
    } as never);
    await expect(
      bridge.WebHardwareWalletBridge.signTransactionTrezor({ inputs: [] })
    ).rejects.toThrow(/user cancelled/);
  });

  it('resetTrezorAction calls TrezorConnect.cancel()', async () => {
    await bridge.WebHardwareWalletBridge.resetTrezorAction();
    expect(trezor.cancel).toHaveBeenCalledTimes(1);
  });

  it('surfaces TrezorConnect failure payloads as errors', async () => {
    trezor.cardanoGetPublicKey.mockResolvedValueOnce({
      success: false,
      payload: { error: 'device disconnected' },
    } as never);
    await expect(
      bridge.WebHardwareWalletBridge.getExtendedPublicKey({
        path: "1852'/1815'/0'",
        devicePath: null,
        isTrezor: true,
      })
    ).rejects.toThrow(/device disconnected/);
  });
});

describe('Trezor absence', () => {
  it('initTrezor never throws when no TrezorConnect is available', async () => {
    jest.resetModules();
    jest.doMock(
      '@trezor/connect-web',
      () => {
        throw new Error('module not found');
      },
      { virtual: true }
    );
    jest.doMock('@trezor/connect', () => {
      throw new Error('module not found');
    });
    const fresh = await import('../hw/WebHardwareWalletBridge');
    await expect(
      fresh.WebHardwareWalletBridge.initTrezor()
    ).resolves.toBeUndefined();
    await expect(
      fresh.WebHardwareWalletBridge.resetTrezorAction()
    ).resolves.toBeUndefined();
  });
});

describe('webIpcRouter forwarding', () => {
  it('forwards hardware-wallet payloads to the bridge', async () => {
    const trezor = makeTrezorConnectMock();
    (window as Window & { TrezorConnect?: unknown }).TrezorConnect = trezor;
    jest.resetModules();
    const router = await import('../ipc/webIpcRouter');
    const { GET_EXTENDED_PUBLIC_KEY_CHANNEL } = await import(
      '../../common/ipc/api'
    );
    const result = await router.invoke(GET_EXTENDED_PUBLIC_KEY_CHANNEL, {
      path: "1852'/1815'/0'",
      devicePath: null,
      isTrezor: true,
    });
    expect(result).toEqual({
      publicKeyHex: PUBKEY_HEX,
      chainCodeHex: CHAIN_CODE_HEX,
    });
  });
});


