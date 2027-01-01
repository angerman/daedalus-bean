/**
 * Scripted WebHID fake for Ledger tests.
 *
 * Frames with `@ledgerhq/devices` hid-framing (the independent reference
 * implementation), so a test exercises the bridge's transport end to end
 * against the real `@cardano-foundation/ledgerjs-hw-app-cardano` `Ada`
 * class without touching the bridge's own framing helpers.
 */

import createHIDframing from '@ledgerhq/devices/lib/hid-framing';

type Framing = {
  makeBlocks: (apdu: Buffer) => Buffer[];
  reduceResponse: (acc: unknown, chunk: Buffer) => unknown;
  getReducedResult: (acc: unknown) => Buffer | undefined;
};

const framing = (
  createHIDframing as unknown as (channel: number, size: number) => Framing
)(0x0101, 64);

/** Full APDU response including the 2-byte status word. */
export type ApduResponder = (apdu: Uint8Array) => Uint8Array;

export class ScriptedHidDevice {
  vendorId = 0x2c97;
  productId = 0x4011;
  productName = 'Ledger Nano X';
  opened = false;
  /** Every complete APDU the device received, in order. */
  apdus: Uint8Array[] = [];
  private listeners: Array<(event: { data: DataView }) => void> = [];
  private acc: unknown = null;

  constructor(private readonly respond: ApduResponder) {}

  open = async (): Promise<void> => {
    this.opened = true;
  };

  close = async (): Promise<void> => {
    this.opened = false;
  };

  addEventListener = (
    _type: string,
    listener: (event: { data: DataView }) => void
  ): void => {
    this.listeners.push(listener);
  };

  removeEventListener = (
    _type: string,
    listener: (event: { data: DataView }) => void
  ): void => {
    this.listeners = this.listeners.filter((l) => l !== listener);
  };

  sendReport = async (_reportId: number, frame: Uint8Array): Promise<void> => {
    this.acc = framing.reduceResponse(this.acc, Buffer.from(frame));
    const complete = framing.getReducedResult(this.acc);
    if (!complete) return;
    this.acc = null;
    const apdu = new Uint8Array(complete);
    this.apdus.push(apdu);
    const response = this.respond(apdu);
    for (const block of framing.makeBlocks(Buffer.from(response))) {
      const bytes = new Uint8Array(block);
      setTimeout(() => {
        this.listeners.forEach((listener) =>
          listener({
            data: new DataView(
              bytes.buffer,
              bytes.byteOffset,
              bytes.byteLength
            ),
          })
        );
      }, 0);
    }
  };
}

export const SW_OK = [0x90, 0x00];
const CLA_CARDANO = 0xd7;
const INS_GET_VERSION = 0x00;
const INS_SIGN_TX = 0x21;
const P1_SIGN_TX_CONFIRM = 0x0a;
const P1_SIGN_TX_WITNESS = 0x0f;

/** APDU data field (after CLA INS P1 P2 Lc). */
export function apduData(apdu: Uint8Array): Uint8Array {
  return apdu.length > 5 ? apdu.slice(5, 5 + apdu[4]) : new Uint8Array(0);
}

/** Parse the BIP32 path serialisation `len || index*4 BE`. */
export function parseSerializedPath(data: Uint8Array): number[] {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const out: number[] = [];
  for (let i = 0; i < data[0]; i += 1)
    out.push(view.getUint32(1 + i * 4, false));
  return out;
}

export type CardanoAppScript = {
  /** `[major, minor, patch, flags]`; default 7.1.4. */
  version?: [number, number, number, number];
  /** 32-byte hash reported at the SIGN_TX confirm stage. */
  txHash: Uint8Array;
  /** 64-byte signature for a requested witness path. */
  sign: (path: number[]) => Uint8Array;
  /** Status word to return instead of 0x9000 at the confirm stage (user rejection tests). */
  confirmStatusWord?: [number, number];
};

/**
 * Cardano-app responder for `Ada.getVersion()` / `Ada.signTransaction()`:
 * every SIGN_TX stage is acknowledged, the confirm stage returns the tx
 * hash, and each witness request returns `sign(path)`.
 */
export function cardanoAppResponder(script: CardanoAppScript): ApduResponder {
  const version = script.version ?? [7, 1, 4, 0];
  return (apdu) => {
    if (apdu[0] !== CLA_CARDANO) return Uint8Array.from([0x6e, 0x00]);
    const ins = apdu[1];
    const p1 = apdu[2];
    if (ins === INS_GET_VERSION) return Uint8Array.from([...version, ...SW_OK]);
    if (ins === INS_SIGN_TX) {
      if (p1 === P1_SIGN_TX_CONFIRM) {
        if (script.confirmStatusWord)
          return Uint8Array.from(script.confirmStatusWord);
        return Uint8Array.from([...script.txHash, ...SW_OK]);
      }
      if (p1 === P1_SIGN_TX_WITNESS) {
        const path = parseSerializedPath(apduData(apdu));
        return Uint8Array.from([...script.sign(path), ...SW_OK]);
      }
      return Uint8Array.from(SW_OK);
    }
    return Uint8Array.from(SW_OK);
  };
}

/** Deterministic 64-byte "signature" that encodes the path's last two indices. */
export function fakeSignatureFor(path: number[]): Uint8Array {
  const sig = new Uint8Array(64);
  sig.fill(0x5a);
  sig[0] = path[path.length - 2] & 0xff;
  sig[1] = path[path.length - 1] & 0xff;
  return sig;
}
