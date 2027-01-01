/**
 * Strict CBOR reader/writer and Cardano transaction-body decoding for the
 * browser hardware-wallet signer.
 *
 * The hardware signer must put in front of the device exactly the
 * transaction the operator approved, so the device request is derived from
 * the request's `txHex` and nothing else. This module decodes the Conway
 * transaction body into a typed structure, records every field it could not
 * interpret (the mapper fails closed on those), and hashes the exact body
 * bytes so the device's reported transaction hash can be checked against
 * what was displayed.
 *
 * Also provides the CBOR `transaction_witness_set` encoder
 * (`{0: [[vkey, signature], ...]}`) in the exact layout the appliance's
 * `TxCborEncoder.encodeWitnessSet` produces: one-entry definite map, key 0,
 * definite array of two-element arrays, no set tag.
 */

import { blake2b } from 'blakejs';
import { decodeUtf8Strict } from '../cip30/Cip95Contract';

export class CborError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CborError';
  }
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, '');
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new CborError('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** CBOR tag 258: the Conway "set" wrapper around arrays. */
export const CBOR_SET_TAG = BigInt(258);
/** CBOR tag 24: encoded CBOR data item (inline datums, reference scripts). */
export const CBOR_ENCODED_ITEM_TAG = BigInt(24);

const INDEFINITE = -1;
const BREAK = 0xff;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

export class CborReader {
  private pos = 0;

  constructor(private readonly bytes: Uint8Array) {}

  get eof(): boolean {
    return this.pos >= this.bytes.length;
  }

  get offset(): number {
    return this.pos;
  }

  private byteAt(index: number): number {
    if (index >= this.bytes.length) {
      throw new CborError('Unexpected end of CBOR data');
    }
    return this.bytes[index];
  }

  peekMajor(): number {
    return this.byteAt(this.pos) >> 5;
  }

  peekBreak(): boolean {
    return this.byteAt(this.pos) === BREAK;
  }

  private readBreak(): void {
    if (!this.peekBreak()) throw new CborError('Expected CBOR break');
    this.pos += 1;
  }

  /** Read one head: major type plus argument (`null` = indefinite length). */
  private readHead(): { major: number; value: bigint | null } {
    const initial = this.byteAt(this.pos);
    this.pos += 1;
    const major = initial >> 5;
    const ai = initial & 0x1f;
    if (ai < 24) return { major, value: BigInt(ai) };
    if (ai === 24) {
      const v = this.byteAt(this.pos);
      this.pos += 1;
      return { major, value: BigInt(v) };
    }
    if (ai === 25) {
      const v = (this.byteAt(this.pos) << 8) | this.byteAt(this.pos + 1);
      this.pos += 2;
      return { major, value: BigInt(v) };
    }
    if (ai === 26) {
      let v = BigInt(0);
      for (let i = 0; i < 4; i += 1) {
        v = (v << BigInt(8)) | BigInt(this.byteAt(this.pos + i));
      }
      this.pos += 4;
      return { major, value: v };
    }
    if (ai === 27) {
      let v = BigInt(0);
      for (let i = 0; i < 8; i += 1) {
        v = (v << BigInt(8)) | BigInt(this.byteAt(this.pos + i));
      }
      this.pos += 8;
      return { major, value: v };
    }
    if (ai === 31 && major >= 2 && major <= 5) {
      return { major, value: null };
    }
    throw new CborError(`Unsupported CBOR additional information ${ai}`);
  }

  private expect(major: number, what: string): bigint | null {
    if (this.peekMajor() !== major) {
      throw new CborError(`Expected CBOR ${what}`);
    }
    return this.readHead().value;
  }

  readUInt(): bigint {
    const value = this.expect(0, 'unsigned integer');
    return value as bigint;
  }

  /** Signed integer (major 0 or 1). */
  readInt(): bigint {
    const major = this.peekMajor();
    if (major === 0) return this.readUInt();
    if (major === 1) {
      const value = this.readHead().value as bigint;
      return BigInt(-1) - value;
    }
    throw new CborError('Expected CBOR integer');
  }

  readSmallUInt(what = 'unsigned integer'): number {
    const value = this.readUInt();
    if (value > MAX_SAFE_BIGINT) throw new CborError(`${what} is too large`);
    return Number(value);
  }

  readBytes(): Uint8Array {
    const length = this.expect(2, 'byte string');
    if (length === null) {
      throw new CborError('Indefinite-length byte strings are not supported');
    }
    if (length > MAX_SAFE_BIGINT) throw new CborError('Byte string too long');
    const n = Number(length);
    if (this.pos + n > this.bytes.length) {
      throw new CborError('Unexpected end of CBOR data');
    }
    const out = this.bytes.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  readText(): string {
    const length = this.expect(3, 'text string');
    if (length === null) {
      throw new CborError('Indefinite-length text strings are not supported');
    }
    if (length > MAX_SAFE_BIGINT) throw new CborError('Text string too long');
    const n = Number(length);
    if (this.pos + n > this.bytes.length) {
      throw new CborError('Unexpected end of CBOR data');
    }
    const text = decodeUtf8Strict(this.bytes.slice(this.pos, this.pos + n));
    if (text === null) throw new CborError('Invalid UTF-8 text string');
    this.pos += n;
    return text;
  }

  /** Array length, or -1 for an indefinite-length array. */
  readArrayHeader(): number {
    const length = this.expect(4, 'array');
    if (length === null) return INDEFINITE;
    if (length > MAX_SAFE_BIGINT) throw new CborError('Array too long');
    return Number(length);
  }

  /** Map entry count, or -1 for an indefinite-length map. */
  readMapHeader(): number {
    const length = this.expect(5, 'map');
    if (length === null) return INDEFINITE;
    if (length > MAX_SAFE_BIGINT) throw new CborError('Map too long');
    return Number(length);
  }

  peekTag(): bigint | null {
    if (this.peekMajor() !== 6) return null;
    const save = this.pos;
    const { value } = this.readHead();
    this.pos = save;
    return value;
  }

  readTag(): bigint {
    return this.expect(6, 'tag') as bigint;
  }

  readBool(): boolean {
    if (this.peekMajor() !== 7) throw new CborError('Expected CBOR boolean');
    const initial = this.byteAt(this.pos);
    if (initial === 0xf4 || initial === 0xf5) {
      this.pos += 1;
      return initial === 0xf5;
    }
    throw new CborError('Expected CBOR boolean');
  }

  peekNull(): boolean {
    return this.byteAt(this.pos) === 0xf6;
  }

  readNull(): void {
    if (!this.peekNull()) throw new CborError('Expected CBOR null');
    this.pos += 1;
  }

  /**
   * Conway set: an array optionally wrapped in tag 258. Returns the element
   * count (-1 when indefinite) and whether the tag was present.
   */
  readSetHeader(): { length: number; tagged: boolean } {
    let tagged = false;
    if (this.peekTag() === CBOR_SET_TAG) {
      this.readTag();
      tagged = true;
    }
    return { length: this.readArrayHeader(), tagged };
  }

  /** Iterate the elements of an array whose header was just read. */
  forEachElement(length: number, fn: (index: number) => void): void {
    if (length === INDEFINITE) {
      let i = 0;
      while (!this.peekBreak()) {
        fn(i);
        i += 1;
      }
      this.readBreak();
      return;
    }
    for (let i = 0; i < length; i += 1) fn(i);
  }

  /** Iterate the entries of a map whose header was just read. */
  forEachEntry(length: number, fn: (index: number) => void): void {
    this.forEachElement(length, fn);
  }

  /** Skip one complete data item (any type, nested, definite or indefinite). */
  skipValue(): void {
    if (this.peekBreak()) throw new CborError('Unexpected CBOR break');
    const { major, value } = this.readHead();
    switch (major) {
      case 0:
      case 1:
        return;
      case 2:
      case 3: {
        if (value === null) {
          while (!this.peekBreak()) {
            if (this.peekMajor() !== major) {
              throw new CborError('Malformed indefinite-length string');
            }
            this.skipValue();
          }
          this.readBreak();
          return;
        }
        if (value > MAX_SAFE_BIGINT) throw new CborError('String too long');
        const n = Number(value);
        if (this.pos + n > this.bytes.length) {
          throw new CborError('Unexpected end of CBOR data');
        }
        this.pos += n;
        return;
      }
      case 4: {
        this.forEachElement(value === null ? INDEFINITE : Number(value), () =>
          this.skipValue()
        );
        return;
      }
      case 5: {
        this.forEachElement(value === null ? INDEFINITE : Number(value), () => {
          this.skipValue();
          this.skipValue();
        });
        return;
      }
      case 6:
        this.skipValue();
        return;
      case 7:
        return;
      default:
        throw new CborError('Malformed CBOR');
    }
  }

  /** The exact encoded bytes of the next data item. */
  readRaw(): Uint8Array {
    const start = this.pos;
    this.skipValue();
    return this.bytes.slice(start, this.pos);
  }
}

// ---------------------------------------------------------------------------
// Writer (definite lengths, canonical integer widths)
// ---------------------------------------------------------------------------

export class CborWriter {
  private chunks: number[] = [];

  private writeHead(major: number, value: bigint | number): this {
    const v = typeof value === 'number' ? BigInt(value) : value;
    if (v < BigInt(0)) throw new CborError('CBOR head argument must be >= 0');
    const m = major << 5;
    if (v < BigInt(24)) {
      this.chunks.push(m | Number(v));
    } else if (v < BigInt(256)) {
      this.chunks.push(m | 24, Number(v));
    } else if (v < BigInt(65536)) {
      this.chunks.push(
        m | 25,
        Number(v >> BigInt(8)),
        Number(v & BigInt(0xff))
      );
    } else if (v < BigInt(4294967296)) {
      this.chunks.push(m | 26);
      for (let shift = 24; shift >= 0; shift -= 8) {
        this.chunks.push(Number((v >> BigInt(shift)) & BigInt(0xff)));
      }
    } else if (v < BigInt(2) ** BigInt(64)) {
      this.chunks.push(m | 27);
      for (let shift = 56; shift >= 0; shift -= 8) {
        this.chunks.push(Number((v >> BigInt(shift)) & BigInt(0xff)));
      }
    } else {
      throw new CborError('CBOR integer exceeds 64 bits');
    }
    return this;
  }

  writeUInt(value: bigint | number): this {
    return this.writeHead(0, value);
  }

  writeInt(value: bigint | number): this {
    const v = typeof value === 'number' ? BigInt(value) : value;
    if (v >= BigInt(0)) return this.writeHead(0, v);
    return this.writeHead(1, BigInt(-1) - v);
  }

  writeBytes(bytes: Uint8Array): this {
    this.writeHead(2, bytes.length);
    for (let i = 0; i < bytes.length; i += 1) this.chunks.push(bytes[i]);
    return this;
  }

  writeText(text: string): this {
    const bytes: number[] = [];
    for (let i = 0; i < text.length; i += 1) {
      let code = text.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
        const low = text.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
          i += 1;
        }
      }
      if (code < 0x80) bytes.push(code);
      else if (code < 0x800)
        bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
      else if (code < 0x10000)
        bytes.push(
          0xe0 | (code >> 12),
          0x80 | ((code >> 6) & 0x3f),
          0x80 | (code & 0x3f)
        );
      else
        bytes.push(
          0xf0 | (code >> 18),
          0x80 | ((code >> 12) & 0x3f),
          0x80 | ((code >> 6) & 0x3f),
          0x80 | (code & 0x3f)
        );
    }
    this.writeHead(3, bytes.length);
    this.chunks.push(...bytes);
    return this;
  }

  writeArrayHeader(length: number): this {
    return this.writeHead(4, length);
  }

  writeMapHeader(length: number): this {
    return this.writeHead(5, length);
  }

  writeTag(tag: bigint | number): this {
    return this.writeHead(6, tag);
  }

  writeBool(value: boolean): this {
    this.chunks.push(value ? 0xf5 : 0xf4);
    return this;
  }

  writeNull(): this {
    this.chunks.push(0xf6);
    return this;
  }

  /** Append already-encoded CBOR verbatim. */
  writeEncoded(bytes: Uint8Array): this {
    for (let i = 0; i < bytes.length; i += 1) this.chunks.push(bytes[i]);
    return this;
  }

  toBytes(): Uint8Array {
    return Uint8Array.from(this.chunks);
  }
}

// ---------------------------------------------------------------------------
// Witness set
// ---------------------------------------------------------------------------

export type VkeyWitness = {
  /** 32-byte Ed25519 public key, hex. */
  vkeyHex: string;
  /** 64-byte Ed25519 signature, hex. */
  signatureHex: string;
};

/**
 * `transaction_witness_set` with only vkey witnesses, hex-encoded. Matches
 * the appliance's vault output byte for byte: `{0: [[vkey, sig], ...]}`,
 * definite lengths, no tag 258.
 */
export function encodeVkeyWitnessSetHex(witnesses: VkeyWitness[]): string {
  const w = new CborWriter();
  w.writeMapHeader(1).writeUInt(0).writeArrayHeader(witnesses.length);
  for (const witness of witnesses) {
    const vkey = hexToBytes(witness.vkeyHex);
    const sig = hexToBytes(witness.signatureHex);
    if (vkey.length !== 32) throw new CborError('vkey must be 32 bytes');
    if (sig.length !== 64) throw new CborError('signature must be 64 bytes');
    w.writeArrayHeader(2).writeBytes(vkey).writeBytes(sig);
  }
  return bytesToHex(w.toBytes());
}

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

export const ADDRESS_TYPE_BYRON = 8;
export const ADDRESS_TYPE_REWARD_KEY = 14;
export const ADDRESS_TYPE_REWARD_SCRIPT = 15;

export function addressType(address: Uint8Array): number {
  if (address.length === 0) throw new CborError('Empty address');
  return address[0] >> 4;
}

/** Shelley network id (low header nibble); null for Byron addresses. */
export function addressNetworkId(address: Uint8Array): number | null {
  if (addressType(address) === ADDRESS_TYPE_BYRON) return null;
  return address[0] & 0x0f;
}

/** Payment key hash (hex) for key-locked payment credentials; null otherwise. */
export function paymentKeyHashHexOf(address: Uint8Array): string | null {
  const type = addressType(address);
  // Types 0, 2, 4, 6 have a key payment credential; odd types use scripts.
  if (
    (type === 0 || type === 2 || type === 4 || type === 6) &&
    address.length >= 29
  ) {
    return bytesToHex(address.slice(1, 29));
  }
  return null;
}

/** Stake key hash (hex) for key-locked stake credentials; null otherwise. */
export function stakeKeyHashHexOf(address: Uint8Array): string | null {
  const type = addressType(address);
  if ((type === 0 || type === 1) && address.length >= 57) {
    return bytesToHex(address.slice(29, 57));
  }
  if (type === ADDRESS_TYPE_REWARD_KEY && address.length >= 29) {
    return bytesToHex(address.slice(1, 29));
  }
  return null;
}

export type DecodedCredential = { kind: 'key' | 'script'; hashHex: string };

/** Decode a 29-byte reward account (stake address) into its credential. */
export function rewardAccountCredential(rewardAccount: Uint8Array): {
  credential: DecodedCredential;
  networkId: number;
} {
  if (rewardAccount.length !== 29) {
    throw new CborError('Reward account must be 29 bytes');
  }
  const type = rewardAccount[0] >> 4;
  if (type !== ADDRESS_TYPE_REWARD_KEY && type !== ADDRESS_TYPE_REWARD_SCRIPT) {
    throw new CborError('Not a reward account');
  }
  return {
    credential: {
      kind: type === ADDRESS_TYPE_REWARD_KEY ? 'key' : 'script',
      hashHex: bytesToHex(rewardAccount.slice(1)),
    },
    networkId: rewardAccount[0] & 0x0f,
  };
}

// ---------------------------------------------------------------------------
// Transaction body
// ---------------------------------------------------------------------------

export type DecodedTxIn = { txHashHex: string; index: number };
export type DecodedToken = { assetNameHex: string; amount: bigint };
export type DecodedAssetGroup = { policyIdHex: string; tokens: DecodedToken[] };
export type DecodedTxOut = {
  format: 'legacy' | 'babbage';
  addressHex: string;
  coin: bigint;
  assets: DecodedAssetGroup[];
  datumHashHex: string | null;
  inlineDatumHex: string | null;
  referenceScriptHex: string | null;
};
export type DecodedDRep =
  | { kind: 'key' | 'script'; hashHex: string }
  | { kind: 'abstain' }
  | { kind: 'no_confidence' };
export type DecodedAnchor = { url: string; hashHex: string };
export type DecodedCertificate =
  | { tag: 0 | 1; stakeCredential: DecodedCredential }
  | { tag: 2; stakeCredential: DecodedCredential; poolKeyHashHex: string }
  | { tag: 7 | 8; stakeCredential: DecodedCredential; deposit: bigint }
  | { tag: 9; stakeCredential: DecodedCredential; dRep: DecodedDRep }
  | {
      tag: 16;
      dRepCredential: DecodedCredential;
      deposit: bigint;
      anchor: DecodedAnchor | null;
    }
  | { tag: 17; dRepCredential: DecodedCredential; deposit: bigint }
  | { tag: 18; dRepCredential: DecodedCredential; anchor: DecodedAnchor | null }
  | { tag: number; unsupported: true };
export type DecodedWithdrawal = { rewardAccountHex: string; amount: bigint };
export type DecodedVoter = {
  kind:
    | 'committee_key'
    | 'committee_script'
    | 'drep_key'
    | 'drep_script'
    | 'pool';
  hashHex: string;
};
export type DecodedVote = {
  govActionTxHashHex: string;
  govActionIndex: number;
  vote: 0 | 1 | 2;
  anchor: DecodedAnchor | null;
};
export type DecodedVoterVotes = { voter: DecodedVoter; votes: DecodedVote[] };

export type SetTagging = 'none' | 'tagged' | 'untagged' | 'mixed';

export type DecodedTxBody = {
  inputs: DecodedTxIn[];
  outputs: DecodedTxOut[];
  fee: bigint;
  ttl: bigint | null;
  certificates: DecodedCertificate[];
  withdrawals: DecodedWithdrawal[];
  auxiliaryDataHashHex: string | null;
  validityIntervalStart: bigint | null;
  mint: DecodedAssetGroup[];
  scriptDataHashHex: string | null;
  collateralInputs: DecodedTxIn[];
  requiredSignerHashes: string[];
  networkId: number | null;
  collateralReturn: DecodedTxOut | null;
  totalCollateral: bigint | null;
  referenceInputs: DecodedTxIn[];
  votingProcedures: DecodedVoterVotes[];
  /** Body key 20 present (proposal procedures): not signable by any device here. */
  hasProposalProcedures: boolean;
  /** Body key 6 present (protocol parameter update): removed in Conway. */
  hasUpdate: boolean;
  treasuryValue: bigint | null;
  donation: bigint | null;
  /** Body keys this decoder does not know: the mapper fails closed on them. */
  unknownKeys: number[];
  /** How the body's sets are encoded; devices must be told to match. */
  setTagging: SetTagging;
};

export type DecodedTransaction = {
  bodyBytes: Uint8Array;
  /** blake2b-256 of the exact body bytes: the hash every witness signs. */
  bodyHashHex: string;
  body: DecodedTxBody;
  /** Envelope `is_valid` flag, or null for a bare body / pre-Alonzo envelope. */
  isValid: boolean | null;
};

function readCredential(r: CborReader, what: string): DecodedCredential {
  if (r.readArrayHeader() !== 2)
    throw new CborError(`Malformed ${what} credential`);
  const kind = r.readSmallUInt();
  const hash = r.readBytes();
  if (kind > 1 || hash.length !== 28)
    throw new CborError(`Invalid ${what} credential`);
  return { kind: kind === 0 ? 'key' : 'script', hashHex: bytesToHex(hash) };
}

function readDRep(r: CborReader): DecodedDRep {
  const n = r.readArrayHeader();
  if (n < 1 || n > 2) throw new CborError('Malformed DRep');
  const kind = r.readSmallUInt();
  if (kind === 0 || kind === 1) {
    if (n !== 2) throw new CborError('Malformed DRep');
    const hash = r.readBytes();
    if (hash.length !== 28) throw new CborError('Invalid DRep hash');
    return { kind: kind === 0 ? 'key' : 'script', hashHex: bytesToHex(hash) };
  }
  if (n !== 1) throw new CborError('Malformed DRep');
  if (kind === 2) return { kind: 'abstain' };
  if (kind === 3) return { kind: 'no_confidence' };
  throw new CborError('Unknown DRep kind');
}

function readOptionalAnchor(r: CborReader): DecodedAnchor | null {
  if (r.peekNull()) {
    r.readNull();
    return null;
  }
  if (r.readArrayHeader() !== 2) throw new CborError('Malformed anchor');
  const url = r.readText();
  const hash = r.readBytes();
  if (hash.length !== 32) throw new CborError('Invalid anchor hash');
  return { url, hashHex: bytesToHex(hash) };
}

function readCoin(r: CborReader): bigint {
  return r.readUInt();
}

function readHash(r: CborReader, length: number, what: string): string {
  const bytes = r.readBytes();
  if (bytes.length !== length) throw new CborError(`Invalid ${what} length`);
  return bytesToHex(bytes);
}

function readTxIn(r: CborReader): DecodedTxIn {
  if (r.readArrayHeader() !== 2)
    throw new CborError('Malformed transaction input');
  const txHashHex = readHash(r, 32, 'transaction id');
  const index = r.readSmallUInt('input index');
  return { txHashHex, index };
}

function readMultiAsset(
  r: CborReader,
  allowNegative: boolean
): DecodedAssetGroup[] {
  const groups: DecodedAssetGroup[] = [];
  const policies = r.readMapHeader();
  r.forEachEntry(policies, () => {
    const policyIdHex = readHash(r, 28, 'policy id');
    const tokens: DecodedToken[] = [];
    const names = r.readMapHeader();
    r.forEachEntry(names, () => {
      const name = r.readBytes();
      if (name.length > 32) throw new CborError('Asset name too long');
      const amount = allowNegative ? r.readInt() : r.readUInt();
      tokens.push({ assetNameHex: bytesToHex(name), amount });
    });
    groups.push({ policyIdHex, tokens });
  });
  return groups;
}

function readValue(r: CborReader): {
  coin: bigint;
  assets: DecodedAssetGroup[];
} {
  if (r.peekMajor() === 0) return { coin: r.readUInt(), assets: [] };
  if (r.readArrayHeader() !== 2) throw new CborError('Malformed value');
  const coin = r.readUInt();
  const assets = readMultiAsset(r, false);
  return { coin, assets };
}

function readEncodedItemBytes(r: CborReader, what: string): string {
  if (r.peekTag() !== CBOR_ENCODED_ITEM_TAG) {
    throw new CborError(`${what} must be a tag-24 encoded item`);
  }
  r.readTag();
  return bytesToHex(r.readBytes());
}

function readTxOut(r: CborReader): DecodedTxOut {
  const out: DecodedTxOut = {
    format: 'legacy',
    addressHex: '',
    coin: BigInt(0),
    assets: [],
    datumHashHex: null,
    inlineDatumHex: null,
    referenceScriptHex: null,
  };
  if (r.peekMajor() === 4) {
    const n = r.readArrayHeader();
    if (n < 2 || n > 3) throw new CborError('Malformed transaction output');
    out.addressHex = bytesToHex(r.readBytes());
    const value = readValue(r);
    out.coin = value.coin;
    out.assets = value.assets;
    if (n === 3) out.datumHashHex = readHash(r, 32, 'datum hash');
    return out;
  }
  if (r.peekMajor() !== 5) throw new CborError('Malformed transaction output');
  out.format = 'babbage';
  const entries = r.readMapHeader();
  const seen = new Set<number>();
  r.forEachEntry(entries, () => {
    const key = r.readSmallUInt('output key');
    if (seen.has(key)) throw new CborError('Duplicate output field');
    seen.add(key);
    if (key === 0) {
      out.addressHex = bytesToHex(r.readBytes());
    } else if (key === 1) {
      const value = readValue(r);
      out.coin = value.coin;
      out.assets = value.assets;
    } else if (key === 2) {
      if (r.readArrayHeader() !== 2)
        throw new CborError('Malformed datum option');
      const kind = r.readSmallUInt();
      if (kind === 0) out.datumHashHex = readHash(r, 32, 'datum hash');
      else if (kind === 1)
        out.inlineDatumHex = readEncodedItemBytes(r, 'Inline datum');
      else throw new CborError('Unknown datum option');
    } else if (key === 3) {
      out.referenceScriptHex = readEncodedItemBytes(r, 'Reference script');
    } else {
      throw new CborError(`Unknown transaction output field ${key}`);
    }
  });
  if (!seen.has(0) || !seen.has(1)) {
    throw new CborError('Transaction output requires address and value');
  }
  return out;
}

function readCertificate(r: CborReader): DecodedCertificate {
  const raw = r.readRaw();
  const c = new CborReader(raw);
  const n = c.readArrayHeader();
  if (n < 1) throw new CborError('Malformed certificate');
  const tag = c.readSmallUInt('certificate tag');
  const finish = <T extends DecodedCertificate>(
    cert: T,
    expected: number
  ): T => {
    if (n !== expected || !c.eof)
      throw new CborError(`Malformed certificate ${tag}`);
    return cert;
  };
  switch (tag) {
    case 0:
    case 1:
      return finish({ tag, stakeCredential: readCredential(c, 'stake') }, 2);
    case 2: {
      const stakeCredential = readCredential(c, 'stake');
      const poolKeyHashHex = readHash(c, 28, 'pool key hash');
      return finish({ tag, stakeCredential, poolKeyHashHex }, 3);
    }
    case 7:
    case 8: {
      const stakeCredential = readCredential(c, 'stake');
      const deposit = readCoin(c);
      return finish({ tag, stakeCredential, deposit }, 3);
    }
    case 9: {
      const stakeCredential = readCredential(c, 'stake');
      const dRep = readDRep(c);
      return finish({ tag, stakeCredential, dRep }, 3);
    }
    case 16: {
      const dRepCredential = readCredential(c, 'DRep');
      const deposit = readCoin(c);
      const anchor = readOptionalAnchor(c);
      return finish({ tag, dRepCredential, deposit, anchor }, 4);
    }
    case 17: {
      const dRepCredential = readCredential(c, 'DRep');
      const deposit = readCoin(c);
      return finish({ tag, dRepCredential, deposit }, 3);
    }
    case 18: {
      const dRepCredential = readCredential(c, 'DRep');
      const anchor = readOptionalAnchor(c);
      return finish({ tag, dRepCredential, anchor }, 3);
    }
    default:
      // Pool registration/retirement, genesis/MIR, combined Conway
      // delegations (10-13) and committee certificates (14, 15) cannot be
      // mapped faithfully onto the device APIs: the mapper fails closed.
      return { tag, unsupported: true };
  }
}

function readVoter(r: CborReader): DecodedVoter {
  if (r.readArrayHeader() !== 2) throw new CborError('Malformed voter');
  const kind = r.readSmallUInt();
  const hashHex = readHash(r, 28, 'voter hash');
  const kinds: DecodedVoter['kind'][] = [
    'committee_key',
    'committee_script',
    'drep_key',
    'drep_script',
    'pool',
  ];
  if (kind >= kinds.length) throw new CborError('Unknown voter kind');
  return { kind: kinds[kind], hashHex };
}

function readVotingProcedures(r: CborReader): DecodedVoterVotes[] {
  const out: DecodedVoterVotes[] = [];
  const voters = r.readMapHeader();
  r.forEachEntry(voters, () => {
    const voter = readVoter(r);
    const votes: DecodedVote[] = [];
    const actions = r.readMapHeader();
    r.forEachEntry(actions, () => {
      if (r.readArrayHeader() !== 2)
        throw new CborError('Malformed governance action id');
      const govActionTxHashHex = readHash(r, 32, 'governance action tx id');
      const govActionIndex = r.readSmallUInt('governance action index');
      if (r.readArrayHeader() !== 2)
        throw new CborError('Malformed voting procedure');
      const vote = r.readSmallUInt('vote');
      if (vote > 2) throw new CborError('Invalid vote');
      const anchor = readOptionalAnchor(r);
      votes.push({
        govActionTxHashHex,
        govActionIndex,
        vote: vote as 0 | 1 | 2,
        anchor,
      });
    });
    out.push({ voter, votes });
  });
  return out;
}

/** Decode a Conway-era transaction body map. Throws `CborError` on malformed data. */
export function decodeTxBody(bodyBytes: Uint8Array): DecodedTxBody {
  const r = new CborReader(bodyBytes);
  const body: DecodedTxBody = {
    inputs: [],
    outputs: [],
    fee: BigInt(0),
    ttl: null,
    certificates: [],
    withdrawals: [],
    auxiliaryDataHashHex: null,
    validityIntervalStart: null,
    mint: [],
    scriptDataHashHex: null,
    collateralInputs: [],
    requiredSignerHashes: [],
    networkId: null,
    collateralReturn: null,
    totalCollateral: null,
    referenceInputs: [],
    votingProcedures: [],
    hasProposalProcedures: false,
    hasUpdate: false,
    treasuryValue: null,
    donation: null,
    unknownKeys: [],
    setTagging: 'none',
  };
  let taggedSets = 0;
  let untaggedSets = 0;
  const readSet = (fn: () => void): void => {
    const { length, tagged } = r.readSetHeader();
    if (tagged) taggedSets += 1;
    else untaggedSets += 1;
    r.forEachElement(length, fn);
  };
  const seen = new Set<number>();
  let sawFee = false;
  let sawOutputs = false;
  const entries = r.readMapHeader();
  r.forEachEntry(entries, () => {
    const key = r.readSmallUInt('body key');
    if (seen.has(key)) throw new CborError('Duplicate transaction body field');
    seen.add(key);
    switch (key) {
      case 0:
        readSet(() => body.inputs.push(readTxIn(r)));
        break;
      case 1: {
        sawOutputs = true;
        const n = r.readArrayHeader();
        r.forEachElement(n, () => body.outputs.push(readTxOut(r)));
        break;
      }
      case 2:
        sawFee = true;
        body.fee = readCoin(r);
        break;
      case 3:
        body.ttl = r.readUInt();
        break;
      case 4:
        readSet(() => body.certificates.push(readCertificate(r)));
        break;
      case 5: {
        const n = r.readMapHeader();
        r.forEachEntry(n, () => {
          const rewardAccountHex = readHash(r, 29, 'reward account');
          body.withdrawals.push({ rewardAccountHex, amount: readCoin(r) });
        });
        break;
      }
      case 6:
        body.hasUpdate = true;
        r.skipValue();
        break;
      case 7:
        body.auxiliaryDataHashHex = readHash(r, 32, 'auxiliary data hash');
        break;
      case 8:
        body.validityIntervalStart = r.readUInt();
        break;
      case 9:
        body.mint = readMultiAsset(r, true);
        break;
      case 11:
        body.scriptDataHashHex = readHash(r, 32, 'script data hash');
        break;
      case 13:
        readSet(() => body.collateralInputs.push(readTxIn(r)));
        break;
      case 14:
        readSet(() =>
          body.requiredSignerHashes.push(readHash(r, 28, 'required signer'))
        );
        break;
      case 15:
        body.networkId = r.readSmallUInt('network id');
        if (body.networkId > 1) throw new CborError('Invalid network id');
        break;
      case 16:
        body.collateralReturn = readTxOut(r);
        break;
      case 17:
        body.totalCollateral = readCoin(r);
        break;
      case 18:
        readSet(() => body.referenceInputs.push(readTxIn(r)));
        break;
      case 19:
        body.votingProcedures = readVotingProcedures(r);
        break;
      case 20:
        body.hasProposalProcedures = true;
        r.skipValue();
        break;
      case 21:
        body.treasuryValue = readCoin(r);
        break;
      case 22:
        body.donation = readCoin(r);
        break;
      default:
        body.unknownKeys.push(key);
        r.skipValue();
    }
  });
  if (!r.eof) throw new CborError('Trailing bytes in transaction body');
  if (body.inputs.length === 0 || !sawOutputs || !sawFee) {
    throw new CborError('Transaction requires inputs, outputs and fee');
  }
  if (taggedSets && untaggedSets) body.setTagging = 'mixed';
  else if (taggedSets) body.setTagging = 'tagged';
  else if (untaggedSets) body.setTagging = 'untagged';
  return body;
}

export function blake2b256Hex(bytes: Uint8Array): string {
  return bytesToHex(blake2b(bytes, undefined, 32));
}

/**
 * Decode a CIP-30 `signTx` payload: the full transaction envelope
 * `[body, witness_set, is_valid?, auxiliary_data?]` or, leniently, a bare
 * body map. The body is captured as its exact bytes so the hash the device
 * reports can be checked against what the operator saw.
 */
export function decodeTransaction(txHex: unknown): DecodedTransaction {
  if (typeof txHex !== 'string')
    throw new CborError('Transaction must be hex-encoded CBOR');
  const bytes = hexToBytes(txHex);
  const top = new CborReader(bytes);
  let bodyBytes: Uint8Array;
  let isValid: boolean | null = null;
  if (top.peekMajor() === 4) {
    const n = top.readArrayHeader();
    if (n < 2 || n > 4) throw new CborError('Malformed transaction envelope');
    bodyBytes = top.readRaw();
    top.skipValue(); // witness set (the device produces its own)
    if (n >= 3) {
      if (top.peekMajor() === 7 && !top.peekNull()) isValid = top.readBool();
      else top.skipValue();
    }
    if (n === 4) top.skipValue();
    if (!top.eof) throw new CborError('Trailing bytes after transaction');
  } else if (top.peekMajor() === 5) {
    bodyBytes = bytes;
  } else {
    throw new CborError('Transaction must be a CBOR array or body map');
  }
  return {
    bodyBytes,
    bodyHashHex: blake2b256Hex(bodyBytes),
    body: decodeTxBody(bodyBytes),
    isValid,
  };
}

// ---------------------------------------------------------------------------
// BIP32 paths
// ---------------------------------------------------------------------------

export const HARDENED_OFFSET = 0x80000000;

/**
 * Parse a cardano-wallet style derivation path (`["1852H","1815H","0H","0","3"]`,
 * also accepting `'` suffixes and plain numbers) into hardened indices.
 */
export function parseDerivationPath(parts: unknown): number[] {
  if (!Array.isArray(parts) || parts.length === 0) {
    throw new CborError('Derivation path must be a non-empty array');
  }
  return parts.map((part) => {
    if (typeof part === 'number') {
      if (!Number.isInteger(part) || part < 0 || part > 0xffffffff) {
        throw new CborError('Invalid derivation index');
      }
      return part;
    }
    if (typeof part !== 'string')
      throw new CborError('Invalid derivation path');
    const m = /^(\d+)(H|h|')?$/.exec(part.trim());
    if (!m) throw new CborError(`Invalid derivation path element ${part}`);
    const index = Number(m[1]);
    if (index >= HARDENED_OFFSET)
      throw new CborError('Derivation index out of range');
    return m[2] ? index + HARDENED_OFFSET : index;
  });
}

/** Trezor-style path string: `m/1852'/1815'/0'/0/3`. */
export function pathToTrezorString(path: number[]): string {
  return (
    'm/' +
    path
      .map((i) =>
        i >= HARDENED_OFFSET ? `${i - HARDENED_OFFSET}'` : String(i)
      )
      .join('/')
  );
}

export function pathKey(path: number[]): string {
  return path.join('/');
}
