/**
 * CIP-95 governance surface for the Daedalus Bean web-shim.
 *
 * Pure inspection + formatting only — no DOM, no fetch — so the approval
 * modal (Cip30ApprovalModal), CIP-45 peer-connect and any future surface
 * render identical governance facts from identical bytes.
 *
 * `inspectTransaction` decodes a Conway transaction (or bare body) with a
 * minimal CBOR reader (definite and break-terminated indefinite lengths)
 * and reports every output, fee, collateral, mint/burn, validity flag,
 * certificate, withdrawal, required signer, vote, proposal and treasury
 * field the operator must see before approving. Anything it cannot decode
 * throws — the modal disables approval instead of guessing. The witness
 * set and auxiliary data are skipped structurally, never interpreted.
 *
 * References:
 *  - https://cips.cardano.org/cip/CIP-0095 (endpoint + inspection table)
 *  - cardano-ledger `eras/conway/impl/cddl/data/conway.cddl` (wire tags)
 */

import { bech32 } from 'bech32';
import { formatAda, invalidRequest } from './Cip30Contract';

/** Conway certificate tags (live ledger numbering, NOT the CIP-95 draft table). */
export const CONWAY_CERT_NAMES: Record<number, string> = {
  0: 'stake_registration',
  1: 'stake_deregistration',
  2: 'stake_delegation',
  3: 'pool_registration',
  4: 'pool_retirement',
  7: 'stake_registration (with deposit)',
  8: 'stake_deregistration (with refund)',
  9: 'vote_delegation',
  10: 'stake_and_vote_delegation',
  11: 'stake_registration_and_delegation',
  12: 'vote_registration_and_delegation',
  13: 'stake_and_vote_registration_and_delegation',
  14: 'committee_authorization',
  15: 'committee_resignation',
  16: 'drep_registration',
  17: 'drep_deregistration',
  18: 'drep_update',
};

/** Pre-Conway tags that are deprecated in Conway (CIP-95: TxSignError 3). */
export const DEPRECATED_CERT_TAGS = [5, 6];

export const CONWAY_PROPOSAL_KINDS: Record<number, string> = {
  0: 'parameter_change',
  1: 'hard_fork_initiation',
  2: 'treasury_withdrawals',
  3: 'no_confidence',
  4: 'update_committee',
  5: 'new_constitution',
  6: 'info_action',
};

export type InspectedAsset = {
  policyId: string;
  assetNameHex: string;
  quantity: bigint;
};

export type InspectedOutput = {
  addressHex: string;
  lovelace: bigint;
  assets: InspectedAsset[];
};

export type InspectedInput = {
  txIdHex: string;
  index: number;
};

export type InspectedCert = {
  tag: number;
  name: string;
  deprecated: boolean;
  rawHex: string;
};

export type InspectedWithdrawal = {
  rewardAccountHex: string;
  coin: bigint;
};

export type InspectedVote = {
  voterKind: 'committee' | 'drep' | 'pool';
  voterHex: string;
  actionId: string;
  choice: 'yes' | 'no' | 'abstain';
};

export type InspectedProposal = {
  kind: string;
  deposit: bigint;
  returnAccountHex: string | null;
  anchorUrl: string | null;
  anchorHashHex: string | null;
};

export type InspectedTx = {
  networkId: number | null;
  inputs: InspectedInput[];
  outputs: InspectedOutput[];
  fee: bigint | null;
  /** Envelope `is_valid` flag; false means the collateral is spent instead of the outputs. */
  isValid: boolean;
  /** Body key 13: collateral inputs consumed when `is_valid` is false. */
  collateral: InspectedInput[];
  /** Body key 16: collateral return output (what comes back when collateral is taken). */
  collateralReturn: InspectedOutput | null;
  /** Body key 17: declared total collateral in lovelace. */
  totalCollateral: bigint | null;
  /** Body key 9: mint (positive) and burn (negative) quantities. */
  mint: InspectedAsset[];
  /** Body key 8: validity interval start slot. */
  invalidBefore: bigint | null;
  /** Body key 3: ttl (validity interval end slot). */
  invalidHereafter: bigint | null;
  certs: InspectedCert[];
  withdrawals: InspectedWithdrawal[];
  requiredSigners: string[];
  votes: InspectedVote[];
  proposals: InspectedProposal[];
  treasuryCurrent: bigint | null;
  treasuryDonation: bigint | null;
  auxHashHex: string | null;
  deprecatedCertTags: number[];
};

/** Collection length returned by the header readers for indefinite-length items. */
const INDEFINITE = -1;

/**
 * Minimal CBOR cursor. Collections and strings may be definite or
 * break-terminated indefinite (CSL/CML emit indefinite lists for Plutus
 * data, and older cardano-cli bodies use indefinite input/output arrays).
 * Integers and tags must be definite.
 */
class CborCursor {
  private pos = 0;

  constructor(private readonly bytes: Uint8Array) {}

  get eof(): boolean {
    return this.pos >= this.bytes.length;
  }

  private readByte(): number {
    if (this.pos >= this.bytes.length) throw invalidRequest('Truncated CBOR');
    return this.bytes[this.pos++] as number;
  }

  private readN(n: number): Uint8Array {
    if (this.pos + n > this.bytes.length) throw invalidRequest('Truncated CBOR');
    const out = this.bytes.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  private readLength(info: number): number {
    if (info < 24) return info;
    if (info === 24) return this.readByte();
    if (info === 25) {
      const b = this.readN(2);
      return (b[0] as number) * 256 + (b[1] as number);
    }
    if (info === 26) {
      const b = this.readN(4);
      const v =
        (b[0] as number) * 2 ** 24 +
        (b[1] as number) * 2 ** 16 +
        (b[2] as number) * 2 ** 8 +
        (b[3] as number);
      if (!Number.isSafeInteger(v)) throw invalidRequest('CBOR length out of range');
      return v;
    }
    if (info === 27) {
      const b = this.readN(8);
      let v = BigInt(0);
      for (const byte of b) v = (v << BigInt(8)) | BigInt(byte as number);
      if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw invalidRequest('CBOR length out of range');
      return Number(v);
    }
    throw invalidRequest('Indefinite-length CBOR integer or tag');
  }

  /** Length of a collection/string header: definite count or INDEFINITE (info 31). */
  private readCollectionLength(info: number): number {
    return info === 31 ? INDEFINITE : this.readLength(info);
  }

  /** Consume a break (0xff) if it is next. */
  private tryBreak(): boolean {
    if (this.pos < this.bytes.length && this.bytes[this.pos] === 0xff) {
      this.pos += 1;
      return true;
    }
    return false;
  }

  /** Run `fn` once per collection item: `count` times, or until a break. */
  each(count: number, fn: () => void): void {
    if (count === INDEFINITE) {
      while (!this.tryBreak()) {
        if (this.eof) throw invalidRequest('Truncated CBOR');
        fn();
      }
      return;
    }
    for (let i = 0; i < count; i++) fn();
  }

  /** Definite or indefinite (chunked) string payload of major type 2 or 3. */
  private readStringPayload(major: number, info: number): Uint8Array {
    if (info !== 31) return this.readN(this.readLength(info));
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (!this.tryBreak()) {
      const head = this.peekHead();
      if (head.major !== major || head.info === 31) {
        throw invalidRequest('Malformed indefinite-length CBOR string');
      }
      this.pos += 1;
      const chunk = this.readN(this.readLength(head.info));
      chunks.push(chunk);
      total += chunk.length;
    }
    const out = new Uint8Array(total);
    let at = 0;
    for (const chunk of chunks) {
      out.set(chunk, at);
      at += chunk.length;
    }
    return out;
  }

  private peekHead(): { major: number; info: number } {
    if (this.pos >= this.bytes.length) throw invalidRequest('Truncated CBOR');
    const b = this.bytes[this.pos] as number;
    return { major: b >> 5, info: b & 31 };
  }

  readSetHeader(): number {
    const { major, info } = this.peekHead();
    if (major === 6) {
      this.pos += 1;
      if (this.readLength(info) !== 258) throw invalidRequest('Expected CBOR set tag 258');
    }
    return this.readArrayHeader();
  }

  /** Array item count, or INDEFINITE for a break-terminated array. */
  readArrayHeader(): number {
    const { major, info } = this.peekHead();
    if (major !== 4) throw invalidRequest('Expected a CBOR array');
    this.pos += 1;
    return this.readCollectionLength(info);
  }

  /** Map pair count, or INDEFINITE for a break-terminated map. */
  readMapHeader(): number {
    const { major, info } = this.peekHead();
    if (major !== 5) throw invalidRequest('Expected a CBOR map');
    this.pos += 1;
    return this.readCollectionLength(info);
  }

  readUInt(): bigint {
    const { major, info } = this.peekHead();
    if (major !== 0) throw invalidRequest('Expected a CBOR unsigned integer');
    this.pos += 1;
    if (info < 24) return BigInt(info);
    if (info === 24) return BigInt(this.readByte());
    if (info === 25) {
      const b = this.readN(2);
      return BigInt((b[0] as number) * 256 + (b[1] as number));
    }
    const sizes: Record<number, number> = { 26: 4, 27: 8 };
    const n = sizes[info];
    if (!n) throw invalidRequest('Unsupported CBOR integer width');
    const b = this.readN(n);
    let v = BigInt(0);
    for (const byte of b) v = (v << BigInt(8)) | BigInt(byte as number);
    return v;
  }

  readInt(): bigint {
    const { major } = this.peekHead();
    if (major === 0) return this.readUInt();
    if (major !== 1) throw invalidRequest('Expected a CBOR integer');
    const { info } = this.peekHead();
    this.pos += 1;
    let magnitude: bigint;
    if (info < 24) magnitude = BigInt(info);
    else if (info === 24) magnitude = BigInt(this.readByte());
    else {
      const sizes: Record<number, number> = { 25: 2, 26: 4, 27: 8 };
      const n = sizes[info];
      if (!n) throw invalidRequest('Unsupported CBOR integer width');
      const b = this.readN(n);
      magnitude = BigInt(0);
      for (const byte of b) magnitude = (magnitude << BigInt(8)) | BigInt(byte as number);
    }
    return -BigInt(1) - magnitude;
  }

  readBytes(): Uint8Array {
    const { major, info } = this.peekHead();
    if (major !== 2) throw invalidRequest('Expected a CBOR byte string');
    this.pos += 1;
    return this.readStringPayload(major, info);
  }

  readText(): string {
    const { major, info } = this.peekHead();
    if (major !== 3) throw invalidRequest('Expected a CBOR text string');
    this.pos += 1;
    const text = decodeUtf8Strict(this.readStringPayload(major, info));
    if (text === null) throw invalidRequest('Invalid CBOR text');
    return text;
  }

  readBool(): boolean {
    const { major, info } = this.peekHead();
    if (major !== 7 || (info !== 20 && info !== 21)) throw invalidRequest('Expected a CBOR bool');
    this.pos += 1;
    return info === 21;
  }

  readNull(): void {
    const { major, info } = this.peekHead();
    if (major !== 7 || info !== 22) throw invalidRequest('Expected CBOR null');
    this.pos += 1;
  }

  /** Raw bytes of the next complete CBOR item (for certificates/passthrough). */
  readRaw(): Uint8Array {
    const start = this.pos;
    this.skipValue();
    return this.bytes.slice(start, this.pos);
  }

  /** Skip one complete CBOR item (definite or break-terminated). */
  skipValue(): void {
    const { major, info } = this.peekHead();
    this.pos += 1;
    if (major === 0 || major === 1) {
      if (info === 27) this.readN(8);
      else this.readLength(info);
      return;
    }
    if (major === 2 || major === 3) {
      this.readStringPayload(major, info);
      return;
    }
    if (major === 4) {
      this.each(this.readCollectionLength(info), () => this.skipValue());
      return;
    }
    if (major === 5) {
      this.each(this.readCollectionLength(info), () => {
        this.skipValue();
        this.skipValue();
      });
      return;
    }
    if (major === 6) {
      this.readLength(info);
      this.skipValue();
      return;
    }
    if (major === 7) {
      if (info === 31) throw invalidRequest('Unexpected CBOR break');
      if (info < 20) return;
      if (info === 24) {
        this.pos += 1;
        return;
      }
      if (info === 25) {
        this.pos += 2;
        return;
      }
      if (info === 26) {
        this.pos += 4;
        return;
      }
      if (info === 27) {
        this.pos += 8;
        return;
      }
      if (info >= 20 && info <= 23) return; // false/true/null/undefined
      throw invalidRequest('Unsupported CBOR simple value');
    }
  }

  /** Major type of the next item without consuming it. */
  peekMajor(): number {
    return this.peekHead().major;
  }
}

/**
 * Strict UTF-8 decoder with no platform dependencies (the repo's jest
 * jsdom env has no TextDecoder, and the appliance webview should not rely
 * on one either). Rejects overlong forms, surrogates and out-of-range
 * code points; returns null for any invalid input.
 */
export function decodeUtf8Strict(bytes: Uint8Array): string | null {
  const points: number[] = [];
  let i = 0;
  const len = bytes.length;
  const cont = (at: number): number | null => {
    if (at >= len) return null;
    const b = bytes[at] as number;
    return (b & 0xc0) === 0x80 ? b & 0x3f : null;
  };
  while (i < len) {
    const b0 = bytes[i] as number;
    if (b0 < 0x80) {
      points.push(b0);
      i += 1;
    } else if (b0 >= 0xc2 && b0 <= 0xdf) {
      const b1 = cont(i + 1);
      if (b1 === null) return null;
      points.push(((b0 & 0x1f) << 6) | b1);
      i += 2;
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      const b1 = cont(i + 1);
      const b2 = cont(i + 2);
      if (b1 === null || b2 === null) return null;
      const cp = ((b0 & 0x0f) << 12) | (b1 << 6) | b2;
      if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) return null;
      points.push(cp);
      i += 3;
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      const b1 = cont(i + 1);
      const b2 = cont(i + 2);
      const b3 = cont(i + 3);
      if (b1 === null || b2 === null || b3 === null) return null;
      const cp = ((b0 & 0x07) << 18) | (b1 << 12) | (b2 << 6) | b3;
      if (cp < 0x10000 || cp > 0x10ffff) return null;
      points.push(cp);
      i += 4;
    } else {
      return null;
    }
  }
  try {
    // Chunked: one huge spread would overflow the call stack on big payloads.
    let out = '';
    for (let at = 0; at < points.length; at += 0x8000) {
      out += String.fromCodePoint(...points.slice(at, at + 0x8000));
    }
    return out;
  } catch {
    return null;
  }
}

/** Printable-ASCII only (plus tab/CR/LF): bidi overrides and other
 *  spoof-capable characters never render as preview text. */
export function isPreviewableText(text: string): boolean {
  return /^[\x20-\x7e\r\n\t]*$/.test(text);
}

function hexOf(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => (b as number).toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase().replace(/^0x/, '');
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw invalidRequest('Transaction must be hex-encoded CBOR');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function readCoin(cursor: CborCursor): bigint {
  return cursor.readUInt();
}

/** Decode `multiasset<T>`: `{policy_id => {asset_name => T}}` with `readQty` for T. */
function readMultiAsset(
  cursor: CborCursor,
  readQty: (c: CborCursor) => bigint
): InspectedAsset[] {
  const assets: InspectedAsset[] = [];
  cursor.each(cursor.readMapHeader(), () => {
    const policyId = hexOf(cursor.readBytes());
    cursor.each(cursor.readMapHeader(), () => {
      const nameBytes = cursor.readBytes();
      assets.push({ policyId, assetNameHex: hexOf(nameBytes), quantity: readQty(cursor) });
    });
  });
  return assets;
}

/** Decode a `value`: `coin` or `[coin, multiasset<positive_coin>]`. */
function readValue(cursor: CborCursor): { lovelace: bigint; assets: InspectedAsset[] } {
  if (cursor.peekMajor() !== 4) return { lovelace: readCoin(cursor), assets: [] };
  const n = cursor.readArrayHeader();
  if (n !== 2) throw invalidRequest('Malformed output amount');
  const lovelace = readCoin(cursor);
  return { lovelace, assets: readMultiAsset(cursor, readCoin) };
}

/** Decode a transaction output in map form `{0: addr, 1: coin|[coin, assets], ...}`. */
function readMapOutput(cursor: CborCursor): InspectedOutput {
  let addressHex = '';
  let value: { lovelace: bigint; assets: InspectedAsset[] } | undefined;
  const seen = new Set<bigint>();
  cursor.each(cursor.readMapHeader(), () => {
    const key = cursor.readUInt();
    if (seen.has(key)) throw invalidRequest('Duplicate transaction output field');
    seen.add(key);
    if (key === BigInt(0)) {
      addressHex = hexOf(cursor.readBytes());
    } else if (key === BigInt(1)) {
      value = readValue(cursor);
    } else {
      cursor.skipValue();
    }
  });
  if (!addressHex) throw invalidRequest('Transaction output is missing its address');
  if (value === undefined) throw invalidRequest('Transaction output is missing its amount');
  return { addressHex, lovelace: value.lovelace, assets: value.assets };
}

/** Decode a legacy array-form output `[address, coin]` or `[address, [coin, assets]]`. */
function readArrayOutput(cursor: CborCursor): InspectedOutput {
  const n = cursor.readArrayHeader();
  if (n !== 2 && n !== 3) throw invalidRequest('Malformed legacy transaction output');
  const addressHex = hexOf(cursor.readBytes());
  const { lovelace, assets } = readValue(cursor);
  if (n === 3) cursor.skipValue(); // datum hash
  return { addressHex, lovelace, assets };
}

/** Decode one output in either wire form from its raw bytes. */
function readOutput(cursor: CborCursor): InspectedOutput {
  const output = new CborCursor(cursor.readRaw());
  const decoded = output.peekMajor() === 5 ? readMapOutput(output) : readArrayOutput(output);
  if (!output.eof) throw invalidRequest('Trailing bytes in transaction output');
  return decoded;
}

/** Decode `set<transaction_input>` (optionally tagged 258). */
function readInputSet(cursor: CborCursor): InspectedInput[] {
  const inputs: InspectedInput[] = [];
  cursor.each(cursor.readSetHeader(), () => {
    const parts = cursor.readArrayHeader();
    if (parts !== 2) throw invalidRequest('Malformed transaction input');
    inputs.push({ txIdHex: hexOf(cursor.readBytes()), index: Number(cursor.readUInt()) });
  });
  return inputs;
}

function readVote(cursor: CborCursor): InspectedVote {
  if (cursor.readArrayHeader() !== 2) throw invalidRequest('Malformed voter');
  const tag = Number(cursor.readUInt());
  const hash = cursor.readBytes();
  if (tag > 4 || hash.length !== 28) throw invalidRequest('Invalid voter kind or hash');
  const voterKind = tag < 2 ? 'committee' : tag < 4 ? 'drep' : 'pool';
  const voterHex = (tag % 2 ? 'script:' : 'key:') + hexOf(hash);
  return { voterKind, voterHex, actionId: '', choice: 'abstain' };
}

function readVotingProcedures(cursor: CborCursor): InspectedVote[] {
  const out: InspectedVote[] = [];
  cursor.each(cursor.readMapHeader(), () => {
    const voterRaw = cursor.readRaw();
    cursor.each(cursor.readMapHeader(), () => {
      const actionRaw = cursor.readRaw();
      const proc = cursor.readArrayHeader();
      if (proc !== 2) throw invalidRequest('Malformed voting procedure');
      const vote = cursor.readUInt();
      if (vote > BigInt(2)) throw invalidRequest('Invalid vote');
      cursor.skipValue(); // optional anchor
      const choice: InspectedVote['choice'] =
        vote === BigInt(1) ? 'yes' : vote === BigInt(0) ? 'no' : 'abstain';
      const vc = new CborCursor(voterRaw);
      const partial = readVote(vc);
      const ac = new CborCursor(actionRaw);
      const an = ac.readArrayHeader();
      if (an !== 2) throw invalidRequest('Malformed governance action id');
      const actionId = `${hexOf(ac.readBytes())}#${ac.readUInt().toString()}`;
      out.push({ ...partial, actionId, choice });
    });
  });
  return out;
}

function readProposalProcedures(cursor: CborCursor): InspectedProposal[] {
  const out: InspectedProposal[] = [];
  cursor.each(cursor.readSetHeader(), () => {
    const parts = cursor.readArrayHeader();
    if (parts !== 4) throw invalidRequest('Malformed proposal procedure');
    const deposit = readCoin(cursor);
    const returnAccountHex = hexOf(cursor.readBytes());
    const actionRaw = cursor.readRaw();
    const ac = new CborCursor(actionRaw);
    if (!ac.readArrayHeader()) throw invalidRequest('Empty governance action');
    const tag = Number(ac.readUInt());
    const kind = CONWAY_PROPOSAL_KINDS[tag];
    if (!kind) throw invalidRequest('Unknown governance action');
    if (cursor.readArrayHeader() !== 2) throw invalidRequest('Malformed proposal anchor');
    const anchorUrl = cursor.readText();
    const anchorHashHex = hexOf(cursor.readBytes());
    out.push({ kind, deposit, returnAccountHex, anchorUrl, anchorHashHex });
  });
  return out;
}

/**
 * Decode a CIP-30 `signTx`/`submitTx` payload: either the full transaction
 * `[body, witness_set, is_valid, aux?]` or (leniently) a bare body map.
 * Throws `invalidRequest` on anything it cannot fully decode.
 */
export function inspectTransaction(txHex: unknown): InspectedTx {
  const bytes = typeof txHex === 'string' ? hexToBytes(txHex) : null;
  if (!bytes) throw invalidRequest('Transaction must be hex-encoded CBOR');
  const top = new CborCursor(bytes);
  let body: Uint8Array;
  let isValid = true;
  if (top.peekMajor() === 4) {
    const n = top.readArrayHeader();
    if (n < 3 || n > 4) throw invalidRequest('Malformed transaction envelope');
    // The body is an embedded map, not a byte string: capture its raw bytes.
    body = top.readRaw();
    // Witness set: skipped structurally (Plutus data inside is commonly
    // indefinite-length and is never shown), never interpreted.
    top.skipValue();
    if (n === 4) {
      // Alonzo+ envelope: [body, witness_set, is_valid, auxiliary_data].
      isValid = top.readBool();
      top.skipValue();
    } else {
      // Pre-Alonzo envelope: [body, witness_set, auxiliary_data].
      top.skipValue();
    }
    if (!top.eof) throw invalidRequest('Trailing bytes after transaction');
  } else if (top.peekMajor() === 5) {
    body = bytes;
  } else {
    throw invalidRequest('Transaction must be a CBOR array or body map');
  }

  const c = new CborCursor(body);
  const inspected: InspectedTx = {
    networkId: null,
    inputs: [],
    outputs: [],
    fee: null,
    isValid,
    collateral: [],
    collateralReturn: null,
    totalCollateral: null,
    mint: [],
    invalidBefore: null,
    invalidHereafter: null,
    certs: [],
    withdrawals: [],
    requiredSigners: [],
    votes: [],
    proposals: [],
    treasuryCurrent: null,
    treasuryDonation: null,
    auxHashHex: null,
    deprecatedCertTags: [],
  };
  const seen = new Set<number>();
  c.each(c.readMapHeader(), () => {
    const key = c.readUInt();
    const k = Number(key);
    if (seen.has(k)) throw invalidRequest('Duplicate transaction field');
    seen.add(k);
    if (k === 0) {
      inspected.inputs.push(...readInputSet(c));
    } else if (k === 1) {
      // Map form (post-Alonzo) or legacy array form — both are valid.
      c.each(c.readArrayHeader(), () => inspected.outputs.push(readOutput(c)));
    } else if (k === 2) {
      inspected.fee = readCoin(c);
    } else if (k === 3) {
      inspected.invalidHereafter = c.readUInt();
    } else if (k === 4) {
      c.each(c.readSetHeader(), () => {
        const raw = c.readRaw();
        const cc = new CborCursor(raw);
        const elems = cc.readArrayHeader();
        if (elems === 0) throw invalidRequest('Malformed certificate');
        const tag = Number(cc.readUInt());
        const name = CONWAY_CERT_NAMES[tag] ?? `unknown_certificate_${tag}`;
        const deprecated = DEPRECATED_CERT_TAGS.includes(tag);
        if (deprecated) inspected.deprecatedCertTags.push(tag);
        inspected.certs.push({ tag, name, deprecated, rawHex: hexOf(raw) });
      });
    } else if (k === 5) {
      c.each(c.readMapHeader(), () => {
        inspected.withdrawals.push({ rewardAccountHex: hexOf(c.readBytes()), coin: readCoin(c) });
      });
    } else if (k === 7) {
      inspected.auxHashHex = hexOf(c.readBytes());
    } else if (k === 8) {
      inspected.invalidBefore = c.readUInt();
    } else if (k === 9) {
      // mint = multiasset<int64>: negative quantities are burns.
      inspected.mint.push(...readMultiAsset(c, (cur) => cur.readInt()));
    } else if (k === 13) {
      inspected.collateral.push(...readInputSet(c));
    } else if (k === 14) {
      c.each(c.readSetHeader(), () => inspected.requiredSigners.push(hexOf(c.readBytes())));
    } else if (k === 16) {
      inspected.collateralReturn = readOutput(c);
    } else if (k === 17) {
      inspected.totalCollateral = readCoin(c);
    } else if (k === 15) {
      inspected.networkId = Number(c.readUInt());
      if (inspected.networkId > 1) throw invalidRequest('Invalid transaction network');
    } else if (k === 19) {
      inspected.votes.push(...readVotingProcedures(c));
    } else if (k === 20) {
      inspected.proposals.push(...readProposalProcedures(c));
    } else if (k === 21) {
      inspected.treasuryCurrent = readCoin(c);
    } else if (k === 22) {
      inspected.treasuryDonation = readCoin(c);
    } else {
      // Remaining keys (update, script data hash, reference inputs, ...) do
      // not move funds and are not displayed: skip structurally.
      c.skipValue();
    }
  });
  if (!c.eof) throw invalidRequest('Trailing bytes in transaction body');
  if (!inspected.inputs.length || !seen.has(1) || inspected.fee === null) {
    throw invalidRequest('Transaction requires inputs, outputs and fee');
  }
  return inspected;
}

/**
 * Render a ledger address (hex) the way wallets and explorers print it:
 * bech32 `addr`/`addr_test` for Shelley payment addresses and
 * `stake`/`stake_test` for reward accounts, derived from the header byte
 * (type nibble + network nibble). Byron and unknown headers stay hex so the
 * operator is never shown a guessed prefix.
 */
export function formatAddress(addressHex: string): string {
  const hex = addressHex.toLowerCase();
  if (hex.length < 2 || hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) return addressHex;
  const header = parseInt(hex.slice(0, 2), 16);
  const type = header >> 4;
  const networkId = header & 15;
  let hrp: string;
  if (type <= 7) hrp = 'addr';
  else if (type === 14 || type === 15) hrp = 'stake';
  else return addressHex;
  if (networkId !== 1) hrp += '_test';
  try {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
    return bech32.encode(hrp, bech32.toWords(bytes), 1023);
  } catch {
    return addressHex;
  }
}

/** `[bech32] (hex)` asset label: exact hex next to the UTF-8 name when printable. */
export function assetLabel(policyId: string, assetNameHex: string): string {
  const name = utf8Name(assetNameHex);
  const label = name ? `${name} (${assetNameHex || '(empty name)'})` : assetNameHex || '(empty name)';
  return `${policyId}/${label}`;
}

function formatInput(input: InspectedInput): string {
  return `${input.txIdHex}#${input.index}`;
}

function utf8Name(assetNameHex: string): string {
  const pairs = assetNameHex.match(/../g) || [];
  const bytes = new Uint8Array(pairs.length);
  for (let i = 0; i < pairs.length; i++) {
    const v = parseInt(pairs[i] as string, 16);
    if (Number.isNaN(v)) return '';
    bytes[i] = v;
  }
  const text = decodeUtf8Strict(bytes);
  return text !== null && isPreviewableText(text) ? text : '';
}

/**
 * Human-readable lines describing a decoded transaction for the approval
 * UI — every output (address, ADA, assets), the fee, and the full
 * governance section (votes, certificates, proposals, withdrawals,
 * required signers, treasury). Asset names show exact hex alongside UTF-8.
 */
export function summarizeInspectedTx(insp: InspectedTx): string[] {
  const lines: string[] = [];
  lines.push(`Inputs: ${insp.inputs.length} · Outputs: ${insp.outputs.length}`);
  insp.outputs.forEach((out, i) => {
    lines.push(`Output ${i}: ${formatAda(out.lovelace)} → ${formatAddress(out.addressHex)}`);
    out.assets.forEach((a) => {
      lines.push(`  asset ${assetLabel(a.policyId, a.assetNameHex)}: ${a.quantity.toString()}`);
    });
  });
  if (insp.fee !== null) lines.push(`Fee: ${formatAda(insp.fee)}`);
  lines.push(...summarizeCollateralAndMint(insp));
  lines.push(...summarizeGovernance(insp));
  return lines;
}

/**
 * The governance section of a decoded transaction: certificates,
 * withdrawals, required signers, votes, proposals, treasury fields and the
 * auxiliary data hash. The appliance summary does not carry these, so both
 * the shim-only and the appliance-summary views render them from the bytes.
 */
export function summarizeGovernance(insp: InspectedTx): string[] {
  const lines: string[] = [];
  insp.certs.forEach((cert) => {
    lines.push(
      cert.deprecated
        ? `Certificate [${cert.tag}] ${cert.name} — DEPRECATED, signing will be refused`
        : `Certificate [${cert.tag}] ${cert.name} (${cert.rawHex})`
    );
  });
  insp.withdrawals.forEach((w) => {
    lines.push(`Withdrawal ${formatAda(w.coin)} ← ${w.rewardAccountHex}`);
  });
  insp.requiredSigners.forEach((s) => {
    lines.push(`Required signer: ${s}`);
  });
  insp.votes.forEach((v) => {
    lines.push(
      `Vote (${v.voterKind} ${v.voterHex}): ${v.choice.toUpperCase()} on ${v.actionId}`
    );
  });
  insp.proposals.forEach((p) => {
    lines.push(
      `Proposal (${p.kind}): deposit ${formatAda(p.deposit)}, return → ${p.returnAccountHex ?? 'none'}` +
        (p.anchorUrl ? `, anchor ${p.anchorUrl}#${p.anchorHashHex ?? ''}` : ', no anchor')
    );
  });
  if (insp.treasuryCurrent !== null) {
    lines.push(`Current treasury (reference): ${formatAda(insp.treasuryCurrent)}`);
  }
  if (insp.treasuryDonation !== null) {
    lines.push(`Treasury donation: ${formatAda(insp.treasuryDonation)}`);
  }
  if (insp.auxHashHex) lines.push(`Auxiliary data hash: ${insp.auxHashHex}`);
  return lines;
}

/**
 * Lines for the fields whose omission misrepresents a transaction: the
 * `is_valid` flag, collateral (inputs, total, return), mint/burn and the
 * validity interval. Shared by the shim-only and appliance-summary views.
 */
export function summarizeCollateralAndMint(insp: InspectedTx): string[] {
  const lines: string[] = [];
  if (!insp.isValid) {
    lines.push(
      'WARNING: is_valid=false — the outputs above will NOT happen; the ledger ' +
        'takes the collateral below instead.'
    );
  }
  insp.collateral.forEach((input, i) => {
    lines.push(`Collateral input ${i}: ${formatInput(input)}`);
  });
  if (insp.totalCollateral !== null) {
    lines.push(`Total collateral: ${formatAda(insp.totalCollateral)}`);
  } else if (insp.collateral.length > 0) {
    lines.push('Total collateral: not declared — every collateral input is at risk.');
  }
  if (insp.collateralReturn) {
    const ret = insp.collateralReturn;
    lines.push(`Collateral return: ${formatAda(ret.lovelace)} → ${formatAddress(ret.addressHex)}`);
    ret.assets.forEach((a) => {
      lines.push(`  asset ${assetLabel(a.policyId, a.assetNameHex)}: ${a.quantity.toString()}`);
    });
  }
  insp.mint.forEach((a) => {
    const burn = a.quantity < BigInt(0);
    lines.push(
      `${burn ? 'Burn' : 'Mint'} ${assetLabel(a.policyId, a.assetNameHex)}: ${a.quantity.toString()}`
    );
  });
  if (insp.invalidBefore !== null) lines.push(`Valid from slot ${insp.invalidBefore.toString()}`);
  if (insp.invalidHereafter !== null) lines.push(`Valid until slot ${insp.invalidHereafter.toString()}`);
  return lines;
}

/** True when the decoded transaction carries any governance content. */
export function hasGovernanceContent(insp: InspectedTx): boolean {
  return (
    insp.certs.length > 0 ||
    insp.withdrawals.length > 0 ||
    insp.requiredSigners.length > 0 ||
    insp.votes.length > 0 ||
    insp.proposals.length > 0 ||
    insp.treasuryCurrent !== null ||
    insp.treasuryDonation !== null
  );
}
