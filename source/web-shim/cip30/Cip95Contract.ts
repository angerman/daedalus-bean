/**
 * CIP-95 governance surface for the Daedalus Bean web-shim.
 *
 * Pure inspection + formatting only — no DOM, no fetch — so the approval
 * modal (Cip30ApprovalModal), CIP-45 peer-connect and any future surface
 * render identical governance facts from identical bytes.
 *
 * `inspectTransaction` decodes a Conway transaction (or bare body) with a
 * minimal definite-length CBOR reader and reports every output, fee,
 * certificate, withdrawal, required signer, vote, proposal and treasury
 * field the operator must see before approving. Anything it cannot decode
 * throws — the modal disables approval instead of guessing.
 *
 * References:
 *  - https://cips.cardano.org/cip/CIP-0095 (endpoint + inspection table)
 *  - cardano-ledger `eras/conway/impl/cddl/data/conway.cddl` (wire tags)
 */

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

/** Minimal definite-length CBOR cursor. Indefinite lengths are rejected. */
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
    throw invalidRequest('Indefinite-length CBOR is not supported');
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

  readArrayHeader(): number {
    const { major, info } = this.peekHead();
    if (major !== 4) throw invalidRequest('Expected a CBOR array');
    this.pos += 1;
    return this.readLength(info);
  }

  readMapHeader(): number {
    const { major, info } = this.peekHead();
    if (major !== 5) throw invalidRequest('Expected a CBOR map');
    this.pos += 1;
    return this.readLength(info);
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
    return this.readN(this.readLength(info));
  }

  readText(): string {
    const { major, info } = this.peekHead();
    if (major !== 3) throw invalidRequest('Expected a CBOR text string');
    this.pos += 1;
    const text = decodeUtf8Strict(this.readN(this.readLength(info)));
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

  /** Skip one complete CBOR item (definite lengths and tags only). */
  skipValue(): void {
    const { major, info } = this.peekHead();
    this.pos += 1;
    if (major === 0 || major === 1) {
      if (info === 27) this.readN(8);
      else this.readLength(info);
      return;
    }
    if (major === 2 || major === 3) {
      // NOTE: read the length first — `this.pos += this.readLength(info)`
      // would read the base before readLength advances it and clobber the
      // length-byte step (compound assignment reads LHS first).
      const length = this.readLength(info);
      this.pos += length;
      if (this.pos > this.bytes.length) throw invalidRequest('Truncated CBOR');
      return;
    }
    if (major === 4) {
      const n = this.readLength(info);
      for (let i = 0; i < n; i++) this.skipValue();
      return;
    }
    if (major === 5) {
      const n = this.readLength(info);
      for (let i = 0; i < n; i++) {
        this.skipValue();
        this.skipValue();
      }
      return;
    }
    if (major === 6) {
      this.readLength(info);
      this.skipValue();
      return;
    }
    if (major === 7) {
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

/** Decode a transaction output in map form `{0: addr, 1: coin|[coin, assets], ...}`. */
function readMapOutput(cursor: CborCursor): InspectedOutput {
  const pairs = cursor.readMapHeader();
  let addressHex = '';
  let lovelace: bigint | undefined;
  const seen = new Set<bigint>();
  const assets: InspectedAsset[] = [];
  for (let i = 0; i < pairs; i++) {
    const key = cursor.readUInt();
    if (seen.has(key)) throw invalidRequest('Duplicate transaction output field');
    seen.add(key);
    if (key === BigInt(0)) {
      addressHex = hexOf(cursor.readBytes());
    } else if (key === BigInt(1)) {
      const major = cursor.peekMajor();
      if (major === 4) {
        const n = cursor.readArrayHeader();
        if (n !== 2) throw invalidRequest('Malformed output amount');
        lovelace = readCoin(cursor);
        const policies = cursor.readMapHeader();
        for (let p = 0; p < policies; p++) {
          const policyId = hexOf(cursor.readBytes());
          const names = cursor.readMapHeader();
          for (let a = 0; a < names; a++) {
            const nameBytes = cursor.readBytes();
            const qty = readCoin(cursor);
            assets.push({ policyId, assetNameHex: hexOf(nameBytes), quantity: qty });
          }
        }
      } else {
        lovelace = readCoin(cursor);
      }
    } else {
      cursor.skipValue();
    }
  }
  if (!addressHex) throw invalidRequest('Transaction output is missing its address');
  if (lovelace === undefined) throw invalidRequest('Transaction output is missing its amount');
  return { addressHex, lovelace, assets };
}

/** Decode a legacy array-form output `[address, coin]` or `[address, [coin, assets]]`. */
function readArrayOutput(cursor: CborCursor): InspectedOutput {
  const n = cursor.readArrayHeader();
  if (n !== 2 && n !== 3) throw invalidRequest('Malformed legacy transaction output');
  const addressHex = hexOf(cursor.readBytes());
  const major = cursor.peekMajor();
  if (major === 4) {
    const inner = cursor.readArrayHeader();
    if (inner !== 2) throw invalidRequest('Malformed output amount');
    const lovelace = readCoin(cursor);
    const assets: InspectedAsset[] = [];
    const policies = cursor.readMapHeader();
    for (let p = 0; p < policies; p++) {
      const policyId = hexOf(cursor.readBytes());
      const names = cursor.readMapHeader();
      for (let a = 0; a < names; a++) {
        const nameBytes = cursor.readBytes();
        assets.push({ policyId, assetNameHex: hexOf(nameBytes), quantity: readCoin(cursor) });
      }
    }
    return { addressHex, lovelace, assets };
  }
  return { addressHex, lovelace: readCoin(cursor), assets: [] };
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
  const voters = cursor.readMapHeader();
  for (let i = 0; i < voters; i++) {
    const voterRaw = cursor.readRaw();
    const actions = cursor.readMapHeader();
    for (let a = 0; a < actions; a++) {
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
    }
  }
  return out;
}

function readProposalProcedures(cursor: CborCursor): InspectedProposal[] {
  const out: InspectedProposal[] = [];
  const n = cursor.readSetHeader();
  for (let i = 0; i < n; i++) {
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
  }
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
  if (top.peekMajor() === 4) {
    const n = top.readArrayHeader();
    if (n < 3 || n > 4) throw invalidRequest('Malformed transaction envelope');
    // The body is an embedded map, not a byte string: capture its raw bytes.
    body = top.readRaw();
    // Remaining envelope elements (witness set, validity flag, aux data)
    // are irrelevant to inspection; skip without interpreting.
    for (let i = 1; i < n; i++) top.skipValue();
    if (!top.eof) throw invalidRequest('Trailing bytes after transaction');
  } else if (top.peekMajor() === 5) {
    body = bytes;
  } else {
    throw invalidRequest('Transaction must be a CBOR array or body map');
  }

  const c = new CborCursor(body);
  const fields = c.readMapHeader();
  const inspected: InspectedTx = {
    networkId: null,
    inputs: [],
    outputs: [],
    fee: null,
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
  for (let i = 0; i < fields; i++) {
    const key = c.readUInt();
    const k = Number(key);
    if (seen.has(k)) throw invalidRequest('Duplicate transaction field');
    seen.add(k);
    if (k === 0) {
      const n = c.readSetHeader();
      for (let j = 0; j < n; j++) {
        const parts = c.readArrayHeader();
        if (parts !== 2) throw invalidRequest('Malformed transaction input');
        inspected.inputs.push({ txIdHex: hexOf(c.readBytes()), index: Number(c.readUInt()) });
      }
    } else if (k === 1) {
      const n = c.readArrayHeader();
      for (let j = 0; j < n; j++) {
        // Map form (post-Alonzo) or legacy array form — both are valid.
        const output = new CborCursor(c.readRaw());
        inspected.outputs.push(output.peekMajor() === 5 ? readMapOutput(output) : readArrayOutput(output));
      }
    } else if (k === 2) {
      inspected.fee = readCoin(c);
    } else if (k === 3) {
      c.skipValue(); // ttl — not operator-relevant
    } else if (k === 4) {
      const n = c.readSetHeader();
      for (let j = 0; j < n; j++) {
        const raw = c.readRaw();
        const cc = new CborCursor(raw);
        const elems = cc.readArrayHeader();
        if (elems < 1) throw invalidRequest('Malformed certificate');
        const tag = Number(cc.readUInt());
        const name = CONWAY_CERT_NAMES[tag] ?? `unknown_certificate_${tag}`;
        const deprecated = DEPRECATED_CERT_TAGS.includes(tag);
        if (deprecated) inspected.deprecatedCertTags.push(tag);
        inspected.certs.push({ tag, name, deprecated, rawHex: hexOf(raw) });
      }
    } else if (k === 5) {
      const n = c.readMapHeader();
      for (let j = 0; j < n; j++) {
        inspected.withdrawals.push({ rewardAccountHex: hexOf(c.readBytes()), coin: readCoin(c) });
      }
    } else if (k === 7) {
      inspected.auxHashHex = hexOf(c.readBytes());
    } else if (k === 14) {
      const n = c.readSetHeader();
      for (let j = 0; j < n; j++) inspected.requiredSigners.push(hexOf(c.readBytes()));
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
      cursorSkipField(c);
    }
  }
  if (!c.eof) throw invalidRequest('Trailing bytes in transaction body');
  if (!inspected.inputs.length || !seen.has(1) || inspected.fee === null) {
    throw invalidRequest('Transaction requires inputs, outputs and fee');
  }
  return inspected;
}

function cursorSkipField(c: CborCursor): void {
  c.skipValue();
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
    lines.push(`Output ${i}: ${formatAda(out.lovelace)} → ${out.addressHex}`);
    out.assets.forEach((a) => {
      const name = utf8Name(a.assetNameHex);
      const label = name ? `${name} (${a.assetNameHex || '(empty name)'})` : a.assetNameHex || '(empty name)';
      lines.push(
        `  asset ${a.policyId}/${label}: ${a.quantity.toString()}`
      );
    });
  });
  if (insp.fee !== null) lines.push(`Fee: ${formatAda(insp.fee)}`);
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
