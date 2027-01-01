#!/usr/bin/env node
/**
 * Real-node end-to-end: bean-wallet serve against a REAL local cardano-bean node on the Preview
 * testnet (magic 2) over its N2C Unix socket. Never --mock-node, never mainnet, never fixtures.
 *
 * What it proves, one PASS/FAIL line per check:
 *   a) node health: version, N2C handshake, tip slot/hash/block and distance to wall-clock;
 *   b) protocol parameters: wallet API (/v2/network/parameters, live) == node's own
 *      GetCurrentPParams (decoded here, independently) and the Preview genesis values;
 *   c) UTxO queries: wallet API / CIP-30 getUtxos for the vault wallet == node's GetUTxOByAddress,
 *      cross-checked per UTxO with GetUTxOByTxIn; a many-UTxO Preview address found from live
 *      blocks is queried through the wallet's N2C path (`bean-wallet balance`) and the node;
 *   d) transactions: faucet-funded real submit + confirmation (wallet API, decoupled
 *      construct/sign/proxy-submit, CIP-30 submitTx), and the real ledger REJECTION path
 *      (re-submitting a spent transaction) decoded and surfaced by the API;
 *   e) negative: the node is stopped and the API must answer 503 node_unavailable, never success.
 *
 * Every API request/response is logged (secrets redacted). Exit code is non-zero on any FAIL.
 *
 * Environment (all optional):
 *   BEAN_NODE_SOCKET      N2C socket          (default /private/tmp/daedalus-m1/preview/node.socket)
 *   BEAN_WALLET_BIN       bean-wallet launcher (default: first existing of the known dists)
 *   BEAN_PREVIEW_CONFIG   dir with shelley-genesis.json (default /private/tmp/daedalus-m1/preview/config)
 *   BEAN_NODE_METRICS     node /metrics base  (default http://127.0.0.1:12798)
 *   BEAN_NODE_PIDFILE / BEAN_NODE_PID   node process to stop for check (e)
 *   BEAN_NODE_RESTART_CMD command to relaunch the node after (e) so it stays available
 *   BEAN_NODE_LOG         node log path (version banner lines are quoted)
 *   BEAN_FAUCET_API_KEY   optional faucet key; without it the public default amount is requested
 *   BEAN_TIP_TOLERANCE_SLOTS  how far behind wall-clock still counts as "at tip" (default 300)
 *   BEAN_KNOWN_ADDRS      comma-separated known-funded Preview addresses to cross-check (defaults built in)
 *   BEAN_CHAINSYNC_SECONDS  time box for following live blocks (default 240)
 *   BEAN_SKIP_FAUCET=1    dry run: do not ask the faucet (the rejection path is exercised instead)
 *   BEAN_SKIP_NODE_STOP=1 dry run: do not stop the node (check (e) then FAILs, deliberately)
 *   --probe               node-only checks (a)+(b), no wallet
 *
 * Usage: node source/web-shim/tests/real-node-e2e.mjs 2>&1 | tee /tmp/daedalus-m1-real-node-e2e.log
 */
import { spawn, execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------
const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(HERE, '..', '..', '..');
const ENV = process.env;

function firstExisting(paths) {
  for (const p of paths) if (p && existsSync(p)) return p;
  return null;
}

const SOCKET = ENV.BEAN_NODE_SOCKET || '/private/tmp/daedalus-m1/preview/node.socket';
const WALLET_BIN =
  ENV.BEAN_WALLET_BIN ||
  firstExisting([
    '/private/tmp/daedalus-m1/wallet-wt/bean-wallet/build/install/bean-wallet/bin/bean-wallet',
    '/Users/angerman/Projects/bitgongjakso/bean-ops-daedalus-wallet/bean-wallet/build/install/bean-wallet/bin/bean-wallet',
    '/private/tmp/daedalus-m1/bean-wallet-dist/bin/bean-wallet',
  ]);
const CONFIG_DIR =
  ENV.BEAN_PREVIEW_CONFIG ||
  firstExisting([
    '/private/tmp/daedalus-m1/preview/config',
    '/Users/angerman/Projects/iohk/cardano-bean/config/preview',
  ]);
const METRICS = ENV.BEAN_NODE_METRICS || 'http://127.0.0.1:12798';
const NODE_PIDFILE = ENV.BEAN_NODE_PIDFILE || '/private/tmp/daedalus-m1/preview/node.pid';
const NODE_LOG = ENV.BEAN_NODE_LOG || '/private/tmp/daedalus-m1/preview/node.log';
const NODE_RESTART_CMD = ENV.BEAN_NODE_RESTART_CMD || '';
const FAUCET_KEY = ENV.BEAN_FAUCET_API_KEY || '';
const TIP_TOLERANCE_SLOTS = Number(ENV.BEAN_TIP_TOLERANCE_SLOTS || 300);
const MAGIC = 2n; // Preview. Never mainnet.
const NETWORK = 'preview';
const DIST_WEB = join(REPO_ROOT, 'dist', 'web');
const DAPP_ORIGIN = 'https://real-node-e2e.dapp.test';

// ---------------------------------------------------------------------------
// Check bookkeeping + logging
// ---------------------------------------------------------------------------
const results = [];
const t0 = Date.now();
function ts() {
  return new Date().toISOString();
}
function log(...a) {
  console.log(`[${ts()}]`, ...a);
}
function check(id, name, cond, detail = '') {
  const ok = Boolean(cond);
  results.push({ id, name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'} [${id}] ${name}${detail ? ' -- ' + detail : ''}`);
  return ok;
}
function info(id, text) {
  console.log(`INFO [${id}] ${text}`);
}
const SECRET_KEYS = /"(passphrase|mnemonic_sentence|password|api_key)"\s*:\s*("(?:[^"\\]|\\.)*"|\[[^\]]*\])/g;
function redact(s) {
  return String(s).replace(SECRET_KEYS, '"$1":"[REDACTED]"').replace(/api_key=[^&\s"]+/g, 'api_key=[REDACTED]');
}
function truncate(s, n = 700) {
  s = String(s);
  return s.length > n ? s.slice(0, n) + `…(${s.length} bytes)` : s;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(what, timeoutMs, fn, everyMs = 1000) {
  const end = Date.now() + timeoutMs;
  let last;
  while (Date.now() < end) {
    try {
      last = await fn();
      if (last) return last;
    } catch (e) {
      last = e;
    }
    await sleep(everyMs);
  }
  throw new Error(`timeout waiting for ${what}: ${last instanceof Error ? last.message : JSON.stringify(last)}`);
}
const hex = (u8) => Buffer.from(u8).toString('hex');
const unhex = (h) => new Uint8Array(Buffer.from(h, 'hex'));

// ---------------------------------------------------------------------------
// Minimal CBOR codec (independent of the wallet's and the node's decoders)
// ---------------------------------------------------------------------------
class Tagged {
  constructor(tag, value) {
    this.tag = tag;
    this.value = value;
  }
}
class Raw {
  constructor(bytes) {
    this.bytes = bytes;
  }
}
function encHead(major, n) {
  n = BigInt(n);
  const m = major << 5;
  if (n < 24n) return Buffer.from([m | Number(n)]);
  if (n < 0x100n) return Buffer.from([m | 24, Number(n)]);
  if (n < 0x10000n) {
    const b = Buffer.alloc(3);
    b[0] = m | 25;
    b.writeUInt16BE(Number(n), 1);
    return b;
  }
  if (n < 0x100000000n) {
    const b = Buffer.alloc(5);
    b[0] = m | 26;
    b.writeUInt32BE(Number(n), 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = m | 27;
  b.writeBigUInt64BE(n, 1);
  return b;
}
function encode(v) {
  if (v instanceof Raw) return Buffer.from(v.bytes);
  if (v instanceof Tagged) return Buffer.concat([encHead(6, v.tag), encode(v.value)]);
  if (typeof v === 'bigint' || typeof v === 'number') {
    const n = BigInt(v);
    return n >= 0n ? encHead(0, n) : encHead(1, -1n - n);
  }
  if (v instanceof Uint8Array) return Buffer.concat([encHead(2, v.length), Buffer.from(v)]);
  if (typeof v === 'string') {
    const b = Buffer.from(v, 'utf8');
    return Buffer.concat([encHead(3, b.length), b]);
  }
  if (Array.isArray(v)) return Buffer.concat([encHead(4, v.length), ...v.map(encode)]);
  if (v instanceof Map) {
    const parts = [encHead(5, v.size)];
    for (const [k, val] of v) parts.push(encode(k), encode(val));
    return Buffer.concat(parts);
  }
  if (v === false) return Buffer.from([0xf4]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === null) return Buffer.from([0xf6]);
  throw new Error(`cannot encode ${typeof v}`);
}
class Incomplete extends Error {}
function decodeAt(buf, off) {
  if (off >= buf.length) throw new Incomplete();
  const ib = buf[off];
  const major = ib >> 5;
  const ai = ib & 0x1f;
  let n;
  let p = off + 1;
  const need = (k) => {
    if (p + k > buf.length) throw new Incomplete();
  };
  if (ai < 24) n = BigInt(ai);
  else if (ai === 24) {
    need(1);
    n = BigInt(buf[p]);
    p += 1;
  } else if (ai === 25) {
    need(2);
    n = BigInt(buf.readUInt16BE(p));
    p += 2;
  } else if (ai === 26) {
    need(4);
    n = BigInt(buf.readUInt32BE(p));
    p += 4;
  } else if (ai === 27) {
    need(8);
    n = buf.readBigUInt64BE(p);
    p += 8;
  } else if (ai === 31) n = -1n; // indefinite
  else throw new Error(`bad additional info ${ai}`);
  const num = (x) => (x <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(x) : x);
  switch (major) {
    case 0:
      return [num(n), p];
    case 1:
      return [num(-1n - n), p];
    case 2:
    case 3: {
      if (n === -1n) {
        const chunks = [];
        for (;;) {
          if (p >= buf.length) throw new Incomplete();
          if (buf[p] === 0xff) {
            p += 1;
            break;
          }
          const [c, np] = decodeAt(buf, p);
          chunks.push(major === 2 ? Buffer.from(c) : Buffer.from(c, 'utf8'));
          p = np;
        }
        const all = Buffer.concat(chunks);
        return [major === 2 ? new Uint8Array(all) : all.toString('utf8'), p];
      }
      const len = Number(n);
      need(len);
      const slice = buf.subarray(p, p + len);
      return [major === 2 ? new Uint8Array(slice) : slice.toString('utf8'), p + len];
    }
    case 4: {
      const out = [];
      if (n === -1n) {
        for (;;) {
          if (p >= buf.length) throw new Incomplete();
          if (buf[p] === 0xff) {
            p += 1;
            break;
          }
          const [v, np] = decodeAt(buf, p);
          out.push(v);
          p = np;
        }
      } else {
        for (let i = 0n; i < n; i++) {
          const [v, np] = decodeAt(buf, p);
          out.push(v);
          p = np;
        }
      }
      return [out, p];
    }
    case 5: {
      const out = new Map();
      const put = (k, v) => out.set(k instanceof Uint8Array ? 'h:' + hex(k) : k, v);
      if (n === -1n) {
        for (;;) {
          if (p >= buf.length) throw new Incomplete();
          if (buf[p] === 0xff) {
            p += 1;
            break;
          }
          const [k, p1] = decodeAt(buf, p);
          const [v, p2] = decodeAt(buf, p1);
          put(k, v);
          p = p2;
        }
      } else {
        for (let i = 0n; i < n; i++) {
          const [k, p1] = decodeAt(buf, p);
          const [v, p2] = decodeAt(buf, p1);
          put(k, v);
          p = p2;
        }
      }
      return [out, p];
    }
    case 6: {
      const [v, np] = decodeAt(buf, p);
      return [new Tagged(Number(n), v), np];
    }
    case 7: {
      if (ai === 20) return [false, p];
      if (ai === 21) return [true, p];
      if (ai === 22) return [null, p];
      if (ai === 23) return [undefined, p];
      if (ai === 25) return [halfToFloat(Number(n)), p];
      if (ai === 26) {
        const b = Buffer.alloc(4);
        b.writeUInt32BE(Number(n));
        return [b.readFloatBE(0), p];
      }
      if (ai === 27) {
        const b = Buffer.alloc(8);
        b.writeBigUInt64BE(n);
        return [b.readDoubleBE(0), p];
      }
      if (ai < 24) return [{ simple: ai }, p];
      if (ai === 24) return [{ simple: Number(n) }, p];
      throw new Error(`bad simple ${ai}`);
    }
    default:
      throw new Error(`bad major ${major}`);
  }
}
function halfToFloat(h) {
  const s = (h & 0x8000) >> 15;
  const e = (h & 0x7c00) >> 10;
  const f = h & 0x03ff;
  if (e === 0) return (s ? -1 : 1) * Math.pow(2, -14) * (f / 1024);
  if (e === 0x1f) return f ? NaN : (s ? -1 : 1) * Infinity;
  return (s ? -1 : 1) * Math.pow(2, e - 15) * (1 + f / 1024);
}
function decode(buf) {
  const [v] = decodeAt(Buffer.from(buf), 0);
  return v;
}
/** The items of a definite/indefinite CBOR array at `off` with their raw byte slices. */
function arrayItemsRaw(buf, off = 0) {
  buf = Buffer.from(buf);
  const ib = buf[off];
  if (ib >> 5 !== 4) throw new Error('not an array');
  const ai = ib & 0x1f;
  let p = off + 1;
  let n;
  if (ai < 24) n = ai;
  else if (ai === 24) { n = buf[p]; p += 1; }
  else if (ai === 25) { n = buf.readUInt16BE(p); p += 2; }
  else if (ai === 26) { n = buf.readUInt32BE(p); p += 4; }
  else if (ai === 31) n = -1;
  else throw new Error('array too long');
  const items = [];
  for (let i = 0; n < 0 || i < n; i++) {
    if (n < 0 && buf[p] === 0xff) { p += 1; break; }
    const [value, np] = decodeAt(buf, p);
    items.push({ value, raw: buf.subarray(p, np) });
    p = np;
  }
  return { items, end: p };
}
/**
 * Re-assemble the full transactions of a Conway/Dijkstra block from their byte-exact body and
 * witness slices: [body, witness_set, is_valid, auxiliary_data]. Signatures stay valid because the
 * body bytes are untouched.
 */
function blockTransactions(blockBytes) {
  const { items } = arrayItemsRaw(blockBytes, 0);
  if (items.length === 2 && Array.isArray(items[1].value)) {
    // [era, block] or the Dijkstra [header, [txs, …, …]] layout: full 4-element transactions.
    const inner = items[1].value;
    if (inner.length === 3 && Array.isArray(inner[0]) && inner[0].every((t) => Array.isArray(t) && t.length === 4)) {
      const segs = arrayItemsRaw(items[1].raw).items;
      return arrayItemsRaw(segs[0].raw).items.map((t) => Buffer.from(t.raw));
    }
    return blockTransactions(items[1].raw);
  }
  if (items.length < 4) return [];
  const bodies = arrayItemsRaw(items[1].raw).items;
  const wits = arrayItemsRaw(items[2].raw).items;
  const auxMap = items[3].value instanceof Map ? items[3].value : new Map();
  const invalid = new Set((items[4] && Array.isArray(items[4].value) ? items[4].value : []).map(Number));
  // raw aux slices keyed by tx index
  const auxRaw = new Map();
  try {
    const m = Buffer.from(items[3].raw);
    const ai = m[0] & 0x1f;
    let p = 1;
    let n;
    if (ai < 24) n = ai; else if (ai === 24) { n = m[p]; p += 1; } else if (ai === 25) { n = m.readUInt16BE(p); p += 2; } else n = -1;
    for (let i = 0; n < 0 || i < n; i++) {
      if (n < 0 && m[p] === 0xff) break;
      const [k, p1] = decodeAt(m, p);
      const [, p2] = decodeAt(m, p1);
      auxRaw.set(Number(k), m.subarray(p1, p2));
      p = p2;
    }
  } catch {}
  const txs = [];
  for (let i = 0; i < bodies.length && i < wits.length; i++) {
    const aux = auxRaw.get(i);
    txs.push(Buffer.concat([Buffer.from([0x84]), bodies[i].raw, wits[i].raw, Buffer.from([invalid.has(i) ? 0xf4 : 0xf5]), aux ? aux : Buffer.from([0xf6])]));
  }
  void auxMap;
  return txs;
}
/** Render a decoded CBOR value for logs (bytes as hex, bigints as strings). */
function show(v, depth = 0) {
  if (v instanceof Uint8Array) return `h'${hex(v)}'`;
  if (v instanceof Tagged) return `${v.tag}(${show(v.value, depth + 1)})`;
  if (Array.isArray(v)) return depth > 6 ? '[…]' : `[${v.map((x) => show(x, depth + 1)).join(', ')}]`;
  if (v instanceof Map) return `{${[...v].map(([k, x]) => `${show(k, depth + 1)}: ${show(x, depth + 1)}`).join(', ')}}`;
  if (typeof v === 'bigint') return v.toString();
  return JSON.stringify(v);
}

// ---------------------------------------------------------------------------
// bech32 (addresses) – RFC/BIP-173 with the Cardano long-data tolerance
// ---------------------------------------------------------------------------
const B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function b32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}
function b32HrpExpand(hrp) {
  const out = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}
function convertBits(data, from, to, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << to) - 1;
  for (const v of data) {
    acc = (acc << from) | v;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || (acc << (to - bits)) & maxv) throw new Error('bad padding');
  return out;
}
function bech32Encode(hrp, bytes) {
  const data = convertBits(bytes, 8, 5, true);
  const values = [...b32HrpExpand(hrp), ...data];
  const pm = b32Polymod([...values, 0, 0, 0, 0, 0, 0]) ^ 1;
  const chk = [];
  for (let i = 0; i < 6; i++) chk.push((pm >>> (5 * (5 - i))) & 31);
  return hrp + '1' + [...data, ...chk].map((d) => B32[d]).join('');
}
function bech32Decode(str) {
  const s = str.toLowerCase();
  const pos = s.lastIndexOf('1');
  const hrp = s.slice(0, pos);
  const data = [...s.slice(pos + 1)].map((c) => B32.indexOf(c));
  if (data.includes(-1)) throw new Error('bad bech32 char');
  if (b32Polymod([...b32HrpExpand(hrp), ...data]) !== 1) throw new Error('bad bech32 checksum');
  return { hrp, bytes: new Uint8Array(convertBits(data.slice(0, -6), 5, 8, false)) };
}
function addrToBech32(payload) {
  const type = payload[0] >> 4;
  const tag = payload[0] & 0x0f;
  const hrp = type === 14 || type === 15 ? (tag === 1 ? 'stake' : 'stake_test') : tag === 1 ? 'addr' : 'addr_test';
  return bech32Encode(hrp, payload);
}

// ---------------------------------------------------------------------------
// BLAKE2b (RFC 7693) for the transaction id / key hash of the self-signed rejection probe, and an
// Ed25519 signer on Node's crypto. Self-tested against the RFC vectors at startup.
// ---------------------------------------------------------------------------
const B2B_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const B2B_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];
const M64 = (1n << 64n) - 1n;
const rotr64 = (x, n) => ((x >> n) | (x << (64n - n))) & M64;
function blake2b(input, outLen = 32) {
  const msg = Buffer.from(input);
  const h = B2B_IV.slice();
  h[0] ^= 0x01010000n ^ BigInt(outLen);
  let t = 0n;
  const compress = (chunk, last) => {
    const m = [];
    for (let i = 0; i < 16; i++) m.push(chunk.readBigUInt64LE(i * 8));
    const v = h.concat(B2B_IV);
    v[12] ^= t & M64;
    v[13] ^= t >> 64n;
    if (last) v[14] = ~v[14] & M64;
    const G = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) & M64;
      v[d] = rotr64(v[d] ^ v[a], 32n);
      v[c] = (v[c] + v[d]) & M64;
      v[b] = rotr64(v[b] ^ v[c], 24n);
      v[a] = (v[a] + v[b] + y) & M64;
      v[d] = rotr64(v[d] ^ v[a], 16n);
      v[c] = (v[c] + v[d]) & M64;
      v[b] = rotr64(v[b] ^ v[c], 63n);
    };
    for (let r = 0; r < 12; r++) {
      const sg = B2B_SIGMA[r];
      G(0, 4, 8, 12, m[sg[0]], m[sg[1]]);
      G(1, 5, 9, 13, m[sg[2]], m[sg[3]]);
      G(2, 6, 10, 14, m[sg[4]], m[sg[5]]);
      G(3, 7, 11, 15, m[sg[6]], m[sg[7]]);
      G(0, 5, 10, 15, m[sg[8]], m[sg[9]]);
      G(1, 6, 11, 12, m[sg[10]], m[sg[11]]);
      G(2, 7, 8, 13, m[sg[12]], m[sg[13]]);
      G(3, 4, 9, 14, m[sg[14]], m[sg[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  };
  const blocks = Math.max(1, Math.ceil(msg.length / 128));
  for (let i = 0; i < blocks; i++) {
    const last = i === blocks - 1;
    const chunk = Buffer.alloc(128);
    const part = msg.subarray(i * 128, Math.min(msg.length, (i + 1) * 128));
    part.copy(chunk);
    t += BigInt(part.length);
    compress(chunk, last);
  }
  const out = Buffer.alloc(64);
  for (let i = 0; i < 8; i++) out.writeBigUInt64LE(h[i], i * 8);
  return new Uint8Array(out.subarray(0, outLen));
}
function blake2bSelfTest() {
  const a = hex(blake2b(Buffer.alloc(0), 32));
  const b = hex(blake2b(Buffer.from('abc'), 64));
  if (a !== '0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8') throw new Error(`blake2b-256("") self-test failed: ${a}`);
  if (!b.startsWith('ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1')) throw new Error(`blake2b-512("abc") self-test failed: ${b}`);
}
/** Fresh Ed25519 key: raw 32-byte public key and a signer over arbitrary bytes (Node crypto). */
function ed25519Key() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const pub = new Uint8Array(spki.subarray(spki.length - 32));
  return { pub, sign: (data) => new Uint8Array(crypto.sign(null, Buffer.from(data), privateKey)) };
}
/**
 * A well-formed, correctly signed Preview transaction that spends an input the ledger has never
 * seen: the only thing wrong with it is its funding, so the node's answer must be the UTxO rule
 * (BadInputsUTxO). Returned in both standalone framings: [body, wits, is_valid, aux] and
 * [body, wits, aux].
 */
function buildUnfundedSignedTx(payToAddrPayload) {
  const key = ed25519Key();
  const keyHash = blake2b(key.pub, 28);
  const fromAddr = new Uint8Array(29); // enterprise key address, network tag 0 (Preview)
  fromAddr[0] = 0x60;
  fromAddr.set(keyHash, 1);
  const fakeTxId = blake2b(Buffer.from(`real-node-e2e unfunded input ${Date.now()}`), 32);
  const body = new Map([
    [0, [[fakeTxId, 0]]],
    [1, [[payToAddrPayload, 1_500_000], [fromAddr, 3_000_000]]],
    [2, 200_000],
  ]);
  const bodyBytes = encode(body);
  const txId = blake2b(bodyBytes, 32);
  const sig = key.sign(txId);
  const wits = new Map([[0, [[key.pub, sig]]]]);
  const witsBytes = encode(wits);
  const tx4 = Buffer.concat([Buffer.from([0x84]), bodyBytes, witsBytes, Buffer.from([0xf5, 0xf6])]);
  const tx3 = Buffer.concat([Buffer.from([0x83]), bodyBytes, witsBytes, Buffer.from([0xf6])]);
  return { tx4, tx3, txId: hex(txId), fromAddress: addrToBech32(fromAddr), fakeInput: `${hex(fakeTxId)}#0` };
}

// ---------------------------------------------------------------------------
// Independent N2C client: Ouroboros mux + handshake + LocalStateQuery + LocalTxSubmission +
// LocalChainSync over the node's Unix socket.
// ---------------------------------------------------------------------------
const PROTO = { HANDSHAKE: 0, CHAIN_SYNC: 5, TX_SUBMISSION: 6, STATE_QUERY: 7 };
const MAX_SDU = 12288;
class N2CClient {
  constructor(path, magic) {
    this.path = path;
    this.magic = magic;
    this.inbuf = Buffer.alloc(0);
    this.queues = new Map(); // proto -> {buf, msgs, waiters}
    this.closed = false;
    this.version = null;
    this.sent = 0;
    this.received = 0;
  }
  q(proto) {
    if (!this.queues.has(proto)) this.queues.set(proto, { buf: Buffer.alloc(0), msgs: [], waiters: [] });
    return this.queues.get(proto);
  }
  connect(timeoutMs = 10000) {
    return new Promise((resolve, reject) => {
      const sock = net.createConnection(this.path);
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error(`connect timeout after ${timeoutMs} ms`));
      }, timeoutMs);
      sock.once('connect', () => {
        clearTimeout(timer);
        this.sock = sock;
        resolve(this);
      });
      sock.once('error', (e) => {
        clearTimeout(timer);
        this.fail(e);
        reject(e);
      });
      sock.on('data', (d) => this.onData(d));
      sock.on('close', () => this.fail(new Error('socket closed by node')));
    });
  }
  fail(err) {
    if (this.closed) return;
    this.closed = true;
    this.err = err;
    for (const q of this.queues.values()) for (const w of q.waiters.splice(0)) w.reject(err);
  }
  onData(d) {
    this.inbuf = Buffer.concat([this.inbuf, d]);
    for (;;) {
      if (this.inbuf.length < 8) return;
      const len = this.inbuf.readUInt16BE(6);
      if (this.inbuf.length < 8 + len) return;
      const field = this.inbuf.readUInt16BE(4);
      const proto = field & 0x7fff;
      const payload = this.inbuf.subarray(8, 8 + len);
      this.inbuf = this.inbuf.subarray(8 + len);
      const q = this.q(proto);
      q.buf = Buffer.concat([q.buf, payload]);
      for (;;) {
        let v;
        let np;
        try {
          [v, np] = decodeAt(q.buf, 0);
        } catch (e) {
          if (e instanceof Incomplete) break;
          this.fail(e);
          return;
        }
        q.buf = q.buf.subarray(np);
        this.received += 1;
        const w = q.waiters.shift();
        if (w) w.resolve(v);
        else q.msgs.push(v);
        if (q.buf.length === 0) break;
      }
    }
  }
  send(proto, value) {
    if (this.closed) throw this.err || new Error('closed');
    const payload = encode(value);
    for (let off = 0; off < payload.length; off += MAX_SDU) {
      const chunk = payload.subarray(off, Math.min(payload.length, off + MAX_SDU));
      const hdr = Buffer.alloc(8);
      hdr.writeUInt32BE((Date.now() * 1000) >>> 0, 0);
      hdr.writeUInt16BE(proto & 0x7fff, 4); // M=0: we are the initiator
      hdr.writeUInt16BE(chunk.length, 6);
      this.sock.write(Buffer.concat([hdr, chunk]));
    }
    this.sent += 1;
  }
  recv(proto, timeoutMs = 30000) {
    const q = this.q(proto);
    if (q.msgs.length) return Promise.resolve(q.msgs.shift());
    if (this.closed) return Promise.reject(this.err || new Error('closed'));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const i = q.waiters.indexOf(w);
        if (i >= 0) q.waiters.splice(i, 1);
        reject(new Error(`no reply on mini-protocol ${proto} within ${timeoutMs} ms`));
      }, timeoutMs);
      const w = {
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      };
      q.waiters.push(w);
    });
  }
  async handshake(minV = 16, maxV = 23) {
    const table = new Map();
    for (let v = minV; v <= maxV; v++) table.set(0x8000 | v, [this.magic, false]);
    this.send(PROTO.HANDSHAKE, [0, table]);
    const reply = await this.recv(PROTO.HANDSHAKE, 10000);
    if (!Array.isArray(reply) || reply[0] !== 1) throw new Error(`handshake refused/odd: ${show(reply)}`);
    this.version = Number(reply[1]) & 0x7fff;
    const data = reply[2];
    const magic = Array.isArray(data) ? BigInt(data[0]) : null;
    if (magic !== this.magic) throw new Error(`handshake magic mismatch: node says ${magic}, wanted ${this.magic}`);
    return { version: this.version, versionData: data };
  }
  async lsq(query, { acquire = true, release = true } = {}) {
    if (acquire) {
      this.send(PROTO.STATE_QUERY, [8]); // MsgAcquire (volatile tip)
      const acq = await this.recv(PROTO.STATE_QUERY);
      if (!Array.isArray(acq) || acq[0] !== 1) throw new Error(`acquire failed: ${show(acq)}`);
    }
    this.send(PROTO.STATE_QUERY, [3, query]);
    const res = await this.recv(PROTO.STATE_QUERY, 60000);
    if (!Array.isArray(res) || res[0] !== 4) throw new Error(`query failed: ${show(res)}`);
    if (release) this.send(PROTO.STATE_QUERY, [5]);
    return res[1];
  }
  async submit(txBytes, eraIndex) {
    this.send(PROTO.TX_SUBMISSION, [0, [eraIndex, new Raw(txBytes)]]);
    const res = await this.recv(PROTO.TX_SUBMISSION, 60000);
    if (Array.isArray(res) && res[0] === 1) return { accepted: true };
    if (Array.isArray(res) && res[0] === 2) return { accepted: false, reason: res[1] };
    throw new Error(`odd submit reply ${show(res)}`);
  }
  async findIntersect(points) {
    this.send(PROTO.CHAIN_SYNC, [4, points]);
    return this.recv(PROTO.CHAIN_SYNC, 30000);
  }
  async requestNext(timeoutMs) {
    this.send(PROTO.CHAIN_SYNC, [0]);
    let r = await this.recv(PROTO.CHAIN_SYNC, timeoutMs);
    if (Array.isArray(r) && r[0] === 1) r = await this.recv(PROTO.CHAIN_SYNC, timeoutMs); // MsgAwaitReply
    return r;
  }
  close() {
    try {
      this.sock?.destroy();
    } catch {}
    this.closed = true;
  }
}

// --- query builders (era-tagged QueryIfCurrent = [0, [0, [era, innerQuery]]]) ---
const Q = {
  chainPoint: [3],
  chainBlockNo: [2],
  systemStart: [1],
  currentEra: [0, [2, [1]]],
  ifCurrent: (era, inner) => [0, [0, [era, inner]]],
  pparams: (era) => Q.ifCurrent(era, [3]),
  epochNo: (era) => Q.ifCurrent(era, [1]),
  utxoByAddress: (era, addrPayloads) => Q.ifCurrent(era, [6, addrPayloads]),
  utxoByTxIn: (era, txins) => Q.ifCurrent(era, [15, txins.map(([id, ix]) => [id, ix])]),
};
/** Unwrap QueryIfCurrent: [result] is success, a 2-element [[era,name],[era,name]] is a mismatch. */
function ifCurrentResult(r) {
  if (Array.isArray(r) && r.length === 1) return r[0];
  if (Array.isArray(r) && r.length === 2 && Array.isArray(r[0]) && Array.isArray(r[1]))
    throw new Error(`era mismatch: query era ${show(r[0])}, ledger era ${show(r[1])}`);
  throw new Error(`unexpected QueryIfCurrent envelope ${show(r)}`);
}
/** Decode a LocalStateQuery UTxO map into [{txId, index, address, lovelace, assets}]. */
function decodeUtxos(utxoMap) {
  const out = [];
  if (!(utxoMap instanceof Map)) return out;
  for (const [k, txout] of utxoMap) {
    // keys were stringified only when bytes; txin keys are arrays so they stay arrays
    const key = k;
    let txId;
    let index;
    if (Array.isArray(key)) {
      txId = hex(key[0]);
      index = Number(key[1]);
    } else continue;
    let addr;
    let value;
    if (Array.isArray(txout)) {
      addr = txout[0];
      value = txout[1];
    } else if (txout instanceof Map) {
      addr = txout.get(0);
      value = txout.get(1);
    } else continue;
    let lovelace;
    const assets = {};
    if (Array.isArray(value)) {
      lovelace = BigInt(value[0]);
      const ma = value[1];
      if (ma instanceof Map)
        for (const [pol, names] of ma)
          if (names instanceof Map)
            for (const [nm, qty] of names) assets[`${String(pol).replace(/^h:/, '')}.${String(nm).replace(/^h:/, '')}`] = BigInt(qty);
    } else lovelace = BigInt(value);
    out.push({ txId, index, address: addrToBech32(addr), lovelace, assets });
  }
  return out.sort((a, b) => (a.txId + a.index).localeCompare(b.txId + b.index));
}
const sumLovelace = (utxos) => utxos.reduce((s, u) => s + u.lovelace, 0n);
function utxoKey(u) {
  return `${u.txId}#${u.index}:${u.lovelace}`;
}

// ---------------------------------------------------------------------------
// Node facts: version, tip, sync distance
// ---------------------------------------------------------------------------
function nodePid() {
  if (ENV.BEAN_NODE_PID) return Number(ENV.BEAN_NODE_PID);
  if (existsSync(NODE_PIDFILE)) {
    const p = Number(readFileSync(NODE_PIDFILE, 'utf8').trim());
    if (p > 0) {
      try {
        process.kill(p, 0);
        return p;
      } catch {}
    }
  }
  // fall back: find the FullNodeMain java process
  const out = spawnSync('pgrep', ['-f', 'com.zw3rk.bean.node.FullNodeMain'], { encoding: 'utf8' }).stdout || '';
  const pids = out.split('\n').map(Number).filter((n) => n > 0);
  return pids.length ? pids[0] : null;
}
/** Every process in the node's group: the `timeout`/`nice` wrapper chain plus the JVM. */
function nodeProcessTree(pid) {
  const pids = new Set([pid]);
  const out = spawnSync('pgrep', ['-P', String(pid)], { encoding: 'utf8' }).stdout || '';
  for (const c of out.split('\n').map(Number).filter((n) => n > 0)) for (const d of nodeProcessTree(c)) pids.add(d);
  return [...pids];
}
function nodeVersionFacts(pid) {
  const facts = {};
  try {
    const cmd = spawnSync('ps', ['-o', 'command=', '-p', String(pid)], { encoding: 'utf8' }).stdout || '';
    facts.command = cmd.trim();
    const m = cmd.match(/-cp\s+(\S+)\/lib\/\*/);
    if (m) {
      const distDir = m[1];
      const jars = execFileSync('ls', [join(distDir, 'lib')], { encoding: 'utf8' }).split('\n');
      const app = jars.find((j) => j.startsWith('node-app-'));
      facts.dist = distDir;
      facts.jar = app || null;
      facts.version = app ? app.replace(/^node-app-/, '').replace(/\.jar$/, '') : null;
      try {
        facts.sourceCommit = execFileSync('git', ['-C', distDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
        facts.sourceDescribe = execFileSync('git', ['-C', distDir, 'log', '-1', '--format=%h %ad %s', '--date=short'], {
          encoding: 'utf8',
        }).trim();
      } catch {}
    }
  } catch {}
  for (const jvmPid of nodeProcessTree(pid)) {
    const cmd = spawnSync('ps', ['-o', 'command=', '-p', String(jvmPid)], { encoding: 'utf8' }).stdout || '';
    if (/FullNodeMain/.test(cmd) && !facts.dist) {
      const m = cmd.match(/-cp\s+(\S+)\/lib\/\*/);
      if (m) facts.dist = m[1];
    }
    if (/FullNodeMain/.test(cmd)) facts.jvmPid = jvmPid;
  }
  if (existsSync(NODE_LOG)) {
    const lines = readFileSync(NODE_LOG, 'utf8').split('\n');
    facts.banner = lines.filter((l) => /released .* follower|Leios prototype|cardano-bean:|Ed25519 verification/.test(l)).slice(0, 3);
  }
  return facts;
}
async function nodeMetrics() {
  try {
    const res = await fetch(`${METRICS}/metrics`, { signal: AbortSignal.timeout(5000) });
    const text = await res.text();
    const pick = (name) => {
      const m = text.match(new RegExp(`^${name}(?:\\{[^}]*\\})?\\s+(\\S+)`, 'm'));
      return m ? Number(m[1]) : null;
    };
    return { ok: res.ok, lastAdoptedSlot: pick('bean_last_adopted_slot'), blocksAdopted: pick('bean_blocks_adopted_total') };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}
function genesis() {
  const g = JSON.parse(readFileSync(join(CONFIG_DIR, 'shelley-genesis.json'), 'utf8'));
  const systemStart = Math.floor(Date.parse(g.systemStart) / 1000);
  return { raw: g, systemStart, slotLength: Number(g.slotLength || 1), magic: Number(g.networkMagic), pp: g.protocolParams };
}
function wallClockSlot(gen) {
  return Math.floor((Date.now() / 1000 - gen.systemStart) / gen.slotLength);
}

// ---------------------------------------------------------------------------
// Wallet serve lifecycle + logged HTTP client
// ---------------------------------------------------------------------------
function javaEnv() {
  const candidates = [ENV.JAVA_HOME, '/nix/store/p0fy6lv6h3f4sbax86n6mh08fpzw34hf-temurin-bin-25.0.3'];
  const javaHome = firstExisting(candidates) || ENV.JAVA_HOME || '';
  const env = { ...ENV };
  if (javaHome) {
    env.JAVA_HOME = javaHome;
    env.PATH = `${javaHome}/bin:${env.PATH || ''}`;
  }
  if (process.platform === 'darwin') {
    const sodiumDir = '/nix/store/9wp71p8zasg9j84d6r9pr45vdir66gs1-libsodium-vrf-1.0.18/lib';
    const extraDirs = [
      sodiumDir,
      '/nix/store/5hy5ffwjzxprrbvpz6vjribh60m274k8-secp256k1-0.3.2/lib',
      '/nix/store/5n9iiqf7k4j9xvikinca13zjp0n9f4xh-blst-0.3.16/lib',
      '/nix/store/8yg797mdqdicds2h2wyw6pqr6gpf9vkk-blst-0.3.16/lib',
    ].filter((d) => existsSync(d));
    if (extraDirs.length) env.DYLD_FALLBACK_LIBRARY_PATH = extraDirs.join(':');
    const opts = [env.JAVA_OPTS || ''];
    const sodium = join(sodiumDir, 'libsodium.dylib');
    if (existsSync(sodium)) opts.push(`-Dcardano.bean.libsodium.path=${sodium}`);
    const blst = firstExisting([
      '/nix/store/8yg797mdqdicds2h2wyw6pqr6gpf9vkk-blst-0.3.16/lib/libblst.dylib',
      '/nix/store/5n9iiqf7k4j9xvikinca13zjp0n9f4xh-blst-0.3.16/lib/libblst.dylib',
    ]);
    if (blst) opts.push(`-Dcardano.bean.libblst.path=${blst}`);
    env.JAVA_OPTS = opts.join(' ').trim();
  }
  return env;
}
function freePort() {
  return new Promise((res, rej) => {
    const srv = net.createServer();
    srv.once('error', rej);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => res(port));
    });
  });
}

class Api {
  constructor(base) {
    this.base = base;
    this.cookie = '';
    this.count = 0;
  }
  async call(method, path, body, { headers = {}, raw = false, timeoutMs = 120000 } = {}) {
    this.count += 1;
    const n = this.count;
    const h = { 'X-Daedalus-Request': '1', Accept: 'application/json', ...headers };
    if (this.cookie) h.Cookie = this.cookie;
    let payload;
    if (body !== undefined && body !== null) {
      payload = typeof body === 'string' ? body : JSON.stringify(body);
      h['Content-Type'] = 'application/json';
    }
    log(`API#${n} -> ${method} ${path}${payload ? ' ' + truncate(redact(payload), 400) : ''}`);
    const started = Date.now();
    const res = await fetch(this.base + path, { method, headers: h, body: payload, signal: AbortSignal.timeout(timeoutMs) });
    const text = await res.text();
    const setCookie = res.headers.get('set-cookie');
    if (setCookie && /bean_session=/.test(setCookie)) this.cookie = setCookie.split(';')[0];
    log(`API#${n} <- ${res.status} (${Date.now() - started} ms) ${truncate(redact(text))}`);
    let json = null;
    if (!raw) {
      try {
        json = JSON.parse(text);
      } catch {}
    }
    return { status: res.status, text, json };
  }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
let walletProc = null;
let walletLog = '';
let tmp = null;
const cleanup = [];
async function main() {
  if (process.argv.includes('--selftest')) {
    blake2bSelfTest();
    const probe = buildUnfundedSignedTx(bech32Decode('addr_test1vr93qqyu30r5c7snd4wp8wu243st2xz8605yea78hgyg6uckjakk5').bytes);
    const tx = decode(probe.tx4);
    const body = tx[0];
    const ok = tx.length === 4 && body instanceof Map && body.get(0).length === 1 && tx[1].get(0)[0][1].length === 64;
    check('self', 'BLAKE2b RFC vectors pass and the self-signed tx decodes ([body, wits, true, null], 64-byte signature)', ok, `txId=${probe.txId} from=${probe.fromAddress} bytes=${probe.tx4.length}`);
    return;
  }
  log(`real-node-e2e start; socket=${SOCKET} wallet=${WALLET_BIN} config=${CONFIG_DIR}`);
  if (!WALLET_BIN || !existsSync(WALLET_BIN)) throw new Error(`bean-wallet binary not found (BEAN_WALLET_BIN)`);
  if (!CONFIG_DIR || !existsSync(join(CONFIG_DIR, 'shelley-genesis.json'))) throw new Error('BEAN_PREVIEW_CONFIG lacks shelley-genesis.json');
  if (!existsSync(DIST_WEB)) throw new Error(`dist/web missing at ${DIST_WEB}`);
  const gen = genesis();
  check('a0', `preview genesis loaded: networkMagic=${gen.magic}, systemStart=${gen.raw.systemStart}`, gen.magic === 2);

  // ---- (a) node health -------------------------------------------------------------------
  const pid = nodePid();
  const facts = pid ? nodeVersionFacts(pid) : {};
  info('a', `node pid=${pid} jvm=${facts.jvmPid} version=${facts.version} dist=${facts.dist} source=${facts.sourceDescribe || 'n/a'}`);
  for (const b of facts.banner || []) info('a', `node log: ${b.trim()}`);
  check('a1', 'node process is running', Boolean(pid), `pid=${pid}`);
  check('a2', 'node version identified from its running classpath', Boolean(facts.version), `node-app ${facts.version} @ ${facts.sourceCommit || 'n/a'}`);
  const metrics = await nodeMetrics();
  check('a3', 'node /metrics reachable', metrics.ok, JSON.stringify(metrics));

  let node = new N2CClient(SOCKET, MAGIC);
  let hs;
  try {
    await node.connect();
    hs = await node.handshake();
  } catch (e) {
    check('a4', 'N2C handshake with the node over the Unix socket', false, e.message);
    throw e;
  }
  // The node closes an N2C session idle for 5 minutes; reopen transparently (logged) when needed.
  const lsq = async (query, opts) => {
    if (node.closed) {
      info('n2c', `reconnecting to the node (previous session: ${node.err?.message || 'closed'})`);
      node = new N2CClient(SOCKET, MAGIC);
      await node.connect();
      await node.handshake();
    }
    return node.lsq(query, opts);
  };
  check('a4', 'N2C handshake with the node over the Unix socket', true, `negotiated NodeToClient V${hs.version}, versionData=${show(hs.versionData)}`);

  const pointRaw = await lsq(Q.chainPoint, { release: false });
  const blockNoRaw = await lsq(Q.chainBlockNo, { acquire: false, release: false });
  const eraRaw = await lsq(Q.currentEra, { acquire: false, release: false });
  let sysStartRaw = null;
  try {
    sysStartRaw = await lsq(Q.systemStart, { acquire: false });
  } catch (e) {
    node.send(PROTO.STATE_QUERY, [5]);
    info('a', `GetSystemStart not answered: ${e.message}`);
  }
  const tip = { slot: Number(pointRaw[0]), hash: hex(pointRaw[1]), blockNo: Array.isArray(blockNoRaw) ? Number(blockNoRaw[1]) : null };
  const eraIndex = Number(eraRaw);
  const wcSlot = wallClockSlot(gen);
  const behind = wcSlot - tip.slot;
  info('a', `tip slot=${tip.slot} hash=${tip.hash} blockNo=${tip.blockNo} era=${eraIndex} wallClockSlot=${wcSlot} behind=${behind}s systemStart=${show(sysStartRaw)} metrics=${JSON.stringify(metrics)}`);
  check('a5', 'node reports a chain tip (slot/hash/block) via LocalStateQuery', tip.slot > 0 && tip.hash.length === 64, `slot=${tip.slot} hash=${tip.hash} block=${tip.blockNo}`);
  check('a6', `node is at tip (within ${TIP_TOLERANCE_SLOTS} slots of wall-clock)`, behind <= TIP_TOLERANCE_SLOTS, `behind by ${behind} slots (${(behind / 3600).toFixed(2)} h)`);
  check('a7', 'node era index known (Conway=6, Dijkstra=7)', eraIndex === 6 || eraIndex === 7, `era=${eraIndex}`);
  const ERA = eraIndex === 6 || eraIndex === 7 ? eraIndex : 6;

  // ---- (b) protocol parameters: node direct ----------------------------------------------
  const ppArr = ifCurrentResult(await lsq(Q.pparams(ERA)));
  check('b1', 'node GetCurrentPParams answers a positional PParams array', Array.isArray(ppArr) && ppArr.length >= 15, `fields=${Array.isArray(ppArr) ? ppArr.length : 'n/a'}`);
  const nodePP = {
    minFeeA: Number(ppArr[0]),
    minFeeB: Number(ppArr[1]),
    maxTxSize: Number(ppArr[3]),
    keyDeposit: Number(ppArr[5]),
    poolDeposit: Number(ppArr[6]),
    protocolVersion: Array.isArray(ppArr[12]) ? ppArr[12].map(Number) : null,
    minPoolCost: Number(ppArr[13]),
    coinsPerUtxoByte: Number(ppArr[14]),
  };
  info('b', `node pparams: ${JSON.stringify(nodePP)}`);
  const gpp = gen.pp || {};
  check('b2', 'node minFeeA/minFeeB/maxTxSize/keyDeposit/poolDeposit match the Preview shelley-genesis', nodePP.minFeeA === gpp.minFeeA && nodePP.minFeeB === gpp.minFeeB && nodePP.maxTxSize === gpp.maxTxSize && nodePP.keyDeposit === gpp.keyDeposit && nodePP.poolDeposit === gpp.poolDeposit, `genesis minFeeA=${gpp.minFeeA} minFeeB=${gpp.minFeeB} maxTxSize=${gpp.maxTxSize} keyDeposit=${gpp.keyDeposit} poolDeposit=${gpp.poolDeposit}; node ${JSON.stringify(nodePP)}`);
  check('b3', 'node protocol version is a [major, minor] pair with major >= 9', Array.isArray(nodePP.protocolVersion) && nodePP.protocolVersion[0] >= 9, `protocolVersion=${JSON.stringify(nodePP.protocolVersion)} (genesis ${JSON.stringify(gpp.protocolVersion)})`);
  check('b4', 'node coinsPerUTxOByte is the Babbage/Conway 4310', nodePP.coinsPerUtxoByte === 4310, `coinsPerUtxoByte=${nodePP.coinsPerUtxoByte}`);
  if (process.argv.includes('--dump-block')) {
    // Diagnostic: follow one live block and print its CBOR structure (top levels only).
    const cs0 = new N2CClient(SOCKET, MAGIC);
    await cs0.connect();
    await cs0.handshake();
    await cs0.findIntersect([[tip.slot, unhex(tip.hash)]]);
    for (let i = 0; i < 3; i++) {
      const r = await cs0.requestNext(300000);
      if (!(Array.isArray(r) && r[0] === 2)) { info('dump', `update ${show(r).slice(0, 160)}`); continue; }
      let blk = r[1];
      info('dump', `RollForward payload: ${Array.isArray(blk) ? `array(${blk.length}) [${blk.map((x) => (x instanceof Tagged ? `tag${x.tag}` : typeof x)).join(', ')}]` : blk instanceof Tagged ? `tag${blk.tag}` : typeof blk}`);
      if (Array.isArray(blk) && blk[1] instanceof Tagged) blk = blk[1];
      if (blk instanceof Tagged && blk.tag === 24) {
        const inner = decode(blk.value);
        info('dump', `inner: array(${Array.isArray(inner) ? inner.length : '?'}) elements: ${Array.isArray(inner) ? inner.map((x) => (Array.isArray(x) ? `array(${x.length})` : x instanceof Map ? `map(${x.size})` : x instanceof Tagged ? `tag${x.tag}` : typeof x)).join(', ') : show(inner).slice(0, 200)}`);
        if (Array.isArray(inner) && Array.isArray(inner[0])) info('dump', `header: array(${inner[0].length}); body[0] sample: ${show(inner[0][0]).slice(0, 200)}`);
        const X = Array.isArray(inner) && inner.length === 2 && Array.isArray(inner[1]) ? inner[1] : inner;
        const shape = (x) => (Array.isArray(x) ? `array(${x.length})` : x instanceof Map ? `map(${x.size})` : x instanceof Tagged ? `tag${x.tag}` : x instanceof Uint8Array ? `bytes(${x.length})` : typeof x);
        info('dump', `X: ${shape(X)} = [${Array.isArray(X) ? X.map(shape).join(', ') : ''}]`);
        if (Array.isArray(X) && Array.isArray(X[1])) info('dump', `X[1] elements: [${X[1].map(shape).join(', ')}]; X[1][0] elements: [${Array.isArray(X[1][0]) ? X[1][0].map(shape).join(', ') : ''}]`);
      }
      break;
    }
    cs0.close();
    node.close();
    return;
  }
  if (process.argv.includes('--probe')) {
    info('probe', 'node-only probe requested (--probe): stopping before the wallet checks');
    node.close();
    return;
  }

  // ---- bean-wallet serve against the real node -------------------------------------------
  tmp = mkdtempSync(join(tmpdir(), 'real-node-e2e-'));
  cleanup.push(() => rmSync(tmp, { recursive: true, force: true }));
  const vaultDir = join(tmp, 'vault');
  mkdirSync(vaultDir, { recursive: true });
  const env = javaEnv();
  const USERNAME = 'e2e-admin';
  const PASSWORD = 'e2e-admin-password-123456';
  const PASSPHRASE = 'e2e-wallet-passphrase-123456';
  execFileSync(WALLET_BIN, ['user', 'add', '--vault-dir', vaultDir, '--username', USERNAME, '--password', PASSWORD, '--role', 'admin'], { env, encoding: 'utf8' });
  const mnemonic = execFileSync(WALLET_BIN, ['mnemonic-gen'], { env, encoding: 'utf8' }).split('\n')[0].trim();
  if (mnemonic.split(' ').length < 12) throw new Error('mnemonic-gen failed');
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const serveArgs = [
    'serve',
    '--listen', `127.0.0.1:${port}`,
    '--static-dir', DIST_WEB,
    '--vault-dir', vaultDir,
    '--node-socket', SOCKET,
    '--network', NETWORK,
    '--require-auth',
    '--argon2-memory-kib', '4096',
    '--allow-hot-wallets',
    '--allowed-hosts', '127.0.0.1,localhost',
  ];
  log(`launching: ${WALLET_BIN} ${serveArgs.join(' ')}`);
  walletProc = spawn(WALLET_BIN, serveArgs, { env, stdio: ['ignore', 'pipe', 'pipe'] });
  walletProc.stdout.on('data', (d) => { walletLog = (walletLog + d).slice(-400000); });
  walletProc.stderr.on('data', (d) => { walletLog = (walletLog + d).slice(-400000); });
  cleanup.push(() => walletProc && walletProc.kill('SIGTERM'));
  const api = new Api(base);
  await waitFor('bean-wallet serve ready', 90000, async () => (await fetch(`${base}/api/bridge/env.js`)).ok);
  check('w1', 'bean-wallet serve started with --node-socket (no --mock-node)', !serveArgs.includes('--mock-node'), serveArgs.join(' '));
  const login = await api.call('POST', '/api/bridge/login', { username: USERNAME, password: PASSWORD });
  check('w2', 'operator login on the wallet API', login.status === 200 && Boolean(api.cookie), `status=${login.status}`);
  const envJs = await api.call('GET', '/api/bridge/env.js', undefined, { raw: true });
  check('w3', 'env.js advertises the preview network', /preview/.test(envJs.text), truncate(envJs.text.replace(/\s+/g, ' '), 200));

  const netInfo = await api.call('GET', '/v2/network/information');
  info('a', `wallet /v2/network/information: ${truncate(netInfo.text, 500)}`);
  check('a8', 'wallet /v2/network/information answers 200', netInfo.status === 200);
  const niStatus = netInfo.json?.sync_progress?.status;
  const niTip = Number(netInfo.json?.node_tip?.slot_number || 0);
  check('a9', 'wallet /v2/network/information node_tip tracks the node\'s own LocalStateQuery tip', niTip > 0 && Math.abs(niTip - tip.slot) <= Math.max(600, behind * 0.02), `node_tip=${niTip} lsq_tip=${tip.slot} sync_progress=${niStatus} ${JSON.stringify(netInfo.json?.sync_progress?.progress)}`);
  if (niStatus === 'ready' && behind > 600) info('a', `KNOWN MISREPORT: sync_progress says "ready" while the node is ${behind} slots behind the wall clock (NodeStatusMonitor treats any live tip as ready; ProductionReadinessTest pins this)`);

  // ---- (b) protocol parameters via the wallet API --------------------------------------
  const params = await api.call('GET', '/v2/network/parameters');
  const live = params.json?.protocol_parameters;
  check('b5', 'wallet /v2/network/parameters carries live protocol_parameters from the node', params.status === 200 && live && live.source === 'node', truncate(JSON.stringify(live), 400));
  if (live) {
    const cmp = [
      ['min_fee_a', live.min_fee_a, nodePP.minFeeA],
      ['min_fee_b', live.min_fee_b, nodePP.minFeeB],
      ['max_tx_size', live.max_tx_size, nodePP.maxTxSize],
      ['key_deposit', live.key_deposit?.quantity, nodePP.keyDeposit],
      ['pool_deposit', live.pool_deposit?.quantity, nodePP.poolDeposit],
      ['min_pool_cost', live.min_pool_cost?.quantity, nodePP.minPoolCost],
      ['protocol_version.major', live.protocol_version?.major, nodePP.protocolVersion?.[0]],
      ['protocol_version.minor', live.protocol_version?.minor, nodePP.protocolVersion?.[1]],
      ['coins_per_utxo_byte', live.coins_per_utxo_byte, nodePP.coinsPerUtxoByte],
    ];
    const bad = cmp.filter(([, a, b]) => Number(a) !== Number(b));
    check('b6', 'wallet API protocol parameters == node GetCurrentPParams (9 fields)', bad.length === 0, bad.length ? `mismatch: ${JSON.stringify(bad)}` : cmp.map(([k, a]) => `${k}=${a}`).join(' '));
  } else check('b6', 'wallet API protocol parameters == node GetCurrentPParams (9 fields)', false, 'no protocol_parameters in response');

  // ---- wallet create + addresses --------------------------------------------------------
  const created = await api.call('POST', '/v2/wallets', { name: 'Real Node E2E', mnemonic_sentence: mnemonic, passphrase: PASSPHRASE });
  check('c1', 'vault (hot) wallet created from a fresh mnemonic', created.status === 200 && /^[0-9a-f]{40}$/.test(created.json?.id || ''), `id=${created.json?.id} balance=${JSON.stringify(created.json?.balance)}`);
  const walletId = created.json.id;
  const addrs = await api.call('GET', `/v2/wallets/${walletId}/addresses`);
  const addrList = (addrs.json || []).map((a) => a.id);
  const addr0 = addrList[0];
  const addr1 = addrList[1];
  check('c2', 'wallet derives Preview (network tag 0) bech32 addresses', addrList.length >= 2 && addrList.every((a) => a.startsWith('addr_test1')), `first=${addr0} count=${addrList.length}`);
  const addrPayload = (a) => bech32Decode(a).bytes;
  const nodeView = async (list) => decodeUtxos(ifCurrentResult(await lsq(Q.utxoByAddress(ERA, list.map(addrPayload)))));
  const walletBalance = async () => {
    const w = await api.call('GET', `/v2/wallets/${walletId}`);
    return BigInt(w.json?.balance?.available?.quantity ?? -1);
  };
  const before = await nodeView(addrList);
  check('c3', 'node confirms the fresh wallet addresses are empty (GetUTxOByAddress)', before.length === 0, `utxos=${before.length}`);
  check('c4', 'wallet API balance for the fresh wallet is 0 (read live from the node)', (await walletBalance()) === 0n);

  // ---- (d) funding via the public Preview faucet ----------------------------------------
  let funded = false;
  let faucetTx = null;
  let faucetAnswer = 'no answer';
  if (ENV.BEAN_SKIP_FAUCET === '1') info('d', 'BEAN_SKIP_FAUCET=1: not asking the faucet (dry run); the rejection path will be used for (d)');
  else try {
    // The faucet's query form (GET /send-money?address=...) answers JSON; the path form is 405.
    const url = `https://faucet.preview.world.dev.cardano.org/send-money?address=${addr0}${FAUCET_KEY ? `&api_key=${FAUCET_KEY}` : ''}`;
    log(`faucet -> GET ${redact(url)}`);
    const res = await fetch(url, { signal: AbortSignal.timeout(60000) });
    const text = await res.text();
    log(`faucet <- ${res.status} ${truncate(text, 600)}`);
    let j = null;
    try {
      j = JSON.parse(text);
    } catch {}
    faucetAnswer = `HTTP ${res.status} ${truncate(text, 120)}`;
    if (res.ok && j && (j.txid || j.txin)) {
      faucetTx = { txid: j.txid || String(j.txin).split('#')[0], amount: j.amount };
      info('d', `faucet request accepted: txid=${faucetTx.txid} amount=${JSON.stringify(faucetTx.amount)}`);
    } else info('d', `faucet did not fund (status ${res.status}): ${truncate(text, 300)}`);
  } catch (e) {
    faucetAnswer = `request failed: ${e.message}`;
    info('d', `faucet request failed: ${e.message}`);
  }
  let fundedUtxos = [];
  if (faucetTx) {
    try {
      fundedUtxos = await waitFor('faucet UTxO visible at the node', 12 * 60 * 1000, async () => {
        const u = await nodeView([addr0]);
        return u.length ? u : null;
      }, 10000);
      funded = true;
    } catch (e) {
      info('d', `faucet tx never appeared at the node: ${e.message}`);
    }
  }
  // The task allows the rejection path when funding is impossible; the decision is recorded here
  // (the faucet's exact answer is in the log above) and the chosen path is labelled in every (d)
  // check. A funding attempt that was answered counts as done; it is never skipped silently.
  let faucetOutcome = ENV.BEAN_SKIP_FAUCET === '1' ? 'skipped by BEAN_SKIP_FAUCET=1' : faucetTx ? `tx ${faucetTx.txid}` : `not funded (${faucetAnswer})`;
  check('d1', `funding decision recorded: ${funded ? 'FUNDED PATH' : 'REJECTION PATH'} (faucet: ${faucetOutcome})`, ENV.BEAN_SKIP_FAUCET === '1' || faucetAnswer !== 'no answer', funded ? fundedUtxos.map(utxoKey).join(', ') : 'd2-d10 (funded submit + confirmation) not run; d11-d15 prove the real validation/rejection path');

  // ---- (c) UTxO cross-checks on the wallet's own address --------------------------------
  if (funded) {
    const bal = await waitFor('wallet API balance reflects the faucet UTxO', 120000, async () => {
      const b = await walletBalance();
      return b > 0n ? b : null;
    }, 5000);
    check('c5', 'wallet API balance == node UTxO total for the wallet addresses', bal === sumLovelace(fundedUtxos), `wallet=${bal} node=${sumLovelace(fundedUtxos)}`);
    const byTxIn = decodeUtxos(ifCurrentResult(await lsq(Q.utxoByTxIn(ERA, fundedUtxos.map((u) => [unhex(u.txId), u.index])))));
    check('c6', 'GetUTxOByTxIn returns the same UTxO (hash/index/value) as GetUTxOByAddress', byTxIn.length === fundedUtxos.length && byTxIn.every((u, i) => utxoKey(u) === utxoKey(fundedUtxos[i])), byTxIn.map(utxoKey).join(', '));
    const txs = await api.call('GET', `/v2/wallets/${walletId}/transactions`);
    const incoming = (txs.json || []).find((t) => t.id === fundedUtxos[0].txId);
    check('c7', 'wallet transaction history shows the faucet tx with the node-reported id', Boolean(incoming), incoming ? `status=${incoming.status} direction=${incoming.direction}` : `ids=${(txs.json || []).map((t) => t.id).join(',')}`);
  }

  // ---- CIP-30 bridge: enable (operator approval) + getUtxos -----------------------------
  const cipHeaders = { 'X-CIP30-DApp-Origin': DAPP_ORIGIN };
  const dappApi = new Api(base); // a dApp has no operator session
  const approveNext = async (method) => {
    const pending = await waitFor(`pending CIP-30 ${method} request`, 30000, async () => {
      const p = await api.call('GET', '/api/cip30/pending');
      const items = p.json?.pending || p.json?.requests || [];
      const item = items.find((r) => r.method === method && r.origin === DAPP_ORIGIN) || items.find((r) => r.method === method);
      return item || null;
    }, 500);
    // Hot-wallet signing approvals must carry the spending passphrase;
    // enable/submitTx approvals do not unlock a vault witness.
    const signing = ['signTx', 'signData', 'cip95.signData'].includes(method);
    const ap = await api.call('POST', '/api/cip30/approve', {
      id: pending.id,
      requestId: pending.id,
      ...(signing ? { passphrase: PASSPHRASE } : {}),
    });
    return ap;
  };
  const enablePromise = dappApi.call('POST', '/api/cip30/enable', {}, { headers: cipHeaders });
  const enableApprove = await approveNext('enable');
  const enabled = await enablePromise;
  check('c8', 'CIP-30 enable approved by the operator session', enabled.status === 200 && enabled.json?.result?.enabled === true, `approve=${enableApprove.status} enable=${enabled.status}`);
  // The appliance issues a revocable grant at enable time; every later
  // (cookie-less) dApp call must present it.
  const grantToken = enabled.json?.grantToken || enabled.json?.result?.grantToken || '';
  check('c8g', 'CIP-30 enable returns a grantToken', enabled.status === 200 && Boolean(grantToken), `status=${enabled.status}`);
  if (grantToken) cipHeaders['X-CIP30-Grant-Token'] = grantToken;
  const cipUtxos = await dappApi.call('POST', '/api/cip30/getUtxos', { walletId }, { headers: cipHeaders });
  if (funded) {
    const list = Array.isArray(cipUtxos.json?.result) ? cipUtxos.json.result : [];
    const decoded = list.map((h) => {
      const [txin, txout] = decode(unhex(h));
      const m = new Map([[txin, txout]]);
      return decodeUtxos(m)[0];
    });
    const nodeNow = await nodeView(addrList);
    check('c9', 'CIP-30 getUtxos (CBOR) == node GetUTxOByAddress for the wallet', decoded.length === nodeNow.length && decoded.map(utxoKey).join() === nodeNow.map(utxoKey).join(), `cip30=${decoded.map(utxoKey).join(', ')} node=${nodeNow.map(utxoKey).join(', ')}`);
  } else check('c9', 'CIP-30 getUtxos answers null for an empty wallet', cipUtxos.status === 200 && cipUtxos.json?.result === null, truncate(cipUtxos.text, 200));

  // Negative: a spoofed origin header alone (no grant, no operator cookie)
  // must not unlock CIP-30 reads.
  {
    const spoofOrigin = 'https://spoofed-real-node-e2e.dapp.test';
    const res = await fetch(`${base}/api/cip30/getBalance`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Daedalus-Request': '1',
        'X-CIP30-DApp-Origin': spoofOrigin,
      },
      body: '{}',
    });
    const text = await res.text();
    check('c9n', 'spoofed X-CIP30-DApp-Origin without grantToken/cookie is rejected (401/403)', res.status === 401 || res.status === 403, `status=${res.status} body=${truncate(text, 160)}`);
  }

  // ---- (c) a known-funded, many-UTxO Preview address from live blocks -------------------
  const candidates = new Map(); // bech32 -> count seen in outputs
  const addCandidate = (payload) => {
    if (!(payload instanceof Uint8Array) || payload.length < 29) return;
    const type = payload[0] >> 4;
    if (type > 7) return; // payment addresses only
    const a = addrToBech32(payload);
    candidates.set(a, (candidates.get(a) || 0) + 1);
  };
  const liveTxs = []; // byte-exact signed transactions seen in live blocks (for the rejection path)
  const collectOutputs = (blockCbor) => {
    let blk = blockCbor;
    if (Array.isArray(blk) && blk.length === 2 && blk[1] instanceof Tagged) blk = blk[1];
    if (blk instanceof Tagged && blk.tag === 24) {
      try {
        for (const tx of blockTransactions(blk.value)) liveTxs.push(tx);
      } catch (e) {
        info('c', `could not re-assemble block transactions: ${e.message}`);
      }
      blk = decode(blk.value);
    }
    if (Array.isArray(blk) && blk.length === 2 && Array.isArray(blk[1])) blk = blk[1]; // [era, block]
    let bodies = Array.isArray(blk) ? blk[1] : null;
    // Dijkstra: [header, [txs, …, …]] with full [body, witnesses, is_valid, aux] transactions.
    if (Array.isArray(bodies) && bodies.length === 3 && Array.isArray(bodies[0]) && bodies[0].every((t) => Array.isArray(t) && t.length === 4)) bodies = bodies[0].map((t) => t[0]);
    let txs = 0;
    if (Array.isArray(bodies))
      for (const body of bodies) {
        if (!(body instanceof Map)) continue;
        txs += 1;
        const outs = body.get(1) || [];
        for (const o of outs) {
          if (Array.isArray(o)) addCandidate(o[0]);
          else if (o instanceof Map) addCandidate(o.get(0));
        }
      }
    return txs;
  };
  // Known-funded Preview addresses, discovered from live blocks on 2027-01-01 (155 and 30172 UTxOs
  // then); each is still verified against the node's live view before it is used.
  for (const a of (ENV.BEAN_KNOWN_ADDRS || 'addr_test1vr93qqyu30r5c7snd4wp8wu243st2xz8605yea78hgyg6uckjakk5,addr_test1qr32ljku0vg3heacnu5ra8avl7au22f0gr7384mp8e3ecdgelre983nujyyzcs7nqmx5ahuz2j20lrwxndn83wp65e5sjrdl66').split(',').map((x) => x.trim()).filter(Boolean)) {
    try {
      bech32Decode(a);
      candidates.set(a, 0);
    } catch {
      info('c', `ignoring malformed BEAN_KNOWN_ADDRS entry ${a}`);
    }
  }
  if (faucetTx && fundedUtxos.length) {
    // the faucet's change output (index 1) names the faucet address, a many-UTxO address
    const change = decodeUtxos(ifCurrentResult(await lsq(Q.utxoByTxIn(ERA, [[unhex(fundedUtxos[0].txId), fundedUtxos[0].index === 0 ? 1 : 0]]))));
    for (const u of change) candidates.set(u.address, (candidates.get(u.address) || 0) + 1);
  }
  const cs = new N2CClient(SOCKET, MAGIC);
  await cs.connect();
  await cs.handshake();
  const inter = await cs.findIntersect([[tip.slot, unhex(tip.hash)]]);
  check('c10', 'LocalChainSync FindIntersect at the queried tip succeeds', Array.isArray(inter) && inter[0] === 5, show(inter).slice(0, 200));
  // Preview is quiet at times: follow live blocks until a few transactions have been seen (they
  // feed the many-UTxO candidate list and the rejection path) or the time box is spent.
  const csDeadline = Date.now() + Number(ENV.BEAN_CHAINSYNC_SECONDS || 240) * 1000;
  let blocksSeen = 0;
  let txsSeen = 0;
  while (Date.now() < csDeadline && !(txsSeen >= 3 && blocksSeen >= 3)) {
    let r;
    try {
      r = await cs.requestNext(Math.max(5000, csDeadline - Date.now()));
    } catch (e) {
      info('c', `chain-sync wait ended: ${e.message}`);
      break;
    }
    if (Array.isArray(r) && r[0] === 2) {
      blocksSeen += 1;
      const n = collectOutputs(r[1]);
      txsSeen += n;
      info('c', `RollForward block ${blocksSeen}: ${n} tx(s); tip now ${show(r[2]).slice(0, 120)}`);
    } else if (Array.isArray(r) && r[0] === 3) info('c', `RollBackward to ${show(r[1]).slice(0, 120)}`);
  }
  cs.close();
  check('c11', 'live blocks observed via LocalChainSync at the tip', blocksSeen > 0, `blocks=${blocksSeen} txs=${txsSeen} liveTxsCaptured=${liveTxs.length} candidateAddresses=${candidates.size}`);
  // Prefer the candidate with the most UTxOs, capped at 1000 so the per-UTxO cross-check stays
  // bounded; a faucet-sized address with tens of thousands of outputs would only prove patience.
  let richest = null;
  const ranked = [...candidates.keys()].slice(0, 25);
  for (const a of ranked) {
    const u = await nodeView([a]);
    info('c', `candidate ${a}: ${u.length} UTxOs`);
    const better = !richest || (u.length <= 1000 && (richest.utxos.length > 1000 || u.length > richest.utxos.length)) || (richest.utxos.length > 1000 && u.length < richest.utxos.length);
    if (better) richest = { address: a, utxos: u };
  }
  if (richest) {
    info('c', `many-UTxO address ${richest.address}: ${richest.utxos.length} UTxOs, ${sumLovelace(richest.utxos)} lovelace (node view)`);
    check('c12', 'a live Preview address with >= 2 UTxOs found from blocks/faucet', richest.utxos.length >= 2, `${richest.address} utxos=${richest.utxos.length}`);
    const one = richest.utxos[0];
    const byIn = decodeUtxos(ifCurrentResult(await lsq(Q.utxoByTxIn(ERA, [[unhex(one.txId), one.index]]))));
    check('c13', 'node GetUTxOByTxIn cross-checks one UTxO (hash/index/value) of that address', byIn.length === 1 && utxoKey(byIn[0]) === utxoKey(one) && byIn[0].address === one.address, utxoKey(one));
    const bal = spawnSync(WALLET_BIN, ['query-utxo', '--socket', SOCKET, '--magic', '2', '--address', richest.address], { env, encoding: 'utf8', timeout: 300000, maxBuffer: 64 * 1024 * 1024 });
    log(`bean-wallet query-utxo <- exit ${bal.status}\n${truncate((bal.stdout || '') + (bal.stderr || ''), 1500)}`);
    const m = (bal.stdout || '').match(/Found\s+(\d+)\s+UTxO\(s\) at \S+, total\s+([\d.]+)\s+ADA/);
    const listedKeys = (bal.stdout || '').split('\n').map((l) => l.match(/^\s+([0-9a-f]{64})#(\d+)\s+([\d.]+) ADA/)).filter(Boolean).map((x) => `${x[1]}#${x[2]}:${Math.round(Number(x[3]) * 1e6)}`).sort();
    const nodeKeys = richest.utxos.map(utxoKey).sort();
    check('c14', "wallet N2C path (`bean-wallet query-utxo`) == node view for the many-UTxO address (count, total, every hash#ix:value)", bal.status === 0 && m && Number(m[1]) === richest.utxos.length && listedKeys.join() === nodeKeys.join() && Math.abs(Number(m[2]) * 1e6 - Number(sumLovelace(richest.utxos))) < 1, m ? `wallet: ${m[1]} UTxOs ${m[2]} ADA; node: ${richest.utxos.length} UTxOs ${Number(sumLovelace(richest.utxos)) / 1e6} ADA${listedKeys.join() === nodeKeys.join() ? '' : `; first diff wallet=${listedKeys.find((k, i) => k !== nodeKeys[i])} node=${nodeKeys.find((k, i) => k !== listedKeys[i])} (${listedKeys.length} vs ${nodeKeys.length} keys)`}` : 'no Found line');
  } else {
    check('c12', 'a live Preview address with >= 2 UTxOs found from blocks/faucet', false, 'no candidates');
  }

  // ---- (d) real transaction path -------------------------------------------------------
  let confirmedSignedTx = null;
  let confirmedTxId = null;
  const pollConfirmed = async (txid, label) =>
    waitFor(`${label} ${txid} in_ledger`, 8 * 60 * 1000, async () => {
      const t = await api.call('GET', `/v2/wallets/${walletId}/transactions/${txid}`);
      return t.json?.status === 'in_ledger' ? t.json : null;
    }, 10000);
  if (funded) {
    // d2: one-shot create+sign+submit through the wallet API
    const send = await api.call('POST', `/v2/wallets/${walletId}/transactions`, { payments: [{ address: addr1, amount: { quantity: 2_000_000, unit: 'lovelace' } }], passphrase: PASSPHRASE });
    check('d2', 'wallet API builds, signs and submits a real payment (POST /v2/wallets/{id}/transactions)', send.status === 200 && /^[0-9a-f]{64}$/.test(send.json?.id || ''), `status=${send.status} id=${send.json?.id} fee=${JSON.stringify(send.json?.fee)} state=${send.json?.status}`);
    if (send.status === 200) {
      const txid = send.json.id;
      let inLedger = null;
      try {
        inLedger = await pollConfirmed(txid, 'payment');
      } catch (e) {
        info('d', e.message);
      }
      check('d3', 'wallet chain tracker marks the payment in_ledger', Boolean(inLedger), inLedger ? `inserted_at=${JSON.stringify(inLedger.inserted_at)} depth=${JSON.stringify(inLedger.depth)}` : 'still pending');
      const out = decodeUtxos(ifCurrentResult(await lsq(Q.utxoByTxIn(ERA, [[unhex(txid), 0]]))));
      check('d4', 'node holds the payment output (txid#0) with the requested 2 ADA at the destination address', out.length === 1 && out[0].lovelace === 2_000_000n && out[0].address === addr1, out.map(utxoKey).join(', '));
      confirmedTxId = txid;
    }
    // d5: decoupled construct -> sign -> proxy submit, verified at the node
    const constructed = await api.call('POST', `/v2/wallets/${walletId}/transactions-construct`, { payments: [{ address: addr0, amount: { quantity: 3_000_000, unit: 'lovelace' } }] });
    const unsigned = constructed.json?.transaction;
    check('d5', 'transactions-construct returns an unsigned tx + fee', constructed.status === 200 && typeof unsigned === 'string', `fee=${JSON.stringify(constructed.json?.fee)}`);
    if (unsigned) {
      const signed = await api.call('POST', `/v2/wallets/${walletId}/transactions-sign`, { transaction: unsigned, passphrase: PASSPHRASE });
      const signedHex = signed.json?.transaction;
      check('d6', 'transactions-sign returns a signed tx carrying a vkey witness set', signed.status === 200 && typeof signedHex === 'string' && signedHex.length > unsigned.length, `signedBytes=${(signedHex || '').length / 2}`);
      if (signedHex) {
        const proxied = await api.call('POST', '/v2/transactions', { wallet_id: walletId, transaction: signedHex });
        check('d7', 'proxy submit (POST /v2/transactions) of the signed tx is accepted by the node', proxied.status === 200 && /^[0-9a-f]{64}$/.test(proxied.json?.id || ''), `status=${proxied.status} id=${proxied.json?.id}`);
        if (proxied.status === 200) {
          confirmedSignedTx = signedHex;
          let inLedger = null;
          try {
            inLedger = await pollConfirmed(proxied.json.id, 'proxied tx');
          } catch (e) {
            info('d', e.message);
          }
          check('d8', 'proxied tx observed in_ledger by the wallet and as a UTxO at the node', Boolean(inLedger) && decodeUtxos(ifCurrentResult(await lsq(Q.utxoByTxIn(ERA, [[unhex(proxied.json.id), 0]])))).length === 1, `status=${inLedger?.status}`);
          confirmedTxId = confirmedTxId || proxied.json.id;
        }
      }
    }
    // d9: CIP-30 submitTx with a freshly signed tx (approval flow), confirmed at the node
    const c2 = await api.call('POST', `/v2/wallets/${walletId}/transactions-construct`, { payments: [{ address: addr1, amount: { quantity: 1_500_000, unit: 'lovelace' } }] });
    if (c2.status === 200) {
      const s2 = await api.call('POST', `/v2/wallets/${walletId}/transactions-sign`, { transaction: c2.json.transaction, passphrase: PASSPHRASE });
      if (s2.status === 200) {
        const subPromise = dappApi.call('POST', '/api/cip30/submitTx', { walletId, txHex: s2.json.transaction }, { headers: cipHeaders });
        const ap = await approveNext('submitTx');
        const sub = await subPromise;
        check('d9', 'CIP-30 submitTx (dApp -> operator approval -> node) returns the tx id', ap.status === 200 && sub.status === 200 && /^[0-9a-f]{64}$/.test(String(sub.json?.result || '')), `approve=${ap.status} submit=${sub.status} result=${truncate(sub.text, 160)}`);
        if (sub.status === 200 && /^[0-9a-f]{64}$/.test(String(sub.json?.result || ''))) {
          let inLedger = null;
          try {
            inLedger = await pollConfirmed(String(sub.json.result), 'cip30 tx');
          } catch (e) {
            info('d', e.message);
          }
          check('d10', 'CIP-30-submitted tx confirmed (wallet in_ledger + node UTxO)', Boolean(inLedger) && decodeUtxos(ifCurrentResult(await lsq(Q.utxoByTxIn(ERA, [[unhex(String(sub.json.result)), 0]])))).length === 1, `status=${inLedger?.status}`);
        }
      }
    }
  }

  // ---- (d) REJECTION path: a correctly signed tx the ledger refuses ---------------------
  let rejectTx = confirmedSignedTx;
  let rejectLabel = 'the already-confirmed proxied tx (inputs spent) -> expected BadInputsUTxO / all-inputs-spent';
  let rejectEra = 6;
  if (!rejectTx && !liveTxs.length) {
    // No transaction seen on a quiet chain: build one. Correctly signed, spending an input the
    // ledger never had; its only defect is funding, so the ledger must answer with the UTxO rule.
    blake2bSelfTest();
    const built = buildUnfundedSignedTx(addrPayload(addr0));
    info('d', `self-signed unfunded tx ${built.txId}: spends ${built.fakeInput} from ${built.fromAddress}, pays ${addr0}`);
    liveTxs.push(built.tx4);
    liveTxs.selfSigned = built;
  }
  if (!rejectTx && liveTxs.length) {
    // Unfunded fallback: a real, correctly signed transaction captured from a live block during the
    // chain-sync step above. Its inputs are spent now, so the ledger must refuse it by a UTxO rule.
    // In a block a transaction is [body, witnesses, is_valid, aux]; the node's standalone
    // (mempool) envelope expectation differs per GenTx era tag, so every framing is tried directly
    // at the node and the one the mempool evaluates (a non-"malformed" reason) is kept. Each
    // attempt and the node's exact answer is logged.
    const block4 = liveTxs[0];
    const parts = arrayItemsRaw(block4).items;
    const standalone3 = parts.length === 4 ? Buffer.concat([Buffer.from([0x83]), parts[0].raw, parts[1].raw, parts[3].raw]) : null;
    const variants = ERA === 7
      ? [[6, block4, 'Conway-tagged 4-element'], [7, block4, 'Dijkstra-tagged 4-element'], [6, standalone3, 'Conway-tagged 3-element'], [7, standalone3, 'Dijkstra-tagged 3-element']]
      : [[6, block4, 'Conway-tagged 4-element']];
    let chosen = null;
    for (const [era, tx, label] of variants) {
      if (!tx) continue;
      if (node.closed) await lsq(Q.chainPoint);
      const r = await node.submit(tx, era);
      const reason = r.accepted ? 'ACCEPTED' : typeof r.reason === 'string' ? r.reason : show(r.reason);
      info('d', `envelope probe ${label} (GenTx era ${era}): ${truncate(reason, 200)}`);
      if (!r.accepted && !/^malformed transaction: standalone tx envelope/.test(reason) && !chosen) chosen = [era, tx, label];
    }
    if (!chosen) chosen = variants[0];
    [rejectEra, , ] = chosen;
    rejectTx = hex(chosen[1]);
    rejectLabel = liveTxs.selfSigned
      ? `a self-signed, correctly signed tx spending a never-existing input (${liveTxs.selfSigned.fakeInput}), ${chosen[2]} envelope -> expected BadInputsUTxO`
      : `a transaction captured live from block ${tip.blockNo}+ (inputs now spent), ${chosen[2]} envelope -> expected BadInputsUTxO / all-inputs-spent`;
  }
  info('d', `rejection path: ${rejectLabel}`);
  if (rejectTx) {
    if (node.closed) await lsq(Q.chainPoint); // reopen the session before the direct submit
    info('d', `direct LocalTxSubmission with GenTx era tag ${rejectEra}`);
    const direct = await node.submit(unhex(rejectTx), rejectEra);
    const directReason = direct.accepted ? null : typeof direct.reason === 'string' ? direct.reason : show(direct.reason);
    // Text fragments inside the node's reason (a text reason, or the text field of a structured
    // MempoolFailure) must reappear verbatim in the wallet's message; a purely structural reason
    // (e.g. BadInputsUtxo) is checked by rule name in d14.
    const texts = [];
    (function walk(v) {
      if (typeof v === 'string') texts.push(v);
      else if (Array.isArray(v)) v.forEach(walk);
      else if (v instanceof Map) [...v.values()].forEach(walk);
      else if (v instanceof Tagged) walk(v.value);
    })(direct.reason);
    check('d11', 'node directly rejects the transaction via LocalTxSubmission with a ledger reason', !direct.accepted && Boolean(directReason), `reason=${truncate(directReason, 300)}`);
    const rej = await api.call('POST', '/v2/transactions', { wallet_id: walletId, transaction: rejectTx });
    const msg = String(rej.json?.message || '');
    check('d12', 'wallet API surfaces the rejection as 400 transaction_rejected (never 200/500)', rej.status === 400 && rej.json?.code === 'transaction_rejected', `status=${rej.status} code=${rej.json?.code}`);
    check('d13', "wallet API message carries the node's decoded ledger reason (not hex)", msg.includes('node rejected transaction:') && !/node rejected transaction: [0-9a-f]{20,}$/.test(msg) && texts.every((t) => msg.includes(t)), `${truncate(msg, 300)}${texts.length ? ` (node text: ${truncate(texts.join(' | '), 120)})` : ''}`);
    check('d14', 'ledger reason names a UTxO rule (BadInputsUtxo / OutsideValidityInterval / ValueNotConserved / spent)', /BadInputsUTxO|OutsideValidityInterval|spent|ValueNotConserved|not in the UTxO/i.test(msg), truncate(msg, 200));
    const cipRejPromise = dappApi.call('POST', '/api/cip30/submitTx', { walletId, txHex: rejectTx }, { headers: cipHeaders });
    const ap = await approveNext('submitTx');
    const cipRej = await cipRejPromise;
    check('d15', 'CIP-30 submitTx of the rejected tx fails with TxSendError carrying the reason (no txid)', ap.status === 200 && cipRej.status !== 200 && /TxSendError|node rejected/i.test(cipRej.text) && !/^\{"result":"[0-9a-f]{64}"\}$/.test(cipRej.text.trim()), `status=${cipRej.status} ${truncate(cipRej.text, 200)}`);
  } else {
    check('d11', 'rejection path could be exercised', false, 'no signed transaction available');
  }

  // ---- (e) negative: stop the node, API must say node_unavailable ----------------------
  node.close();
  if (pid && ENV.BEAN_SKIP_NODE_STOP !== '1') {
    const tree = nodeProcessTree(pid);
    info('e', `stopping node process tree ${tree.join(',')} (SIGTERM) for the negative check`);
    for (const p of tree) {
      try {
        process.kill(p, 'SIGTERM');
      } catch {}
    }
    let gone = false;
    try {
      await waitFor('node socket refuses connections', 90000, async () => {
        for (const p of tree) {
          try {
            process.kill(p, 0);
            return null; // still alive
          } catch {}
        }
        try {
          const c = new N2CClient(SOCKET, MAGIC);
          await c.connect(3000);
          c.close();
          return null;
        } catch {
          return true;
        }
      }, 2000);
      gone = true;
    } catch (e) {
      info('e', e.message);
    }
    check('e1', 'node process stopped and its N2C socket no longer accepts connections', gone);
    const down = await api.call('POST', '/v2/transactions', { wallet_id: walletId, transaction: rejectTx || '83a0a0f5' });
    check('e2', 'submit with the node down -> 503 node_unavailable (not a silent success, not 500)', down.status === 503 && down.json?.code === 'node_unavailable', `status=${down.status} ${truncate(down.text, 200)}`);
    const pDown = await api.call('GET', '/v2/network/parameters');
    check('e3', '/v2/network/parameters with the node down -> 503 node_unavailable (no remembered values)', pDown.status === 503 && pDown.json?.code === 'node_unavailable', `status=${pDown.status}`);
    const cipDown = await dappApi.call('POST', '/api/cip30/getUtxos', { walletId }, { headers: cipHeaders });
    check('e4', 'CIP-30 getUtxos with the node down -> APIError naming the unavailable node', cipDown.status >= 500 && /node unavailable/i.test(cipDown.text), `status=${cipDown.status} ${truncate(cipDown.text, 200)}`);
    if (NODE_RESTART_CMD) {
      info('e', `relaunching node: ${NODE_RESTART_CMD}`);
      const child = spawn('/bin/sh', ['-c', NODE_RESTART_CMD], { detached: true, stdio: 'ignore' });
      child.unref();
    }
  } else {
    check('e1', 'negative check runnable (node pid known, BEAN_SKIP_NODE_STOP unset)', false, ENV.BEAN_SKIP_NODE_STOP === '1' ? 'skipped by BEAN_SKIP_NODE_STOP=1 (dry run)' : 'no node pid; set BEAN_NODE_PIDFILE or BEAN_NODE_PID');
  }
}

function summary(fatal) {
  const pass = results.filter((r) => r.ok).length;
  const fail = results.length - pass;
  console.log('');
  console.log(`SUMMARY: ${pass} PASS, ${fail} FAIL, ${results.length} checks, ${((Date.now() - t0) / 1000).toFixed(0)} s${fatal ? `, fatal: ${fatal}` : ''}`);
  for (const r of results.filter((r) => !r.ok)) console.log(`  FAIL [${r.id}] ${r.name} -- ${r.detail}`);
  console.log(`RESULT: ${fail === 0 && !fatal ? 'PASS' : 'FAIL'}`);
  return fail === 0 && !fatal ? 0 : 1;
}

let code = 1;
try {
  await main();
  code = summary(null);
} catch (e) {
  console.error(`FATAL: ${e.stack || e}`);
  code = summary(e.message);
} finally {
  if (walletLog) {
    const p = join(tmpdir(), `real-node-e2e-wallet-${process.pid}.log`);
    try {
      writeFileSync(p, walletLog);
      console.log(`bean-wallet serve log: ${p}`);
      const lines = walletLog.split('\n').filter((l) => /rejected|unavailable|error|Error|chain tracker/.test(l)).slice(-12);
      for (const l of lines) console.log(`  wallet: ${truncate(redact(l), 300)}`);
    } catch {}
  }
  for (const f of cleanup.reverse()) {
    try {
      f();
    } catch {}
  }
}
process.exit(code);
