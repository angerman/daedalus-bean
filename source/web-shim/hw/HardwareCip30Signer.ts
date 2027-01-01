/**
 * CIP-30 `signTx` with a Ledger or Trezor from the approval modal.
 *
 * The appliance stores only `txHex`; it never sends key material or a
 * device request. This module therefore:
 *
 *  1. decodes the approved `txHex` (the exact bytes the modal displayed),
 *  2. loads the wallet's public key map from the appliance (addresses with
 *     derivation paths, stake/DRep key hashes, spendable UTxOs — the same
 *     set the appliance offered the dApp through `getUtxos`),
 *  3. builds the device request from those two things only (any
 *     client-supplied `ledgerRequest` / `trezorRequest` is ignored),
 *  4. checks that the hash the device reports equals blake2b-256 of the
 *     displayed body, and
 *  5. returns a CBOR `transaction_witness_set` hex string — the only shape
 *     the appliance accepts for device transports (`Cip30BridgeService`).
 *
 * Every unmappable field fails closed with TxSignError ProofGeneration; a
 * device-side cancel is TxSignError UserDeclined.
 */

import { bech32 } from 'bech32';
import {
  Cip30Error,
  normalizeNetworkName,
  parseDeviceKind,
  type Cip30DeviceKind,
} from '../cip30/Cip30Contract';
import { NETWORKS, type NetworkId } from '../network/NetworkConfig';
import {
  CborReader,
  bytesToHex,
  decodeTransaction,
  encodeVkeyWitnessSetHex,
  hexToBytes,
  parseDerivationPath,
  paymentKeyHashHexOf,
  HARDENED_OFFSET,
  type DecodedTransaction,
} from './CardanoTxCbor';
import {
  assertDeviceHash,
  buildLedgerSignRequest,
  buildTrezorSignRequest,
  ledgerWitnessesToVkeyWitnesses,
  proofGenerationError,
  trezorWitnessesToVkeyWitnesses,
  userDeclinedError,
  utxoKey,
  type HardwareSigningNetwork,
  type HardwareWalletKeys,
} from './HardwareSigningRequest';
import { WebHardwareWalletBridge } from './WebHardwareWalletBridge';

export type HardwareTransportKind = Cip30DeviceKind;

/** True when the appliance request signs on a device (`signingTransport: 'hardware'`). */
export function isHardwareTransport(signingTransport: unknown): boolean {
  return signingTransport === 'hardware';
}

/**
 * The device mapper for an appliance request: `signingTransport` must be the
 * exact appliance label `hardware` and `deviceKind` exactly `ledger` or
 * `trezor` (what `Cip30BridgeService.requestJson` emits from the wallet's
 * stored record). Everything else — vault, the pre-contract `ledger` /
 * `trezor` transport labels, a null or foreign `deviceKind` — is null.
 */
export function hardwareDeviceKind(
  signingTransport: unknown,
  deviceKind: unknown
): HardwareTransportKind | null {
  return isHardwareTransport(signingTransport) ? parseDeviceKind(deviceKind) : null;
}

/**
 * The device mapper for a hardware request, or TxSignError ProofGeneration
 * when the appliance did not record which device holds the wallet's keys.
 * No guessing and no dApp-supplied hint: the operator re-adds the wallet
 * from its device so the appliance stores `deviceKind`.
 */
export function requireHardwareDeviceKind(
  deviceKind: unknown
): HardwareTransportKind {
  const kind = parseDeviceKind(deviceKind);
  if (kind) return kind;
  throw proofGenerationError(
    'The appliance does not know which device (Ledger or Trezor) holds this ' +
      "wallet's keys, so the transaction cannot be signed. Re-add the hardware " +
      'wallet from the device so the appliance records its kind, then retry.'
  );
}

export type HardwareCip30SignInput = {
  kind: HardwareTransportKind;
  /** The approved transaction, exactly as displayed. */
  txHex: unknown;
  partialSign: boolean;
  /** Appliance request network (`preprod`, `mainnet`, ...). */
  network: unknown;
  /** Explicit wallet from the request params, if any. */
  walletId?: unknown;
  /** Requesting dApp origin: authorises the UTxO read for input resolution. */
  dAppOrigin: string;
};

export type HardwareCip30SignerDeps = {
  fetchFn?: typeof fetch;
  ledgerSign?: (request: unknown) => Promise<unknown>;
  trezorSign?: (request: unknown) => Promise<unknown>;
};

/**
 * Ledger status words for a user rejection: the Cardano app's
 * `ERR_REJECTED_BY_USER` (ledgerjs `DeviceStatusCodes`, 0x6e09) and the
 * generic ISO 7816 "conditions not satisfied" (0x6985) used by BOLOS.
 */
const LEDGER_SW_REJECTED_BY_USER = [0x6e09, 0x6985];
const TREZOR_CANCELLED_CODE = 'Failure_ActionCancelled';

export function resolveHardwareNetwork(
  network: unknown
): HardwareSigningNetwork {
  const name = normalizeNetworkName(network);
  if (!name || name === 'testnet') {
    throw proofGenerationError(`Unknown approval network ${String(network)}`);
  }
  const info = NETWORKS[name as NetworkId];
  if (!info)
    throw proofGenerationError(`Unknown approval network ${String(network)}`);
  if (info.signatureScheme !== 'ed25519') {
    throw proofGenerationError(
      `${info.label} uses ${info.signatureScheme}; hardware wallets cannot sign for it`
    );
  }
  return { networkId: name === 'mainnet' ? 1 : 0, protocolMagic: info.magic };
}

function defaultFetch(
  input: RequestInfo | URL,
  init?: RequestInit
): Promise<Response> {
  return fetch(input, init);
}

async function applianceJson(
  fetchFn: typeof fetch,
  path: string,
  init: RequestInit = {}
): Promise<unknown> {
  let response: Response;
  try {
    response = await fetchFn(path, {
      method: 'GET',
      ...init,
      headers: {
        'X-Daedalus-Request': '1',
        ...((init.headers as Record<string, string> | undefined) ?? {}),
      },
      credentials: 'same-origin',
    });
  } catch (error) {
    throw proofGenerationError(
      `Appliance request failed: ${error instanceof Error ? error.message : String(error)}`
    );
  }
  if (!response.ok) {
    throw proofGenerationError(
      `Appliance request failed (${response.status}) ${path}`
    );
  }
  const text = await response.text();
  return text ? JSON.parse(text) : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Pick the wallet the appliance will sign for. Mirrors
 * `WalletRegistry.cip30WalletId`: the explicit `walletId`, else the first
 * wallet id in sorted order. The chosen wallet must be a hardware
 * (watch-only) wallet.
 */
export async function selectHardwareWalletId(
  fetchFn: typeof fetch,
  requestedWalletId: unknown
): Promise<string> {
  const wallets = await applianceJson(fetchFn, '/v2/wallets');
  if (!Array.isArray(wallets))
    throw proofGenerationError('Appliance returned no wallet list');
  const records = wallets.filter(isRecord);
  let chosen: Record<string, unknown> | undefined;
  if (
    typeof requestedWalletId === 'string' &&
    requestedWalletId.trim() !== ''
  ) {
    chosen = records.find((w) => w.id === requestedWalletId.trim());
    if (!chosen)
      throw proofGenerationError(`Wallet ${requestedWalletId} not found`);
  } else {
    chosen = records
      .filter((w) => typeof w.id === 'string')
      .sort((a, b) => String(a.id).localeCompare(String(b.id)))[0];
    if (!chosen) throw proofGenerationError('The appliance holds no wallets');
  }
  if (chosen.isHardwareWallet !== true) {
    throw proofGenerationError(
      `Wallet ${String(chosen.id)} is not a hardware (watch-only) wallet`
    );
  }
  return String(chosen.id);
}

function decodeBech32Address(address: unknown): Uint8Array | null {
  if (typeof address !== 'string') return null;
  try {
    const decoded = bech32.decode(address, 1023);
    return Uint8Array.from(bech32.fromWords(decoded.words));
  } catch {
    return null;
  }
}

type KeyRecord = { keyHashHex: string; path: number[] };

async function loadDerivedKey(
  fetchFn: typeof fetch,
  walletId: string,
  role: number,
  required: boolean
): Promise<KeyRecord | null> {
  let json: unknown;
  try {
    json = await applianceJson(
      fetchFn,
      `/v2/wallets/${encodeURIComponent(walletId)}/keys/${role}/0`
    );
  } catch (error) {
    if (required) throw error;
    return null;
  }
  if (!isRecord(json) || typeof json.key_hash !== 'string') {
    if (required)
      throw proofGenerationError(`Appliance returned no key for role ${role}`);
    return null;
  }
  return {
    keyHashHex: json.key_hash.toLowerCase(),
    path: parseDerivationPath(json.derivation_path),
  };
}

/**
 * The wallet's spendable UTxOs as the appliance offers them to the dApp
 * (`POST /api/cip30/getUtxos`, CIP-30 `[[txId, index], [address, value]]`).
 */
async function loadUtxoAddresses(
  fetchFn: typeof fetch,
  walletId: string,
  dAppOrigin: string
): Promise<Map<string, string>> {
  const json = await applianceJson(fetchFn, '/api/cip30/getUtxos', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CIP30-DApp-Origin': dAppOrigin,
    },
    body: JSON.stringify({ dAppOrigin, walletId }),
  });
  const result = isRecord(json) ? json.result : null;
  const map = new Map<string, string>();
  if (result === null || result === undefined) return map;
  if (!Array.isArray(result))
    throw proofGenerationError('Appliance returned malformed UTxOs');
  for (const hex of result) {
    if (typeof hex !== 'string')
      throw proofGenerationError('Appliance returned malformed UTxOs');
    const r = new CborReader(hexToBytes(hex));
    if (r.readArrayHeader() !== 2) throw proofGenerationError('Malformed UTxO');
    if (r.readArrayHeader() !== 2)
      throw proofGenerationError('Malformed UTxO input');
    const txId = r.readBytes();
    const index = r.readSmallUInt('UTxO index');
    if (r.readArrayHeader() !== 2)
      throw proofGenerationError('Malformed UTxO output');
    const address = r.readBytes();
    r.skipValue(); // value
    map.set(
      utxoKey({ txHashHex: bytesToHex(txId), index }),
      bytesToHex(address)
    );
  }
  return map;
}

export async function loadHardwareWalletKeys(options: {
  fetchFn: typeof fetch;
  walletId?: unknown;
  dAppOrigin: string;
}): Promise<HardwareWalletKeys> {
  const { fetchFn } = options;
  const walletId = await selectHardwareWalletId(fetchFn, options.walletId);

  const addresses = await applianceJson(
    fetchFn,
    `/v2/wallets/${encodeURIComponent(walletId)}/addresses`
  );
  if (!Array.isArray(addresses))
    throw proofGenerationError('Appliance returned no addresses');
  const addressPaths = new Map<string, number[]>();
  const paymentKeyPaths = new Map<string, number[]>();
  for (const entry of addresses.filter(isRecord)) {
    const bytes = decodeBech32Address(entry.id);
    if (!bytes)
      throw proofGenerationError(
        `Appliance address ${String(entry.id)} is not bech32`
      );
    const path = parseDerivationPath(entry.derivation_path);
    addressPaths.set(bytesToHex(bytes), path);
    const paymentHash = paymentKeyHashHexOf(bytes);
    if (paymentHash && !paymentKeyPaths.has(paymentHash))
      paymentKeyPaths.set(paymentHash, path);
  }

  const stake = await loadDerivedKey(fetchFn, walletId, 2, true);
  const drep = await loadDerivedKey(fetchFn, walletId, 3, false);
  const utxoAddresses = await loadUtxoAddresses(
    fetchFn,
    walletId,
    options.dAppOrigin
  );

  return {
    walletId,
    addressPaths,
    paymentKeyPaths,
    stake,
    drep,
    utxoAddresses,
  };
}

/** Public key for a `1852'/1815'/account'/role/index` path, from the appliance. */
export async function lookupWalletVkeyHex(
  fetchFn: typeof fetch,
  walletId: string,
  path: number[]
): Promise<string> {
  if (
    path.length !== 5 ||
    path[0] !== 1852 + HARDENED_OFFSET ||
    path[1] !== 1815 + HARDENED_OFFSET ||
    path[2] < HARDENED_OFFSET ||
    path[3] < 0 ||
    path[3] > 3 ||
    path[4] >= HARDENED_OFFSET
  ) {
    throw proofGenerationError(
      `Witness path ${path.join('/')} is outside the wallet account`
    );
  }
  const json = await applianceJson(
    fetchFn,
    `/v2/wallets/${encodeURIComponent(walletId)}/keys/${path[3]}/${path[4]}`
  );
  if (!isRecord(json) || typeof json.public_key !== 'string') {
    throw proofGenerationError(
      `Appliance returned no public key for path ${path.join('/')}`
    );
  }
  return json.public_key;
}

function deviceErrorToCip30(
  error: unknown,
  kind: HardwareTransportKind
): Cip30Error {
  if (error instanceof Cip30Error) return error;
  const record = isRecord(error) ? error : {};
  const message = error instanceof Error ? error.message : String(error);
  if (
    kind === 'ledger' &&
    (LEDGER_SW_REJECTED_BY_USER.includes(record.code as number) ||
      /rejected by user/i.test(message))
  ) {
    return userDeclinedError();
  }
  if (
    kind === 'trezor' &&
    (record.code === TREZOR_CANCELLED_CODE ||
      message.includes(TREZOR_CANCELLED_CODE))
  ) {
    return userDeclinedError();
  }
  return proofGenerationError(
    `${kind === 'ledger' ? 'Ledger' : 'Trezor'} signing failed: ${message}`
  );
}

function decodeApprovedTransaction(txHex: unknown): DecodedTransaction {
  try {
    return decodeTransaction(txHex);
  } catch (error) {
    throw proofGenerationError(
      `Transaction could not be decoded: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

/**
 * Sign the approved `txHex` on the device and return the witness set hex.
 * Never reads `ledgerRequest` / `trezorRequest` / `signingTransport` /
 * `deviceKind` from the dApp params: callers pass the appliance's
 * top-level `deviceKind` (see `hardwareDeviceKind`).
 */
export async function signCip30TransactionWithHardwareWallet(
  input: HardwareCip30SignInput,
  deps: HardwareCip30SignerDeps = {}
): Promise<string> {
  const fetchFn = deps.fetchFn ?? defaultFetch;
  const network = resolveHardwareNetwork(input.network);
  const decoded = decodeApprovedTransaction(input.txHex);
  const keys = await loadHardwareWalletKeys({
    fetchFn,
    walletId: input.walletId,
    dAppOrigin: input.dAppOrigin,
  });

  if (input.kind === 'ledger') {
    const plan = buildLedgerSignRequest(
      decoded.body,
      keys,
      network,
      input.partialSign
    );
    const ledgerSign =
      deps.ledgerSign ??
      ((request: unknown) =>
        WebHardwareWalletBridge.signTransactionLedgerRaw(request));
    let signed: unknown;
    try {
      signed = await ledgerSign(plan.request);
    } catch (error) {
      throw deviceErrorToCip30(error, 'ledger');
    }
    const result = isRecord(signed) ? signed : {};
    assertDeviceHash(result.txHashHex, decoded.bodyHashHex);
    const witnesses = await ledgerWitnessesToVkeyWitnesses(
      result.witnesses,
      (path) => lookupWalletVkeyHex(fetchFn, keys.walletId, path)
    );
    return encodeVkeyWitnessSetHex(witnesses);
  }

  const plan = buildTrezorSignRequest(
    decoded.body,
    keys,
    network,
    input.partialSign
  );
  const trezorSign =
    deps.trezorSign ??
    ((request: unknown) =>
      WebHardwareWalletBridge.signTransactionTrezor(request));
  let envelope: unknown;
  try {
    envelope = await trezorSign(plan.request);
  } catch (error) {
    throw deviceErrorToCip30(error, 'trezor');
  }
  const record = isRecord(envelope) ? envelope : {};
  if (record.success === false) {
    throw deviceErrorToCip30(
      Object.assign(
        new Error(
          String(
            (record.payload as { error?: unknown } | undefined)?.error ??
              'Trezor signing failed'
          )
        ),
        {
          code: (record.payload as { code?: unknown } | undefined)?.code,
        }
      ),
      'trezor'
    );
  }
  const payload = isRecord(record.payload) ? record.payload : record;
  assertDeviceHash(payload.hash, decoded.bodyHashHex);
  return encodeVkeyWitnessSetHex(
    trezorWitnessesToVkeyWitnesses(payload.witnesses)
  );
}
