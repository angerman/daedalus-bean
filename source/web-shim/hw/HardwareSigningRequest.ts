/**
 * Hardware-wallet signing requests derived from the approved transaction.
 *
 * Input is the decoded body of the request's `txHex` (see CardanoTxCbor) plus
 * the appliance's view of which keys belong to the wallet. Output is a
 * `@cardano-foundation/ledgerjs-hw-app-cardano` `SignTransactionRequest` or
 * a `TrezorConnect.cardanoSignTransaction` parameter object. Any
 * dApp-supplied `ledgerRequest` / `trezorRequest` is never consulted: the
 * device signs exactly the bytes the operator approved.
 *
 * Fail-closed policy (TxSignError ProofGeneration): anything the body
 * contains that cannot be mapped faithfully onto the device API — unknown
 * body keys, removed fields (update), proposal procedures, unsupported
 * certificate kinds, script or foreign stake/DRep credentials, non-wallet
 * voters, mixed set tagging, Byron outputs on Trezor, network mismatches —
 * aborts before the device is asked anything. Foreign inputs and required
 * signers are permitted only for `partialSign`.
 */

import { bech32 } from 'bech32';
import bs58 from 'bs58';
import { Cip30Error, TX_SIGN_ERROR_CODES } from '../cip30/Cip30Contract';
import {
  ADDRESS_TYPE_BYRON,
  addressNetworkId,
  addressType,
  hexToBytes,
  pathKey,
  pathToTrezorString,
  rewardAccountCredential,
  type DecodedAssetGroup,
  type DecodedCertificate,
  type DecodedCredential,
  type DecodedDRep,
  type DecodedTxBody,
  type DecodedTxIn,
  type DecodedTxOut,
  type VkeyWitness,
} from './CardanoTxCbor';

export function proofGenerationError(info: string): Cip30Error {
  return new Cip30Error(
    'TxSignError',
    TX_SIGN_ERROR_CODES.ProofGeneration,
    info
  );
}

export function userDeclinedError(
  info = 'User declined signing on the device'
): Cip30Error {
  return new Cip30Error('TxSignError', TX_SIGN_ERROR_CODES.UserDeclined, info);
}

/** The wallet's keys as the appliance reports them (no secrets, ever). */
export type HardwareWalletKeys = {
  walletId: string;
  /** Address bytes (hex) → BIP32 path for every listed wallet address. */
  addressPaths: Map<string, number[]>;
  /** Payment key hash (hex) → BIP32 path. */
  paymentKeyPaths: Map<string, number[]>;
  stake: { keyHashHex: string; path: number[] } | null;
  drep: { keyHashHex: string; path: number[] } | null;
  /** `"<txid>#<index>"` → address hex for the wallet's spendable UTxOs. */
  utxoAddresses: Map<string, string>;
};

export type HardwareSigningNetwork = {
  networkId: number;
  protocolMagic: number;
};

export type SigningMode = 'ordinary' | 'plutus';

export type SigningPlan<T> = {
  request: T;
  mode: SigningMode;
  /** Witnesses the wallet cannot provide (foreign inputs / required signers). */
  missing: string[];
};

export function utxoKey(input: DecodedTxIn): string {
  return `${input.txHashHex}#${input.index}`;
}

// ---------------------------------------------------------------------------
// Shared policy
// ---------------------------------------------------------------------------

type ResolvedInput = { input: DecodedTxIn; path: number[] | null };

function resolveInputs(
  inputs: DecodedTxIn[],
  keys: HardwareWalletKeys,
  label: string,
  missing: string[]
): ResolvedInput[] {
  return inputs.map((input) => {
    const addressHex = keys.utxoAddresses.get(utxoKey(input));
    if (addressHex === undefined) {
      missing.push(`${label} ${utxoKey(input)} is not a wallet UTxO`);
      return { input, path: null };
    }
    const path = keys.addressPaths.get(addressHex);
    if (!path) {
      throw proofGenerationError(
        `${label} ${utxoKey(input)} spends wallet address ${addressHex} without a derivation path`
      );
    }
    return { input, path };
  });
}

function assertBodyIsMappable(body: DecodedTxBody, device: string): void {
  if (body.unknownKeys.length) {
    throw proofGenerationError(
      `Transaction body has unsupported field(s) ${body.unknownKeys.join(', ')}`
    );
  }
  if (body.hasUpdate) {
    throw proofGenerationError(
      'Protocol parameter updates (body field 6) cannot be signed'
    );
  }
  if (body.hasProposalProcedures) {
    throw proofGenerationError(
      `Governance proposals (body field 20) cannot be signed with ${device}`
    );
  }
  if (body.setTagging === 'mixed') {
    throw proofGenerationError(
      'Transaction mixes tagged and untagged CBOR sets'
    );
  }
}

function assertNetwork(
  body: DecodedTxBody,
  network: HardwareSigningNetwork
): void {
  if (body.networkId !== null && body.networkId !== network.networkId) {
    throw proofGenerationError(
      `Transaction network id ${body.networkId} does not match the approval network ${network.networkId}`
    );
  }
  const outputs = body.collateralReturn
    ? [...body.outputs, body.collateralReturn]
    : body.outputs;
  outputs.forEach((out, i) => {
    const addr = hexToBytes(out.addressHex);
    const net = addressNetworkId(addr);
    if (net !== null && net !== network.networkId) {
      throw proofGenerationError(
        `Output ${i} address belongs to network id ${net}`
      );
    }
  });
  body.withdrawals.forEach((w) => {
    const { networkId } = rewardAccountCredential(
      hexToBytes(w.rewardAccountHex)
    );
    if (networkId !== network.networkId) {
      throw proofGenerationError(
        'Withdrawal reward account belongs to another network'
      );
    }
  });
}

function walletStakePath(
  credential: DecodedCredential,
  keys: HardwareWalletKeys,
  what: string
): number[] {
  if (credential.kind !== 'key') {
    throw proofGenerationError(`${what} uses a script stake credential`);
  }
  if (!keys.stake || keys.stake.keyHashHex !== credential.hashHex) {
    throw proofGenerationError(
      `${what} stake credential is not this wallet's stake key`
    );
  }
  return keys.stake.path;
}

function walletDrepPath(
  credential: DecodedCredential,
  keys: HardwareWalletKeys,
  what: string
): number[] {
  if (credential.kind !== 'key') {
    throw proofGenerationError(`${what} uses a script DRep credential`);
  }
  if (!keys.drep || keys.drep.keyHashHex !== credential.hashHex) {
    throw proofGenerationError(
      `${what} DRep credential is not this wallet's DRep key`
    );
  }
  return keys.drep.path;
}

function signingModeFor(body: DecodedTxBody): SigningMode {
  return body.collateralInputs.length ||
    body.collateralReturn ||
    body.totalCollateral !== null ||
    body.referenceInputs.length
    ? 'plutus'
    : 'ordinary';
}

function keyPathForHash(
  hashHex: string,
  keys: HardwareWalletKeys
): number[] | null {
  return (
    keys.paymentKeyPaths.get(hashHex) ??
    (keys.stake?.keyHashHex === hashHex ? keys.stake.path : null) ??
    (keys.drep?.keyHashHex === hashHex ? keys.drep.path : null)
  );
}

// ---------------------------------------------------------------------------
// Ledger (ledgerjs-hw-app-cardano 7.x public API shapes)
// ---------------------------------------------------------------------------

const LEDGER = {
  ORDINARY_TRANSACTION: 'ordinary_transaction',
  PLUTUS_TRANSACTION: 'plutus_transaction',
  THIRD_PARTY: 'third_party',
  ARBITRARY_HASH: 'arbitrary_hash',
  REQUIRED_SIGNER_PATH: 'required_signer_path',
  REQUIRED_SIGNER_HASH: 'required_signer_hash',
  FORMAT_ARRAY_LEGACY: 0,
  FORMAT_MAP_BABBAGE: 1,
  DATUM_HASH: 0,
  DATUM_INLINE: 1,
  CREDENTIAL_KEY_PATH: 0,
  DREP_KEY_PATH: 0,
  DREP_KEY_HASH: 1,
  DREP_SCRIPT_HASH: 2,
  DREP_ABSTAIN: 3,
  DREP_NO_CONFIDENCE: 4,
  VOTER_DREP_KEY_PATH: 102,
} as const;

export type LedgerTxInput = {
  txHashHex: string;
  outputIndex: number;
  path: number[] | null;
};
export type LedgerAssetGroup = {
  policyIdHex: string;
  tokens: Array<{ assetNameHex: string; amount: string }>;
};
export type LedgerTxOutput = Record<string, unknown> & {
  destination: { type: string; params: { addressHex: string } };
  amount: string;
};
export type LedgerSignTransactionRequest = {
  signingMode: string;
  tx: Record<string, unknown> & {
    network: HardwareSigningNetwork;
    inputs: LedgerTxInput[];
    outputs: LedgerTxOutput[];
    fee: string;
  };
  options: { tagCborSets: boolean };
};

function ledgerTokenBundle(
  groups: DecodedAssetGroup[]
): LedgerAssetGroup[] | null {
  if (!groups.length) return null;
  return groups.map((g) => ({
    policyIdHex: g.policyIdHex,
    tokens: g.tokens.map((t) => ({
      assetNameHex: t.assetNameHex,
      amount: t.amount.toString(),
    })),
  }));
}

function ledgerDatum(out: DecodedTxOut): Record<string, unknown> | null {
  if (out.datumHashHex) {
    return { type: LEDGER.DATUM_HASH, datumHashHex: out.datumHashHex };
  }
  if (out.inlineDatumHex) {
    return { type: LEDGER.DATUM_INLINE, datumHex: out.inlineDatumHex };
  }
  return null;
}

function ledgerOutput(out: DecodedTxOut): LedgerTxOutput {
  const destination = {
    type: LEDGER.THIRD_PARTY,
    params: { addressHex: out.addressHex },
  };
  if (out.format === 'legacy') {
    return {
      format: LEDGER.FORMAT_ARRAY_LEGACY,
      destination,
      amount: out.coin.toString(),
      tokenBundle: ledgerTokenBundle(out.assets),
      datumHashHex: out.datumHashHex,
    };
  }
  return {
    format: LEDGER.FORMAT_MAP_BABBAGE,
    destination,
    amount: out.coin.toString(),
    tokenBundle: ledgerTokenBundle(out.assets),
    datum: ledgerDatum(out),
    referenceScriptHex: out.referenceScriptHex,
  };
}

function ledgerDRep(
  dRep: DecodedDRep,
  keys: HardwareWalletKeys
): Record<string, unknown> {
  switch (dRep.kind) {
    case 'key':
      return keys.drep && keys.drep.keyHashHex === dRep.hashHex
        ? { type: LEDGER.DREP_KEY_PATH, keyPath: keys.drep.path }
        : { type: LEDGER.DREP_KEY_HASH, keyHashHex: dRep.hashHex };
    case 'script':
      return { type: LEDGER.DREP_SCRIPT_HASH, scriptHashHex: dRep.hashHex };
    case 'abstain':
      return { type: LEDGER.DREP_ABSTAIN };
    case 'no_confidence':
      return { type: LEDGER.DREP_NO_CONFIDENCE };
    default:
      throw proofGenerationError('Unknown DRep kind');
  }
}

function ledgerCertificate(
  cert: DecodedCertificate,
  index: number,
  keys: HardwareWalletKeys
): Record<string, unknown> {
  const what = `Certificate ${index}`;
  if ('unsupported' in cert) {
    throw proofGenerationError(
      `${what} (type ${cert.tag}) cannot be signed with Ledger`
    );
  }
  const keyPath = (path: number[]) => ({
    type: LEDGER.CREDENTIAL_KEY_PATH,
    keyPath: path,
  });
  switch (cert.tag) {
    case 0:
    case 1:
      return {
        type: cert.tag,
        params: {
          stakeCredential: keyPath(
            walletStakePath(cert.stakeCredential, keys, what)
          ),
        },
      };
    case 2:
      return {
        type: 2,
        params: {
          stakeCredential: keyPath(
            walletStakePath(cert.stakeCredential, keys, what)
          ),
          poolKeyHashHex: cert.poolKeyHashHex,
        },
      };
    case 7:
    case 8:
      return {
        type: cert.tag,
        params: {
          stakeCredential: keyPath(
            walletStakePath(cert.stakeCredential, keys, what)
          ),
          deposit: cert.deposit.toString(),
        },
      };
    case 9:
      return {
        type: 9,
        params: {
          stakeCredential: keyPath(
            walletStakePath(cert.stakeCredential, keys, what)
          ),
          dRep: ledgerDRep(cert.dRep, keys),
        },
      };
    case 16:
      return {
        type: 16,
        params: {
          dRepCredential: keyPath(
            walletDrepPath(cert.dRepCredential, keys, what)
          ),
          deposit: cert.deposit.toString(),
          anchor: cert.anchor
            ? { url: cert.anchor.url, hashHex: cert.anchor.hashHex }
            : null,
        },
      };
    case 17:
      return {
        type: 17,
        params: {
          dRepCredential: keyPath(
            walletDrepPath(cert.dRepCredential, keys, what)
          ),
          deposit: cert.deposit.toString(),
        },
      };
    case 18:
      return {
        type: 18,
        params: {
          dRepCredential: keyPath(
            walletDrepPath(cert.dRepCredential, keys, what)
          ),
          anchor: cert.anchor
            ? { url: cert.anchor.url, hashHex: cert.anchor.hashHex }
            : null,
        },
      };
    default:
      throw proofGenerationError(`${what} cannot be signed with Ledger`);
  }
}

export function buildLedgerSignRequest(
  body: DecodedTxBody,
  keys: HardwareWalletKeys,
  network: HardwareSigningNetwork,
  partialSign: boolean
): SigningPlan<LedgerSignTransactionRequest> {
  assertBodyIsMappable(body, 'Ledger');
  assertNetwork(body, network);
  const missing: string[] = [];
  const inputs = resolveInputs(body.inputs, keys, 'Input', missing);
  const collateral = resolveInputs(
    body.collateralInputs,
    keys,
    'Collateral input',
    missing
  );
  const mode = signingModeFor(body);

  const requiredSigners = body.requiredSignerHashes.map((hashHex) => {
    const path = keyPathForHash(hashHex, keys);
    if (path) return { type: LEDGER.REQUIRED_SIGNER_PATH, path };
    missing.push(`Required signer ${hashHex} is not a wallet key`);
    return { type: LEDGER.REQUIRED_SIGNER_HASH, hashHex };
  });

  const votingProcedures = body.votingProcedures.map((vv, i) => {
    if (
      vv.voter.kind !== 'drep_key' ||
      !keys.drep ||
      keys.drep.keyHashHex !== vv.voter.hashHex
    ) {
      throw proofGenerationError(
        `Vote ${i} is cast by a voter this wallet cannot witness`
      );
    }
    return {
      voter: { type: LEDGER.VOTER_DREP_KEY_PATH, keyPath: keys.drep.path },
      votes: vv.votes.map((v) => ({
        govActionId: {
          txHashHex: v.govActionTxHashHex,
          govActionIndex: v.govActionIndex,
        },
        votingProcedure: {
          vote: v.vote,
          anchor: v.anchor
            ? { url: v.anchor.url, hashHex: v.anchor.hashHex }
            : null,
        },
      })),
    };
  });

  const tx: LedgerSignTransactionRequest['tx'] = {
    network,
    inputs: inputs.map(({ input, path }) => ({
      txHashHex: input.txHashHex,
      outputIndex: input.index,
      path,
    })),
    outputs: body.outputs.map(ledgerOutput),
    fee: body.fee.toString(),
    ttl: body.ttl === null ? null : body.ttl.toString(),
    certificates: body.certificates.map((c, i) =>
      ledgerCertificate(c, i, keys)
    ),
    withdrawals: body.withdrawals.map((w, i) => {
      const { credential } = rewardAccountCredential(
        hexToBytes(w.rewardAccountHex)
      );
      return {
        stakeCredential: {
          type: LEDGER.CREDENTIAL_KEY_PATH,
          keyPath: walletStakePath(credential, keys, `Withdrawal ${i}`),
        },
        amount: w.amount.toString(),
      };
    }),
    auxiliaryData: body.auxiliaryDataHashHex
      ? {
          type: LEDGER.ARBITRARY_HASH,
          params: { hashHex: body.auxiliaryDataHashHex },
        }
      : null,
    validityIntervalStart:
      body.validityIntervalStart === null
        ? null
        : body.validityIntervalStart.toString(),
    mint: ledgerTokenBundle(body.mint),
    scriptDataHashHex: body.scriptDataHashHex,
    collateralInputs: collateral.map(({ input, path }) => ({
      txHashHex: input.txHashHex,
      outputIndex: input.index,
      path,
    })),
    requiredSigners,
    includeNetworkId: body.networkId !== null,
    collateralOutput: body.collateralReturn
      ? ledgerOutput(body.collateralReturn)
      : null,
    totalCollateral:
      body.totalCollateral === null ? null : body.totalCollateral.toString(),
    referenceInputs: body.referenceInputs.map((input) => ({
      txHashHex: input.txHashHex,
      outputIndex: input.index,
      path: null,
    })),
    votingProcedures,
    treasury:
      body.treasuryValue === null ? null : body.treasuryValue.toString(),
    donation: body.donation === null ? null : body.donation.toString(),
  };

  if (missing.length && !partialSign) {
    throw proofGenerationError(
      `Complete signing requested but unavailable: ${missing.join('; ')}`
    );
  }
  return {
    request: {
      signingMode:
        mode === 'plutus'
          ? LEDGER.PLUTUS_TRANSACTION
          : LEDGER.ORDINARY_TRANSACTION,
      tx,
      options: { tagCborSets: body.setTagging === 'tagged' },
    },
    mode,
    missing,
  };
}

// ---------------------------------------------------------------------------
// Trezor (@trezor/connect cardanoSignTransaction parameters)
// ---------------------------------------------------------------------------

const TREZOR = {
  SIGNING_MODE_ORDINARY: 0,
  SIGNING_MODE_PLUTUS: 3,
  FORMAT_MAP_BABBAGE: 1,
  DREP_KEY_HASH: 0,
  DREP_SCRIPT_HASH: 1,
  DREP_ABSTAIN: 2,
  DREP_NO_CONFIDENCE: 3,
  WITNESS_SHELLEY: 1,
} as const;

export type TrezorSignTransactionRequest = Record<string, unknown> & {
  inputs: Array<{ path?: string; prev_hash: string; prev_index: number }>;
  outputs: Array<Record<string, unknown>>;
  fee: string;
  protocolMagic: number;
  networkId: number;
  signingMode: number;
};

/** Human-readable address string as Trezor expects it (bech32, or base58 for Byron). */
export function trezorAddressString(
  addressHex: string,
  networkId: number
): string {
  const bytes = hexToBytes(addressHex);
  const type = addressType(bytes);
  if (type === ADDRESS_TYPE_BYRON) return bs58.encode(bytes);
  const base = type === 14 || type === 15 ? 'stake' : 'addr';
  const hrp = networkId === 1 ? base : `${base}_test`;
  return bech32.encode(hrp, bech32.toWords(bytes), 1023);
}

function trezorTokenBundle(groups: DecodedAssetGroup[], mint: boolean) {
  return groups.map((g) => ({
    policyId: g.policyIdHex,
    tokenAmounts: g.tokens.map((t) =>
      mint
        ? { assetNameBytes: t.assetNameHex, mintAmount: t.amount.toString() }
        : { assetNameBytes: t.assetNameHex, amount: t.amount.toString() }
    ),
  }));
}

function trezorOutput(
  out: DecodedTxOut,
  networkId: number
): Record<string, unknown> {
  const result: Record<string, unknown> = {
    address: trezorAddressString(out.addressHex, networkId),
    amount: out.coin.toString(),
  };
  if (out.assets.length)
    result.tokenBundle = trezorTokenBundle(out.assets, false);
  if (out.datumHashHex) result.datumHash = out.datumHashHex;
  if (out.format === 'babbage') {
    result.format = TREZOR.FORMAT_MAP_BABBAGE;
    if (out.inlineDatumHex) result.inlineDatum = out.inlineDatumHex;
    if (out.referenceScriptHex) result.referenceScript = out.referenceScriptHex;
  }
  return result;
}

function trezorDRep(dRep: DecodedDRep): Record<string, unknown> {
  switch (dRep.kind) {
    case 'key':
      return { type: TREZOR.DREP_KEY_HASH, keyHash: dRep.hashHex };
    case 'script':
      return { type: TREZOR.DREP_SCRIPT_HASH, scriptHash: dRep.hashHex };
    case 'abstain':
      return { type: TREZOR.DREP_ABSTAIN };
    case 'no_confidence':
      return { type: TREZOR.DREP_NO_CONFIDENCE };
    default:
      throw proofGenerationError('Unknown DRep kind');
  }
}

function trezorCertificate(
  cert: DecodedCertificate,
  index: number,
  keys: HardwareWalletKeys
): Record<string, unknown> {
  const what = `Certificate ${index}`;
  if ('unsupported' in cert) {
    throw proofGenerationError(
      `${what} (type ${cert.tag}) cannot be signed with Trezor`
    );
  }
  switch (cert.tag) {
    case 0:
    case 1:
      return {
        type: cert.tag,
        path: pathToTrezorString(
          walletStakePath(cert.stakeCredential, keys, what)
        ),
      };
    case 2:
      return {
        type: 2,
        path: pathToTrezorString(
          walletStakePath(cert.stakeCredential, keys, what)
        ),
        pool: cert.poolKeyHashHex,
      };
    case 7:
    case 8:
      return {
        type: cert.tag,
        path: pathToTrezorString(
          walletStakePath(cert.stakeCredential, keys, what)
        ),
        deposit: cert.deposit.toString(),
      };
    case 9:
      return {
        type: 9,
        path: pathToTrezorString(
          walletStakePath(cert.stakeCredential, keys, what)
        ),
        dRep: trezorDRep(cert.dRep),
      };
    default:
      // DRep registration/update/deregistration (16-18) have no Trezor API.
      throw proofGenerationError(
        `${what} (type ${cert.tag}) cannot be signed with Trezor`
      );
  }
}

export function buildTrezorSignRequest(
  body: DecodedTxBody,
  keys: HardwareWalletKeys,
  network: HardwareSigningNetwork,
  partialSign: boolean
): SigningPlan<TrezorSignTransactionRequest> {
  assertBodyIsMappable(body, 'Trezor');
  assertNetwork(body, network);
  if (body.votingProcedures.length) {
    throw proofGenerationError(
      'Governance votes (body field 19) cannot be signed with Trezor'
    );
  }
  if (body.treasuryValue !== null || body.donation !== null) {
    throw proofGenerationError(
      'Treasury fields (body fields 21/22) cannot be signed with Trezor'
    );
  }
  const missing: string[] = [];
  const inputs = resolveInputs(body.inputs, keys, 'Input', missing);
  const collateral = resolveInputs(
    body.collateralInputs,
    keys,
    'Collateral input',
    missing
  );
  const mode = signingModeFor(body);

  const request: TrezorSignTransactionRequest = {
    inputs: inputs.map(({ input, path }) => ({
      ...(path ? { path: pathToTrezorString(path) } : {}),
      prev_hash: input.txHashHex,
      prev_index: input.index,
    })),
    outputs: body.outputs.map((o) => trezorOutput(o, network.networkId)),
    fee: body.fee.toString(),
    protocolMagic: network.protocolMagic,
    networkId: network.networkId,
    signingMode:
      mode === 'plutus'
        ? TREZOR.SIGNING_MODE_PLUTUS
        : TREZOR.SIGNING_MODE_ORDINARY,
    includeNetworkId: body.networkId !== null,
    tagCborSets: body.setTagging === 'tagged',
  };
  if (body.ttl !== null) request.ttl = body.ttl.toString();
  if (body.validityIntervalStart !== null) {
    request.validityIntervalStart = body.validityIntervalStart.toString();
  }
  if (body.certificates.length) {
    request.certificates = body.certificates.map((c, i) =>
      trezorCertificate(c, i, keys)
    );
  }
  if (body.withdrawals.length) {
    request.withdrawals = body.withdrawals.map((w, i) => {
      const { credential } = rewardAccountCredential(
        hexToBytes(w.rewardAccountHex)
      );
      return {
        path: pathToTrezorString(
          walletStakePath(credential, keys, `Withdrawal ${i}`)
        ),
        amount: w.amount.toString(),
      };
    });
  }
  if (body.auxiliaryDataHashHex)
    request.auxiliaryData = { hash: body.auxiliaryDataHashHex };
  if (body.mint.length) request.mint = trezorTokenBundle(body.mint, true);
  if (body.scriptDataHashHex) request.scriptDataHash = body.scriptDataHashHex;
  if (collateral.length) {
    request.collateralInputs = collateral.map(({ input, path }) => ({
      ...(path ? { path: pathToTrezorString(path) } : {}),
      prev_hash: input.txHashHex,
      prev_index: input.index,
    }));
  }
  if (body.requiredSignerHashes.length) {
    request.requiredSigners = body.requiredSignerHashes.map((hashHex) => {
      const path = keyPathForHash(hashHex, keys);
      if (path) return { keyPath: pathToTrezorString(path) };
      missing.push(`Required signer ${hashHex} is not a wallet key`);
      return { keyHash: hashHex };
    });
  }
  if (body.collateralReturn) {
    request.collateralReturn = trezorOutput(
      body.collateralReturn,
      network.networkId
    );
  }
  if (body.totalCollateral !== null)
    request.totalCollateral = body.totalCollateral.toString();
  if (body.referenceInputs.length) {
    request.referenceInputs = body.referenceInputs.map((input) => ({
      prev_hash: input.txHashHex,
      prev_index: input.index,
    }));
  }

  if (missing.length && !partialSign) {
    throw proofGenerationError(
      `Complete signing requested but unavailable: ${missing.join('; ')}`
    );
  }
  return { request, mode, missing };
}

// ---------------------------------------------------------------------------
// Device results → vkey witnesses
// ---------------------------------------------------------------------------

export type LedgerWitness = { path: number[]; witnessSignatureHex: string };

function isHex(value: unknown, byteLength: number): value is string {
  return (
    typeof value === 'string' &&
    value.length === byteLength * 2 &&
    /^[0-9a-fA-F]*$/.test(value)
  );
}

/** Abort unless the device signed exactly the displayed body. */
export function assertDeviceHash(
  deviceHashHex: unknown,
  bodyHashHex: string
): void {
  if (
    !isHex(deviceHashHex, 32) ||
    deviceHashHex.toLowerCase() !== bodyHashHex.toLowerCase()
  ) {
    throw proofGenerationError(
      'The device signed a different transaction hash than the one displayed; no witness was returned'
    );
  }
}

/**
 * Ledger returns `(path, signature)` pairs; the public key for each path is
 * looked up (from the appliance's account xPub) to form vkey witnesses.
 */
export async function ledgerWitnessesToVkeyWitnesses(
  witnesses: unknown,
  lookupVkeyHex: (path: number[]) => Promise<string>
): Promise<VkeyWitness[]> {
  if (!Array.isArray(witnesses) || witnesses.length === 0) {
    throw proofGenerationError('Ledger returned no witnesses');
  }
  const out: VkeyWitness[] = [];
  const seen = new Set<string>();
  for (const raw of witnesses as Array<Partial<LedgerWitness>>) {
    if (!Array.isArray(raw?.path) || !isHex(raw.witnessSignatureHex, 64)) {
      throw proofGenerationError('Ledger returned a malformed witness');
    }
    const vkeyHex = (await lookupVkeyHex(raw.path)).toLowerCase();
    if (!isHex(vkeyHex, 32)) {
      throw proofGenerationError(
        `No public key for witness path ${pathKey(raw.path)}`
      );
    }
    if (!seen.has(vkeyHex)) {
      seen.add(vkeyHex);
      out.push({
        vkeyHex,
        signatureHex: raw.witnessSignatureHex.toLowerCase(),
      });
    }
  }
  return out;
}

/** Trezor returns `(pubKey, signature)` pairs directly. */
export function trezorWitnessesToVkeyWitnesses(
  witnesses: unknown
): VkeyWitness[] {
  if (!Array.isArray(witnesses) || witnesses.length === 0) {
    throw proofGenerationError('Trezor returned no witnesses');
  }
  const out: VkeyWitness[] = [];
  const seen = new Set<string>();
  for (const raw of witnesses as Array<{
    type?: unknown;
    pubKey?: unknown;
    signature?: unknown;
  }>) {
    if (raw?.type !== TREZOR.WITNESS_SHELLEY) {
      throw proofGenerationError('Trezor returned a non-Shelley witness');
    }
    if (!isHex(raw.pubKey, 32) || !isHex(raw.signature, 64)) {
      throw proofGenerationError('Trezor returned a malformed witness');
    }
    const vkeyHex = raw.pubKey.toLowerCase();
    if (!seen.has(vkeyHex)) {
      seen.add(vkeyHex);
      out.push({ vkeyHex, signatureHex: raw.signature.toLowerCase() });
    }
  }
  return out;
}
