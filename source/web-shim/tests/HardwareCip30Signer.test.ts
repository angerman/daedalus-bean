/**
 * Hardware CIP-30 signer: the device request is derived from the approved
 * `txHex` and the appliance's key map only, every unmappable field fails
 * closed, and the result is the appliance's witness-set hex.
 *
 * Transaction vectors are built with cardano-serialization-lib so the body
 * decoder and hash are checked against an independent implementation.
 * Ledger end-to-end tests run the real `@cardano-foundation` Ada class over
 * the bridge's WebHID transport against a scripted fake device. No physical
 * hardware is involved.
 */

import * as CSL from '@emurgo/cardano-serialization-lib-nodejs';
import {
  CborReader,
  CborWriter,
  CborError,
  HARDENED_OFFSET,
  decodeTransaction,
  decodeTxBody,
  encodeVkeyWitnessSetHex,
  hexToBytes,
  bytesToHex,
  parseDerivationPath,
} from '../hw/CardanoTxCbor';
import {
  buildLedgerSignRequest,
  buildTrezorSignRequest,
  trezorAddressString,
  type HardwareWalletKeys,
} from '../hw/HardwareSigningRequest';
import {
  hardwareDeviceKind,
  requireHardwareDeviceKind,
  loadHardwareWalletKeys,
  resolveHardwareNetwork,
  signCip30TransactionWithHardwareWallet,
} from '../hw/HardwareCip30Signer';
import { resetHardwareWalletBridgeState } from '../hw/WebHardwareWalletBridge';
import { Cip30Error } from '../cip30/Cip30Contract';
import {
  ScriptedHidDevice,
  cardanoAppResponder,
  fakeSignatureFor,
} from './support/ScriptedLedgerDevice';

const H = HARDENED_OFFSET;
const rep = (byte: number, n: number) =>
  byte.toString(16).padStart(2, '0').repeat(n);
const PAY0 = rep(0x11, 28);
const PAY1 = rep(0x12, 28);
const STAKE = rep(0x21, 28);
const DREP = rep(0x31, 28);
const FOREIGN = rep(0x41, 28);
const POOL = rep(0x51, 28);
const POLICY = rep(0x61, 28);
const TX_A = rep(0xaa, 32);
const TX_B = rep(0xbb, 32);
const TX_C = rep(0xcc, 32);
const TX_D = rep(0xdd, 32);
const PUB0 = rep(0x71, 32);
const PUB1 = rep(0x72, 32);
const PUB_STAKE = rep(0x73, 32);
const PUB_DREP = rep(0x74, 32);
const TESTNET = 0;
const MAINNET = 1;
const PREPROD = { networkId: 0, protocolMagic: 1 };
const DAPP = 'https://dapp.example';

const PATH = {
  pay0: [1852 + H, 1815 + H, H, 0, 0],
  pay1: [1852 + H, 1815 + H, H, 1, 0],
  stake: [1852 + H, 1815 + H, H, 2, 0],
  drep: [1852 + H, 1815 + H, H, 3, 0],
};
const WALLET_PATH = (role: number, index: number) => [
  '1852H',
  '1815H',
  '0H',
  String(role),
  String(index),
];

const keyHash = (hex: string) => CSL.Ed25519KeyHash.from_hex(hex);
const cred = (hex: string) => CSL.Credential.from_keyhash(keyHash(hex));
const baseAddress = (net: number, pay: string, stake: string) =>
  CSL.BaseAddress.new(net, cred(pay), cred(stake)).to_address();
const rewardAddress = (net: number, stake: string) =>
  CSL.RewardAddress.new(net, cred(stake));
const input = (txId: string, index: number) =>
  CSL.TransactionInput.new(CSL.TransactionHash.from_hex(txId), index);
const inputs = (...list: CSL.TransactionInput[]) => {
  const set = CSL.TransactionInputs.new();
  list.forEach((i) => set.add(i));
  return set;
};
const coin = (n: number | string) => CSL.BigNum.from_str(String(n));
const outputs = (...list: CSL.TransactionOutput[]) => {
  const set = CSL.TransactionOutputs.new();
  list.forEach((o) => set.add(o));
  return set;
};

const ADDR0 = baseAddress(TESTNET, PAY0, STAKE);
const ADDR1 = baseAddress(TESTNET, PAY1, STAKE);
const ADDR_EXT = baseAddress(TESTNET, FOREIGN, FOREIGN);

/** blake2b-256 of the body as CSL computes it (CSL 13 dropped `hash_transaction`). */
function hashOf(body: CSL.TransactionBody): string {
  return CSL.FixedTransaction.new_from_body_bytes(body.to_bytes())
    .transaction_hash()
    .to_hex();
}

function txHexOf(body: CSL.TransactionBody): string {
  return CSL.Transaction.new(body, CSL.TransactionWitnessSet.new()).to_hex();
}

function walletKeys(): HardwareWalletKeys {
  return {
    walletId: 'a-hw',
    addressPaths: new Map([
      [ADDR0.to_hex(), PATH.pay0],
      [ADDR1.to_hex(), PATH.pay1],
    ]),
    paymentKeyPaths: new Map([
      [PAY0, PATH.pay0],
      [PAY1, PATH.pay1],
    ]),
    stake: { keyHashHex: STAKE, path: PATH.stake },
    drep: { keyHashHex: DREP, path: PATH.drep },
    utxoAddresses: new Map([
      [`${TX_A}#0`, ADDR0.to_hex()],
      [`${TX_B}#1`, ADDR1.to_hex()],
    ]),
  };
}

/** Everything a Ledger ordinary transaction can carry, Conway included. */
function conwayBody(): CSL.TransactionBody {
  const assets = CSL.Assets.new();
  assets.insert(CSL.AssetName.new(hexToBytes('544f4b454e')), coin(3));
  const multiAsset = CSL.MultiAsset.new();
  multiAsset.insert(CSL.ScriptHash.from_hex(POLICY), assets);
  const change = CSL.TransactionOutput.new(
    ADDR1,
    CSL.Value.new_with_assets(coin(11_800_000), multiAsset)
  );
  change.set_plutus_data(CSL.PlutusData.new_integer(CSL.BigInt.from_str('42')));
  const body = CSL.TransactionBody.new_tx_body(
    inputs(input(TX_A, 0), input(TX_B, 1)),
    outputs(
      CSL.TransactionOutput.new(ADDR_EXT, CSL.Value.new(coin(2_000_000))),
      change
    ),
    coin(200_000)
  );
  body.set_ttl(coin(5_000_000));
  body.set_validity_start_interval_bignum(coin(4_000_000));
  const certs = CSL.Certificates.new();
  certs.add(
    CSL.Certificate.new_stake_registration(
      CSL.StakeRegistration.new(cred(STAKE))
    )
  );
  certs.add(
    CSL.Certificate.new_stake_delegation(
      CSL.StakeDelegation.new(cred(STAKE), keyHash(POOL))
    )
  );
  certs.add(
    CSL.Certificate.new_vote_delegation(
      CSL.VoteDelegation.new(
        cred(STAKE),
        CSL.DRep.new_key_hash(keyHash(FOREIGN))
      )
    )
  );
  certs.add(
    CSL.Certificate.new_reg_cert(
      CSL.StakeRegistration.new_with_explicit_deposit(
        cred(STAKE),
        coin(2_000_000)
      )
    )
  );
  certs.add(
    CSL.Certificate.new_drep_registration(
      CSL.DRepRegistration.new_with_anchor(
        cred(DREP),
        coin(500_000_000),
        CSL.Anchor.new(
          CSL.URL.new('https://example.org/drep.json'),
          CSL.AnchorDataHash.from_hex(TX_D)
        )
      )
    )
  );
  body.set_certs(certs);
  const withdrawals = CSL.Withdrawals.new();
  withdrawals.insert(rewardAddress(TESTNET, STAKE), coin(1_000_000));
  body.set_withdrawals(withdrawals);
  body.set_auxiliary_data_hash(CSL.AuxiliaryDataHash.from_hex(TX_C));
  body.set_mint(
    CSL.Mint.new_from_entry(
      CSL.ScriptHash.from_hex(POLICY),
      CSL.MintAssets.new_from_entry(
        CSL.AssetName.new(hexToBytes('4255524e')),
        CSL.Int.new_negative(coin(5))
      )
    )
  );
  body.set_script_data_hash(CSL.ScriptDataHash.from_hex(TX_D));
  const signers = CSL.Ed25519KeyHashes.new();
  signers.add(keyHash(PAY0));
  body.set_required_signers(signers);
  body.set_network_id(CSL.NetworkId.testnet());
  const votes = CSL.VotingProcedures.new();
  votes.insert(
    CSL.Voter.new_drep_credential(cred(DREP)),
    CSL.GovernanceActionId.new(CSL.TransactionHash.from_hex(TX_C), 3),
    CSL.VotingProcedure.new(CSL.VoteKind.Yes)
  );
  body.set_voting_procedures(votes);
  body.set_current_treasury_value(coin(7));
  body.set_donation(coin(1));
  return body;
}

/** The Trezor-signable subset: no DRep certificate, votes or treasury fields. */
function trezorBody(): CSL.TransactionBody {
  const body = conwayBody();
  const certs = CSL.Certificates.new();
  const all = body.certs()!;
  for (let i = 0; i < all.len(); i += 1) {
    const cert = all.get(i);
    if (!cert.as_drep_registration()) certs.add(cert);
  }
  const trimmed = CSL.TransactionBody.new_tx_body(
    body.inputs(),
    body.outputs(),
    body.fee()
  );
  trimmed.set_ttl(body.ttl_bignum()!);
  trimmed.set_validity_start_interval_bignum(
    body.validity_start_interval_bignum()!
  );
  trimmed.set_certs(certs);
  trimmed.set_withdrawals(body.withdrawals()!);
  trimmed.set_auxiliary_data_hash(body.auxiliary_data_hash()!);
  trimmed.set_mint(body.mint()!);
  trimmed.set_script_data_hash(body.script_data_hash()!);
  trimmed.set_required_signers(body.required_signers()!);
  trimmed.set_network_id(body.network_id()!);
  return trimmed;
}

function plutusBody(): CSL.TransactionBody {
  const body = CSL.TransactionBody.new_tx_body(
    inputs(input(TX_A, 0)),
    outputs(
      CSL.TransactionOutput.new(ADDR_EXT, CSL.Value.new(coin(1_500_000)))
    ),
    coin(300_000)
  );
  body.set_collateral(inputs(input(TX_B, 1)));
  body.set_collateral_return(
    CSL.TransactionOutput.new(ADDR1, CSL.Value.new(coin(4_000_000)))
  );
  body.set_total_collateral(coin(1_000_000));
  body.set_reference_inputs(inputs(input(TX_C, 2)));
  body.set_script_data_hash(CSL.ScriptDataHash.from_hex(TX_D));
  return body;
}

function simpleBody(
  txIn: CSL.TransactionInput = input(TX_A, 0)
): CSL.TransactionBody {
  return CSL.TransactionBody.new_tx_body(
    inputs(txIn),
    outputs(
      CSL.TransactionOutput.new(ADDR_EXT, CSL.Value.new(coin(1_000_000)))
    ),
    coin(170_000)
  );
}

/** Hand-built body map so unsupported shapes can be exercised. */
function rawBody(
  extra: (w: CborWriter) => void,
  extraEntries: number,
  taggedInputs = false
): Uint8Array {
  const w = new CborWriter();
  w.writeMapHeader(3 + extraEntries);
  w.writeUInt(0);
  if (taggedInputs) w.writeTag(258);
  w.writeArrayHeader(1)
    .writeArrayHeader(2)
    .writeBytes(hexToBytes(TX_A))
    .writeUInt(0);
  w.writeUInt(1)
    .writeArrayHeader(1)
    .writeArrayHeader(2)
    .writeBytes(hexToBytes(ADDR_EXT.to_hex()))
    .writeUInt(1_000_000);
  w.writeUInt(2).writeUInt(170_000);
  extra(w);
  return w.toBytes();
}

function expectProofGeneration(fn: () => unknown, pattern: RegExp): void {
  let error: unknown;
  try {
    fn();
  } catch (e) {
    error = e;
  }
  expect(error).toBeInstanceOf(Cip30Error);
  expect((error as Cip30Error).kind).toBe('TxSignError');
  expect((error as Cip30Error).code).toBe(1);
  expect((error as Cip30Error).info).toMatch(pattern);
}

async function expectRejects(
  promise: Promise<unknown>,
  code: number,
  pattern: RegExp
): Promise<void> {
  let error: unknown;
  try {
    await promise;
  } catch (e) {
    error = e;
  }
  expect(error).toBeInstanceOf(Cip30Error);
  expect((error as Cip30Error).kind).toBe('TxSignError');
  expect((error as Cip30Error).code).toBe(code);
  expect((error as Cip30Error).info).toMatch(pattern);
}

// ---------------------------------------------------------------------------
// Appliance fake
// ---------------------------------------------------------------------------

function utxoHex(
  txId: string,
  index: number,
  address: CSL.Address,
  lovelace: number
): string {
  const w = new CborWriter();
  w.writeArrayHeader(2);
  w.writeArrayHeader(2).writeBytes(hexToBytes(txId)).writeUInt(index);
  w.writeArrayHeader(2)
    .writeBytes(hexToBytes(address.to_hex()))
    .writeUInt(lovelace);
  return bytesToHex(w.toBytes());
}

type Route = (init: RequestInit | undefined) => {
  status: number;
  body: unknown;
};

function applianceFetch(overrides: Record<string, Route> = {}) {
  const keyJson = (publicKey: string, keyHashHex: string, role: number) => ({
    public_key: publicKey,
    key_hash: keyHashHex,
    derivation_path: WALLET_PATH(role, 0),
  });
  const routes: Record<string, Route> = {
    '/v2/wallets': () => ({
      status: 200,
      body: [
        { id: 'b-hw', isHardwareWallet: true },
        { id: 'a-hw', isHardwareWallet: true },
        { id: 'c-hot', isHardwareWallet: false },
      ],
    }),
    '/v2/wallets/a-hw/addresses': () => ({
      status: 200,
      body: [
        {
          id: ADDR0.to_bech32(),
          state: 'used',
          derivation_path: WALLET_PATH(0, 0),
        },
        {
          id: ADDR1.to_bech32(),
          state: 'unused',
          derivation_path: WALLET_PATH(1, 0),
        },
      ],
    }),
    '/v2/wallets/a-hw/keys/0/0': () => ({
      status: 200,
      body: keyJson(PUB0, PAY0, 0),
    }),
    '/v2/wallets/a-hw/keys/1/0': () => ({
      status: 200,
      body: keyJson(PUB1, PAY1, 1),
    }),
    '/v2/wallets/a-hw/keys/2/0': () => ({
      status: 200,
      body: keyJson(PUB_STAKE, STAKE, 2),
    }),
    '/v2/wallets/a-hw/keys/3/0': () => ({
      status: 200,
      body: keyJson(PUB_DREP, DREP, 3),
    }),
    '/api/cip30/getUtxos': () => ({
      status: 200,
      body: {
        result: [
          utxoHex(TX_A, 0, ADDR0, 10_000_000),
          utxoHex(TX_B, 1, ADDR1, 5_000_000),
        ],
      },
    }),
    ...overrides,
  };
  return jest.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const route = routes[String(url)];
    const { status, body } = route
      ? route(init)
      : { status: 404, body: { code: 'not_found' } };
    return {
      ok: status >= 200 && status < 300,
      status,
      text: async () => JSON.stringify(body),
    } as Response;
  });
}

function setNavigatorHid(device: ScriptedHidDevice | null): void {
  Object.defineProperty(navigator, 'hid', {
    configurable: true,
    value: {
      getDevices: async () => (device ? [device] : []),
      requestDevice: async () => (device ? [device] : []),
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    },
  });
}

beforeEach(() => {
  resetHardwareWalletBridgeState();
  setNavigatorHid(null);
});

// ---------------------------------------------------------------------------
// Decoder (differential against cardano-serialization-lib)
// ---------------------------------------------------------------------------

describe('CardanoTxCbor: transaction decoding', () => {
  it('decodes a CSL-built Conway transaction and hashes the exact body bytes', () => {
    const body = conwayBody();
    const decoded = decodeTransaction(txHexOf(body));
    expect(decoded.bodyHashHex).toBe(hashOf(body));
    expect(decoded.isValid).toBe(true);
    const b = decoded.body;
    expect(b.inputs).toEqual([
      { txHashHex: TX_A, index: 0 },
      { txHashHex: TX_B, index: 1 },
    ]);
    expect(b.outputs[0]).toMatchObject({
      format: 'legacy',
      addressHex: ADDR_EXT.to_hex(),
      coin: BigInt(2_000_000),
      assets: [],
    });
    expect(b.outputs[1]).toMatchObject({
      format: 'babbage',
      addressHex: ADDR1.to_hex(),
      coin: BigInt(11_800_000),
      assets: [
        {
          policyIdHex: POLICY,
          tokens: [{ assetNameHex: '544f4b454e', amount: BigInt(3) }],
        },
      ],
      datumHashHex: null,
      inlineDatumHex: CSL.PlutusData.new_integer(
        CSL.BigInt.from_str('42')
      ).to_hex(),
      referenceScriptHex: null,
    });
    expect(b.fee).toBe(BigInt(200_000));
    expect(b.ttl).toBe(BigInt(5_000_000));
    expect(b.validityIntervalStart).toBe(BigInt(4_000_000));
    expect(b.certificates.map((c) => c.tag)).toEqual([0, 2, 9, 7, 16]);
    expect(b.certificates[1]).toEqual({
      tag: 2,
      stakeCredential: { kind: 'key', hashHex: STAKE },
      poolKeyHashHex: POOL,
    });
    expect(b.certificates[2]).toEqual({
      tag: 9,
      stakeCredential: { kind: 'key', hashHex: STAKE },
      dRep: { kind: 'key', hashHex: FOREIGN },
    });
    expect(b.certificates[3]).toEqual({
      tag: 7,
      stakeCredential: { kind: 'key', hashHex: STAKE },
      deposit: BigInt(2_000_000),
    });
    expect(b.certificates[4]).toEqual({
      tag: 16,
      dRepCredential: { kind: 'key', hashHex: DREP },
      deposit: BigInt(500_000_000),
      anchor: { url: 'https://example.org/drep.json', hashHex: TX_D },
    });
    expect(b.withdrawals).toEqual([
      {
        rewardAccountHex: rewardAddress(TESTNET, STAKE).to_address().to_hex(),
        amount: BigInt(1_000_000),
      },
    ]);
    expect(b.auxiliaryDataHashHex).toBe(TX_C);
    expect(b.mint).toEqual([
      {
        policyIdHex: POLICY,
        tokens: [{ assetNameHex: '4255524e', amount: BigInt(-5) }],
      },
    ]);
    expect(b.scriptDataHashHex).toBe(TX_D);
    expect(b.requiredSignerHashes).toEqual([PAY0]);
    expect(b.networkId).toBe(0);
    expect(b.votingProcedures).toEqual([
      {
        voter: { kind: 'drep_key', hashHex: DREP },
        votes: [
          {
            govActionTxHashHex: TX_C,
            govActionIndex: 3,
            vote: 1,
            anchor: null,
          },
        ],
      },
    ]);
    expect(b.treasuryValue).toBe(BigInt(7));
    expect(b.donation).toBe(BigInt(1));
    expect(b.unknownKeys).toEqual([]);
    expect(b.hasProposalProcedures).toBe(false);
    // Set tagging is reported consistently with the raw bytes (tag 258 = d90102).
    const taggedInBytes = bytesToHex(decoded.bodyBytes).includes('d90102');
    expect(b.setTagging).toBe(taggedInBytes ? 'tagged' : 'untagged');
  });

  it('decodes collateral, collateral return, total collateral and reference inputs', () => {
    const decoded = decodeTransaction(txHexOf(plutusBody()));
    expect(decoded.body.collateralInputs).toEqual([
      { txHashHex: TX_B, index: 1 },
    ]);
    expect(decoded.body.collateralReturn).toMatchObject({
      addressHex: ADDR1.to_hex(),
      coin: BigInt(4_000_000),
    });
    expect(decoded.body.totalCollateral).toBe(BigInt(1_000_000));
    expect(decoded.body.referenceInputs).toEqual([
      { txHashHex: TX_C, index: 2 },
    ]);
  });

  it('accepts a bare body map and records unknown keys instead of guessing', () => {
    const body = decodeTxBody(rawBody((w) => w.writeUInt(23).writeUInt(5), 1));
    expect(body.unknownKeys).toEqual([23]);
    expect(
      decodeTransaction(bytesToHex(rawBody(() => undefined, 0))).isValid
    ).toBeNull();
  });

  it('rejects malformed CBOR and truncated bodies', () => {
    expect(() => decodeTransaction('a1')).toThrow(CborError);
    expect(() => decodeTransaction('zz')).toThrow(CborError);
    expect(() =>
      decodeTransaction(bytesToHex(rawBody(() => undefined, 0)).slice(0, -4))
    ).toThrow(CborError);
    // Duplicate body field.
    expect(() =>
      decodeTxBody(rawBody((w) => w.writeUInt(2).writeUInt(1), 1))
    ).toThrow(/Duplicate/);
  });

  it('parses cardano-wallet derivation paths', () => {
    expect(parseDerivationPath(['1852H', '1815H', '0H', '1', '7'])).toEqual([
      1852 + H,
      1815 + H,
      H,
      1,
      7,
    ]);
    expect(parseDerivationPath(["1852'", '1815H', '0H', '2', '0'])).toEqual(
      PATH.stake
    );
    expect(() => parseDerivationPath(['x'])).toThrow(CborError);
    expect(() => parseDerivationPath([])).toThrow(CborError);
  });
});

describe('CardanoTxCbor: witness set', () => {
  it('encodes {0: [[vkey, sig]]} byte for byte like the appliance vault', () => {
    const sig = rep(0xab, 64);
    const hex = encodeVkeyWitnessSetHex([{ vkeyHex: PUB0, signatureHex: sig }]);
    expect(hex).toBe(`a10081825820${PUB0}5840${sig}`);
    const parsed = CSL.TransactionWitnessSet.from_hex(hex);
    expect(parsed.vkeys()!.len()).toBe(1);
    expect(parsed.vkeys()!.get(0).vkey().public_key().to_hex()).toBe(PUB0);
    expect(parsed.vkeys()!.get(0).signature().to_hex()).toBe(sig);
  });

  it('rejects wrong key or signature lengths', () => {
    expect(() =>
      encodeVkeyWitnessSetHex([{ vkeyHex: 'aa', signatureHex: rep(1, 64) }])
    ).toThrow(CborError);
    expect(() =>
      encodeVkeyWitnessSetHex([{ vkeyHex: PUB0, signatureHex: 'bb' }])
    ).toThrow(CborError);
  });
});

// ---------------------------------------------------------------------------
// Ledger mapping
// ---------------------------------------------------------------------------

describe('Ledger signing request derived from the body', () => {
  it('maps every supported Conway field in ordinary mode', () => {
    const decoded = decodeTransaction(txHexOf(conwayBody()));
    const plan = buildLedgerSignRequest(
      decoded.body,
      walletKeys(),
      PREPROD,
      false
    );
    expect(plan.mode).toBe('ordinary');
    expect(plan.missing).toEqual([]);
    const { request } = plan;
    expect(request.signingMode).toBe('ordinary_transaction');
    expect(request.options).toEqual({
      tagCborSets: decoded.body.setTagging === 'tagged',
    });
    expect(request.tx.network).toEqual(PREPROD);
    expect(request.tx.inputs).toEqual([
      { txHashHex: TX_A, outputIndex: 0, path: PATH.pay0 },
      { txHashHex: TX_B, outputIndex: 1, path: PATH.pay1 },
    ]);
    expect(request.tx.outputs[0]).toEqual({
      format: 0,
      destination: {
        type: 'third_party',
        params: { addressHex: ADDR_EXT.to_hex() },
      },
      amount: '2000000',
      tokenBundle: null,
      datumHashHex: null,
    });
    expect(request.tx.outputs[1]).toEqual({
      format: 1,
      destination: {
        type: 'third_party',
        params: { addressHex: ADDR1.to_hex() },
      },
      amount: '11800000',
      tokenBundle: [
        {
          policyIdHex: POLICY,
          tokens: [{ assetNameHex: '544f4b454e', amount: '3' }],
        },
      ],
      datum: { type: 1, datumHex: '182a' },
      referenceScriptHex: null,
    });
    expect(request.tx.fee).toBe('200000');
    expect(request.tx.ttl).toBe('5000000');
    expect(request.tx.validityIntervalStart).toBe('4000000');
    expect(request.tx.certificates).toEqual([
      {
        type: 0,
        params: { stakeCredential: { type: 0, keyPath: PATH.stake } },
      },
      {
        type: 2,
        params: {
          stakeCredential: { type: 0, keyPath: PATH.stake },
          poolKeyHashHex: POOL,
        },
      },
      {
        type: 9,
        params: {
          stakeCredential: { type: 0, keyPath: PATH.stake },
          dRep: { type: 1, keyHashHex: FOREIGN },
        },
      },
      {
        type: 7,
        params: {
          stakeCredential: { type: 0, keyPath: PATH.stake },
          deposit: '2000000',
        },
      },
      {
        type: 16,
        params: {
          dRepCredential: { type: 0, keyPath: PATH.drep },
          deposit: '500000000',
          anchor: { url: 'https://example.org/drep.json', hashHex: TX_D },
        },
      },
    ]);
    expect(request.tx.withdrawals).toEqual([
      { stakeCredential: { type: 0, keyPath: PATH.stake }, amount: '1000000' },
    ]);
    expect(request.tx.auxiliaryData).toEqual({
      type: 'arbitrary_hash',
      params: { hashHex: TX_C },
    });
    expect(request.tx.mint).toEqual([
      {
        policyIdHex: POLICY,
        tokens: [{ assetNameHex: '4255524e', amount: '-5' }],
      },
    ]);
    expect(request.tx.scriptDataHashHex).toBe(TX_D);
    expect(request.tx.requiredSigners).toEqual([
      { type: 'required_signer_path', path: PATH.pay0 },
    ]);
    expect(request.tx.includeNetworkId).toBe(true);
    expect(request.tx.votingProcedures).toEqual([
      {
        voter: { type: 102, keyPath: PATH.drep },
        votes: [
          {
            govActionId: { txHashHex: TX_C, govActionIndex: 3 },
            votingProcedure: { vote: 1, anchor: null },
          },
        ],
      },
    ]);
    expect(request.tx.treasury).toBe('7');
    expect(request.tx.donation).toBe('1');
    expect(request.tx.collateralInputs).toEqual([]);
    expect(request.tx.collateralOutput).toBeNull();
    expect(request.tx.totalCollateral).toBeNull();
    expect(request.tx.referenceInputs).toEqual([]);
  });

  it('switches to Plutus mode for collateral / reference inputs', () => {
    const decoded = decodeTransaction(txHexOf(plutusBody()));
    const plan = buildLedgerSignRequest(
      decoded.body,
      walletKeys(),
      PREPROD,
      false
    );
    expect(plan.mode).toBe('plutus');
    expect(plan.request.signingMode).toBe('plutus_transaction');
    expect(plan.request.tx.collateralInputs).toEqual([
      { txHashHex: TX_B, outputIndex: 1, path: PATH.pay1 },
    ]);
    expect(plan.request.tx.collateralOutput).toMatchObject({
      amount: '4000000',
    });
    expect(plan.request.tx.totalCollateral).toBe('1000000');
    expect(plan.request.tx.referenceInputs).toEqual([
      { txHashHex: TX_C, outputIndex: 2, path: null },
    ]);
    expect(plan.request.tx.includeNetworkId).toBe(false);
  });

  it('allows foreign inputs and required signers only for partialSign', () => {
    const body = simpleBody(input(TX_C, 9));
    const signers = CSL.Ed25519KeyHashes.new();
    signers.add(keyHash(FOREIGN));
    body.set_required_signers(signers);
    const decoded = decodeTransaction(txHexOf(body)).body;
    expectProofGeneration(
      () => buildLedgerSignRequest(decoded, walletKeys(), PREPROD, false),
      new RegExp(
        `Complete signing requested but unavailable: Input ${TX_C}#9 is not a wallet UTxO; Required signer ${FOREIGN} is not a wallet key`
      )
    );
    const partial = buildLedgerSignRequest(
      decoded,
      walletKeys(),
      PREPROD,
      true
    );
    expect(partial.request.tx.inputs).toEqual([
      { txHashHex: TX_C, outputIndex: 9, path: null },
    ]);
    expect(partial.request.tx.requiredSigners).toEqual([
      { type: 'required_signer_hash', hashHex: FOREIGN },
    ]);
    expect(partial.missing).toHaveLength(2);
  });

  it('fails closed on body fields it cannot map', () => {
    const keys = walletKeys();
    const unknown = decodeTxBody(
      rawBody((w) => w.writeUInt(23).writeUInt(5), 1)
    );
    expectProofGeneration(
      () => buildLedgerSignRequest(unknown, keys, PREPROD, true),
      /unsupported field\(s\) 23/
    );

    const proposals = decodeTxBody(
      rawBody((w) => w.writeUInt(20).writeArrayHeader(0), 1)
    );
    expectProofGeneration(
      () => buildLedgerSignRequest(proposals, keys, PREPROD, true),
      /Governance proposals/
    );

    const update = decodeTxBody(
      rawBody((w) => w.writeUInt(6).writeArrayHeader(0), 1)
    );
    expectProofGeneration(
      () => buildLedgerSignRequest(update, keys, PREPROD, true),
      /body field 6/
    );

    // Certificates tagged (258) while inputs are not: the device cannot be told one tagging.
    const mixed = decodeTxBody(
      rawBody((w) => {
        w.writeUInt(4).writeTag(258).writeArrayHeader(1);
        w.writeArrayHeader(2)
          .writeUInt(0)
          .writeArrayHeader(2)
          .writeUInt(0)
          .writeBytes(hexToBytes(STAKE));
      }, 1)
    );
    expect(mixed.setTagging).toBe('mixed');
    expectProofGeneration(
      () => buildLedgerSignRequest(mixed, keys, PREPROD, true),
      /mixes tagged and untagged/
    );

    // Pool retirement (4) and a combined Conway delegation (10) have no device mapping.
    const poolRetire = decodeTxBody(
      rawBody((w) => {
        w.writeUInt(4).writeArrayHeader(1);
        w.writeArrayHeader(3)
          .writeUInt(4)
          .writeBytes(hexToBytes(POOL))
          .writeUInt(300);
      }, 1)
    );
    expect(poolRetire.certificates[0]).toEqual({ tag: 4, unsupported: true });
    expectProofGeneration(
      () => buildLedgerSignRequest(poolRetire, keys, PREPROD, true),
      /Certificate 0 \(type 4\)/
    );
    const combined = decodeTxBody(
      rawBody((w) => {
        w.writeUInt(4).writeArrayHeader(1);
        w.writeArrayHeader(4)
          .writeUInt(10)
          .writeArrayHeader(2)
          .writeUInt(0)
          .writeBytes(hexToBytes(STAKE));
        w.writeBytes(hexToBytes(POOL)).writeArrayHeader(1).writeUInt(2);
      }, 1)
    );
    expectProofGeneration(
      () => buildLedgerSignRequest(combined, keys, PREPROD, true),
      /type 10/
    );
  });

  it('fails closed on credentials the wallet does not own', () => {
    const keys = walletKeys();
    const foreignStake = simpleBody();
    const certs = CSL.Certificates.new();
    certs.add(
      CSL.Certificate.new_stake_registration(
        CSL.StakeRegistration.new(cred(FOREIGN))
      )
    );
    foreignStake.set_certs(certs);
    expectProofGeneration(
      () =>
        buildLedgerSignRequest(
          decodeTransaction(txHexOf(foreignStake)).body,
          keys,
          PREPROD,
          true
        ),
      /Certificate 0 stake credential is not this wallet's stake key/
    );

    const scriptStake = simpleBody();
    const scriptCerts = CSL.Certificates.new();
    scriptCerts.add(
      CSL.Certificate.new_stake_registration(
        CSL.StakeRegistration.new(
          CSL.Credential.from_scripthash(CSL.ScriptHash.from_hex(POLICY))
        )
      )
    );
    scriptStake.set_certs(scriptCerts);
    expectProofGeneration(
      () =>
        buildLedgerSignRequest(
          decodeTransaction(txHexOf(scriptStake)).body,
          keys,
          PREPROD,
          true
        ),
      /script stake credential/
    );

    const foreignWithdrawal = simpleBody();
    const withdrawals = CSL.Withdrawals.new();
    withdrawals.insert(rewardAddress(TESTNET, FOREIGN), coin(1));
    foreignWithdrawal.set_withdrawals(withdrawals);
    expectProofGeneration(
      () =>
        buildLedgerSignRequest(
          decodeTransaction(txHexOf(foreignWithdrawal)).body,
          keys,
          PREPROD,
          true
        ),
      /Withdrawal 0 stake credential/
    );

    const foreignVote = simpleBody();
    const votes = CSL.VotingProcedures.new();
    votes.insert(
      CSL.Voter.new_drep_credential(cred(FOREIGN)),
      CSL.GovernanceActionId.new(CSL.TransactionHash.from_hex(TX_C), 0),
      CSL.VotingProcedure.new(CSL.VoteKind.No)
    );
    foreignVote.set_voting_procedures(votes);
    expectProofGeneration(
      () =>
        buildLedgerSignRequest(
          decodeTransaction(txHexOf(foreignVote)).body,
          keys,
          PREPROD,
          true
        ),
      /Vote 0 is cast by a voter this wallet cannot witness/
    );

    const noDrep = { ...keys, drep: null };
    const drepCert = simpleBody();
    const drepCerts = CSL.Certificates.new();
    drepCerts.add(
      CSL.Certificate.new_drep_registration(
        CSL.DRepRegistration.new(cred(DREP), coin(1))
      )
    );
    drepCert.set_certs(drepCerts);
    expectProofGeneration(
      () =>
        buildLedgerSignRequest(
          decodeTransaction(txHexOf(drepCert)).body,
          noDrep,
          PREPROD,
          false
        ),
      /Certificate 0 DRep credential is not this wallet's DRep key/
    );
  });

  it('fails closed when the body or its addresses belong to another network', () => {
    const keys = walletKeys();
    const mainnetOutput = CSL.TransactionBody.new_tx_body(
      inputs(input(TX_A, 0)),
      outputs(
        CSL.TransactionOutput.new(
          baseAddress(MAINNET, FOREIGN, FOREIGN),
          CSL.Value.new(coin(1_000_000))
        )
      ),
      coin(170_000)
    );
    expectProofGeneration(
      () =>
        buildLedgerSignRequest(
          decodeTransaction(txHexOf(mainnetOutput)).body,
          keys,
          PREPROD,
          false
        ),
      /Output 0 address belongs to network id 1/
    );
    const mainnetId = simpleBody();
    mainnetId.set_network_id(CSL.NetworkId.mainnet());
    expectProofGeneration(
      () =>
        buildLedgerSignRequest(
          decodeTransaction(txHexOf(mainnetId)).body,
          keys,
          PREPROD,
          false
        ),
      /network id 1 does not match the approval network 0/
    );
  });
});

// ---------------------------------------------------------------------------
// Trezor mapping
// ---------------------------------------------------------------------------

describe('Trezor signing request derived from the body', () => {
  it('maps the Trezor-supported subset with bech32 addresses and string paths', () => {
    const decoded = decodeTransaction(txHexOf(trezorBody()));
    const plan = buildTrezorSignRequest(
      decoded.body,
      walletKeys(),
      PREPROD,
      false
    );
    expect(plan.mode).toBe('ordinary');
    const { request } = plan;
    expect(request).toMatchObject({
      signingMode: 0,
      protocolMagic: 1,
      networkId: 0,
      fee: '200000',
      ttl: '5000000',
      validityIntervalStart: '4000000',
      includeNetworkId: true,
      tagCborSets: decoded.body.setTagging === 'tagged',
      auxiliaryData: { hash: TX_C },
      scriptDataHash: TX_D,
      requiredSigners: [{ keyPath: "m/1852'/1815'/0'/0/0" }],
      withdrawals: [{ path: "m/1852'/1815'/0'/2/0", amount: '1000000' }],
      mint: [
        {
          policyId: POLICY,
          tokenAmounts: [{ assetNameBytes: '4255524e', mintAmount: '-5' }],
        },
      ],
    });
    expect(request.inputs).toEqual([
      { path: "m/1852'/1815'/0'/0/0", prev_hash: TX_A, prev_index: 0 },
      { path: "m/1852'/1815'/0'/1/0", prev_hash: TX_B, prev_index: 1 },
    ]);
    expect(request.outputs[0]).toEqual({
      address: ADDR_EXT.to_bech32(),
      amount: '2000000',
    });
    expect(String(request.outputs[0].address)).toMatch(/^addr_test1/);
    expect(request.outputs[1]).toEqual({
      address: ADDR1.to_bech32(),
      amount: '11800000',
      tokenBundle: [
        {
          policyId: POLICY,
          tokenAmounts: [{ assetNameBytes: '544f4b454e', amount: '3' }],
        },
      ],
      format: 1,
      inlineDatum: '182a',
    });
    expect(request.certificates).toEqual([
      { type: 0, path: "m/1852'/1815'/0'/2/0" },
      { type: 2, path: "m/1852'/1815'/0'/2/0", pool: POOL },
      {
        type: 9,
        path: "m/1852'/1815'/0'/2/0",
        dRep: { type: 0, keyHash: FOREIGN },
      },
      { type: 7, path: "m/1852'/1815'/0'/2/0", deposit: '2000000' },
    ]);
    expect(request).not.toHaveProperty('collateralInputs');
    expect(request).not.toHaveProperty('votingProcedures');
  });

  it('uses Plutus mode and omits paths for foreign collateral under partialSign', () => {
    const decoded = decodeTransaction(txHexOf(plutusBody()));
    const plan = buildTrezorSignRequest(
      decoded.body,
      walletKeys(),
      PREPROD,
      false
    );
    expect(plan.request.signingMode).toBe(3);
    expect(plan.request.collateralInputs).toEqual([
      { path: "m/1852'/1815'/0'/1/0", prev_hash: TX_B, prev_index: 1 },
    ]);
    expect(plan.request.collateralReturn).toEqual({
      address: ADDR1.to_bech32(),
      amount: '4000000',
    });
    expect(plan.request.totalCollateral).toBe('1000000');
    expect(plan.request.referenceInputs).toEqual([
      { prev_hash: TX_C, prev_index: 2 },
    ]);
  });

  it('fails closed on DRep certificates, votes and treasury fields', () => {
    const keys = walletKeys();
    const conway = decodeTransaction(txHexOf(conwayBody())).body;
    expectProofGeneration(
      () => buildTrezorSignRequest(conway, keys, PREPROD, false),
      /Governance votes/
    );
    const noVotes = trezorBody();
    noVotes.set_donation(coin(1));
    expectProofGeneration(
      () =>
        buildTrezorSignRequest(
          decodeTransaction(txHexOf(noVotes)).body,
          keys,
          PREPROD,
          false
        ),
      /Treasury fields/
    );
    const drepCert = simpleBody();
    const certs = CSL.Certificates.new();
    certs.add(
      CSL.Certificate.new_drep_registration(
        CSL.DRepRegistration.new(cred(DREP), coin(1))
      )
    );
    drepCert.set_certs(certs);
    expectProofGeneration(
      () =>
        buildTrezorSignRequest(
          decodeTransaction(txHexOf(drepCert)).body,
          keys,
          PREPROD,
          false
        ),
      /Certificate 0 \(type 16\) cannot be signed with Trezor/
    );
  });

  it('renders mainnet, testnet and Byron addresses the way the device expects', () => {
    expect(
      trezorAddressString(baseAddress(MAINNET, PAY0, STAKE).to_hex(), 1)
    ).toBe(baseAddress(MAINNET, PAY0, STAKE).to_bech32());
    expect(trezorAddressString(ADDR0.to_hex(), 0)).toMatch(/^addr_test1/);
    expect(
      trezorAddressString(
        rewardAddress(TESTNET, STAKE).to_address().to_hex(),
        0
      )
    ).toMatch(/^stake_test1/);
    const byron = 'Ae2tdPwUPEZFRbyhz3cpfC2CumGzNkFBN2L42rcUc2yjQpEkxDbkPodpMAi';
    expect(
      trezorAddressString(
        CSL.ByronAddress.from_base58(byron).to_address().to_hex(),
        1
      )
    ).toBe(byron);
  });
});

// ---------------------------------------------------------------------------
// Network and transport labels
// ---------------------------------------------------------------------------

describe('network and transport resolution', () => {
  it('maps appliance network names to network id and protocol magic', () => {
    expect(resolveHardwareNetwork('mainnet')).toEqual({
      networkId: 1,
      protocolMagic: 764824073,
    });
    expect(resolveHardwareNetwork('preprod')).toEqual({
      networkId: 0,
      protocolMagic: 1,
    });
    expect(resolveHardwareNetwork('preview')).toEqual({
      networkId: 0,
      protocolMagic: 2,
    });
    expectProofGeneration(
      () => resolveHardwareNetwork('quantum-dingo'),
      /slh-dsa/i
    );
    expectProofGeneration(
      () => resolveHardwareNetwork('testnet'),
      /Unknown approval network/
    );
    expectProofGeneration(
      () => resolveHardwareNetwork(undefined),
      /Unknown approval network/
    );
  });

  it('accepts exactly the appliance transport and device labels', () => {
    // Cip30BridgeService emits signingTransport 'vault' | 'hardware' and, for
    // hardware, deviceKind 'ledger' | 'trezor' | null (WalletRegistry.DEVICE_KINDS).
    expect(hardwareDeviceKind('hardware', 'ledger')).toBe('ledger');
    expect(hardwareDeviceKind('hardware', 'trezor')).toBe('trezor');
    expect(hardwareDeviceKind('hardware', null)).toBeNull();
    expect(hardwareDeviceKind('hardware', undefined)).toBeNull();
    expect(hardwareDeviceKind('hardware', 'Ledger')).toBeNull();
    expect(hardwareDeviceKind('hardware', 'webhid-ledger')).toBeNull();
    expect(hardwareDeviceKind('vault', 'ledger')).toBeNull();
    // The pre-contract transport labels are no longer accepted.
    expect(hardwareDeviceKind('ledger', 'ledger')).toBeNull();
    expect(hardwareDeviceKind('trezor', 'trezor')).toBeNull();
    expect(hardwareDeviceKind('Hardware', 'ledger')).toBeNull();
    expect(hardwareDeviceKind(undefined, undefined)).toBeNull();

    expect(requireHardwareDeviceKind('trezor')).toBe('trezor');
    expectProofGeneration(
      () => requireHardwareDeviceKind(null),
      /does not know which device \(Ledger or Trezor\)/
    );
    expectProofGeneration(
      () => requireHardwareDeviceKind('yubikey'),
      /Re-add the hardware wallet/
    );
  });
});

// ---------------------------------------------------------------------------
// Appliance key map
// ---------------------------------------------------------------------------

describe('loadHardwareWalletKeys', () => {
  it('loads addresses, stake/DRep keys and UTxOs for the appliance-selected wallet', async () => {
    const fetchFn = applianceFetch();
    const keys = await loadHardwareWalletKeys({ fetchFn, dAppOrigin: DAPP });
    expect(keys.walletId).toBe('a-hw');
    expect(keys.addressPaths.get(ADDR0.to_hex())).toEqual(PATH.pay0);
    expect(keys.addressPaths.get(ADDR1.to_hex())).toEqual(PATH.pay1);
    expect(keys.paymentKeyPaths.get(PAY1)).toEqual(PATH.pay1);
    expect(keys.stake).toEqual({ keyHashHex: STAKE, path: PATH.stake });
    expect(keys.drep).toEqual({ keyHashHex: DREP, path: PATH.drep });
    expect(keys.utxoAddresses.get(`${TX_A}#0`)).toBe(ADDR0.to_hex());
    expect(keys.utxoAddresses.get(`${TX_B}#1`)).toBe(ADDR1.to_hex());

    for (const [, init] of fetchFn.mock.calls) {
      expect(init?.credentials).toBe('same-origin');
      expect(
        (init?.headers as Record<string, string>)['X-Daedalus-Request']
      ).toBe('1');
    }
    const utxoCall = fetchFn.mock.calls.find(
      ([url]) => String(url) === '/api/cip30/getUtxos'
    )!;
    expect(utxoCall[1]?.method).toBe('POST');
    expect(
      (utxoCall[1]?.headers as Record<string, string>)['X-CIP30-DApp-Origin']
    ).toBe(DAPP);
    expect(JSON.parse(String(utxoCall[1]?.body))).toEqual({
      dAppOrigin: DAPP,
      walletId: 'a-hw',
    });
  });

  it('honours an explicit wallet id and refuses hot or unknown wallets', async () => {
    const fetchFn = applianceFetch({
      '/v2/wallets/b-hw/addresses': () => ({ status: 200, body: [] }),
      '/v2/wallets/b-hw/keys/2/0': () => ({
        status: 200,
        body: {
          public_key: PUB_STAKE,
          key_hash: STAKE,
          derivation_path: WALLET_PATH(2, 0),
        },
      }),
      '/v2/wallets/b-hw/keys/3/0': () => ({ status: 404, body: {} }),
    });
    const keys = await loadHardwareWalletKeys({
      fetchFn,
      walletId: 'b-hw',
      dAppOrigin: DAPP,
    });
    expect(keys.walletId).toBe('b-hw');
    expect(keys.drep).toBeNull();
    await expectRejects(
      loadHardwareWalletKeys({ fetchFn, walletId: 'c-hot', dAppOrigin: DAPP }),
      1,
      /not a hardware \(watch-only\) wallet/
    );
    await expectRejects(
      loadHardwareWalletKeys({ fetchFn, walletId: 'nope', dAppOrigin: DAPP }),
      1,
      /Wallet nope not found/
    );
  });
});

// ---------------------------------------------------------------------------
// End to end
// ---------------------------------------------------------------------------

describe('signCip30TransactionWithHardwareWallet (Ledger: real Ada class over scripted WebHID)', () => {
  it('signs the displayed body and returns the appliance witness-set hex', async () => {
    const body = conwayBody();
    const txHex = txHexOf(body);
    const device = new ScriptedHidDevice(
      cardanoAppResponder({
        txHash: hexToBytes(hashOf(body)),
        sign: fakeSignatureFor,
      })
    );
    setNavigatorHid(device);
    const fetchFn = applianceFetch();

    const witnessHex = await signCip30TransactionWithHardwareWallet(
      {
        kind: 'ledger',
        txHex,
        partialSign: false,
        network: 'preprod',
        dAppOrigin: DAPP,
      },
      { fetchFn }
    );

    const witnessSet = CSL.TransactionWitnessSet.from_hex(witnessHex);
    const vkeys = witnessSet.vkeys()!;
    const byKey = new Map<string, string>();
    for (let i = 0; i < vkeys.len(); i += 1) {
      byKey.set(
        vkeys.get(i).vkey().public_key().to_hex(),
        vkeys.get(i).signature().to_hex()
      );
    }
    expect([...byKey.keys()].sort()).toEqual(
      [PUB0, PUB1, PUB_STAKE, PUB_DREP].sort()
    );
    expect(byKey.get(PUB0)).toBe(bytesToHex(fakeSignatureFor(PATH.pay0)));
    expect(byKey.get(PUB_DREP)).toBe(bytesToHex(fakeSignatureFor(PATH.drep)));
    // The witness set is exactly the appliance layout (map(1){0: [...]}).
    expect(witnessHex.startsWith('a10084')).toBe(true);
    // The real Ada class drove SIGN_TX (INS 0x21) through the bridge transport.
    expect(
      device.apdus.some((apdu) => apdu[0] === 0xd7 && apdu[1] === 0x21)
    ).toBe(true);
    // Only wallet paths were asked to witness.
    const witnessRequests = device.apdus.filter(
      (a) => a[1] === 0x21 && a[2] === 0x0f
    );
    expect(witnessRequests).toHaveLength(4);
  });

  it('fails closed when the device reports a different transaction hash', async () => {
    const body = simpleBody();
    const device = new ScriptedHidDevice(
      cardanoAppResponder({ txHash: hexToBytes(TX_D), sign: fakeSignatureFor })
    );
    setNavigatorHid(device);
    await expectRejects(
      signCip30TransactionWithHardwareWallet(
        {
          kind: 'ledger',
          txHex: txHexOf(body),
          partialSign: false,
          network: 'preprod',
          dAppOrigin: DAPP,
        },
        { fetchFn: applianceFetch() }
      ),
      1,
      /different transaction hash/
    );
  });

  it('maps a device-side rejection to TxSignError UserDeclined', async () => {
    const body = simpleBody();
    const device = new ScriptedHidDevice(
      cardanoAppResponder({
        txHash: hexToBytes(hashOf(body)),
        sign: fakeSignatureFor,
        confirmStatusWord: [0x6e, 0x09],
      })
    );
    setNavigatorHid(device);
    await expectRejects(
      signCip30TransactionWithHardwareWallet(
        {
          kind: 'ledger',
          txHex: txHexOf(body),
          partialSign: false,
          network: 'preprod',
          dAppOrigin: DAPP,
        },
        { fetchFn: applianceFetch() }
      ),
      2,
      /declined/
    );
  });

  it('never asks the device anything for an undecodable or unmappable transaction', async () => {
    const device = new ScriptedHidDevice(
      cardanoAppResponder({ txHash: hexToBytes(TX_D), sign: fakeSignatureFor })
    );
    setNavigatorHid(device);
    await expectRejects(
      signCip30TransactionWithHardwareWallet(
        {
          kind: 'ledger',
          txHex: 'deadbeef',
          partialSign: false,
          network: 'preprod',
          dAppOrigin: DAPP,
        },
        { fetchFn: applianceFetch() }
      ),
      1,
      /could not be decoded/
    );
    const foreign = simpleBody(input(TX_C, 4));
    await expectRejects(
      signCip30TransactionWithHardwareWallet(
        {
          kind: 'ledger',
          txHex: txHexOf(foreign),
          partialSign: false,
          network: 'preprod',
          dAppOrigin: DAPP,
        },
        { fetchFn: applianceFetch() }
      ),
      1,
      /is not a wallet UTxO/
    );
    expect(device.apdus).toHaveLength(0);
  });
});

describe('signCip30TransactionWithHardwareWallet (Trezor)', () => {
  const body = trezorBody();
  const txHex = txHexOf(body);
  const hash = hashOf(body);

  it('passes the derived request to TrezorConnect and converts its witnesses', async () => {
    const trezorSign = jest.fn(async (_request: unknown) => ({
      success: true,
      payload: {
        hash,
        witnesses: [
          { type: 1, pubKey: PUB0, signature: rep(0x01, 64) },
          { type: 1, pubKey: PUB1, signature: rep(0x02, 64) },
          { type: 1, pubKey: PUB_STAKE, signature: rep(0x03, 64) },
        ],
      },
    }));
    const witnessHex = await signCip30TransactionWithHardwareWallet(
      {
        kind: 'trezor',
        txHex,
        partialSign: false,
        network: 'preprod',
        dAppOrigin: DAPP,
      },
      { fetchFn: applianceFetch(), trezorSign }
    );
    expect(CSL.TransactionWitnessSet.from_hex(witnessHex).vkeys()!.len()).toBe(
      3
    );
    const request = trezorSign.mock.calls[0][0] as Record<string, unknown>;
    expect(request.inputs).toEqual([
      { path: "m/1852'/1815'/0'/0/0", prev_hash: TX_A, prev_index: 0 },
      { path: "m/1852'/1815'/0'/1/0", prev_hash: TX_B, prev_index: 1 },
    ]);
    expect(request.signingMode).toBe(0);
    expect(request).not.toHaveProperty('ledgerRequest');
  });

  it('maps Failure_ActionCancelled to UserDeclined and other failures to ProofGeneration', async () => {
    const cancelled = jest.fn(async () => ({
      success: false,
      payload: { code: 'Failure_ActionCancelled', error: 'Cancelled' },
    }));
    await expectRejects(
      signCip30TransactionWithHardwareWallet(
        {
          kind: 'trezor',
          txHex,
          partialSign: false,
          network: 'preprod',
          dAppOrigin: DAPP,
        },
        { fetchFn: applianceFetch(), trezorSign: cancelled }
      ),
      2,
      /declined/
    );
    const thrown = jest.fn(async () => {
      throw Object.assign(
        new Error('TrezorConnect.cardanoSignTransaction() failed: Cancelled'),
        {
          code: 'Failure_ActionCancelled',
        }
      );
    });
    await expectRejects(
      signCip30TransactionWithHardwareWallet(
        {
          kind: 'trezor',
          txHex,
          partialSign: false,
          network: 'preprod',
          dAppOrigin: DAPP,
        },
        { fetchFn: applianceFetch(), trezorSign: thrown }
      ),
      2,
      /declined/
    );
    const failed = jest.fn(async () => ({
      success: false,
      payload: { code: 'Failure_Other', error: 'boom' },
    }));
    await expectRejects(
      signCip30TransactionWithHardwareWallet(
        {
          kind: 'trezor',
          txHex,
          partialSign: false,
          network: 'preprod',
          dAppOrigin: DAPP,
        },
        { fetchFn: applianceFetch(), trezorSign: failed }
      ),
      1,
      /Trezor signing failed: boom/
    );
    const wrongHash = jest.fn(async () => ({
      success: true,
      payload: {
        hash: TX_D,
        witnesses: [{ type: 1, pubKey: PUB0, signature: rep(1, 64) }],
      },
    }));
    await expectRejects(
      signCip30TransactionWithHardwareWallet(
        {
          kind: 'trezor',
          txHex,
          partialSign: false,
          network: 'preprod',
          dAppOrigin: DAPP,
        },
        { fetchFn: applianceFetch(), trezorSign: wrongHash }
      ),
      1,
      /different transaction hash/
    );
  });
});

// ---------------------------------------------------------------------------
// Modal call site
// ---------------------------------------------------------------------------

describe('defaultCip30Signer', () => {
  const txHex = txHexOf(simpleBody());

  function loadModalWithSpy() {
    const spy = jest.fn(async () => 'a100' + '80');
    let modal: typeof import('../cip30/Cip30ApprovalModal') | undefined;
    jest.isolateModules(() => {
      const actual = jest.requireActual('../hw/HardwareCip30Signer');
      jest.doMock('../hw/HardwareCip30Signer', () => ({
        ...actual,
        signCip30TransactionWithHardwareWallet: spy,
      }));
      modal = require('../cip30/Cip30ApprovalModal');
    });
    return { spy, modal: modal! };
  }

  it('derives the device request from txHex and ignores dApp-supplied requests', async () => {
    const { spy, modal } = loadModalWithSpy();
    const result = await modal.defaultCip30Signer({
      id: 'r1',
      method: 'signTx',
      dAppOrigin: DAPP,
      network: 'preprod',
      // Appliance-derived: transport + device + bound wallet, all top-level.
      signingTransport: 'hardware',
      deviceKind: 'ledger',
      walletId: 'a-hw',
      params: {
        txHex,
        partialSign: false,
        // Hostile extras a dApp could forward: none may influence signing
        // (the appliance strips them; the shim must not read them either).
        walletId: 'evil-wallet',
        deviceKind: 'trezor',
        ledgerRequest: {
          inputs: [{ path: "1852'/1815'/0'/0/7" }],
          outputs: [],
        },
        trezorRequest: { inputs: [] },
        signingTransport: 'trezor',
      } as never,
    });
    expect(result).toBe('a10080');
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy).toHaveBeenCalledWith({
      kind: 'ledger',
      txHex,
      partialSign: false,
      network: 'preprod',
      walletId: 'a-hw',
      dAppOrigin: DAPP,
    });
  });

  it('leaves vault transports and non-signTx methods to the appliance', async () => {
    const { spy, modal } = loadModalWithSpy();
    await expect(
      modal.defaultCip30Signer({
        id: 'r2',
        method: 'signTx',
        dAppOrigin: DAPP,
        signingTransport: 'vault',
        params: { txHex, ledgerRequest: { inputs: [] } } as never,
      })
    ).resolves.toEqual({});
    await expect(
      modal.defaultCip30Signer({
        id: 'r3',
        method: 'signData',
        dAppOrigin: DAPP,
        signingTransport: 'hardware',
        deviceKind: 'ledger',
        params: { addr: 'addr_test1x', payloadHex: '00' },
      })
    ).resolves.toEqual({});
    expect(spy).not.toHaveBeenCalled();
  });

  it('fails closed on a hardware request whose device kind the appliance does not know', async () => {
    const { spy, modal } = loadModalWithSpy();
    for (const deviceKind of [null, undefined] as const) {
      let error: unknown;
      try {
        await modal.defaultCip30Signer({
          id: 'r4',
          method: 'signTx',
          dAppOrigin: DAPP,
          network: 'preprod',
          signingTransport: 'hardware',
          deviceKind,
          walletId: 'a-hw',
          // A dApp hint must never fill the gap.
          params: { txHex, deviceKind: 'ledger', signingTransport: 'ledger' } as never,
        });
      } catch (e) {
        error = e;
      }
      // The isolated module registry has its own Cip30Error class: match the payload.
      const payload = (error as Cip30Error).toPayload();
      expect(payload.kind).toBe('TxSignError');
      expect(payload.code).toBe(1);
      expect(payload.info).toMatch(/does not know which device \(Ledger or Trezor\)/);
    }
    expect(spy).not.toHaveBeenCalled();
  });
});

// Keep CborReader referenced for the UTxO shape check used by the signer.
describe('CIP-30 UTxO shape', () => {
  it('matches the appliance encoding [[txId, index], [address, value]]', () => {
    const r = new CborReader(hexToBytes(utxoHex(TX_A, 0, ADDR0, 5)));
    expect(r.readArrayHeader()).toBe(2);
    expect(r.readArrayHeader()).toBe(2);
    expect(bytesToHex(r.readBytes())).toBe(TX_A);
    expect(r.readSmallUInt()).toBe(0);
    expect(r.readArrayHeader()).toBe(2);
    expect(bytesToHex(r.readBytes())).toBe(ADDR0.to_hex());
    expect(r.readUInt()).toBe(BigInt(5));
    expect(r.eof).toBe(true);
  });
});
