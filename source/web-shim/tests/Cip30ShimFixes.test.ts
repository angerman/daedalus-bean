/**
 * Regressions for the re-audit findings closed in the web shim:
 *  - NEW-1  indefinite-length CBOR (CSL Plutus data) in the witness set
 *  - P0-1   is_valid, collateral, mint/burn decoded and shown; appliance
 *           summary rendered, cross-checked and fail-closed; bech32 addresses
 *  - P1-3   CIP-45 relays {maxSize} paginate errors
 *  - P1-5   peer disconnect rejects every unfinished appliance request
 *  - P1-10  queued approvals, rejected on render failure, expiresAt deadlines
 *  - P1-11  non-structured appliance failures default to InternalError
 *  - P1-3   hot-wallet signing approvals supply the spending passphrase
 */
import * as CSL from '@emurgo/cardano-serialization-lib-nodejs';
import { bech32 } from 'bech32';
import {
  CIP30_APPROVAL_MODAL_ID,
  renderCip30ApprovalModal,
  signingTransportLabel,
  signingWalletLabel,
} from '../cip30/Cip30ApprovalModal';
import type { Cip30ApprovalRequest } from '../cip30/Cip30Contract';
import { validateApprovalRequest } from '../cip30/Cip30Contract';
import { formatAddress, inspectTransaction } from '../cip30/Cip95Contract';
import {
  applianceSummaryMismatches,
  parseApplianceSummary,
} from '../cip30/Cip30ApplianceSummary';
import { createApplianceCip45PeerConnect } from '../cip45/Cip45PeerConnect';

if (!(globalThis as { crypto?: { randomUUID?: () => string } }).crypto) {
  (globalThis as { crypto?: unknown }).crypto = {};
}
if (
  !(globalThis as { crypto: { randomUUID?: () => string } }).crypto.randomUUID
) {
  let n = 0;
  (globalThis as { crypto: { randomUUID?: () => string } }).crypto.randomUUID =
    () => `uuid-${++n}`;
}

// ---------------------------------------------------------------------------
// CSL fixtures (the reference encoder, independent of the decoder under test)
// ---------------------------------------------------------------------------

const keyHash = (b: number) =>
  CSL.Ed25519KeyHash.from_bytes(Buffer.alloc(28, b));
const address = (net: number, b: number) =>
  CSL.EnterpriseAddress.new(
    net,
    CSL.Credential.from_keyhash(keyHash(b))
  ).to_address();
const input = (b: number, i: number) =>
  CSL.TransactionInput.new(
    CSL.TransactionHash.from_bytes(Buffer.alloc(32, b)),
    i
  );

type TxOptions = {
  net: number;
  collateral?: boolean;
  collateralReturn?: boolean;
  totalCollateral?: boolean;
  burn?: boolean;
  invalid?: boolean;
  validity?: boolean;
  witnessHex?: string;
};

function buildTx(opts: TxOptions): string {
  const ins = CSL.TransactionInputs.new();
  ins.add(input(1, 0));
  const outs = CSL.TransactionOutputs.new();
  outs.add(
    CSL.TransactionOutput.new(
      address(opts.net, 0xaa),
      CSL.Value.new(CSL.BigNum.from_str('2000000'))
    )
  );
  outs.add(
    CSL.TransactionOutput.new(
      address(opts.net, 0xbb),
      CSL.Value.new(CSL.BigNum.from_str('4000000'))
    )
  );
  const body = CSL.TransactionBody.new_tx_body(
    ins,
    outs,
    CSL.BigNum.from_str('180000')
  );
  if (opts.collateral) {
    const col = CSL.TransactionInputs.new();
    col.add(input(9, 7));
    body.set_collateral(col);
  }
  if (opts.collateralReturn) {
    body.set_collateral_return(
      CSL.TransactionOutput.new(
        address(opts.net, 0xaa),
        CSL.Value.new(CSL.BigNum.from_str('7000000'))
      )
    );
  }
  if (opts.totalCollateral)
    body.set_total_collateral(CSL.BigNum.from_str('3000000'));
  if (opts.burn) {
    const assets = CSL.MintAssets.new();
    assets.insert(
      CSL.AssetName.new(Buffer.from('HOSKY')),
      CSL.Int.new_i32(-1000000)
    );
    const mint = CSL.Mint.new();
    mint.insert(CSL.ScriptHash.from_bytes(Buffer.alloc(28, 0xcc)), assets);
    body.set_mint(mint);
  }
  if (opts.validity) {
    body.set_validity_start_interval_bignum(CSL.BigNum.from_str('1000'));
    body.set_ttl(CSL.BigNum.from_str('2000'));
  }
  if (opts.witnessHex) {
    const bodyHex = Buffer.from(body.to_bytes()).toString('hex');
    return (
      '84' + bodyHex + opts.witnessHex + (opts.invalid ? 'f4' : 'f5') + 'f6'
    );
  }
  const tx = CSL.Transaction.new(body, CSL.TransactionWitnessSet.new());
  if (opts.invalid) tx.set_is_valid(false);
  return Buffer.from(tx.to_bytes()).toString('hex');
}

/** CSL PlutusData: `Constr 0 [42]` — indefinite-length list by default. */
function indefinitePlutusDataHex(): string {
  const list = CSL.PlutusList.new();
  list.add(CSL.PlutusData.new_integer(CSL.BigInt.from_str('42')));
  const constr = CSL.PlutusData.new_constr_plutus_data(
    CSL.ConstrPlutusData.new(CSL.BigNum.from_str('0'), list)
  );
  return Buffer.from(constr.to_bytes()).toString('hex');
}

function request(
  txHex: string,
  overrides: Partial<Cip30ApprovalRequest> = {}
): Cip30ApprovalRequest {
  return validateApprovalRequest({
    id: 'req-1',
    method: 'signTx',
    dAppOrigin: 'https://dapp.example',
    network: 'mainnet',
    params: { txHex },
    ...overrides,
  });
}

function okFetch(): jest.Mock {
  return jest.fn(async () => ({
    ok: true,
    status: 200,
    json: async () => ({}),
  })) as unknown as jest.Mock;
}

function modalText(): string {
  return document.getElementById(CIP30_APPROVAL_MODAL_ID)?.textContent || '';
}

function approveButton(): HTMLButtonElement {
  return document.querySelector(
    '[data-testid="cip30-approve"]'
  ) as HTMLButtonElement;
}

/** Hot-wallet (vault) signing approvals must supply the spending passphrase. */
function fillSpendingPassphrase(value = 'test-spending-passphrase'): void {
  const input = document.querySelector<HTMLInputElement>(
    '[data-testid="cip30-passphrase"]'
  );
  if (input) input.value = value;
}

async function flush(): Promise<void> {
  for (let i = 0; i < 4; i++) await Promise.resolve();
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

/** Appliance summary (version 1) matching `txHex` exactly, as the wallet would derive it. */
function matchingSummary(
  txHex: string,
  own: boolean[] = [false, true]
): Record<string, unknown> {
  const insp = inspectTransaction(txHex);
  const asset = (a: {
    policyId: string;
    assetNameHex: string;
    quantity: bigint;
  }) => ({
    policyId: a.policyId,
    assetName: a.assetNameHex,
    quantity: a.quantity.toString(),
  });
  return {
    version: 1,
    networkId: 1,
    network: 'mainnet',
    resolved: true,
    isValid: insp.isValid,
    // Wire form: every integer is a decimal string (Cip30TxInspector.inputsJson).
    inputs: insp.inputs.map((i) => ({
      txHash: i.txIdHex,
      index: String(i.index),
      own: true,
      lovelace: '6500000',
      assets: [],
    })),
    collateral: insp.collateral.map((i) => ({
      txHash: i.txIdHex,
      index: String(i.index),
      own: true,
      lovelace: '5000000',
      assets: [],
    })),
    collateralReturn: insp.collateralReturn
      ? {
          address: insp.collateralReturn.addressHex,
          bech32: '',
          own: true,
          lovelace: insp.collateralReturn.lovelace.toString(),
          assets: [],
        }
      : null,
    totalCollateral:
      insp.totalCollateral === null ? null : insp.totalCollateral.toString(),
    collateralAtRisk: insp.collateral.length ? '5000000' : null,
    outputs: insp.outputs.map((o, i) => ({
      address: o.addressHex,
      bech32: formatAddress(o.addressHex),
      own: own[i] ?? false,
      lovelace: o.lovelace.toString(),
      assets: o.assets.map(asset),
    })),
    fee: (insp.fee as bigint).toString(),
    walletDelta: { lovelace: '-2180000', assets: [] },
    mint: insp.mint.map(asset),
    validity: {
      invalidBefore:
        insp.invalidBefore === null ? null : insp.invalidBefore.toString(),
      invalidHereafter:
        insp.invalidHereafter === null
          ? null
          : insp.invalidHereafter.toString(),
    },
  };
}

beforeEach(() => {
  document.body.innerHTML = '';
});

afterEach(() => {
  jest.useRealTimers();
});

// ---------------------------------------------------------------------------
// NEW-1: indefinite-length CBOR
// ---------------------------------------------------------------------------

describe('NEW-1 indefinite-length CBOR', () => {
  it('approves a CSL-built Plutus transaction with indefinite witness data once the body decodes', () => {
    const plutusData = indefinitePlutusDataHex();
    expect(plutusData).toBe('d8799f182aff');
    // witness_set {4: [_ <plutus_data>]} — indefinite list of indefinite constrs.
    const txHex = buildTx({ net: 0, witnessHex: 'a1049f' + plutusData + 'ff' });
    expect(
      CSL.Transaction.from_hex(txHex).witness_set().plutus_data()?.len()
    ).toBe(1);
    const handle = renderCip30ApprovalModal(
      request(txHex, { network: 'preprod' }),
      { fetchFn: okFetch() as never }
    );
    expect(modalText()).toContain('Output 0: 2 ADA');
    expect(modalText()).not.toContain('could not be decoded');
    expect(approveButton().disabled).toBe(false);
    handle.dispose();
  });

  it('decodes indefinite-length body arrays and chunked strings, and rejects a stray break', () => {
    const txId = 'aa'.repeat(32);
    const addr = '60' + '11'.repeat(28);
    // body {0: [[txid, 0]], 1: [_ {0: addr, 1: 5 ADA}], 2: fee} with an
    // indefinite outputs array (older cardano-cli encoding).
    const body =
      'a3' +
      '00' +
      '81' +
      '82' +
      '5820' +
      txId +
      '00' +
      '01' +
      '9f' +
      'a2' +
      '00' +
      '581d' +
      addr +
      '01' +
      '1a004c4b40' +
      'ff' +
      '02' +
      '1a0002bf20';
    const insp = inspectTransaction('84' + body + 'a0f5f6');
    expect(insp.outputs).toHaveLength(1);
    expect(insp.outputs[0].lovelace).toBe(BigInt(5000000));
    // Chunked byte string in the witness set: {0: 5f 41 01 41 02 ff}.
    expect(() =>
      inspectTransaction('84' + body + 'a1005f41014102ff' + 'f5f6')
    ).not.toThrow();
    // A break where a value is expected is malformed, not silently skipped.
    expect(() => inspectTransaction('84' + body + 'ff' + 'f5f6')).toThrow(
      'Unexpected CBOR break'
    );
    // The envelope validity flag is read, not skipped.
    expect(inspectTransaction('84' + body + 'a0f4f6').isValid).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// P0-1: is_valid, collateral, mint/burn, bech32, appliance summary
// ---------------------------------------------------------------------------

describe('P0-1 transaction contents', () => {
  it('decodes collateral, collateral return, total collateral, mint and validity from the body', () => {
    const txHex = buildTx({
      net: 1,
      collateral: true,
      collateralReturn: true,
      totalCollateral: true,
      burn: true,
      validity: true,
    });
    const decoded = CSL.Transaction.from_hex(txHex);
    expect(decoded.body().collateral()?.len()).toBe(1);
    const insp = inspectTransaction(txHex);
    expect(insp.isValid).toBe(true);
    expect(insp.collateral).toEqual([{ txIdHex: '09'.repeat(32), index: 7 }]);
    expect(insp.collateralReturn?.lovelace).toBe(BigInt(7000000));
    expect(insp.totalCollateral).toBe(BigInt(3000000));
    expect(insp.mint).toEqual([
      {
        policyId: 'cc'.repeat(28),
        assetNameHex: '484f534b59',
        quantity: BigInt(-1000000),
      },
    ]);
    expect(insp.invalidBefore).toBe(BigInt(1000));
    expect(insp.invalidHereafter).toBe(BigInt(2000));
  });

  it('disables approval for is_valid=false and shows the collateral at stake', async () => {
    const txHex = buildTx({ net: 1, collateral: true, invalid: true });
    expect(CSL.Transaction.from_hex(txHex).is_valid()).toBe(false);
    const fetchFn = okFetch();
    const signer = jest.fn(async () => ({}));
    const handle = renderCip30ApprovalModal(request(txHex), {
      fetchFn: fetchFn as never,
      signer,
    });
    const text = modalText();
    expect(text).toContain('is_valid=false');
    expect(text).toContain(`Collateral input 0: ${'09'.repeat(32)}#7`);
    expect(text).toContain('Total collateral: not declared');
    expect(approveButton().disabled).toBe(true);
    await handle.approve();
    expect(signer).not.toHaveBeenCalled();
    expect(fetchFn).not.toHaveBeenCalled();
    handle.dispose();
  });

  it('shows a burn and keeps approval enabled for a valid transaction', () => {
    const txHex = buildTx({ net: 1, burn: true });
    const handle = renderCip30ApprovalModal(request(txHex), {
      fetchFn: okFetch() as never,
    });
    expect(modalText()).toContain(
      `Burn ${'cc'.repeat(28)}/HOSKY (484f534b59): -1000000`
    );
    expect(approveButton().disabled).toBe(false);
    handle.dispose();
  });

  it('prints addresses as bech32 derived from the header byte', () => {
    const mainnet = '61' + 'aa'.repeat(28);
    const testnet = '60' + 'aa'.repeat(28);
    const stakeTest = 'e0' + 'bb'.repeat(28);
    expect(formatAddress(mainnet)).toBe(
      bech32.encode('addr', bech32.toWords(Buffer.from(mainnet, 'hex')), 1023)
    );
    expect(formatAddress(mainnet).startsWith('addr1')).toBe(true);
    expect(formatAddress(testnet).startsWith('addr_test1')).toBe(true);
    expect(formatAddress(stakeTest).startsWith('stake_test1')).toBe(true);
    expect(formatAddress(address(1, 0xaa).to_hex())).toBe(
      address(1, 0xaa).to_bech32('addr')
    );
    // Byron / unknown headers stay hex — never a guessed prefix.
    const byron = '82d818582183581c' + '00'.repeat(28);
    expect(formatAddress(byron)).toBe(byron);
  });

  it('renders the appliance summary: own vs external outputs, wallet delta, collateral at risk', () => {
    const txHex = buildTx({
      net: 1,
      collateral: true,
      totalCollateral: true,
      burn: true,
    });
    const summary = matchingSummary(txHex);
    const handle = renderCip30ApprovalModal(
      request(txHex, { summary } as never),
      { fetchFn: okFetch() as never }
    );
    const text = modalText();
    expect(text).toContain('Inputs: 1 (1 from this wallet) · Outputs: 2');
    expect(text).toContain(
      `Output 0: 2 ADA → ${formatAddress('61' + 'aa'.repeat(28))} (external)`
    );
    expect(text).toContain(
      `Output 1: 4 ADA → ${formatAddress('61' + 'bb'.repeat(28))} (this wallet)`
    );
    expect(text).toContain('Fee: 0.18 ADA');
    expect(text).toContain('Wallet balance change: -2.18 ADA');
    expect(text).toContain('Collateral at risk: 5 ADA');
    expect(text).toContain(
      `Collateral input 0: ${'09'.repeat(32)}#7 (this wallet, 5 ADA)`
    );
    expect(text).toContain('Total collateral: 3 ADA');
    expect(text).toContain('Burn');
    expect(text).not.toContain('unknown until inputs');
    expect(approveButton().disabled).toBe(false);
    handle.dispose();
  });

  it('fails closed when the appliance summary disagrees with the transaction bytes', async () => {
    const txHex = buildTx({ net: 1 });
    const summary = matchingSummary(txHex);
    (summary.outputs as Array<{ lovelace: string }>)[0].lovelace = '1000000';
    summary.fee = '1';
    const fetchFn = okFetch();
    const signer = jest.fn(async () => ({}));
    const handle = renderCip30ApprovalModal(
      request(txHex, { summary } as never),
      { fetchFn: fetchFn as never, signer }
    );
    expect(modalText()).toContain(
      'disagrees with the transaction bytes (fee, outputs)'
    );
    expect(approveButton().disabled).toBe(true);
    await handle.approve();
    expect(signer).not.toHaveBeenCalled();
    expect(fetchFn).not.toHaveBeenCalled();
    handle.dispose();
    // The pure check names every disagreeing field.
    const parsed = parseApplianceSummary(summary);
    expect(parsed).not.toBeNull();
    expect(
      applianceSummaryMismatches(parsed!, inspectTransaction(txHex), 0)
    ).toEqual(['network', 'fee', 'outputs']);
  });

  it('shows the delta as unknown when inputs are unresolved, blocks malformed summaries, ignores unknown versions', () => {
    const txHex = buildTx({ net: 1 });
    const unresolved = {
      ...matchingSummary(txHex),
      resolved: false,
      walletDelta: { lovelace: null, assets: null },
    };
    let handle = renderCip30ApprovalModal(
      request(txHex, { summary: unresolved } as never),
      { fetchFn: okFetch() as never }
    );
    expect(modalText()).toContain('Wallet balance change: unknown');
    expect(approveButton().disabled).toBe(false);
    handle.dispose();

    const malformed = { ...matchingSummary(txHex), fee: 'lots' };
    handle = renderCip30ApprovalModal(
      request(txHex, { summary: malformed } as never),
      { fetchFn: okFetch() as never }
    );
    expect(modalText()).toContain('Malformed appliance summary: fee');
    expect(approveButton().disabled).toBe(true);
    handle.dispose();

    const future = { ...matchingSummary(txHex), version: 2 };
    handle = renderCip30ApprovalModal(
      request(txHex, { summary: future } as never),
      { fetchFn: okFetch() as never }
    );
    expect(modalText()).toContain(
      'unknown until inputs and change are resolved'
    );
    expect(approveButton().disabled).toBe(false);
    handle.dispose();
  });

  it('keeps the is_valid=false block even with a matching appliance summary', () => {
    const txHex = buildTx({ net: 1, collateral: true, invalid: true });
    const handle = renderCip30ApprovalModal(
      request(txHex, { summary: matchingSummary(txHex) } as never),
      { fetchFn: okFetch() as never }
    );
    expect(modalText()).toContain('Collateral at risk: 5 ADA');
    expect(modalText()).toContain('is_valid=false');
    expect(approveButton().disabled).toBe(true);
    handle.dispose();
  });
});

// ---------------------------------------------------------------------------
// P1-10: expiresAt deadlines
// ---------------------------------------------------------------------------

describe('P1-10 approval deadlines follow the appliance expiry', () => {
  it('auto-rejects at expiresAt instead of the 180 s default', async () => {
    jest.useFakeTimers();
    const fetchFn = okFetch();
    const expiresAt = new Date(Date.now() + 5000).toISOString();
    const handle = renderCip30ApprovalModal(
      request(buildTx({ net: 1 }), { expiresAt }),
      { fetchFn: fetchFn as never }
    );
    jest.advanceTimersByTime(4999);
    await flush();
    expect(fetchFn).not.toHaveBeenCalled();
    jest.advanceTimersByTime(1);
    await flush();
    expect(await handle.done).toMatchObject({
      decision: 'rejected',
      reason: 'Approval timed out',
    });
  });

  it('once signing started only the appliance expiry ends the request (no 60 s backstop)', async () => {
    jest.useFakeTimers();
    const fetchFn = okFetch();
    const expiresAt = new Date(Date.now() + 90000).toISOString();
    const handle = renderCip30ApprovalModal(
      request(buildTx({ net: 1 }), { expiresAt }),
      {
        fetchFn: fetchFn as never,
        signer: () => new Promise(() => undefined), // hardware confirmation never completes
      }
    );
    fillSpendingPassphrase();
    approveButton().click();
    await flush();
    jest.advanceTimersByTime(60000);
    await flush();
    expect(fetchFn).not.toHaveBeenCalled();
    jest.advanceTimersByTime(30000);
    await flush();
    expect(await handle.done).toMatchObject({
      decision: 'rejected',
      reason: 'Approval expired',
    });
  });
});

// ---------------------------------------------------------------------------
// CIP-45 appliance lifecycle: P1-3, P1-5, P1-10, P1-11
// ---------------------------------------------------------------------------

type ApplianceFake = {
  fetchFn: jest.Mock;
  calls: string[];
  statusById: Record<string, string>;
  reasons: Record<string, string>;
};

function applianceFake(): ApplianceFake {
  const calls: string[] = [];
  const statusById: Record<string, string> = {};
  const reasons: Record<string, string> = {};
  let n = 0;
  const json = (status: number, body: unknown) => ({
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  });
  const fetchFn = jest.fn(
    async (url: string, init: { method?: string; body?: string } = {}) => {
      const method = init.method || 'GET';
      calls.push(`${method} ${url}`);
      if (url === '/api/cip30/requests' && method === 'POST') {
        const body = JSON.parse(init.body as string);
        const id = `req-${++n}`;
        statusById[id] = 'pending';
        return json(201, {
          request: {
            id,
            method: body.method,
            dAppOrigin: body.dAppOrigin,
            params: body.params,
            network: 'preprod',
            status: 'pending',
          },
        });
      }
      const resolve = url.match(/^\/api\/cip30\/requests\/([^/]+)\/resolve$/);
      if (resolve) {
        const body = JSON.parse(init.body as string);
        statusById[resolve[1]] = body.decision;
        if (body.reason) reasons[resolve[1]] = body.reason;
        return json(200, {});
      }
      const detail = url.match(/^\/api\/cip30\/requests\/([^/]+)$/);
      if (detail)
        return json(200, {
          status: statusById[detail[1]],
          result: { enabled: true, extensions: [] },
        });
      if (url === '/api/cip30/getBalance')
        return {
          ok: false,
          status: 502,
          json: async () => {
            throw new Error('not json');
          },
        };
      if (url === '/api/cip30/getUtxos') return json(400, { maxSize: 100 });
      return json(200, { result: null });
    }
  );
  return {
    fetchFn: fetchFn as unknown as jest.Mock,
    calls,
    statusById,
    reasons,
  };
}

function attach(fake: ApplianceFake) {
  const sent: unknown[] = [];
  let onClose: () => void = () => undefined;
  const channel = {
    send: (d: string) => sent.push(JSON.parse(d)),
    onMessage: () => undefined,
    onClose: (l: () => void) => {
      onClose = l;
    },
    close: () => undefined,
  };
  const peer = createApplianceCip45PeerConnect({
    fetchFn: fake.fetchFn as never,
  });
  peer.attachChannel(channel, {
    identifier: 'dapp-1',
    label: 'Minswap (dapp-1)',
    websiteOrigin: 'https://dapp.example',
    tracker: [],
  });
  return { peer, sent, remoteClose: () => onClose() };
}

const SIGN_DATA = {
  addr: 'addr_test1vz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzerspjrlsz',
  payloadHex: '6869',
};

async function waitModal(): Promise<void> {
  for (
    let i = 0;
    i < 20 && !document.getElementById(CIP30_APPROVAL_MODAL_ID);
    i++
  )
    await tick();
}

describe('CIP-45 appliance lifecycle', () => {
  it('P1-3: relays the appliance {maxSize} paginate error verbatim', async () => {
    const { peer, sent } = attach(applianceFake());
    const response = await peer.handleIncoming(
      JSON.stringify({
        id: 'r2',
        method: 'getUtxos',
        params: { paginate: { page: 0, limit: 1000 } },
      })
    );
    expect(response).toEqual({ id: 'r2', error: { maxSize: 100 } });
    expect(sent).toEqual([{ id: 'r2', error: { maxSize: 100 } }]);
  });

  it('P1-11: a non-JSON 5xx from the appliance is InternalError (-2), not InvalidRequest', async () => {
    const { peer } = attach(applianceFake());
    const response = await peer.handleIncoming(
      JSON.stringify({ id: 'r1', method: 'getBalance' })
    );
    expect(response.error).toMatchObject({ kind: 'APIError', code: -2 });
  });

  it('P1-10: concurrent signing frames are approved one after another, never InternalError', async () => {
    const fake = applianceFake();
    const { peer } = attach(fake);
    const first = peer.handleIncoming(
      JSON.stringify({ id: 's1', method: 'signData', params: SIGN_DATA })
    );
    const second = peer.handleIncoming(
      JSON.stringify({ id: 's2', method: 'signData', params: SIGN_DATA })
    );
    await waitModal();
    // Only the first request exists on the appliance while its modal is up.
    expect(
      fake.calls.filter((c) => c === 'POST /api/cip30/requests')
    ).toHaveLength(1);
    expect(
      document.querySelectorAll(`#${CIP30_APPROVAL_MODAL_ID}`)
    ).toHaveLength(1);
    fillSpendingPassphrase();
    approveButton().click();
    expect(await first).toMatchObject({ id: 's1', result: { enabled: true } });
    await waitModal();
    expect(
      fake.calls.filter((c) => c === 'POST /api/cip30/requests')
    ).toHaveLength(2);
    fillSpendingPassphrase();
    approveButton().click();
    expect(await second).toMatchObject({ id: 's2', result: { enabled: true } });
    expect(fake.statusById).toEqual({
      'req-1': 'approved',
      'req-2': 'approved',
    });
  });

  it('P1-10: rejects the created appliance request when the modal cannot render', async () => {
    const fake = applianceFake();
    const { peer } = attach(fake);
    // Another surface (the SPA watcher) already has a modal on screen.
    const other = renderCip30ApprovalModal(
      request(buildTx({ net: 0 }), { id: 'other', network: 'preprod' }),
      { fetchFn: okFetch() as never }
    );
    const response = await peer.handleIncoming(
      JSON.stringify({ id: 's1', method: 'signData', params: SIGN_DATA })
    );
    expect(response.error).toMatchObject({ kind: 'APIError', code: -2 });
    expect(fake.statusById).toEqual({ 'req-1': 'rejected' });
    expect(fake.reasons['req-1']).toBe('Approval could not be shown');
    other.dispose();
  });

  it('P1-5: a peer disconnect rejects every appliance request it left pending', async () => {
    const fake = applianceFake();
    const { peer, remoteClose } = attach(fake);
    const first = peer.handleIncoming(
      JSON.stringify({ id: 's1', method: 'signData', params: SIGN_DATA })
    );
    const second = peer.handleIncoming(
      JSON.stringify({ id: 's2', method: 'signData', params: SIGN_DATA })
    );
    await waitModal();
    remoteClose();
    expect(await first).toMatchObject({
      id: 's1',
      error: { kind: 'APIError', code: -2, info: 'Peer disconnected' },
    });
    expect(await second).toMatchObject({
      id: 's2',
      error: { kind: 'APIError', code: -2, info: 'Peer disconnected' },
    });
    await tick();
    expect(peer.connectionState).toBe('closed');
    expect(document.getElementById(CIP30_APPROVAL_MODAL_ID)).toBeNull();
    // The on-screen request was rejected on the appliance; the queued one was never created.
    expect(fake.statusById).toEqual({ 'req-1': 'rejected' });
    expect(fake.reasons['req-1']).toBe('Peer disconnected');
    expect(
      fake.calls.filter((c) => c === 'POST /api/cip30/requests')
    ).toHaveLength(1);
  });
});

/**
 * Verbatim `POST /api/cip30/requests` response from bean-wallet e5f1cc95+
 * (probe over the installDist) for the appliance-e2e `CRAFTED_TX`: a hot
 * wallet, one unresolved external input, one external output. Every integer
 * is a decimal string — including `inputs[].index` — and the modal must
 * accept it as-is; before this fixture it blocked approval with
 * "Malformed appliance summary: inputs[0].index".
 */
const WALLET_E2E_REQUEST_JSON = {
  id: 'fc682042-b2a2-4744-b9db-70539fd92993',
  requestId: 'fc682042-b2a2-4744-b9db-70539fd92993',
  method: 'signTx',
  dAppOrigin: 'https://dapp.example',
  params: {
    txHex:
      '84a400818258201111111111111111111111111111111111111111111111111111111111111111000181a200581d6100000000000000000000000000000000000000000000000000000000011a000f4240021a00029920031a3b9ac9ffa0f5f6',
    partialSign: false,
  },
  network: 'mainnet',
  signingTransport: 'vault',
  walletId: '34d40970f6641fdbe192a4b74266b7d47a76abad',
  walletName: 'Hot',
  summary: {
    version: 1,
    networkId: 1,
    network: 'mainnet',
    resolved: false,
    isValid: true,
    inputs: [
      {
        txHash: '1111111111111111111111111111111111111111111111111111111111111111',
        index: '0',
        own: false,
        lovelace: null,
        assets: null,
      },
    ],
    collateral: [],
    collateralReturn: null,
    totalCollateral: null,
    collateralAtRisk: null,
    outputs: [
      {
        address: '6100000000000000000000000000000000000000000000000000000000',
        bech32: 'addr1vyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkdl5mw',
        own: false,
        lovelace: '1000000',
        assets: [],
      },
    ],
    fee: '170272',
    walletDelta: { lovelace: null, assets: null },
    mint: [],
    validity: { invalidBefore: null, invalidHereafter: '999999999' },
  },
  status: 'pending',
  createdAt: '2027-01-01T07:03:50.747649Z',
  expiresAt: '2027-01-01T07:05:50.747649Z',
};

describe('appliance summary wire form (bean-wallet Cip30TxInspector)', () => {
  it('accepts decimal-string input indexes and keeps approval enabled for the live e2e request', () => {
    const raw = { ...WALLET_E2E_REQUEST_JSON, request: WALLET_E2E_REQUEST_JSON };
    const req = validateApprovalRequest(raw);
    const handle = renderCip30ApprovalModal(req, {
      fetchFn: okFetch() as never,
      signer: async () => ({}),
    });
    const text = modalText();
    expect(text).not.toContain('Malformed appliance summary');
    expect(text).not.toContain('Approval is disabled');
    expect(text).toContain('Inputs: 1 (0 from this wallet) · Outputs: 1');
    expect(text).toContain('Fee: 0.170272 ADA');
    expect(text).toContain('Wallet: Hot (34d40970f6641fdbe192a4b74266b7d47a76abad)');
    expect(text).toContain('Signing transport: vault');
    expect(approveButton().disabled).toBe(false);
    handle.dispose();

    // A safe-integer number is tolerated like every other integer field; anything
    // else (negative, fractional, non-numeric) still blocks.
    const summary = WALLET_E2E_REQUEST_JSON.summary;
    const withIndex = (index: unknown) =>
      parseApplianceSummary({
        ...summary,
        inputs: [{ ...summary.inputs[0], index }],
      });
    expect(withIndex(0)?.inputs[0].index).toBe(0);
    expect(withIndex('7')?.inputs[0].index).toBe(7);
    for (const bad of ['-1', -1, '1.5', 1.5, 'x', '', null, undefined, true]) {
      expect(() => withIndex(bad)).toThrow('Malformed appliance summary: inputs[0].index');
    }
  });

  it('keeps the governance section from the bytes when the appliance summary is valid', () => {
    // The appliance-e2e DRep vote: CRAFTED_TX plus body key 19 (voting
    // procedures) — a YES vote by a DRep key hash on action 33…33#0. The
    // appliance summary does not describe votes, so they must still come
    // from the decoded bytes alongside the summary lines.
    const drepHash = 'ab'.repeat(28);
    const txHex = WALLET_E2E_REQUEST_JSON.params.txHex
      .replace('84a4', '84a5')
      .replace(/a0f5f6$/, '13a18202581c' + drepHash + 'a1825820' + '33'.repeat(32) + '008201f6a0f5f6');
    const raw = {
      ...WALLET_E2E_REQUEST_JSON,
      params: { txHex, partialSign: true },
    };
    const handle = renderCip30ApprovalModal(validateApprovalRequest(raw), {
      fetchFn: okFetch() as never,
      signer: async () => ({}),
    });
    const summaryText =
      document.querySelector('[data-testid="cip30-summary"]')?.textContent || '';
    expect(summaryText).toContain('Inputs: 1 (0 from this wallet) · Outputs: 1');
    expect(summaryText).toContain(`Vote (drep key:${drepHash}): YES on ${'33'.repeat(32)}#0`);
    expect(summaryText).toContain('Governance content above comes from the decoded transaction body');
    expect(summaryText).not.toContain('Approval is disabled');
    expect(approveButton().disabled).toBe(false);
    handle.dispose();
  });
});

// The appliance (Cip30BridgeService.requestJson) reports signingTransport
// 'vault' | 'hardware' and, for hardware, deviceKind 'ledger' | 'trezor' |
// null from the wallet's stored record; the shim must accept exactly that.
describe('M1 signing transport contract (appliance requestJson ↔ shim)', () => {
  const WALLET_ID = '0123456789abcdef0123456789abcdef01234567';

  /** The merged modal/poller shape the appliance emits (top-level + nested `request`). */
  function applianceRequestJson(
    txHex: string,
    extra: Record<string, unknown>
  ): Record<string, unknown> {
    const inner = {
      id: 'req-9',
      requestId: 'req-9',
      method: 'signTx',
      dAppOrigin: 'https://dapp.example',
      params: { txHex, partialSign: false },
      network: 'mainnet',
      walletId: WALLET_ID,
      walletName: 'Nano X',
      status: 'pending',
      createdAt: '2027-01-01T00:00:00Z',
      expiresAt: '2027-01-01T00:03:00Z',
      ...extra,
    };
    return { ...inner, request: inner };
  }

  it('carries deviceKind only for hardware transports and never guesses it', () => {
    const txHex = buildTx({ net: 1 });
    const ledger = validateApprovalRequest(
      applianceRequestJson(txHex, { signingTransport: 'hardware', deviceKind: 'ledger' })
    );
    expect(ledger.signingTransport).toBe('hardware');
    expect(ledger.deviceKind).toBe('ledger');
    expect(ledger.walletId).toBe(WALLET_ID);
    expect(ledger.walletName).toBe('Nano X');
    expect(ledger.expiresAt).toBe('2027-01-01T00:03:00Z');
    expect(
      validateApprovalRequest(
        applianceRequestJson(txHex, { signingTransport: 'hardware', deviceKind: 'trezor' })
      ).deviceKind
    ).toBe('trezor');
    // Unknown device: the appliance emits null; anything foreign is treated the same.
    for (const deviceKind of [null, undefined, 'Ledger', 'webhid-ledger', 1]) {
      const r = validateApprovalRequest(
        applianceRequestJson(txHex, { signingTransport: 'hardware', deviceKind })
      );
      expect(r.deviceKind).toBeNull();
      expect('deviceKind' in r).toBe(true);
    }
    // Vault requests carry no deviceKind at all, even if one were present.
    const vault = validateApprovalRequest(
      applianceRequestJson(txHex, { signingTransport: 'vault', deviceKind: 'ledger' })
    );
    expect(vault.signingTransport).toBe('vault');
    expect('deviceKind' in vault).toBe(false);
  });

  it('labels the transport from the appliance values and names the bound wallet', () => {
    expect(signingTransportLabel('vault')).toBe('vault');
    expect(signingTransportLabel('vault', 'ledger')).toBe('vault');
    expect(signingTransportLabel('hardware', 'ledger')).toBe('hardware (Ledger)');
    expect(signingTransportLabel('hardware', 'trezor')).toBe('hardware (Trezor)');
    expect(signingTransportLabel('hardware', null)).toBe('hardware (unknown device)');
    expect(signingTransportLabel('hardware')).toBe('hardware (unknown device)');
    // Pre-contract labels are not appliance values any more.
    expect(signingTransportLabel('ledger')).toBe('unknown');
    expect(signingTransportLabel('trezor', 'trezor')).toBe('unknown');
    expect(signingTransportLabel(undefined)).toBe('unknown');

    expect(signingWalletLabel({ walletId: WALLET_ID, walletName: 'Nano X' })).toBe(
      `Nano X (${WALLET_ID})`
    );
    expect(signingWalletLabel({ walletId: WALLET_ID })).toBe(WALLET_ID);
    expect(signingWalletLabel({})).toBe('not reported by the appliance');

    const txHex = buildTx({ net: 1 });
    const handle = renderCip30ApprovalModal(
      request(txHex, {
        signingTransport: 'hardware',
        deviceKind: null,
        walletId: WALLET_ID,
        walletName: 'Nano X',
      }),
      { fetchFn: okFetch() as never }
    );
    expect(
      document.querySelector('[data-testid="cip30-wallet"]')?.textContent
    ).toBe(`Wallet: Nano X (${WALLET_ID})`);
    expect(
      document.querySelector('[data-testid="cip30-transport"]')?.textContent
    ).toBe('Signing transport: hardware (unknown device)');
    handle.dispose();
  });
});
