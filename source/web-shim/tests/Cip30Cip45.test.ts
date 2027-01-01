import { bech32 } from 'bech32';
import {
  declinedError,
  formatAda,
  isCborHex,
  negotiateExtensions,
  networkBadge,
  summarizeTx,
  toCip30Method,
  validateApprovalRequest,
  validateCborHex,
  validateDAppOrigin,
} from '../cip30/Cip30Contract';
import {
  anyActiveApprovalModal,
  CIP30_APPROVAL_MODAL_ID,
  parseApprovalRequestId,
  renderCip30ApprovalModal,
  requiresSpendingPassphrase,
  showPendingCip30Request,
  signDataKeyRole,
} from '../cip30/Cip30ApprovalModal';
import type { Cip30ApprovalRequest } from '../cip30/Cip30Contract';
import {
  decodeUtf8Strict,
  hasGovernanceContent,
  inspectTransaction,
  isPreviewableText,
  summarizeInspectedTx,
} from '../cip30/Cip95Contract';
import {
  buildCip45PairingUri,
  Cip45PeerConnect,
  createApplianceCip45PeerConnect,
  parseCip45PairingUri,
  type Cip45Channel,
} from '../cip45/Cip45PeerConnect';

/* Tiny independent CBOR encoders for fixtures (written separately from the
 * decoder under test: uint/bytes/text/array/map only, definite lengths). */
function eu(n: number | bigint): string {
  const v = typeof n === 'bigint' ? n : BigInt(n);
  if (v < BigInt(24)) return v.toString(16).padStart(2, '0');
  if (v < BigInt(256)) return '18' + v.toString(16).padStart(2, '0');
  if (v < BigInt(65536)) return '19' + v.toString(16).padStart(4, '0');
  if (v < BigInt(4294967296)) return '1a' + v.toString(16).padStart(8, '0');
  return '1b' + v.toString(16).padStart(16, '0');
}
function eb(hex: string): string {
  const clean = hex.replace(/^0x/, '');
  const len = clean.length / 2;
  const prefix =
    len < 24
      ? (0x40 + len).toString(16)
      : len < 256
        ? '58' + len.toString(16).padStart(2, '0')
        : len < 65536
          ? '59' + len.toString(16).padStart(4, '0')
          : '5a' + len.toString(16).padStart(8, '0');
  return prefix + clean;
}
function ea(items: string[]): string {
  return (items.length < 24 ? (0x80 + items.length).toString(16) : '98' + items.length.toString(16).padStart(2, '0')) + items.join('');
}
function em(pairs: Array<[string, string]>): string {
  return (0xa0 + pairs.length).toString(16) + pairs.map(([k, v]) => k + v).join('');
}

const TX_ID_HEX = 'aa'.repeat(32);
const ADDR_HEX = '61' + '11'.repeat(28);
const ADDR_BECH32 = bech32.encode('addr', bech32.toWords(Buffer.from(ADDR_HEX, 'hex')), 1023);
const STAKE_HASH_HEX = '22'.repeat(28);
const DREP_HASH_HEX = '33'.repeat(28);
/* Minimal valid Conway payment body: 1 input, 1 output (3 ADA), fee 170000. */
const TX_BODY_HEX = em([
  [eu(0), ea([ea([eb(TX_ID_HEX), eu(0)])])],
  [eu(1), ea([em([[eu(0), eb(ADDR_HEX)], [eu(1), eu(3000000)]])])],
  [eu(2), eu(170000)],
]);
const TX_HEX = ea([TX_BODY_HEX, 'a0', 'f5', 'f6']);
/* Well-formed hex that is not a transaction: decode must fail explicitly. */
const UNDECODABLE_TX_HEX = 'ab'.repeat(32);
const SCRIPT_HASH = 'cd'.repeat(28);

/* Conway governance body: the payment above plus a vote-delegation cert [9],
 * a DRep yes-vote (field 19) and a donation (field 22). */
const VOTE_DELEG_CERT_HEX =
  '83' + eu(9) + ea([eu(0), eb(STAKE_HASH_HEX)]) + ea([eu(0), eb(DREP_HASH_HEX)]);
const VOTER_HEX = ea([eu(2), eb(DREP_HASH_HEX)]);
const ACTION_ID_HEX = ea([eb(TX_ID_HEX), eu(0)]);
const GOV_BODY_HEX = em([
  [eu(0), ea([ea([eb(TX_ID_HEX), eu(0)])])],
  [eu(1), ea([em([[eu(0), eb(ADDR_HEX)], [eu(1), eu(3000000)]])])],
  [eu(2), eu(170000)],
  [eu(4), 'd90102' + ea([VOTE_DELEG_CERT_HEX])],
  [eu(19), em([[VOTER_HEX, em([[ACTION_ID_HEX, ea([eu(1), 'f6'])]])]])],
  [eu(22), eu(500000)],
]);
const GOV_TX_HEX = ea([GOV_BODY_HEX, 'a0', 'f5', 'f6']);

function signTxRequest(
  overrides: Partial<Cip30ApprovalRequest> = {}
): Cip30ApprovalRequest {
  return {
    id: 'req-123',
    method: 'signTx',
    dAppOrigin: 'https://swap.example',
    network: 'mainnet',
    signingTransport: 'hardware',
    deviceKind: 'ledger',
    walletId: 'a1b2c3d4e5f60718293a4b5c6d7e8f9011223344',
    walletName: 'Ledger Nano',
    params: {
      txHex: TX_HEX,
      summary: {
        adaDeltaLovelace: '-2500000',
        feeLovelace: '179000',
        assets: [
          { policyId: 'ef'.repeat(28), assetName: 'BEAN', quantity: '3' },
        ],
        scriptHashes: [SCRIPT_HASH],
      },
    },
    ...overrides,
  };
}

function okFetch(): jest.Mock {
  return jest.fn(async () => ({
    ok: true,
    status: 200,
    json: async () => ({}),
  })) as unknown as jest.Mock;
}

async function flush(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

beforeEach(() => {
  document.body.innerHTML = '';
});

afterEach(() => {
  jest.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// Cip30Contract
// ---------------------------------------------------------------------------

describe('Cip30Contract CBOR hex', () => {
  it('accepts even-length hex with optional 0x prefix', () => {
    expect(isCborHex('a1b2')).toBe(true);
    expect(isCborHex('0xA1B2')).toBe(true);
    expect(validateCborHex('0xA1B2', 'txHex')).toBe('a1b2');
  });

  it('rejects odd-length, non-hex, and empty values as InvalidRequest (-1)', () => {
    expect(isCborHex('abc')).toBe(false);
    expect(isCborHex('zz')).toBe(false);
    expect(isCborHex('')).toBe(false);
    expect(isCborHex(undefined)).toBe(false);
    try {
      validateCborHex('abc', 'txHex');
      throw new Error('should have thrown');
    } catch (err) {
      expect(err).toMatchObject({ kind: 'APIError', code: -1 });
    }
  });
});

describe('Cip30Contract origins and errors', () => {
  it('requires https dApp origins (http only for localhost)', () => {
    expect(validateDAppOrigin('https://swap.example')).toBe(
      'https://swap.example'
    );
    expect(validateDAppOrigin('http://localhost:3000')).toBe(
      'http://localhost:3000'
    );
    expect(() => validateDAppOrigin('http://swap.example')).toThrow(/https/);
    expect(() => validateDAppOrigin('not a url')).toThrow();
  });

  it('maps declined errors to the CIP-30 kinds and codes', () => {
    expect(declinedError('signTx').toPayload()).toMatchObject({
      kind: 'TxSignError',
      code: 2,
    });
    expect(declinedError('signData').toPayload()).toMatchObject({
      kind: 'DataSignError',
      code: 3,
    });
    expect(declinedError('cip95.signData').toPayload()).toMatchObject({
      kind: 'DataSignError',
      code: 3,
    });
    expect(declinedError('submitTx').toPayload()).toMatchObject({
      kind: 'TxSendError',
      code: 1,
    });
    expect(declinedError('enable').toPayload()).toMatchObject({
      kind: 'APIError',
      code: -3,
    });
  });

  it('negotiates extensions by dropping unknown cips', () => {
    expect(negotiateExtensions([{ cip: 95 }, { cip: 9999 }])).toEqual([{ cip: 95 }]);
    expect(negotiateExtensions([{ cip: 95 }, { cip: 95 }])).toEqual([{ cip: 95 }]);
    expect(negotiateExtensions(undefined)).toEqual([]);
    expect(negotiateExtensions('nope')).toEqual([]);
    expect(() => toCip30Method('nope')).toThrow(/Unknown CIP-30 method/);
    expect(toCip30Method('cip95.signData')).toBe('cip95.signData');
  });
});

describe('Cip30Contract formatting', () => {
  it('formats lovelace as ADA including negatives and fractions', () => {
    expect(formatAda('0')).toBe('0 ADA');
    expect(formatAda('1000000')).toBe('1 ADA');
    expect(formatAda('2500000')).toBe('2.5 ADA');
    expect(formatAda('-2500000')).toBe('-2.5 ADA');
    expect(formatAda('179000')).toBe('0.179 ADA');
    expect(formatAda('1')).toBe('0.000001 ADA');
  });

  it('badges networks with a mainnet warning', () => {
    expect(networkBadge('mainnet')).toMatchObject({
      label: 'MAINNET',
      networkId: 1,
      warning: true,
      tone: 'danger',
    });
    expect(networkBadge(1).label).toBe('MAINNET');
    expect(networkBadge('preprod')).toMatchObject({
      label: 'PREPROD',
      networkId: 0,
      warning: false,
    });
    expect(networkBadge('preview').label).toBe('PREVIEW');
    expect(networkBadge('quantum-dingo')).toMatchObject({
      label: 'QUANTUM-DINGO',
      tone: 'warning',
    });
  });

  it('summarizes ADA delta, fee, assets, and script hashes', () => {
    const lines = summarizeTx({
      adaDeltaLovelace: '-2500000',
      feeLovelace: '179000',
      assets: [{ policyId: 'ef'.repeat(28), assetName: 'BEAN', quantity: '3' }],
      scriptHashes: [SCRIPT_HASH],
    });
    expect(lines[0]).toContain('-2.5 ADA');
    expect(lines[1]).toContain('0.179 ADA');
    expect(lines[2]).toContain('3 ×');
    expect(lines[2]).toContain('BEAN');
    expect(lines[3]).toContain(SCRIPT_HASH);
  });
});

describe('validateApprovalRequest', () => {
  it('accepts a well-formed signTx request', () => {
    const req = validateApprovalRequest(signTxRequest());
    expect(req.method).toBe('signTx');
    expect(req.dAppOrigin).toBe('https://swap.example');
  });

  it('rejects read methods, bad origins, and malformed CBOR', () => {
    expect(() =>
      validateApprovalRequest({
        id: 'r',
        method: 'getBalance',
        dAppOrigin: 'https://x.example',
        params: {},
      })
    ).toThrow(/signing method/);
    expect(() =>
      validateApprovalRequest({
        id: 'r',
        method: 'signTx',
        dAppOrigin: 'http://x.example',
        params: { txHex: TX_HEX },
      })
    ).toThrow(/https/);
    let cborError: unknown;
    try {
      validateApprovalRequest({
        id: 'r',
        method: 'signTx',
        dAppOrigin: 'https://x.example',
        params: { txHex: 'xyz' },
      });
    } catch (err) {
      cborError = err;
    }
    expect(cborError).toMatchObject({ kind: 'APIError', code: -1 });
    expect(() =>
      validateApprovalRequest({
        method: 'signTx',
        dAppOrigin: 'https://x.example',
        params: { txHex: TX_HEX },
      })
    ).toThrow(/id/);
  });
});

// ---------------------------------------------------------------------------
// Cip30ApprovalModal
// ---------------------------------------------------------------------------

describe('decodeUtf8Strict', () => {
  const enc = (hex: string) =>
    Uint8Array.from((hex.match(/../g) || []).map((p) => parseInt(p, 16)));

  it('decodes ASCII and valid multibyte sequences', () => {
    expect(decodeUtf8Strict(enc('68656c6c6f'))).toBe('hello');
    // U+00E9 (é) and U+20AC (€) in strict two- and three-byte forms.
    expect(decodeUtf8Strict(enc('c3a9'))).toBe('é');
    expect(decodeUtf8Strict(enc('e282ac'))).toBe('€');
    expect(isPreviewableText('hello daedalus')).toBe(true);
    expect(isPreviewableText('café')).toBe(false);
  });

  it('rejects overlongs, surrogates, and truncated input', () => {
    expect(decodeUtf8Strict(enc('c080'))).toBeNull(); // overlong NUL
    expect(decodeUtf8Strict(enc('eda080'))).toBeNull(); // surrogate U+D000
    expect(decodeUtf8Strict(enc('f48fbfbf'))?.codePointAt(0)).toBe(0x10ffff); // valid maximum
    expect(decodeUtf8Strict(enc('f5808080'))).toBeNull(); // > U+10FFFF
    expect(decodeUtf8Strict(enc('e282'))).toBeNull(); // truncated
    expect(decodeUtf8Strict(enc('ff'))).toBeNull();
    // U+202E (bidi override) is valid UTF-8 but never preview text.
    expect(decodeUtf8Strict(enc('e280ae'))?.codePointAt(0)).toBe(0x202e);
    expect(isPreviewableText('a\u202eb')).toBe(false);
  });
});

describe('Cip30ApprovalModal rendering', () => {
  it('shows origin, MAINNET warning badge, decoded outputs, fee, and transport', () => {
    const handle = renderCip30ApprovalModal(signTxRequest(), {
      fetchFn: okFetch() as never,
      signer: async () => ({}),
    });
    const el = document.getElementById(CIP30_APPROVAL_MODAL_ID);
    expect(el).not.toBeNull();
    expect(el?.textContent).toContain('https://swap.example');
    const badge = el?.querySelector('[data-testid="cip30-network"]');
    expect(badge?.textContent).toBe('MAINNET');
    expect(badge?.getAttribute('data-tone')).toBe('danger');
    // Summary lines from the dApp-supplied summary…
    expect(el?.textContent).toContain('-2.5 ADA');
    expect(el?.textContent).toContain('0.179 ADA');
    expect(el?.textContent).toContain('BEAN');
    expect(el?.textContent).toContain(SCRIPT_HASH);
    // …plus the authoritative decoded bytes (1 output of 3 ADA, 0.17 ADA fee),
    // with the mainnet enterprise address printed as bech32 `addr1…`.
    expect(el?.textContent).toContain('Output 0: 3 ADA');
    expect(el?.textContent).toContain(`→ ${ADDR_BECH32}`);
    expect(ADDR_BECH32.startsWith('addr1')).toBe(true);
    expect(el?.textContent).toContain('Fee: 0.17 ADA');
    // Action-specific approve label.
    expect(
      el?.querySelector('[data-testid="cip30-approve"]')?.textContent
    ).toBe('Sign transaction');
    expect(
      el?.querySelector('[data-testid="cip30-transport"]')?.textContent
    ).toBe('Signing transport: hardware (Ledger)');
    // P1-6: the bound wallet is named before the operator approves.
    expect(
      el?.querySelector('[data-testid="cip30-wallet"]')?.textContent
    ).toBe('Wallet: Ledger Nano (a1b2c3d4e5f60718293a4b5c6d7e8f9011223344)');
    // CSP-safe: no inline handlers or script elements inside the modal.
    expect(el?.querySelector('script')).toBeNull();
    el?.querySelectorAll('*').forEach((node) => {
      expect(
        node.getAttributeNames().filter((name) => name.startsWith('on'))
      ).toEqual([]);
    });
    handle.dispose();
  });

  it('labels preprod requests without the mainnet warning', () => {
    const handle = renderCip30ApprovalModal(
      signTxRequest({ network: 'preprod', signingTransport: 'vault' }),
      { fetchFn: okFetch() as never, signer: async () => ({}) }
    );
    const badge = document.querySelector('[data-testid="cip30-network"]');
    expect(badge?.textContent).toBe('PREPROD');
    expect(document.body.textContent).toContain('differs from the wallet network');
    expect(document.querySelector<HTMLButtonElement>('[data-testid="cip30-approve"]')?.disabled).toBe(true);
    expect(badge?.getAttribute('data-tone')).toBe('neutral');
    expect(
      document.querySelector('[data-testid="cip30-transport"]')?.textContent
    ).toBe('Signing transport: vault');
    handle.dispose();
  });

  it('disables approval when the transaction bytes cannot be decoded', async () => {
    const fetchFn = okFetch();
    const signer = jest.fn(async () => ({}));
    const handle = renderCip30ApprovalModal(
      signTxRequest({ params: { txHex: UNDECODABLE_TX_HEX } }),
      { fetchFn: fetchFn as never, signer }
    );
    const approve = document.querySelector(
      '[data-testid="cip30-approve"]'
    ) as HTMLButtonElement;
    expect(approve.disabled).toBe(true);
    expect(document.body.textContent).toContain('could not be decoded');
    expect(document.body.textContent).not.toContain('No ADA or asset movement');
    // Programmatic approve() is a no-op too: no signer call, no resolve POST.
    await handle.approve();
    expect(signer).not.toHaveBeenCalled();
    expect(fetchFn).not.toHaveBeenCalled();
    handle.dispose();
    const resolution = await handle.done;
    expect(resolution).toMatchObject({ decision: 'rejected', reason: 'disposed' });
  });

  it('shows the full signData payload, byte length, and UTF-8 text', () => {
    const payloadHex = Buffer.from('hello daedalus', 'utf8').toString('hex');
    const handle = renderCip30ApprovalModal(
      {
        id: 'req-data',
        method: 'signData',
        dAppOrigin: 'https://swap.example',
        params: { addr: ADDR_HEX, payloadHex },
      },
      { fetchFn: okFetch() as never, signer: async () => ({}) }
    );
    expect(document.body.textContent).toContain('payment key');
    expect(document.body.textContent).toContain('14 bytes');
    expect(document.body.textContent).toContain('hello daedalus');
    // The exact hex rides an expandable block, not a 42-char truncation.
    expect(
      document.querySelector('[data-testid="cip30-payload-full"]')?.textContent
    ).toContain(payloadHex);
    expect(
      document.querySelector('[data-testid="cip30-approve"]')?.textContent
    ).toBe('Sign message');
    expect(signDataKeyRole('drep1abc')).toBe('DRep key');
    expect(signDataKeyRole('stake_test1abc')).toBe('staking key');
    handle.dispose();
  });

  it('names requested extensions on enable and conflicts on network mismatch', () => {
    const handle = renderCip30ApprovalModal(
      {
        id: 'req-enable',
        method: 'enable',
        dAppOrigin: 'https://gov.example',
        network: 'mainnet',
        params: {
          extensions: [{ cip: 95 }],
          summary: { network: 'preprod' },
        } as never,
      },
      { fetchFn: okFetch() as never, signer: async () => ({}) }
    );
    expect(document.body.textContent).toContain('cip-95');
    expect(document.body.textContent).toContain('WARNING');
    expect(
      document.querySelector('[data-testid="cip30-approve"]')?.textContent
    ).toBe('Connect');
    handle.dispose();
  });
});

describe('Cip95Contract inspection', () => {
  it('rejects missing, duplicate and negative output amounts', () => {
    const addr: [string, string] = [eu(0), eb(ADDR_HEX)];
    const amount: [string, string] = [eu(1), eu(3000000)];
    const inspect = (output: string) =>
      inspectTransaction(TX_HEX.replace(em([addr, amount]), output));
    expect(() => inspect(em([addr]))).toThrow('missing its amount');
    expect(() => inspect(em([addr, amount, amount]))).toThrow('Duplicate');
    expect(() => inspect(em([addr, [eu(1), '20']]))).toThrow('unsigned');
  });
  it('decodes tagged input and proposal sets and an info action', () => {
    const proposal = ea([eu(10), eb('e1' + STAKE_HASH_HEX), ea([eu(6)]), ea(['6161', eb(TX_ID_HEX)])]);
    const body = 'a4' + TX_BODY_HEX.slice(2).replace(/^0081/, '00d9010281') + '14d90102' + ea([proposal]);
    expect(inspectTransaction(body).proposals[0]).toMatchObject({ kind: 'info_action', anchorUrl: 'a' });
  });
  it('rejects invalid voter choices and missing transaction facts', () => {
    expect(() => inspectTransaction(GOV_BODY_HEX.replace('8201f6', '8203f6'))).toThrow('Invalid vote');
    expect(() => inspectTransaction('a0')).toThrow('inputs');
  });

  it('decodes outputs, fee, and inputs from the exact bytes', () => {
    const insp = inspectTransaction(TX_HEX);
    expect(insp.inputs).toHaveLength(1);
    expect(insp.inputs[0]).toMatchObject({ txIdHex: TX_ID_HEX, index: 0 });
    expect(insp.outputs).toHaveLength(1);
    expect(insp.outputs[0].addressHex).toBe(ADDR_HEX);
    expect(insp.outputs[0].lovelace).toBe(BigInt(3000000));
    expect(insp.fee).toBe(BigInt(170000));
    expect(insp.certs).toHaveLength(0);
    expect(hasGovernanceContent(insp)).toBe(false);
  });

  it('decodes governance bodies: cert tags, DRep votes, donations', () => {
    const insp = inspectTransaction(GOV_TX_HEX);
    expect(insp.certs).toHaveLength(1);
    expect(insp.certs[0]).toMatchObject({ tag: 9, name: 'vote_delegation' });
    expect(insp.votes).toHaveLength(1);
    expect(insp.votes[0]).toMatchObject({
      voterKind: 'drep',
      choice: 'yes',
      actionId: `${TX_ID_HEX}#0`,
    });
    expect(insp.votes[0].voterHex).toContain(DREP_HASH_HEX);
    expect(insp.treasuryDonation).toBe(BigInt(500000));
    expect(hasGovernanceContent(insp)).toBe(true);
    const lines = summarizeInspectedTx(insp);
    expect(lines.join('\n')).toContain('vote_delegation');
    expect(lines.join('\n')).toContain('YES');
    expect(lines.join('\n')).toContain('0.5 ADA');
  });

  it('flags deprecated certificates for refusal', () => {
    // A Conway-era body carrying legacy tag 5 (genesis key delegation).
    const badBody = em([
      [eu(0), ea([ea([eb(TX_ID_HEX), eu(0)])])],
      [eu(1), ea([em([[eu(0), eb(ADDR_HEX)], [eu(1), eu(2000000)]])])],
      [eu(2), eu(170000)],
      [eu(4), ea(['82' + eu(5) + eb(STAKE_HASH_HEX)])],
    ]);
    const insp = inspectTransaction(ea([badBody, 'a0', 'f5', 'f6']));
    expect(insp.deprecatedCertTags).toEqual([5]);
    expect(summarizeInspectedTx(insp).join('\n')).toContain('DEPRECATED');
  });

  it('rejects garbage with InvalidRequest, never a guess', () => {
    expect(() => inspectTransaction('zz')).toThrow(/hex-encoded CBOR/);
    expect(() => inspectTransaction(UNDECODABLE_TX_HEX)).toThrow();
    try {
      inspectTransaction(UNDECODABLE_TX_HEX);
      throw new Error('should have thrown');
    } catch (err) {
      expect(err).toMatchObject({ kind: 'APIError', code: -1 });
    }
  });

  it('renders governance content in the approval modal', () => {
    const handle = renderCip30ApprovalModal(
      signTxRequest({ params: { txHex: GOV_TX_HEX } }),
      { fetchFn: okFetch() as never, signer: async () => ({}) }
    );
    expect(document.body.textContent).toContain('vote_delegation');
    expect(document.body.textContent).toContain('YES');
    expect(anyActiveApprovalModal()).toBe(true);
    handle.dispose();
    expect(anyActiveApprovalModal()).toBe(false);
  });
});

describe('Cip30ApprovalModal decisions', () => {
  it('approve signs via the injected signer and posts the resolution with the CSRF header', async () => {
    const fetchFn = okFetch();
    const signer = jest.fn(async () => ({ witnessCborHex: 'a1b2' }));
    const handle = renderCip30ApprovalModal(signTxRequest(), {
      fetchFn: fetchFn as never,
      signer,
    });
    (
      document.querySelector(
        '[data-testid="cip30-approve"]'
      ) as HTMLButtonElement
    ).click();
    await flush();
    expect(signer).toHaveBeenCalledTimes(1);
    const resolution = await handle.done;
    expect(resolution).toMatchObject({
      decision: 'approved',
      witness: { witnessCborHex: 'a1b2' },
    });
    expect(fetchFn).toHaveBeenCalledWith(
      '/api/cip30/requests/req-123/resolve',
      expect.objectContaining({
        method: 'POST',
        credentials: 'same-origin',
        headers: expect.objectContaining({ 'X-Daedalus-Request': '1' }),
      })
    );
    const body = JSON.parse(
      (fetchFn.mock.calls[0][1] as { body: string }).body
    );
    expect(body.decision).toBe('approved');
    expect(document.getElementById(CIP30_APPROVAL_MODAL_ID)).toBeNull();
  });

  it('requiresSpendingPassphrase: vault signing yes, hardware/enable/submitTx no', () => {
    expect(requiresSpendingPassphrase({ method: 'signTx', signingTransport: 'vault' })).toBe(true);
    expect(requiresSpendingPassphrase({ method: 'signData' })).toBe(true);
    expect(requiresSpendingPassphrase({ method: 'cip95.signData', deviceKind: 'hot' as never })).toBe(true);
    expect(requiresSpendingPassphrase({ method: 'signTx', signingTransport: 'hardware', deviceKind: 'ledger' })).toBe(false);
    expect(requiresSpendingPassphrase({ method: 'signData', signingTransport: 'hardware', deviceKind: 'trezor' })).toBe(false);
    expect(requiresSpendingPassphrase({ method: 'enable', signingTransport: 'vault' })).toBe(false);
    expect(requiresSpendingPassphrase({ method: 'submitTx', signingTransport: 'vault' })).toBe(false);
  });

  it('hot-wallet signTx prompts for the spending passphrase and posts it in the resolve body', async () => {
    const fetchFn = okFetch();
    const signer = jest.fn(async () => ({ witnessCborHex: 'a1b2' }));
    const handle = renderCip30ApprovalModal(
      signTxRequest({ signingTransport: 'vault', deviceKind: undefined, network: 'mainnet' }),
      { fetchFn: fetchFn as never, signer }
    );
    const input = document.querySelector<HTMLInputElement>(
      '[data-testid="cip30-passphrase"]'
    );
    expect(input).not.toBeNull();
    expect(input?.type).toBe('password');
    // Approving without a passphrase fails closed: no signer, no resolve POST.
    await handle.approve();
    expect(signer).not.toHaveBeenCalled();
    expect(fetchFn).not.toHaveBeenCalled();
    expect(document.querySelector('[data-testid="cip30-status"]')?.textContent)
      .toContain('spending passphrase');
    // Typing it and approving posts it, and the field is cleared at once.
    if (input) input.value = 'correct-horse-spending-1';
    await handle.approve();
    expect(input?.value).toBe('');
    const resolution = await handle.done;
    expect(resolution).toMatchObject({ decision: 'approved', passphrase: 'correct-horse-spending-1' });
    const body = JSON.parse((fetchFn.mock.calls[0][1] as { body: string }).body);
    expect(body.passphrase).toBe('correct-horse-spending-1');
    expect(body.decision).toBe('approved');
  });

  it('hardware signTx shows no passphrase field and posts no passphrase', async () => {
    const fetchFn = okFetch();
    const handle = renderCip30ApprovalModal(signTxRequest(), {
      fetchFn: fetchFn as never,
      signer: async () => ({}),
    });
    expect(document.querySelector('[data-testid="cip30-passphrase"]')).toBeNull();
    await handle.approve();
    const body = JSON.parse((fetchFn.mock.calls[0][1] as { body: string }).body);
    expect(body.decision).toBe('approved');
    expect(body.passphrase).toBeUndefined();
    await handle.done;
  });

  it('reject posts a rejected resolution and closes', async () => {
    const fetchFn = okFetch();
    const signer = jest.fn(async () => ({}));
    const handle = renderCip30ApprovalModal(signTxRequest(), {
      fetchFn: fetchFn as never,
      signer,
    });
    (
      document.querySelector(
        '[data-testid="cip30-reject"]'
      ) as HTMLButtonElement
    ).click();
    const resolution = await handle.done;
    expect(resolution).toMatchObject({ decision: 'rejected' });
    expect(signer).not.toHaveBeenCalled();
    expect(fetchFn).toHaveBeenCalledWith(
      '/api/cip30/requests/req-123/resolve',
      expect.objectContaining({
        headers: expect.objectContaining({ 'X-Daedalus-Request': '1' }),
      })
    );
  });

  it('auto-rejects on timeout', async () => {
    jest.useFakeTimers();
    try {
      const fetchFn = okFetch();
      const handle = renderCip30ApprovalModal(signTxRequest(), {
        fetchFn: fetchFn as never,
        signer: async () => ({}),
        timeoutMs: 1000,
      });
      const promise = handle.done;
      jest.advanceTimersByTime(1000);
      // Flush microtasks under fake timers.
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
      const resolution = await promise;
      expect(resolution).toMatchObject({
        decision: 'rejected',
        reason: 'Approval timed out',
      });
    } finally {
      jest.useRealTimers();
    }
  });

  it('parses the req id from the approval URL', () => {
    expect(parseApprovalRequestId('?req=abc-1')).toBe('abc-1');
    expect(parseApprovalRequestId('?other=1')).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Cip45PeerConnect
// ---------------------------------------------------------------------------

class FakeChannel implements Cip45Channel {
  sent: string[] = [];
  closed = false;
  private listener: ((data: string) => void) | null = null;
  send = (data: string): void => {
    this.sent.push(data);
  };
  onMessage = (listener: (data: string) => void): void => {
    this.listener = listener;
  };
  close = (): void => {
    this.closed = true;
  };
  emit = (data: string): void => {
    this.listener?.(data);
  };
}

describe('parseCip45PairingUri', () => {
  it('parses the standard versioned URI with an identifier', () => {
    const pairing = parseCip45PairingUri(
      'web+cardano://connect/v1?identifier=ab12&tracker=wss%3A%2F%2Ftracker.example&seed=s3cr3t&pubkey=abcd'
    );
    expect(pairing).toMatchObject({
      identifier: 'ab12',
      seed: 's3cr3t',
      pubkey: 'abcd',
      tracker: ['wss://tracker.example'],
    });
  });

  it('keeps legacy labels and declared website origins', () => {
    const pairing = parseCip45PairingUri(
      'web+cardano://connect?peerId=peer-9&dAppIdentifier=my-dapp&websiteOrigin=https%3A%2F%2Fmy-dapp.example&tracker=wss%3A%2F%2Ftracker.example'
    );
    expect(pairing).toMatchObject({
      identifier: 'label:my-dapp',
      label: 'my-dapp',
      websiteOrigin: 'https://my-dapp.example',
      peerId: 'peer-9',
      tracker: ['wss://tracker.example'],
    });
  });

  it('parses JSON QR payloads', () => {
    const pairing = parseCip45PairingUri(
      JSON.stringify({
        identifier: 'beef01',
        label: 'qr-dapp',
        tracker: ['wss://t1.example', 'wss://t2.example'],
        pubkey: 'beef',
      })
    );
    expect(pairing.identifier).toBe('beef01');
    expect(pairing.label).toBe('qr-dapp');
    expect(pairing.tracker).toEqual(['wss://t1.example', 'wss://t2.example']);
    expect(pairing.pubkey).toBe('beef');
  });

  it('round-trips through buildCip45PairingUri', () => {
    const uri = buildCip45PairingUri({
      identifier: 'round-trip-key',
      label: 'round-trip',
      tracker: ['wss://tracker.example'],
      seed: 'seed-1',
    });
    expect(uri.startsWith('web+cardano://connect/v1?identifier=')).toBe(true);
    const parsed = parseCip45PairingUri(uri);
    expect(parsed).toMatchObject({
      identifier: 'round-trip-key',
      label: 'round-trip',
      seed: 'seed-1',
    });
  });

  it('rejects missing identifiers, bad trackers, and garbage', () => {
    expect(() =>
      parseCip45PairingUri('web+cardano://connect/v1?tracker=wss://t.example')
    ).toThrow(/identifier/);
    expect(() =>
      parseCip45PairingUri(
        JSON.stringify({ label: 'x', tracker: ['ftp://bad'] })
      )
    ).toThrow(/tracker/);
    expect(() => parseCip45PairingUri('https://not-cip45.example')).toThrow(
      /web\+cardano/
    );
    expect(() => parseCip45PairingUri('{not json')).toThrow(/JSON/);
  });
});

describe('Cip45PeerConnect dispatch', () => {
  it('routes read frames straight to the request handler and replies on the channel', async () => {
    const channel = new FakeChannel();
    const onRequest = jest.fn(async () => '3000000');
    const peer = new Cip45PeerConnect(
      { connect: async () => channel },
      { onRequest }
    );
    await peer.connect(
      'web+cardano://connect/v1?identifier=peer-key-1&tracker=wss%3A%2F%2Ft.example'
    );
    expect(peer.isConnected).toBe(true);
    expect(peer.connectionState).toBe('connected');

    const response = await peer.handleIncoming(
      JSON.stringify({ id: 1, method: 'getBalance', params: {} })
    );
    expect(response).toMatchObject({ id: 1, result: '3000000' });
    expect(onRequest).toHaveBeenCalledWith(
      expect.objectContaining({
        method: 'getBalance',
        dAppOrigin: 'https://cip45.invalid',
        peerLabel: 'peer-key-1',
      })
    );
    expect(channel.sent).toHaveLength(1);
    expect(JSON.parse(channel.sent[0])).toMatchObject({
      id: 1,
      result: '3000000',
    });
  });

  it('carries the declared website origin to reads and approvals', async () => {
    const channel = new FakeChannel();
    const onRequest = jest.fn(async () => 'ok');
    const onApprove = jest.fn(async () => true);
    const peer = new Cip45PeerConnect(
      { connect: async () => channel },
      { onRequest, onApprove }
    );
    peer.attachChannel(channel, {
      identifier: 'peer-key-2',
      label: 'my-dapp',
      websiteOrigin: 'https://my-dapp.example',
      tracker: [],
    });
    await peer.handleIncoming(
      JSON.stringify({ id: 1, method: 'getBalance', params: {} })
    );
    expect(onRequest).toHaveBeenCalledWith(
      expect.objectContaining({
        dAppOrigin: 'https://my-dapp.example',
        peerLabel: 'my-dapp',
      })
    );
  });

  it('negotiates extensions on enable and gates cip95 reads on them', async () => {
    const channel = new FakeChannel();
    const onRequest = jest.fn(async () => 'granted');
    const onApprove = jest.fn(async () => false);
    const peer = new Cip45PeerConnect(
      { connect: async () => channel },
      { onRequest, onApprove }
    );
    peer.attachChannel(channel, { identifier: 'peer-key-3', tracker: [] });
    const gated = await peer.handleIncoming(
      JSON.stringify({ id: 1, method: 'cip95.getPubDRepKey', params: {} })
    );
    expect(gated.error).toMatchObject({ kind: 'APIError', code: -3 });
    expect(onRequest).not.toHaveBeenCalled();

    // A declined enable negotiates nothing.
    const declined = await peer.handleIncoming(
      JSON.stringify({
        id: 2,
        method: 'enable',
        params: { extensions: [{ cip: 95 }] },
      })
    );
    expect(declined.error).toMatchObject({ kind: 'APIError', code: -3 });
    expect(peer.enabledExtensionList).toEqual([]);

    (onApprove as jest.Mock).mockResolvedValue(true);
    const enabled = await peer.handleIncoming(
      JSON.stringify({
        id: 3,
        method: 'enable',
        params: { extensions: [{ cip: 95 }, { cip: 9999 }] },
      })
    );
    expect(enabled.error).toBeUndefined();
    expect(peer.enabledExtensionList).toEqual([{ cip: 95 }]);
    const extensions = await peer.handleIncoming(
      JSON.stringify({ id: 3, method: 'getExtensions', params: {} })
    );
    expect(extensions).toMatchObject({ id: 3, result: [{ cip: 95 }] });

    peer.disconnect();
    expect(peer.enabledExtensionList).toEqual([]);
    expect(peer.isConnected).toBe(false);
    expect(peer.connectionState).toBe('closed');
  });

  it('fails closed on signing frames without an approval boundary', async () => {
    const channel = new FakeChannel();
    const onRequest = jest.fn(async () => 'never');
    const peer = new Cip45PeerConnect(
      { connect: async () => channel },
      { onRequest }
    );
    peer.attachChannel(channel, {
      identifier: 'label:https://dapp.example',
      label: 'https://dapp.example',
      tracker: [],
    });

    const response = await peer.handleIncoming(
      JSON.stringify({ id: 7, method: 'signTx', params: { txHex: TX_HEX } })
    );
    expect(response.error).toMatchObject({ kind: 'TxSignError', code: 2 });
    expect(onRequest).not.toHaveBeenCalled();
  });

  it('requires explicit approval before executing a signing frame', async () => {
    const channel = new FakeChannel();
    const onRequest = jest.fn(async () => ({ signed: true }));
    const onApprove = jest.fn(async () => false);
    const peer = new Cip45PeerConnect(
      { connect: async () => channel },
      { onRequest, onApprove }
    );
    peer.attachChannel(channel, {
      identifier: 'peer-key-4',
      label: 'https://dapp.example',
      websiteOrigin: 'https://dapp.example',
      tracker: [],
    });

    const declined = await peer.handleIncoming(
      JSON.stringify({ id: 8, method: 'signTx', params: { txHex: TX_HEX } })
    );
    expect(declined.error).toMatchObject({ kind: 'TxSignError', code: 2 });
    expect(onRequest).not.toHaveBeenCalled();

    (onApprove as jest.Mock).mockResolvedValue(true);
    const approved = await peer.handleIncoming(
      JSON.stringify({ id: 9, method: 'signTx', params: { txHex: TX_HEX } })
    );
    expect(approved).toMatchObject({ id: 9, result: { signed: true } });
    expect(onRequest).toHaveBeenCalledTimes(1);
    expect(onApprove).toHaveBeenCalledWith(
      expect.objectContaining({
        method: 'signTx',
        dAppOrigin: 'https://dapp.example',
        peerLabel: 'https://dapp.example',
      })
    );
  });

  it('rejects malformed frames and invalid CBOR with APIError -1', async () => {
    const channel = new FakeChannel();
    const peer = new Cip45PeerConnect(
      { connect: async () => channel },
      { onRequest: async () => null }
    );
    peer.attachChannel(channel);
    for (const bad of [{ method: 'getBalance' }, { id: 1, method: 'getBalance', params: [] }]) {
      const response = await peer.handleIncoming(JSON.stringify(bad));
      expect(response.error).toMatchObject({ kind: 'APIError', code: -1 });
    }
    const garbage = await peer.handleIncoming('not json');
    expect(garbage.error).toMatchObject({ kind: 'APIError', code: -1 });
    expect(garbage.id).toBeNull();
    const badHex = await peer.handleIncoming(
      JSON.stringify({ id: 3, method: 'submitTx', params: { txHex: 'zz' } })
    );
    expect(badHex.error).toMatchObject({ kind: 'APIError', code: -1 });
    const unknown = await peer.handleIncoming(
      JSON.stringify({ id: 4, method: 'nope', params: {} })
    );
    expect(unknown.error).toMatchObject({ kind: 'APIError', code: -1 });
  });

  it('disconnect is idempotent and revoke forgets the pairing', async () => {
    const channel = new FakeChannel();
    const onDisconnect = jest.fn();
    const peer = new Cip45PeerConnect(
      { connect: async () => channel },
      { onRequest: async () => null, onDisconnect }
    );
    await peer.connect(
      JSON.stringify({ dAppIdentifier: 'd', tracker: ['wss://t.example'] })
    );
    expect(peer.getPairing()?.label).toBe('d');
    expect(peer.getPairing()?.identifier).toBe('label:d');
    peer.disconnect();
    peer.disconnect();
    expect(peer.isConnected).toBe(false);
    expect(channel.closed).toBe(true);
    expect(onDisconnect).toHaveBeenCalledTimes(1);
    peer.revoke();
    expect(peer.getPairing()).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Cip30 pending watcher (SPA in-page approval)
// ---------------------------------------------------------------------------

describe('showPendingCip30Request watcher', () => {
  it('renders the modal for the first pending request and dedupes by id', async () => {
    const seen = new Set<string>();
    const pendingReq = {
      id: 'watch-1',
      method: 'signTx',
      dAppOrigin: 'https://swap.example',
      network: 'preprod',
      signingTransport: 'vault',
      params: { txHex: TX_HEX },
    };
    const fetchFn = jest.fn(async (url: string) => {
      if (String(url).includes('/pending')) {
        return { ok: true, status: 200, json: async () => ({ pending: [pendingReq] }) };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    }) as unknown as jest.Mock;
    const shown = await showPendingCip30Request(seen, fetchFn as never, {
      signer: async () => ({}),
    });
    expect(shown).toBe(true);
    expect(document.getElementById(CIP30_APPROVAL_MODAL_ID)).not.toBeNull();
    expect(document.querySelector('[data-testid="cip30-origin"]')?.textContent).toBe(
      'https://swap.example'
    );
    // Second poll with the same seen set must not stack another modal.
    const shownAgain = await showPendingCip30Request(seen, fetchFn as never);
    expect(shownAgain).toBe(false);
    expect(document.querySelectorAll(`#${CIP30_APPROVAL_MODAL_ID}`)).toHaveLength(1);
    // Reject through the real path so no active id leaks into later tests.
    (
      document.querySelector('[data-testid="cip30-reject"]') as HTMLButtonElement
    ).click();
    await flush();
    expect(document.getElementById(CIP30_APPROVAL_MODAL_ID)).toBeNull();
  });

  it('returns false on non-ok pending responses', async () => {
    const fetchFn = jest.fn(async () => ({
      ok: false,
      status: 401,
      json: async () => ({}),
    })) as unknown as jest.Mock;
    await expect(
      showPendingCip30Request(new Set(), fetchFn as never)
    ).resolves.toBe(false);
    expect(document.getElementById(CIP30_APPROVAL_MODAL_ID)).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Appliance CIP-45 factory
// ---------------------------------------------------------------------------

describe('createApplianceCip45PeerConnect', () => {
  function applianceFetch() {
    return jest.fn(async (url: string, _init?: unknown) => {
      const u = String(url);
      if (u === '/api/cip30/getNetworkId') {
        return { ok: true, status: 200, json: async () => ({ result: 0 }) };
      }
      if (u === '/api/cip30/requests') {
        return {
          ok: true,
          status: 201,
          json: async () => ({
            id: 'backend-1',
            method: 'signTx',
            dAppOrigin: 'https://dapp.example',
            network: 'mainnet',
            signingTransport: 'vault',
            params: { txHex: TX_HEX },
          }),
        };
      }
      if (u.includes('/resolve')) {
        return { ok: true, status: 200, json: async () => ({}) };
      }
      if (u.includes('/api/cip30/requests/backend-1')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: 'backend-1', status: 'approved', result: 'a1b2c3' }),
        };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    }) as unknown as jest.Mock;
  }

  it('dispatches reads to the appliance and signTx through modal approval', async () => {
    const channel = new FakeChannel();
    const peer = createApplianceCip45PeerConnect({
      fetchFn: applianceFetch() as never,
    });
    peer.attachChannel(channel, {
      identifier: 'peer-appliance-1',
      label: 'https://dapp.example',
      websiteOrigin: 'https://dapp.example',
      tracker: [],
    });

    const read = await peer.handleIncoming(
      JSON.stringify({ id: 1, method: 'getNetworkId', params: {} })
    );
    expect(read).toMatchObject({ id: 1, result: 0 });

    const signing = peer.handleIncoming(
      JSON.stringify({ id: 2, method: 'signTx', params: { txHex: TX_HEX } })
    );
    // Modal appears bound to the backend-created request.
    for (let i = 0; i < 20 && !document.getElementById(CIP30_APPROVAL_MODAL_ID); i++) {
      await flush();
    }
    expect(document.getElementById(CIP30_APPROVAL_MODAL_ID)).not.toBeNull();
    const passphraseInput = document.querySelector<HTMLInputElement>(
      '[data-testid="cip30-passphrase"]'
    );
    if (passphraseInput) passphraseInput.value = 'test-spending-passphrase';
    (
      document.querySelector('[data-testid="cip30-approve"]') as HTMLButtonElement
    ).click();
    const signed = await signing;
    expect(signed).toMatchObject({ id: 2, result: 'a1b2c3' });
  });

  it('declines signTx when the operator rejects the modal', async () => {
    const channel = new FakeChannel();
    const peer = createApplianceCip45PeerConnect({
      fetchFn: applianceFetch() as never,
    });
    peer.attachChannel(channel, {
      identifier: 'peer-appliance-2',
      label: 'https://dapp.example',
      websiteOrigin: 'https://dapp.example',
      tracker: [],
    });
    const signing = peer.handleIncoming(
      JSON.stringify({ id: 3, method: 'signTx', params: { txHex: TX_HEX } })
    );
    for (let i = 0; i < 20 && !document.getElementById(CIP30_APPROVAL_MODAL_ID); i++) {
      await flush();
    }
    (
      document.querySelector('[data-testid="cip30-reject"]') as HTMLButtonElement
    ).click();
    const declined = await signing;
    expect(declined.error).toMatchObject({ kind: 'TxSignError', code: 2 });
  });
});
