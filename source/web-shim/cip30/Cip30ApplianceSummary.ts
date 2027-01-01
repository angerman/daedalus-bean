/**
 * Appliance transaction summary (CIP-30 `signTx`/`submitTx` requests).
 *
 * The appliance derives `summary` server-side from the stored `txHex`, with
 * inputs resolved against the wallet's own UTxOs, so it can say what the
 * shim's bytes-only decode cannot: which outputs are change, the wallet's
 * net delta and how much collateral is at risk. The shim still decodes the
 * bytes itself and cross-checks every field both sides can see (outputs,
 * fee, mint, collateral, validity, `is_valid`, network). A mismatch, or a
 * malformed summary, blocks approval — the operator never acts on a
 * description that disagrees with the transaction that gets signed.
 *
 * Pure: no DOM, no fetch. All integers are decimal strings on the wire.
 */

import { formatAda, invalidRequest } from './Cip30Contract';
import {
  assetLabel,
  formatAddress,
  summarizeCollateralAndMint,
  summarizeGovernance,
  type InspectedAsset,
  type InspectedTx,
} from './Cip95Contract';

export const APPLIANCE_SUMMARY_VERSION = 1;

export type ApplianceAsset = {
  policyId: string;
  /** Asset name as hex. */
  assetName: string;
  quantity: bigint;
};

export type ApplianceInput = {
  txHash: string;
  index: number;
  own: boolean;
  lovelace: bigint | null;
  assets: ApplianceAsset[] | null;
};

export type ApplianceOutput = {
  /** Ledger address bytes as hex (cross-checked against the decoded body). */
  address: string;
  own: boolean;
  lovelace: bigint;
  assets: ApplianceAsset[];
};

export type Cip30ApplianceSummary = {
  version: number;
  networkId: 0 | 1;
  network: string;
  resolved: boolean;
  isValid: boolean;
  inputs: ApplianceInput[];
  collateral: ApplianceInput[];
  collateralReturn: ApplianceOutput | null;
  totalCollateral: bigint | null;
  collateralAtRisk: bigint | null;
  outputs: ApplianceOutput[];
  fee: bigint;
  walletDelta: { lovelace: bigint | null; assets: ApplianceAsset[] | null };
  mint: ApplianceAsset[];
  validity: { invalidBefore: bigint | null; invalidHereafter: bigint | null };
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function malformed(what: string): never {
  throw invalidRequest(`Malformed appliance summary: ${what}`);
}

/** Decimal-string integer (the wire form); safe-integer numbers are tolerated. */
function decimal(value: unknown, what: string): bigint {
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim()))
    return BigInt(value.trim());
  if (typeof value === 'number' && Number.isSafeInteger(value))
    return BigInt(value);
  return malformed(what);
}

function decimalOrNull(value: unknown, what: string): bigint | null {
  return value === null || value === undefined ? null : decimal(value, what);
}

function hexString(value: unknown, what: string): string {
  if (typeof value !== 'string' || !/^([0-9a-fA-F]{2})*$/.test(value))
    return malformed(what);
  return value.toLowerCase();
}

function boolean(value: unknown, what: string): boolean {
  if (typeof value !== 'boolean') return malformed(what);
  return value;
}

function assets(value: unknown, what: string): ApplianceAsset[] {
  if (value === null || value === undefined) return [];
  if (!Array.isArray(value)) return malformed(what);
  return value.map((entry, i) => {
    if (!isRecord(entry)) return malformed(`${what}[${i}]`);
    return {
      policyId: hexString(entry.policyId, `${what}[${i}].policyId`),
      assetName: hexString(
        entry.assetName ?? entry.assetNameHex ?? '',
        `${what}[${i}].assetName`
      ),
      quantity: decimal(entry.quantity, `${what}[${i}].quantity`),
    };
  });
}

/** Non-negative output index; on the wire a decimal string like every other integer. */
function outputIndex(value: unknown, what: string): number {
  const index = decimal(value, what);
  if (index < BigInt(0) || index > BigInt(Number.MAX_SAFE_INTEGER)) return malformed(what);
  return Number(index);
}

function input(value: unknown, what: string): ApplianceInput {
  if (!isRecord(value)) return malformed(what);
  return {
    txHash: hexString(value.txHash, `${what}.txHash`),
    index: outputIndex(value.index, `${what}.index`),
    own: boolean(value.own, `${what}.own`),
    lovelace: decimalOrNull(value.lovelace, `${what}.lovelace`),
    assets:
      value.assets === null || value.assets === undefined
        ? null
        : assets(value.assets, `${what}.assets`),
  };
}

function output(value: unknown, what: string): ApplianceOutput {
  if (!isRecord(value)) return malformed(what);
  return {
    address: hexString(value.address, `${what}.address`),
    own: boolean(value.own, `${what}.own`),
    lovelace: decimal(value.lovelace, `${what}.lovelace`),
    assets: assets(value.assets, `${what}.assets`),
  };
}

function list<T>(
  value: unknown,
  what: string,
  item: (v: unknown, w: string) => T
): T[] {
  if (value === null || value === undefined) return [];
  if (!Array.isArray(value)) return malformed(what);
  return value.map((entry, i) => item(entry, `${what}[${i}]`));
}

/**
 * Parse the appliance `summary` object. Returns null when no summary is
 * present or its version is not supported (the modal then falls back to
 * the shim-only decode). Throws `invalidRequest` on a malformed summary so
 * the caller fails closed instead of rendering a partial description.
 */
export function parseApplianceSummary(
  raw: unknown
): Cip30ApplianceSummary | null {
  if (!isRecord(raw)) return null;
  if (raw.version !== APPLIANCE_SUMMARY_VERSION) return null;
  const networkId = raw.networkId;
  if (networkId !== 0 && networkId !== 1) return malformed('networkId');
  const walletDelta = isRecord(raw.walletDelta) ? raw.walletDelta : {};
  const validity = isRecord(raw.validity) ? raw.validity : {};
  return {
    version: APPLIANCE_SUMMARY_VERSION,
    networkId,
    network: typeof raw.network === 'string' ? raw.network : '',
    resolved: boolean(raw.resolved, 'resolved'),
    isValid: boolean(raw.isValid, 'isValid'),
    inputs: list(raw.inputs, 'inputs', input),
    collateral: list(raw.collateral, 'collateral', input),
    collateralReturn:
      raw.collateralReturn === null || raw.collateralReturn === undefined
        ? null
        : output(raw.collateralReturn, 'collateralReturn'),
    totalCollateral: decimalOrNull(raw.totalCollateral, 'totalCollateral'),
    collateralAtRisk: decimalOrNull(raw.collateralAtRisk, 'collateralAtRisk'),
    outputs: list(raw.outputs, 'outputs', output),
    fee: decimal(raw.fee, 'fee'),
    walletDelta: {
      lovelace: decimalOrNull(walletDelta.lovelace, 'walletDelta.lovelace'),
      assets:
        walletDelta.assets === null || walletDelta.assets === undefined
          ? null
          : assets(walletDelta.assets, 'walletDelta.assets'),
    },
    mint: assets(raw.mint, 'mint'),
    validity: {
      invalidBefore: decimalOrNull(
        validity.invalidBefore,
        'validity.invalidBefore'
      ),
      invalidHereafter: decimalOrNull(
        validity.invalidHereafter,
        'validity.invalidHereafter'
      ),
    },
  };
}

/** Canonical multiset key list for asset comparisons. */
function assetKeys(
  list: ReadonlyArray<
    { policyId: string; quantity: bigint } & (
      | { assetName: string }
      | { assetNameHex: string }
    )
  >
): string[] {
  return list
    .map((a) => {
      const name = 'assetName' in a ? a.assetName : a.assetNameHex;
      return `${a.policyId.toLowerCase()}/${name.toLowerCase()}:${a.quantity.toString()}`;
    })
    .sort();
}

function sameKeys(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((k, i) => k === b[i]);
}

function sameOutput(
  ours: { addressHex: string; lovelace: bigint; assets: InspectedAsset[] },
  theirs: ApplianceOutput
): boolean {
  return (
    ours.addressHex.toLowerCase() === theirs.address &&
    ours.lovelace === theirs.lovelace &&
    sameKeys(assetKeys(ours.assets), assetKeys(theirs.assets))
  );
}

function inputKeys(
  list: ReadonlyArray<
    { txHash: string; index: number } | { txIdHex: string; index: number }
  >
): string[] {
  return list
    .map(
      (i) =>
        `${('txHash' in i ? i.txHash : i.txIdHex).toLowerCase()}#${i.index}`
    )
    .sort();
}

/**
 * Every disagreement between the appliance summary and the shim's own
 * decode of the same bytes. Empty means the summary describes exactly the
 * transaction that will be signed.
 */
export function applianceSummaryMismatches(
  summary: Cip30ApplianceSummary,
  insp: InspectedTx,
  walletNetworkId: 0 | 1
): string[] {
  const out: string[] = [];
  if (summary.networkId !== walletNetworkId) out.push('network');
  if (summary.isValid !== insp.isValid) out.push('is_valid');
  if (insp.fee === null || summary.fee !== insp.fee) out.push('fee');
  if (
    summary.outputs.length !== insp.outputs.length ||
    !insp.outputs.every((o, i) =>
      sameOutput(o, summary.outputs[i] as ApplianceOutput)
    )
  ) {
    out.push('outputs');
  }
  if (!sameKeys(inputKeys(summary.inputs), inputKeys(insp.inputs)))
    out.push('inputs');
  if (!sameKeys(inputKeys(summary.collateral), inputKeys(insp.collateral)))
    out.push('collateral');
  if (summary.totalCollateral !== insp.totalCollateral)
    out.push('total collateral');
  if (
    (summary.collateralReturn === null) !== (insp.collateralReturn === null) ||
    (summary.collateralReturn &&
      insp.collateralReturn &&
      !sameOutput(insp.collateralReturn, summary.collateralReturn))
  ) {
    out.push('collateral return');
  }
  if (!sameKeys(assetKeys(summary.mint), assetKeys(insp.mint)))
    out.push('mint');
  if (
    summary.validity.invalidBefore !== insp.invalidBefore ||
    summary.validity.invalidHereafter !== insp.invalidHereafter
  ) {
    out.push('validity interval');
  }
  return out;
}

function signed(value: bigint): string {
  return value > BigInt(0) ? `+${value.toString()}` : value.toString();
}

function signedAda(value: bigint): string {
  return value > BigInt(0) ? `+${formatAda(value)}` : formatAda(value);
}

/**
 * Operator-facing lines for a cross-checked appliance summary: every output
 * tagged own/external, the fee, the wallet's net change (or "unknown" when
 * inputs could not be resolved), collateral at risk, mint/burn, `is_valid`
 * and the validity interval. Call only after `applianceSummaryMismatches`
 * returned no findings; addresses are rendered from the decoded bytes.
 */
export function summarizeApplianceSummary(
  summary: Cip30ApplianceSummary,
  insp: InspectedTx
): string[] {
  const lines: string[] = [];
  const ownInputs = summary.inputs.filter((i) => i.own).length;
  lines.push(
    `Inputs: ${summary.inputs.length} (${ownInputs} from this wallet) · Outputs: ${summary.outputs.length}`
  );
  summary.outputs.forEach((out, i) => {
    const address = formatAddress(
      (insp.outputs[i] as { addressHex: string }).addressHex
    );
    lines.push(
      `Output ${i}: ${formatAda(out.lovelace)} → ${address} (${out.own ? 'this wallet' : 'external'})`
    );
    out.assets.forEach((a) => {
      lines.push(
        `  asset ${assetLabel(a.policyId, a.assetName)}: ${a.quantity.toString()}`
      );
    });
  });
  lines.push(`Fee: ${formatAda(summary.fee)}`);
  if (summary.resolved && summary.walletDelta.lovelace !== null) {
    lines.push(
      `Wallet balance change: ${signedAda(summary.walletDelta.lovelace)}`
    );
    (summary.walletDelta.assets || []).forEach((a) => {
      lines.push(
        `Wallet asset change: ${signed(a.quantity)} × ${assetLabel(a.policyId, a.assetName)}`
      );
    });
  } else {
    lines.push(
      'Wallet balance change: unknown — the inputs could not be resolved against this wallet.'
    );
  }
  if (summary.collateral.length > 0) {
    lines.push(
      summary.collateralAtRisk !== null
        ? `Collateral at risk: ${formatAda(summary.collateralAtRisk)}`
        : 'Collateral at risk: unknown'
    );
    summary.collateral.forEach((c, i) => {
      const value = c.lovelace !== null ? `, ${formatAda(c.lovelace)}` : '';
      lines.push(
        `Collateral input ${i}: ${c.txHash}#${c.index} (${c.own ? 'this wallet' : 'external'}${value})`
      );
    });
  }
  // Collateral totals/return, mint/burn, is_valid and validity come from the
  // decoded bytes (already verified equal to the summary).
  lines.push(
    ...summarizeCollateralAndMint(insp).filter(
      (line) => !line.startsWith('Collateral input ')
    )
  );
  // Votes, certificates, proposals, withdrawals and required signers are not
  // part of the appliance summary: always from the decoded bytes.
  lines.push(...summarizeGovernance(insp));
  return lines;
}
