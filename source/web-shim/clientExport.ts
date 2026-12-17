import type { CsvRecord } from '../common/types/csv-request.types';
import type { GenerateCsvParams } from '../common/types/csv-request.types';
import type { GenerateQRCodeParams } from '../common/types/save-qrCode.types';
import type { GenerateAddressPDFParams } from '../common/types/address-pdf-request.types';
import type { GenerateVotingPDFParams } from '../common/types/voting-pdf-request.types';
import type { GeneratePaperWalletParams } from '../common/types/paper-wallet-request.types';
import type { FileDialogRequestParams } from '../common/types/file-dialog.types';

function basename(filePath: string, fallback: string): string {
  const parts = String(filePath || '').split(/[\\/]/);
  const name = parts[parts.length - 1];
  return name || fallback;
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadBlob(blob: Blob, filename: string): void {
  triggerDownload(blob, filename);
}

function csvCell(value: string): string {
  if (/[",\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

export function buildCsv(fileContent: Array<CsvRecord>): string {
  return fileContent.map((row) => row.map(csvCell).join(',')).join('\n');
}

export async function exportCsv(params: GenerateCsvParams): Promise<void> {
  const csv = buildCsv(params.fileContent || []);
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
  triggerDownload(blob, basename(params.filePath, 'export.csv'));
}

function renderQrSvg(address: string): string {
  // Placeholder SVG card; a real QR matrix is generated client-side in
  // Phase 4 once the hardware-wallet / QR pipeline lands.
  const safe = address.replace(/[<>&"]/g, '');
  return `<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256"><rect width="256" height="256" fill="#fff"/><text x="128" y="128" font-family="monospace" font-size="10" text-anchor="middle" fill="#000">${safe}</text></svg>`;
}

export async function exportQrCode(
  params: GenerateQRCodeParams
): Promise<void> {
  const svg = renderQrSvg(params.address || '');
  const blob = new Blob([svg], { type: 'image/svg+xml;charset=utf-8' });
  triggerDownload(blob, basename(params.filePath, 'qrcode.svg'));
}

/**
 * Minimal single-page PDF writer for plain-text exports. Not a substitute
 * for the Electron pdfkit pipeline; it emits Latin-1 printable text only.
 */
function escapePdfText(text: string): string {
  return String(text)
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)')
    .replace(/[^\x20-\x7e]/g, '?');
}

function buildTextPdf(lines: Array<string>): Blob {
  const stream = lines
    .slice(0, 60)
    .map((line, index) => {
      const y = 780 - index * 14;
      return `BT /F1 10 Tf 40 ${y} Td (${escapePdfText(line)}) Tj ET`;
    })
    .join('\n');
  const objects: Array<string> = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
    `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`,
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
  ];
  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  objects.forEach((body, index) => {
    offsets.push(pdf.length);
    pdf += `${index + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xrefAt = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefAt}\n%%EOF`;
  return new Blob([pdf], { type: 'application/pdf' });
}

export async function exportAddressPdf(
  params: GenerateAddressPDFParams
): Promise<void> {
  const blob = buildTextPdf([
    params.title || 'Address',
    '',
    `Address: ${params.address}`,
    `Network: ${params.networkLabel || params.networkName || ''}`,
    `Date: ${params.creationDate}`,
    `Author: ${params.author}`,
    params.noteLabel ? `${params.noteLabel}: ${params.note || ''}` : '',
  ]);
  triggerDownload(blob, basename(params.filePath, 'address.pdf'));
}

export async function exportVotingPdf(
  params: GenerateVotingPDFParams
): Promise<void> {
  const blob = buildTextPdf([
    params.title || 'Voting',
    '',
    `Wallet: ${params.walletName}`,
    `Network: ${params.networkLabel || params.networkName || ''}`,
    `Date: ${params.creationDate}`,
    `Author: ${params.author}`,
  ]);
  triggerDownload(blob, basename(params.filePath, 'voting.pdf'));
}

export async function exportPaperWalletPdf(
  params: GeneratePaperWalletParams
): Promise<void> {
  const blob = buildTextPdf([
    'Paper Wallet',
    '',
    params.messages?.walletAddressLabel || 'Wallet Address',
    params.address,
    '',
    params.messages?.recoveryPhraseLabel || 'Recovery Phrase',
    (params.mnemonics || []).join(' '),
    '',
    params.messages?.infoTitle || '',
    params.messages?.infoAuthor || '',
  ]);
  triggerDownload(blob, basename(params.filePath, 'paper-wallet.pdf'));
}

export function downloadText(filename: string, text: string): void {
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  triggerDownload(blob, filename);
}

export async function downloadLogsTarball(): Promise<void> {
  const response = await fetch('/api/bridge/logs.tar.gz', {
    headers: { 'X-Daedalus-Request': '1' },
    credentials: 'same-origin',
  });
  if (!response.ok) {
    throw new Error(`Logs download failed (${response.status})`);
  }
  const blob = await response.blob();
  triggerDownload(blob, 'logs.tar.gz');
}

export async function openFileViaDialog(
  params: FileDialogRequestParams
): Promise<{ canceled: boolean; filePaths: string[] }> {
  const input = document.createElement('input');
  input.type = 'file';
  if (params.filters && params.filters.length > 0) {
    const exts = params.filters.flatMap((filter) =>
      (filter.extensions || []).map((ext) => `.${ext}`)
    );
    input.accept = Array.from(new Set(exts)).join(',');
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      cleanup();
      resolve({ canceled: true, filePaths: [] });
    }, 120000);
    const cleanup = (): void => {
      clearTimeout(timer);
      input.removeEventListener('change', onChange);
      if (input.parentNode) {
        input.parentNode.removeChild(input);
      }
    };
    const onChange = (): void => {
      const filePaths = Array.from(input.files || []).map(
        (file) => file.name
      );
      cleanup();
      resolve({ canceled: filePaths.length === 0, filePaths });
    };
    input.addEventListener('change', onChange);
    document.body.appendChild(input);
    input.click();
  });
}
