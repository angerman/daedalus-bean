/* Daedalus Bean extension packager + verifier. Run with:
 *   node extension/daedalus-bean-bridge/package.mjs [--out <dir>]
 *
 * Builds reproducible MV3 packages (deterministic stored-zip: sorted
 * entries, fixed timestamps, no compression variance):
 *   daedalus-bean-bridge-chrome.zip    (manifest.json w/ service_worker)
 *   daedalus-bean-bridge-firefox.zip   (manifest.firefox.json as manifest.json)
 *
 * Firefox release distribution additionally requires Mozilla signing
 * (https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/);
 * the zip here is the exact unsigned submission artifact (rename to .xpi
 * only after signing). Chrome Web Store takes the chrome zip as-is.
 *
 * Verification runs on every invocation and fails non-zero when any check
 * fails: manifest shape per browser, minimal permissions, required files
 * present, dev-only files excluded, provider surface (apiVersion '1',
 * supportedExtensions, CIP-95 namespace) detected in sources.
 */
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = dirname(fileURLToPath(import.meta.url));
const OUT = resolve(process.argv.includes('--out')
  ? process.argv[process.argv.indexOf('--out') + 1]
  : join(DIR, 'dist'));
const VERSION = '0.1.0';

const RUNTIME_FILES = [
  'inpage.js',
  'content.js',
  'background.js',
  'popup.html',
  'popup.css',
  'popup.js',
  'icon16.png',
  'icon48.png',
  'icon128.png',
  'icon.svg',
];

const failures = [];
function check(cond, message) {
  if (!cond) failures.push(message);
  return cond;
}

/* Deterministic stored (no-compression) ZIP writer: sorted names, fixed
 * DOS timestamp (2026-01-01), Unix perms 644. CRC32 + SHA-256 printed. */
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function buildZip(entries) {
  const names = [...entries.keys()].sort();
  const chunks = [];
  const central = [];
  let offset = 0;
  for (const name of names) {
    const data = entries.get(name);
    const nameBytes = Buffer.from(name);
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(0, 6);
    header.writeUInt16LE(0, 8); // stored
    header.writeUInt16LE(0, 10); // 2026-01-01 00:00:00 DOS
    header.writeUInt16LE(0x5c21, 12);
    header.writeUInt32LE(crc32(data), 14);
    header.writeUInt32LE(data.length, 18);
    header.writeUInt32LE(data.length, 22);
    header.writeUInt16LE(nameBytes.length, 26);
    header.writeUInt16LE(0, 28);
    chunks.push(header, nameBytes, data);
    central.push({ nameBytes, crc: crc32(data), size: data.length, offset });
    offset += header.length + nameBytes.length + data.length;
  }
  const centralStart = offset;
  let centralSize = 0;
  for (const e of central) {
    const header = Buffer.alloc(46);
    header.writeUInt32LE(0x02014b50, 0);
    header.writeUInt16LE(0x0314, 4); // Unix, ZIP 2.0
    header.writeUInt16LE(20, 6);
    header.writeUInt16LE(0, 8);
    header.writeUInt16LE(0, 10);
    header.writeUInt16LE(0, 12);
    header.writeUInt16LE(0x5c21, 14);
    header.writeUInt32LE(e.crc, 16);
    header.writeUInt32LE(e.size, 20);
    header.writeUInt32LE(e.size, 24);
    header.writeUInt16LE(e.nameBytes.length, 28);
    header.writeUInt16LE(0, 30);
    header.writeUInt16LE(0, 32);
    header.writeUInt16LE(0, 34);
    header.writeUInt16LE(0, 36);
    header.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    header.writeUInt32LE(e.offset, 42);
    chunks.push(header, e.nameBytes);
    centralSize += header.length + e.nameBytes.length;
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(central.length, 8);
  end.writeUInt16LE(central.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(centralStart, 16);
  chunks.push(end);
  return Buffer.concat(chunks);
}

function parseManifest(file) {
  const raw = readFileSync(join(DIR, file), 'utf8');
  return JSON.parse(raw);
}

function verifyCommon(manifest, label) {
  check(manifest.manifest_version === 3, `${label}: manifest_version must be 3`);
  check(manifest.name === 'Daedalus Bean', `${label}: name must be 'Daedalus Bean'`);
  check(manifest.version === VERSION, `${label}: version must be ${VERSION}`);
  const perms = [...(manifest.permissions ?? []), ...(manifest.host_permissions ?? [])];
  check(!perms.includes('<all_urls>'), `${label}: must not request <all_urls>`);
  check(!('host_permissions' in manifest), `${label}: host access must stay optional/per-origin`);
  check(!JSON.stringify(perms).includes('<all_urls>'), `${label}: no broad host pattern`);
  for (const f of RUNTIME_FILES) {
    try {
      readFileSync(join(DIR, f));
    } catch {
      check(false, `${label}: missing runtime file ${f}`);
    }
  }
}

function verifySources() {
  const inpage = readFileSync(join(DIR, 'inpage.js'), 'utf8');
  check(inpage.includes("apiVersion: '1'"), 'inpage.js must advertise apiVersion 1');
  check(inpage.includes('supportedExtensions'), 'inpage.js must advertise supportedExtensions');
  check(inpage.includes('cip: 95'), 'inpage.js must support cip 95');
  check(inpage.includes('getExtensions'), 'inpage.js must implement api.getExtensions()');
  check(inpage.includes('api.cip95'), 'inpage.js must expose the api.cip95 namespace');
  check(inpage.includes('cip95.getPubDRepKey'), 'inpage.js must implement cip95.getPubDRepKey');
  check(inpage.includes('cip95.signData'), 'inpage.js must implement cip95.signData');
  const content = readFileSync(join(DIR, 'content.js'), 'utf8');
  for (const m of ['getExtensions', 'cip95.getPubDRepKey', 'cip95.signData', 'cip95.getRegisteredPubStakeKeys']) {
    check(content.includes(`'${m}'`), `content.js allowlist must include ${m}`);
  }
  const background = readFileSync(join(DIR, 'background.js'), 'utf8');
  check(background.includes('SUPPORTED_EXTENSIONS'), 'background.js must define SUPPORTED_EXTENSIONS');
  check(background.includes('negotiateExtensions'), 'background.js must negotiate enable() extensions');
  check(background.includes("DataSignError', 3"), 'background.js signData decline must be DataSignError 3');
  check(background.includes("APIError', -1, info"), 'background.js invalidRequest must be APIError -1');
}

function makePackage(manifest, archiveName) {
  const entries = new Map();
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2) + '\n');
  entries.set('manifest.json', manifestBytes);
  for (const f of RUNTIME_FILES) entries.set(f, readFileSync(join(DIR, f)));
  mkdirSync(OUT, { recursive: true });
  const outPath = join(OUT, archiveName);
  const bytes = buildZip(entries);
  writeFileSync(outPath, bytes);
  const sha = createHash('sha256').update(bytes).digest('hex');
  return { outPath, bytes: bytes.length, sha, files: [...entries.keys()].sort() };
}

verifySources();

const chromeManifest = parseManifest('manifest.json');
check(chromeManifest.background?.service_worker === 'background.js', 'chrome: background.service_worker must be background.js');

const firefoxManifest = parseManifest('manifest.firefox.json');
check(Array.isArray(firefoxManifest.background?.scripts), 'firefox: background.scripts must be an array');
check(firefoxManifest.background?.scripts?.includes('background.js'), 'firefox: background.scripts must include background.js');
check(typeof firefoxManifest.browser_specific_settings?.gecko?.id === 'string', 'firefox: gecko id required for signing');
check(!('service_worker' in (firefoxManifest.background ?? {})), 'firefox: must not declare a service worker');

verifyCommon(chromeManifest, 'chrome');
/* The firefox manifest ships verbatim (background.scripts + gecko id
 * for Mozilla signing); only the filename becomes manifest.json. */
verifyCommon(firefoxManifest, 'firefox');

if (failures.length > 0) {
  console.error('PACKAGE VERIFICATION FAILED:');
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}

const chrome = makePackage(chromeManifest, 'daedalus-bean-bridge-chrome.zip');
const firefox = makePackage(firefoxManifest, 'daedalus-bean-bridge-firefox.zip');
for (const p of [chrome, firefox]) {
  console.log(`${p.outPath}`);
  console.log(`  files: ${p.files.length} (${p.files.join(', ')})`);
  console.log(`  bytes: ${p.bytes}  sha256: ${p.sha}`);
}
console.log('extension packaging + verification: OK');
