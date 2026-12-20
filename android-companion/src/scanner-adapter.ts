import JSZip from 'jszip';
import { File } from 'expo-file-system';
import * as LegacyFS from 'expo-file-system/legacy';
import * as Sharing from 'expo-sharing';
import {
  scanVirtualFiles,
  isTextPath,
  type ShipCheckReport,
  type VirtualFileEntry,
} from '../../core/scanner';

const MAX_FILES = 2000;
const MAX_TEXT_CHARS = 1_000_000; // mirrors the CLI per-file cap
const SKIP_SEGMENTS = new Set(['node_modules', '.git', '.expo', 'dist', 'build', '__MACOSX']);

async function readUriBytes(uri: string): Promise<Uint8Array> {
  const file = new File(uri);
  const buffer = await file.arrayBuffer();
  return new Uint8Array(buffer);
}

function detectCommonRoot(names: string[]): string {
  const files = names.filter((n) => !n.endsWith('/'));
  if (files.some((n) => n === 'package.json' || n === 'app.json' || n === 'app.config.json')) {
    return '';
  }
  const firstSegments = new Set(files.map((n) => n.split('/')[0]));
  if (firstSegments.size === 1) {
    const only = [...firstSegments][0];
    return `${only}/`;
  }
  return '';
}

async function zipBytesToFileMap(bytes: Uint8Array): Promise<Map<string, VirtualFileEntry>> {
  const zip = await JSZip.loadAsync(bytes);
  const names = Object.keys(zip.files);
  const rootPrefix = detectCommonRoot(names);
  const map = new Map<string, VirtualFileEntry>();
  let count = 0;
  for (const name of names) {
    const entry = zip.files[name];
    if (entry.dir) continue;
    const rel = name.startsWith(rootPrefix) ? name.slice(rootPrefix.length) : name;
    if (!rel || rel.split('/').some((seg) => SKIP_SEGMENTS.has(seg))) continue;
    count++;
    if (count > MAX_FILES) {
      throw new Error(`Archive has more than ${MAX_FILES} scannable files. Export a leaner project folder (exclude node_modules and build output), like the CLI expects.`);
    }
    if (isTextPath(rel)) {
      const text = await entry.async('string');
      map.set(rel, { text: text.length <= MAX_TEXT_CHARS ? text : null });
    } else if (rel.toLowerCase().endsWith('.png')) {
      const pngBytes = await entry.async('uint8array');
      map.set(rel, { text: null, bytes: pngBytes });
    } else {
      map.set(rel, { text: null, bytes: null });
    }
  }
  return map;
}

export async function scanPickedFile(
  uri: string,
  name: string,
): Promise<ShipCheckReport> {
  const bytes = await readUriBytes(uri);
  const lower = name.toLowerCase();
  if (lower.endsWith('.apk')) {
    // On-device there is no aapt/aapt2, so the binary manifest is reported
    // as not inspected (APK005) and only structure/signature/arm64 run.
    return scanVirtualFiles(new Map(), {
      apkBytes: bytes,
      apkName: name,
      rootName: name,
    });
  }
  const files = await zipBytesToFileMap(bytes);
  return scanVirtualFiles(files, { rootName: name });
}

export function buildAttestationMessage(report: ShipCheckReport): { message: string; bytes: Uint8Array } {
  const message = [
    'Seeker ShipCheck report attestation',
    `root: ${report.root}`,
    `digest: ${report.digest}`,
    `errors: ${report.summary.errors}`,
    `warnings: ${report.summary.warnings}`,
    `scannedAt: ${report.scannedAt}`,
  ].join('\n');
  return { message, bytes: textToBytes(message) };
}

export async function exportReport(
  report: ShipCheckReport,
  attestation?: { digest: string; signatureHex: string; walletAddress: string },
): Promise<string> {
  const cacheDir = LegacyFS.cacheDirectory;
  if (!cacheDir) throw new Error('No cache directory available for the export file.');
  const uri = `${cacheDir}shipcheck-report.json`;
  const payload = {
    ...report,
    walletAttestation:
      attestation && attestation.digest === report.digest
        ? {
            signedDigest: attestation.digest,
            signatureHex: attestation.signatureHex,
            signer: attestation.walletAddress,
          }
        : undefined,
  };
  await LegacyFS.writeAsStringAsync(uri, JSON.stringify(payload, null, 2));
  if (await Sharing.isAvailableAsync()) {
    await Sharing.shareAsync(uri, {
      mimeType: 'application/json',
      dialogTitle: 'Seeker ShipCheck report',
      UTI: 'public.json',
    });
  }
  return uri;
}

export function bytesToHex(bytes: ArrayLike<number>): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] & 0xff).toString(16).padStart(2, '0');
  }
  return out;
}

export function textToBytes(text: string): Uint8Array {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(text);
  }
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    let cp = text.codePointAt(i) ?? 0;
    if (cp > 0xffff) i++;
    if (cp < 0x80) out.push(cp);
    else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return Uint8Array.from(out);
}
