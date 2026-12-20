import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  scanVirtualFiles,
  sha256Hex,
  listZipEntries,
  hasApkSigningBlock,
  parseAaptXmltree,
} from '../core/scanner.js';

test('sha256Hex matches published test vectors', () => {
  assert.equal(
    sha256Hex(''),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  );
  assert.equal(
    sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  );
  assert.equal(
    sha256Hex('The quick brown fox jumps over the lazy dog'),
    'd7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592',
  );
});

test('virtual scan flags a bad in-memory project (companion path)', () => {
  const files = new Map([
    ['package.json', { text: JSON.stringify({ name: 'bad', version: '1.0.0', dependencies: {} }) }],
    ['app.json', {
      text: JSON.stringify({
        expo: {
          name: 'Bad', version: '1.0.0', icon: './assets/icon.png',
          android: { package: 'com.anonymous.badapp', versionCode: 0 },
        },
      }),
    }],
    ['.env', { text: 'EXPO_PUBLIC_HELIUS_RPC_URL=https://mainnet.helius-rpc.com/?api-key=demo-key-1234567890\n' }],
    ['src/index.ts', { text: 'export const x = 1;\n' }],
  ]);
  const report = scanVirtualFiles(files, { rootName: 'bad-zip' });
  const ids = new Set(report.findings.map((f) => f.id));
  for (const id of ['CFG002', 'CFG003', 'CFG004', 'DEP001', 'SEC001']) {
    assert.ok(ids.has(id), `missing ${id}; got ${[...ids].join(', ')}`);
  }
  assert.equal(report.root, 'bad-zip');
  assert.match(report.digest, /^[0-9a-f]{64}$/);
});

test('virtual scan passes a clean in-memory project and handles a Uint8Array APK', () => {
  const png = new Uint8Array(24);
  png.set([137, 80, 78, 71, 13, 10, 26, 10], 0);
  png.set([0, 0, 0, 13], 8);
  png.set([73, 72, 68, 82], 12); // IHDR
  const view = new DataView(png.buffer);
  view.setUint32(16, 512);
  view.setUint32(20, 512);
  const files = new Map([
    ['package.json', {
      text: JSON.stringify({
        name: 'good', version: '1.0.0',
        dependencies: { '@wallet-ui/react-native-kit': '^4.0.0' },
      }),
    }],
    ['app.json', {
      text: JSON.stringify({
        expo: {
          name: 'Good', version: '1.0.0', scheme: 'goodapp', icon: './assets/icon.png',
          android: { package: 'io.shipcheck.goodapp', versionCode: 1 },
        },
      }),
    }],
    ['assets/icon.png', { text: null, bytes: png }],
    ['src/index.ts', { text: 'export const y = 2;\n' }],
  ]);
  const report = scanVirtualFiles(files, { rootName: 'good-zip' });
  assert.equal(report.summary.errors, 0, JSON.stringify(report.findings, null, 2));
  assert.equal(report.summary.warnings, 0, JSON.stringify(report.findings, null, 2));

  // listZipEntries accepts a plain Uint8Array (companion feeds JSZip bytes).
  assert.throws(() => listZipEntries(new Uint8Array([1, 2, 3])), /End of central directory/);
});

test('virtual APK scan warns when no aapt dump is available (on-device path)', () => {
  const files = new Map([
    ['package.json', { text: JSON.stringify({ name: 'good', version: '1.0.0', dependencies: { '@wallet-ui/react-native-kit': '^4.0.0' } }) }],
    ['app.json', {
      text: JSON.stringify({
        expo: {
          name: 'Good', version: '1.0.0', scheme: 'goodapp',
          android: { package: 'io.shipcheck.goodapp', versionCode: 1 },
        },
      }),
    }],
  ]);
  const report = scanVirtualFiles(files, {
    rootName: 'good-zip',
    apkName: 'missing.apk',
    apkBytes: null,
  });
  const ids = new Set(report.findings.map((f) => f.id));
  assert.ok(ids.has('APK000'));
  assert.equal(report.apk.entries, 0);
});

test('parseAaptXmltree handles aapt2 output format', () => {
  const sample = [
    'N: android=http://schemas.android.com/apk/res/android (line=2)',
    '  E: manifest (line=2)',
    '    A: package="io.shipcheck.companion" (Raw: "io.shipcheck.companion")',
    '      E: uses-permission (line=15)',
    '        A: http://schemas.android.com/apk/res/android:name(0x01010003)="android.permission.SYSTEM_ALERT_WINDOW" (Raw: "android.permission.SYSTEM_ALERT_WINDOW")',
    '      E: application (line=20)',
    '        A: http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=true',
    '        A: http://schemas.android.com/apk/res/android:usesCleartextTraffic(0x010104ec)=false',
    '                A: http://schemas.android.com/apk/res/android:scheme(0x01010027)="solana-wallet" (Raw: "solana-wallet")',
  ].join('\n');
  const parsed = parseAaptXmltree(sample);
  assert.equal(parsed.packageName, 'io.shipcheck.companion');
  assert.deepEqual(parsed.permissions, ['SYSTEM_ALERT_WINDOW']);
  assert.deepEqual(parsed.schemes, ['solana-wallet']);
  assert.equal(parsed.debuggable, true);
  assert.equal(parsed.cleartext, false);
});

test('hasApkSigningBlock detects the v2 signing block and clears APK002', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipcheck-sig-'));
  fs.writeFileSync(path.join(dir, 'AndroidManifest.xml'), '<manifest/>');
  fs.writeFileSync(path.join(dir, 'classes.dex'), 'dex');
  const zipPath = path.join(dir, 'fixture.apk');
  execFileSync('zip', ['-q', '-j', zipPath, path.join(dir, 'AndroidManifest.xml'), path.join(dir, 'classes.dex')]);
  const original = fs.readFileSync(zipPath);
  assert.equal(hasApkSigningBlock(original), false);

  // Insert the 16-byte signing-block magic immediately before the central
  // directory and fix the EOCD central-directory offset, mimicking a
  // v2-signed APK's layout (listZipEntries must still work).
  let eocd = -1;
  for (let i = original.length - 22; i >= 0; i--) {
    if (original.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  assert.ok(eocd > 0);
  const cdOffset = original.readUInt32LE(eocd + 16);
  const magic = Buffer.from('APK Sig Block 42', 'ascii');
  const signed = Buffer.concat([
    original.subarray(0, cdOffset),
    magic,
    original.subarray(cdOffset),
  ]);
  signed.writeUInt32LE(cdOffset + 16, eocd + 16 + 16);
  assert.equal(hasApkSigningBlock(signed), true);
  assert.deepEqual(listZipEntries(signed).sort(), ['AndroidManifest.xml', 'classes.dex']);

  const report = scanVirtualFiles(new Map(), {
    apkBytes: signed,
    apkName: 'fixture.apk',
    rootName: 'fixture',
  });
  const ids = new Set(report.findings.map((f) => f.id));
  assert.ok(!ids.has('APK002'), `APK002 still raised; got ${[...ids].join(', ')}`);
});
