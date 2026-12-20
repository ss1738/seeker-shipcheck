import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scanProject, listZipEntries, parseAaptXmltree } from '../src/scan.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const toolRoot = path.join(here, '..');
const bin = path.join(toolRoot, 'bin', 'shipcheck.mjs');
const goodApp = path.join(toolRoot, 'examples', 'good-app');
const badApp = path.join(toolRoot, 'examples', 'bad-app');

function runCli(args) {
  return spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8' });
}

test('good example passes with no errors and a digest', () => {
  const report = scanProject(goodApp);
  assert.equal(report.summary.errors, 0, JSON.stringify(report.findings, null, 2));
  assert.equal(report.summary.warnings, 0, JSON.stringify(report.findings, null, 2));
  assert.match(report.digest, /^[0-9a-f]{64}$/);
  const cli = runCli([goodApp]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
});

test('bad example fails with the expected finding ids', () => {
  const report = scanProject(badApp);
  const ids = new Set(report.findings.map((f) => f.id));
  for (const id of ['CFG002', 'CFG003', 'CFG004', 'DEP001', 'SEC001', 'SEC004', 'MAN001', 'SGT001', 'SIWS001']) {
    assert.ok(ids.has(id), `missing ${id}; got ${[...ids].join(', ')}`);
  }
  assert.ok(report.summary.errors >= 4, JSON.stringify(report.summary));
  const cli = runCli([badApp]);
  assert.equal(cli.status, 1, cli.stdout + cli.stderr);
  const json = runCli([badApp, '--json']);
  assert.equal(json.status, 1);
  const parsed = JSON.parse(json.stdout);
  assert.equal(parsed.tool, 'seeker-shipcheck');
  assert.ok(parsed.findings.length >= 8);
});

test('--strict turns warnings into a failure', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipcheck-warn-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({
    name: 'warn-only', private: true, version: '1.0.0', dependencies: {},
  }));
  fs.writeFileSync(path.join(dir, 'app.json'), JSON.stringify({
    expo: {
      name: 'Warn Only', slug: 'warn-only', version: '1.0.0', scheme: 'warnonly',
      icon: './icon.png',
      android: { package: 'io.shipcheck.warnonly', versionCode: 1 },
    },
  }));
  // Minimal valid PNG header region is enough for the dimension check path,
  // but write a real 512x512 IHDR with correct signature.
  const png = Buffer.alloc(33);
  png.writeUInt32BE(13, 0);
  png.write('IHDR', 4, 'ascii');
  png.writeUInt32BE(512, 16);
  png.writeUInt32BE(512, 20);
  png.set([137, 80, 78, 71, 13, 10, 26, 10], 0);
  fs.writeFileSync(path.join(dir, 'icon.png'), png);
  const relaxed = runCli([dir]);
  assert.equal(relaxed.status, 0, relaxed.stdout + relaxed.stderr);
  const strict = runCli([dir, '--strict']);
  assert.equal(strict.status, 1, strict.stdout + strict.stderr);
});

test('unknown directory exits 2', () => {
  const cli = runCli([path.join(os.tmpdir(), 'definitely-missing-shipcheck-dir')]);
  assert.equal(cli.status, 2);
  assert.match(cli.stderr, /shipcheck:/);
});

test('listZipEntries reads a real zip archive', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipcheck-zip-'));
  fs.writeFileSync(path.join(dir, 'AndroidManifest.xml'), '<manifest/>');
  fs.writeFileSync(path.join(dir, 'classes.dex'), 'dex');
  const zipPath = path.join(dir, 'fixture.apk');
  execFileSync('zip', ['-q', '-j', zipPath, path.join(dir, 'AndroidManifest.xml'), path.join(dir, 'classes.dex')]);
  const names = listZipEntries(fs.readFileSync(zipPath));
  assert.ok(names.includes('AndroidManifest.xml'));
  assert.ok(names.includes('classes.dex'));
});

test('APK structure check warns on unsigned, non-arm64 fixture', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipcheck-apk-'));
  fs.writeFileSync(path.join(dir, 'AndroidManifest.xml'), '<manifest/>');
  fs.writeFileSync(path.join(dir, 'classes.dex'), 'dex');
  const zipPath = path.join(dir, 'fixture.apk');
  execFileSync('zip', ['-q', '-j', zipPath, path.join(dir, 'AndroidManifest.xml'), path.join(dir, 'classes.dex')]);
  const report = scanProject(goodApp, { apk: zipPath });
  const ids = new Set(report.findings.map((f) => f.id));
  assert.ok(ids.has('APK002'), `missing APK002; got ${[...ids].join(', ')}`);
  assert.ok(ids.has('APK004'), `missing APK004; got ${[...ids].join(', ')}`);
  assert.equal(report.apk.entries, 2);
});

test('parseAaptXmltree extracts package, permissions, schemes, and booleans', () => {
  const sample = [
    'N: android=http://schemas.android.com/apk/res/android',
    '  E: manifest (line=1)',
    '    A: android:versionCode(0x0101021b)=(type 0x10)0x1',
    '    A: package="com.example.demo" (Raw: "com.example.demo")',
    '    E: uses-permission (line=2)',
    '      A: android:name="android.permission.SEND_SMS" (Raw: "android.permission.SEND_SMS")',
    '    E: application (line=3)',
    '      A: android:debuggable(0x0101000f)=(type 0x12)0x1',
    '      A: android:usesCleartextTraffic(0x0101040b)=(type 0x12)0x0',
    '          A: android:scheme="solana-wallet" (Raw: "solana-wallet")',
  ].join('\n');
  const parsed = parseAaptXmltree(sample);
  assert.equal(parsed.packageName, 'com.example.demo');
  assert.deepEqual(parsed.permissions, ['SEND_SMS']);
  assert.deepEqual(parsed.schemes, ['solana-wallet']);
  assert.equal(parsed.debuggable, true);
  assert.equal(parsed.cleartext, false);
});
