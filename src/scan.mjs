// Node CLI wrapper: builds a virtual file map from disk and delegates all
// checks to the environment-agnostic core in ../core/scanner.js (shared with
// the Android companion app). Adds only filesystem walking and the optional
// aapt/aapt2 binary-manifest dump, which the companion cannot run on device.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  scanVirtualFiles,
  isTextPath,
  TOOL_NAME,
  TOOL_VERSION,
} from '../core/scanner.js';

export { listZipEntries, parseAaptXmltree, formatMarkdown, sha256Hex } from '../core/scanner.js';
export { TOOL_NAME, TOOL_VERSION };

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '.expo', '.next',
  'Pods', 'DerivedData', 'coverage', '.turbo',
]);
const MAX_FILE_BYTES = 1_000_000;
const MAX_PNG_BYTES = 4_000_000;

function walk(root) {
  const out = [];
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (SKIP_DIRS.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) stack.push(full);
      else if (e.isFile()) out.push(full);
    }
  }
  return out.sort();
}

function tryAaptDump(apkPath) {
  let sawBinary = false;
  // aapt2 and legacy aapt use different argument orders:
  //   aapt2 dump xmltree --file AndroidManifest.xml app.apk
  //   aapt  dump xmltree app.apk AndroidManifest.xml
  const attempts = [
    ['aapt2', ['dump', 'xmltree', '--file', 'AndroidManifest.xml', apkPath]],
    ['aapt', ['dump', 'xmltree', apkPath, 'AndroidManifest.xml']],
  ];
  for (const [cmd, args] of attempts) {
    try {
      const out = execFileSync(cmd, args, {
        encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'pipe'],
      });
      return { text: out, missingTool: false };
    } catch (e) {
      if (e && e.code === 'ENOENT') { sawBinary = true; continue; }
      return { text: null, missingTool: false, error: String(e?.message || e).slice(0, 200) };
    }
  }
  return { text: null, missingTool: sawBinary };
}

export function scanProject(rootArg, options = {}) {
  const root = path.resolve(rootArg || '.');
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new Error(`Project directory not found: ${rootArg}`);
  }
  const files = new Map();
  for (const full of walk(root)) {
    const rel = path.relative(root, full).split(path.sep).join('/');
    let size = 0;
    try { size = fs.statSync(full).size; } catch { continue; }
    if (isTextPath(rel) && size <= MAX_FILE_BYTES) {
      files.set(rel, { text: fs.readFileSync(full, 'utf8') });
    } else if (rel.toLowerCase().endsWith('.png') && size <= MAX_PNG_BYTES) {
      files.set(rel, { text: null, bytes: new Uint8Array(fs.readFileSync(full)) });
    } else {
      files.set(rel, { text: null, bytes: null });
    }
  }

  let apkBytes = null;
  let apkName = null;
  let apkManifestText = null;
  if (options.apk) {
    const apkPath = path.resolve(options.apk);
    apkName = path.basename(apkPath);
    if (fs.existsSync(apkPath)) {
      apkBytes = new Uint8Array(fs.readFileSync(apkPath));
      const dump = tryAaptDump(apkPath);
      apkManifestText = dump.text ?? null;
      if (dump.error) {
        // Core emits APK005 when no dump text is supplied; the specific
        // aapt failure is CLI-diagnosable via the same warning path.
        apkManifestText = null;
      }
      void dump.missingTool;
    }
  }

  return scanVirtualFiles(files, {
    apkBytes,
    apkName,
    apkManifestText,
    rootName: path.basename(root),
  });
}
