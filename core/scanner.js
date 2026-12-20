// Environment-agnostic ShipCheck core: no fs, path, crypto, or child_process.
// Used by the Node CLI (src/scan.mjs builds a virtual file map from disk) and
// by the Android companion app (src/scanner-adapter.ts builds the same map
// from a picked ZIP/APK). Findings, digest, and exit semantics are identical.

export const TOOL_NAME = 'seeker-shipcheck';
export const TOOL_VERSION = '0.1.0';

const TEXT_EXTS = new Set([
  '.json', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs',
  '.xml', '.kt', '.java', '.gradle', '.env', '.txt', '.md',
]);
const MWA_PACKAGES = [
  '@wallet-ui/react-native-kit',
  '@solana-mobile/mobile-wallet-adapter',
  '@solana-mobile/mobile-wallet-adapter-protocol',
  '@solana/wallet-adapter-mobile',
];
const DANGEROUS_PERMISSIONS = new Set([
  'SEND_SMS', 'READ_SMS', 'RECEIVE_SMS', 'CALL_PHONE',
  'READ_CONTACTS', 'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES',
  'WRITE_SETTINGS', 'READ_CALL_LOG', 'CAMERA',
]);

export function isTextPath(rel) {
  const base = rel.split('/').pop() || rel;
  if (base.startsWith('.env')) return true;
  const dot = base.lastIndexOf('.');
  return dot > 0 && TEXT_EXTS.has(base.slice(dot).toLowerCase());
}

function utf8Bytes(text) {
  const out = [];
  for (let i = 0; i < text.length; i++) {
    let cp = text.codePointAt(i);
    if (cp > 0xffff) i++; // surrogate pair consumed
    if (cp < 0x80) out.push(cp);
    else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return Uint8Array.from(out);
}

/** Pure-JS SHA-256 (hex) so the same digest works in Node and React Native. */
export function sha256Hex(text) {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  let h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const bytes = utf8Bytes(text);
  const bitLenHi = Math.floor((bytes.length * 8) / 0x100000000);
  const bitLenLo = (bytes.length * 8) >>> 0;
  const paddedLen = (((bytes.length + 9 + 63) >> 6) << 6);
  const msg = new Uint8Array(paddedLen);
  msg.set(bytes);
  msg[bytes.length] = 0x80;
  const view = new DataView(msg.buffer);
  view.setUint32(paddedLen - 8, bitLenHi);
  view.setUint32(paddedLen - 4, bitLenLo);
  const w = new Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let block = 0; block < paddedLen; block += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getInt32(block + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) | 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h = [
      (h[0] + a) | 0, (h[1] + b) | 0, (h[2] + c) | 0, (h[3] + d) | 0,
      (h[4] + e) | 0, (h[5] + f) | 0, (h[6] + g) | 0, (h[7] + hh) | 0,
    ];
  }
  return h.map((x) => (x >>> 0).toString(16).padStart(8, '0')).join('');
}

function decodeBytes(bytes) {
  if (typeof TextDecoder !== 'undefined') {
    return new TextDecoder('utf-8').decode(bytes);
  }
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return s;
}

function findEocd(view, length) {
  const EOCD_SIG = 0x06054b50;
  const maxBack = 65536 + 22;
  for (let i = length - 22; i >= Math.max(0, length - maxBack); i--) {
    if (view.getUint32(i, true) === EOCD_SIG) return i;
  }
  return -1;
}

/**
 * True when the APK carries an APK Signature Scheme v2/v3 signing block
 * (magic "APK Sig Block 42" immediately before the ZIP central directory).
 * Modern APKs signed with v2+ have no META-INF/*.RSA entry, so entry-name
 * checks alone false-positive on correctly signed release APKs.
 */
export function hasApkSigningBlock(input) {
  const buf = input instanceof Uint8Array ? input : new Uint8Array(input);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const eocd = findEocd(view, buf.length);
  if (eocd < 0) return false;
  const cdOffset = view.getUint32(eocd + 16, true);
  if (cdOffset < 16 || cdOffset > buf.length) return false;
  const magic = 'APK Sig Block 42';
  for (let i = 0; i < 16; i++) {
    if (buf[cdOffset - 16 + i] !== magic.charCodeAt(i)) return false;
  }
  return true;
}

/** Minimal ZIP central-directory reader: APK/JAR entry names only. Works on any Uint8Array. */
export function listZipEntries(input) {
  const buf = input instanceof Uint8Array ? input : new Uint8Array(input);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const CENTRAL_SIG = 0x02014b50;
  const eocd = findEocd(view, buf.length);
  if (eocd < 0) throw new Error('End of central directory not found (not a zip/APK?)');
  const total = view.getUint16(eocd + 10, true);
  let p = view.getUint32(eocd + 16, true);
  const names = [];
  for (let n = 0; n < total; n++) {
    if (p + 46 > buf.length || view.getUint32(p, true) !== CENTRAL_SIG) break;
    const nameLen = view.getUint16(p + 28, true);
    const extraLen = view.getUint16(p + 30, true);
    const commentLen = view.getUint16(p + 32, true);
    names.push(decodeBytes(buf.subarray(p + 46, p + 46 + nameLen)));
    p += 46 + nameLen + extraLen + commentLen;
  }
  return names;
}

/** Parse `aapt/aapt2 dump xmltree <apk> AndroidManifest.xml` output (best effort). */
export function parseAaptXmltree(text) {
  const pkg = text.match(/package="([^"]+)"/)?.[1] ?? null;
  const permissions = [...new Set(
    [...text.matchAll(/android\.permission\.([A-Z_]+)/g)].map((m) => m[1]),
  )].sort();
  // Covers both legacy aapt (`android:scheme="x"`) and aapt2
  // (`http://...:scheme(0x01010027)="x"`) renderings.
  const schemes = [...new Set(
    [...text.matchAll(/:scheme(?:\(0x[0-9a-fA-F]+\))?="([^"]+)"/g)].map((m) => m[1]),
  )].sort();
  const boolAttr = (name) => {
    const line = text.split('\n').find((l) => l.includes(name));
    if (!line) return null;
    // aapt2 renders booleans as =true/=false; legacy aapt as (type 0x12)0x1/0x0.
    if (/=\s*"true"/.test(line) || /=true\b/.test(line) || /\)0x1\b/.test(line) || /0xffffffff/i.test(line)) return true;
    if (/=\s*"false"/.test(line) || /=false\b/.test(line) || /\)0x0\b/.test(line)) return false;
    return null;
  };
  return {
    packageName: pkg,
    permissions,
    schemes,
    debuggable: boolAttr('debuggable'),
    cleartext: boolAttr('usesCleartextTraffic'),
  };
}

function pngSizeBytes(bytes) {
  if (!bytes || bytes.length < 24) return null;
  const sig = [137, 80, 78, 71, 13, 10, 26, 10];
  for (let i = 0; i < 8; i++) if (bytes[i] !== sig[i]) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const ihdr = String.fromCharCode(bytes[12], bytes[13], bytes[14], bytes[15]);
  if (ihdr !== 'IHDR') return null;
  return { width: view.getUint32(16), height: view.getUint32(20) };
}

function lineAt(text, index) {
  if (index <= 0) return 1;
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function parseJsonLoose(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/**
 * Scan a virtual file map.
 * @param {Map<string, {text?: string|null, bytes?: Uint8Array|null}>} filesMap
 *   Keys are `/`-separated relative paths. Text entries carry decoded text;
 *   PNG entries should carry bytes for the icon-size check.
 * @param {object} [options]
 * @param {Uint8Array} [options.apkBytes] built APK to inspect structurally
 * @param {string} [options.apkName] display name for APK findings
 * @param {string} [options.apkManifestText] `aapt dump xmltree` text when available
 * @param {string} [options.rootName] display name for the report root
 */
export function scanVirtualFiles(filesMap, options = {}) {
  const files = new Map();
  for (const [key, value] of filesMap.entries()) {
    const rel = key.replace(/\\/g, '/').replace(/^\.\//, '');
    files.set(rel, value ?? {});
  }
  const findings = [];
  const add = (severity, id, message, file = null, line = null) => {
    findings.push({ severity, id, message, file, line });
  };
  const fileSet = new Set(files.keys());
  const readText = (rel) => files.get(rel)?.text ?? null;
  const textFiles = [...files.entries()].filter(([, v]) => v.text != null).map(([k]) => k);

  // ---- package.json / dependencies ----
  let pkg = null;
  if (fileSet.has('package.json')) {
    pkg = parseJsonLoose(readText('package.json') ?? '');
    if (!pkg) add('warn', 'GEN001', 'package.json exists but could not be parsed as JSON.', 'package.json');
  } else {
    add('warn', 'GEN001', 'No package.json found. If this is a native Kotlin app, run the official release check for APK/config validation.', null);
  }
  const deps = {
    ...(pkg?.dependencies ?? {}),
    ...(pkg?.devDependencies ?? {}),
  };
  const hasMwa = MWA_PACKAGES.some((p) => p in deps);
  if (pkg && !hasMwa) {
    add('warn', 'DEP001', 'No Mobile Wallet Adapter client package found (@wallet-ui/react-native-kit or @solana-mobile/mobile-wallet-adapter). Seeker dApps are expected to connect through MWA/Seed Vault.', 'package.json');
  }

  // ---- Expo config ----
  let expo = null;
  let expoFile = null;
  for (const candidate of ['app.json', 'app.config.json']) {
    if (fileSet.has(candidate)) {
      const parsed = parseJsonLoose(readText(candidate) ?? '');
      if (parsed) {
        expo = parsed.expo ?? parsed;
        expoFile = candidate;
      } else {
        add('error', 'CFG000', `${candidate} exists but could not be parsed as JSON.`, candidate);
      }
      break;
    }
  }
  if (!expo) {
    const dyn = ['app.config.ts', 'app.config.js', 'app.config.mjs'].find((f) => fileSet.has(f));
    if (dyn) {
      add('warn', 'CFG006', `Dynamic Expo config (${dyn}) is not evaluated by ShipCheck. Run the official \`solana-mobile release check\` for evaluated config values; ShipCheck still scans dependencies, source, and manifests.`, dyn);
    } else if (pkg) {
      add('warn', 'CFG006', 'No Expo app config found. ShipCheck config checks skipped; native projects should also run the official release check on the built APK.', null);
    }
  } else {
    const android = expo.android ?? {};
    if (!expo.name || typeof expo.name !== 'string') {
      add('error', 'CFG001', 'Expo config has no app name.', expoFile);
    }
    const pkgName = android.package;
    // Segment-based placeholder detection (mirrors the official check's
    // com.anonymous.* rejection without flagging legitimate com.example.* IDs).
    const placeholderSegments = new Set(['anonymous', 'placeholder', 'temp', 'tmp', 'changeme', 'myapp', 'testapp']);
    if (!pkgName || typeof pkgName !== 'string') {
      add('error', 'CFG002', 'Expo config has no android.package. The dApp Store requires a real, permanent application ID.', expoFile);
    } else if (!/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/.test(pkgName)) {
      add('error', 'CFG002', `android.package "${pkgName}" is not a valid reverse-domain application ID.`, expoFile);
    } else if (pkgName.toLowerCase().split('.').some((s) => placeholderSegments.has(s))) {
      add('error', 'CFG002', `android.package "${pkgName}" looks like a template placeholder. Pick the permanent application ID now; it cannot be changed after submission.`, expoFile);
    }
    if (!expo.version || typeof expo.version !== 'string') {
      add('warn', 'CFG007', 'Expo config has no version string.', expoFile);
    }
    if (!Number.isInteger(android.versionCode) || android.versionCode <= 0) {
      add('error', 'CFG003', 'android.versionCode must be a positive whole number.', expoFile);
    }
    if (expo.icon) {
      const iconRel = String(expo.icon).replace(/^\.\//, '');
      if (!fileSet.has(iconRel)) {
        add('error', 'CFG004', `Expo icon "${expo.icon}" does not exist in the project.`, expoFile);
      } else if (iconRel.toLowerCase().endsWith('.png')) {
        const size = pngSizeBytes(files.get(iconRel)?.bytes ?? null);
        if (size && (size.width !== 512 || size.height !== 512)) {
          add('warn', 'CFG005', `App icon is ${size.width}x${size.height}. The dApp Store listing expects a 512x512 icon; export one explicitly to avoid store-side rejection/resampling surprises.`, iconRel);
        }
      }
    } else {
      add('warn', 'CFG004', 'Expo config has no icon. The store listing needs a 512x512 icon asset.', expoFile);
    }
    if (!expo.scheme) {
      add('info', 'CFG008', 'No deep-link scheme in Expo config. Wallet return flows and share links usually need one.', expoFile);
    }
  }

  // ---- Android manifests found in-source (prebuild output) ----
  const manifests = [...files.keys()].filter((rel) => {
    const base = rel.split('/').pop();
    return base === 'AndroidManifest.xml' && !rel.includes('/build/') && !rel.startsWith('build/');
  });
  let manifestHasMwaAssociation = false;
  for (const r of manifests) {
    const text = readText(r);
    if (text == null) continue;
    if (/usesCleartextTraffic\s*=\s*"true"/.test(text)) {
      add('error', 'SEC004', 'usesCleartextTraffic="true" allows plaintext HTTP. Remove it; RPC and wallet traffic must be HTTPS.', r);
    }
    if (/android:debuggable\s*=\s*"true"/.test(text)) {
      add('error', 'SEC005', 'android:debuggable="true" in a source manifest. Release builds must not be debuggable.', r);
    }
    for (const m of text.matchAll(/android\.permission\.([A-Z_]+)/g)) {
      if (DANGEROUS_PERMISSIONS.has(m[1])) {
        add('warn', 'MAN001', `Sensitive permission ${m[1]} declared. Confirm the store privacy review can justify it.`, r, lineAt(text, m.index));
      }
    }
    if (/solana-wallet/.test(text) || /android:autoVerify\s*=\s*"true"/.test(text)) {
      manifestHasMwaAssociation = true;
    }
  }
  if (hasMwa && manifests.length && !manifestHasMwaAssociation) {
    add('warn', 'MAN003', 'MWA client present but no solana-wallet scheme or autoVerify App Link found in any source AndroidManifest.xml. It may be injected by an Expo plugin at prebuild; verify the built APK manifest before submitting.', manifests[0]);
  }

  // ---- Source heuristics ----
  for (const r of textFiles) {
    const text = readText(r);
    if (text == null) continue;
    const seen = new Set();
    const once = (id) => { if (seen.has(id)) return false; seen.add(id); return true; };

    // Public-env RPC credentials (server keys must never ship in EXPO_PUBLIC_*).
    for (const m of text.matchAll(/EXPO_PUBLIC_[A-Z0-9_]*(RPC|HELIUS|QUICKNODE|ALCHEMY)[A-Z0-9_]*\s*=\s*(\S+)/g)) {
      const value = m[2];
      if (/(api-key=|apikey=|api_key=|key=)[A-Za-z0-9_-]{8,}/i.test(value) || /(helius|quicknode)/i.test(value) && /[A-Za-z0-9_-]{24,}/.test(value)) {
        if (once('SEC001')) add('error', 'SEC001', 'Public EXPO_PUBLIC_* variable appears to embed an RPC URL with a credential. Anything in EXPO_PUBLIC_* is shipped to every device; keep paid RPC keys server-side.', r, lineAt(text, m.index));
      }
    }
    if (/BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY/.test(text) && once('SEC002')) {
      add('error', 'SEC002', 'Private key material found in a text source file. Remove it and rotate the key; ShipCheck cannot un-leak committed secrets.', r, lineAt(text, text.search(/BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY/)));
    }
    for (const m of text.matchAll(/privateKey\s*[:=]\s*['"]([1-9A-HJ-NP-Za-km-z]{80,88})['"]/g)) {
      if (once('SEC002')) add('error', 'SEC002', 'A hardcoded base58 private key was found. Move signing into the wallet (Seed Vault/MWA) and rotate this key.', r, lineAt(text, m.index));
      break;
    }
    for (const m of text.matchAll(/(seed[ _-]?phrase|mnemonic)\s*[:=]\s*['"]([^'"]+)['"]/gi)) {
      if (m[2].trim().split(/\s+/).length >= 12 && once('SEC003')) {
        add('error', 'SEC003', 'A seed phrase / mnemonic appears hardcoded in source. This is a critical leak: rotate the wallet immediately and never ship recovery material in code.', r, lineAt(text, m.index));
      }
      break;
    }

    // SGT entitlement must be decided server-side (SIWS + minted SGT lookup, server-held RPC).
    const sgtIdx = text.search(/hasSeekerGenesisToken\s*\(|getSeekerGenesisTokens\s*\(/);
    if (sgtIdx >= 0 && once('SGT001')) {
      const serverishPath = /(^|\/)(server|api|backend|functions)(\/|$)/.test(r);
      const serverishCode = /verifySignIn|verifySiws|nonce/i.test(text);
      if (!serverishPath || !serverishCode) {
        add('warn', 'SGT001', 'Seeker Genesis Token check found in client-like code without server SIWS verification markers. Entitlement decisions must run server-side: verify the SIWS signature against a server-issued, single-use nonce, then look up SGT mints server-side with a private RPC endpoint.', r, lineAt(text, sgtIdx));
      }
    }
    // Fully-specified SIWS payload (domain, nonce, statement, uri, version) is required for SGT flows.
    for (const m of text.matchAll(/signIn\s*\(/g)) {
      const snippet = text.slice(m.index, m.index + 600);
      const missing = ['domain', 'nonce', 'version'].filter(
        (k) => !new RegExp(`\\b${k}\\s*:`).test(snippet),
      );
      if (missing.length && once('SIWS001')) {
        add('warn', 'SIWS001', `signIn call looks like a partial payload (missing ${missing.join(', ')} nearby). For SGT-gated flows the wallet must sign the fully-specified, server-issued payload so the signature is bound to your domain and a single-use nonce.`, r, lineAt(text, m.index));
      }
      break;
    }
  }

  // ---- Optional APK structure + provided manifest dump ----
  let apkReport = null;
  if (options.apkBytes || options.apkName) {
    const apkBase = options.apkName || 'app.apk';
    if (!options.apkBytes) {
      add('error', 'APK000', `APK file not found: ${apkBase}`, null);
      apkReport = { path: apkBase, entries: 0 };
    } else {
      let entries = [];
      try {
        entries = listZipEntries(options.apkBytes);
      } catch (e) {
        add('error', 'APK000', `Could not read APK zip directory: ${e.message}`, apkBase);
      }
      const label = `APK!${apkBase}`;
      if (entries.length) {
        if (!entries.includes('AndroidManifest.xml')) {
          add('error', 'APK001', 'APK has no AndroidManifest.xml at its root. This is not a valid Android package.', label);
        }
        if (!entries.some((n) => /^classes\d*\.dex$/.test(n))) {
          add('warn', 'APK003', 'No classes*.dex found in the APK. Expected for a real app build; demo/placeholder APKs will fail review.', label);
        }
        const hasMetaInfSignature = entries.some((n) => /^META-INF\/[^/]+\.(RSA|SF|DSA|EC)$/i.test(n));
        if (!hasMetaInfSignature && !hasApkSigningBlock(options.apkBytes)) {
          add('warn', 'APK002', 'No APK signature found (neither a META-INF signature file nor an APK Signing Block). The dApp Store requires a signed release APK; debug-signed builds are rejected.', label);
        }
        if (!entries.some((n) => n.startsWith('lib/arm64-v8a/'))) {
          add('warn', 'APK004', 'No lib/arm64-v8a/ native libraries found. Seeker is arm64; confirm the release build targets arm64-v8a (pure-JS apps may legitimately ship none).', label);
        }
        if (typeof options.apkManifestText === 'string' && options.apkManifestText.length) {
          const parsed = parseAaptXmltree(options.apkManifestText);
          const mlabel = 'APK!AndroidManifest.xml';
          if (parsed.debuggable === true) {
            add('error', 'SEC005', 'APK manifest is debuggable. Rebuild as a non-debuggable release signed with your release key.', mlabel);
          }
          if (parsed.cleartext === true) {
            add('error', 'SEC004', 'APK manifest allows cleartext traffic. Remove usesCleartextTraffic for release builds.', mlabel);
          }
          for (const p of parsed.permissions) {
            if (DANGEROUS_PERMISSIONS.has(p)) {
              add('warn', 'MAN001', `APK declares sensitive permission ${p}. Confirm the store privacy review can justify it.`, mlabel);
            }
          }
          if ((parsed.schemes ?? []).includes('solana-wallet') || parsed.schemes?.length) {
            manifestHasMwaAssociation = true;
          }
          if (!parsed.schemes?.includes('solana-wallet') && hasMwa) {
            add('warn', 'MAN003', 'Built APK manifest has no solana-wallet scheme. Confirm wallet association uses an autoVerify App Link instead, or association will fail on devices without a default wallet.', mlabel);
          }
          apkReport = { path: apkBase, entries: entries.length, manifest: parsed };
        } else {
          add('warn', 'APK005', 'No aapt/aapt2 manifest dump available, so the APK binary manifest was not inspected. Run on a machine with Android Build-Tools (or the official release check) for manifest-level checks.', label);
          apkReport = { path: apkBase, entries: entries.length };
        }
      }
    }
  }

  const summary = {
    errors: findings.filter((f) => f.severity === 'error').length,
    warnings: findings.filter((f) => f.severity === 'warn').length,
    infos: findings.filter((f) => f.severity === 'info').length,
    filesScanned: textFiles.length,
  };
  const digest = sha256Hex(JSON.stringify({ v: 1, findings, summary, apkEntries: apkReport?.entries ?? null }));

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    scannedAt: options.scannedAt || new Date().toISOString(),
    root: options.rootName || 'project',
    summary,
    findings,
    digest,
    apk: apkReport,
  };
}

export function formatMarkdown(report) {
  const s = report.summary;
  const verdict = s.errors > 0
    ? 'FAIL — fix every error before submitting'
    : s.warnings > 0
      ? 'PASS WITH WARNINGS — review each warning before submitting'
      : 'PASS — no errors or warnings';
  const lines = [
    `# Seeker ShipCheck report — ${report.root}`,
    '',
    `- Tool: ${report.tool} v${report.version}`,
    `- Scanned at: ${report.scannedAt}`,
    `- Files scanned: ${s.filesScanned}`,
    `- Findings: ${s.errors} error(s), ${s.warnings} warning(s), ${s.infos} info(s)`,
    `- Report digest (SHA-256): \`${report.digest}\``,
    `- Verdict: **${verdict}**`,
    '',
  ];
  if (report.findings.length === 0) {
    lines.push('No findings. ShipCheck complements — and does not replace — the official `solana-mobile release check`, on-device diagnostics, and a MobSF-class deep scan.');
  } else {
    for (const f of report.findings) {
      const where = f.file ? ` (${f.file}${f.line ? ':' + f.line : ''})` : '';
      lines.push(`- [${f.severity.toUpperCase()}] ${f.id}${where} — ${f.message}`);
    }
  }
  lines.push(
    '',
    'ShipCheck heuristics are static and best-effort: a clean report is not a security audit, and a warning is a prompt to verify, not proof of a defect. Always also run the official `npx solana-mobile@latest release check` (add `--apk <path>` for the built APK) and test MWA connect/sign flows on device with Seed Vault and a second wallet such as Phantom or Solflare.',
  );
  return lines.join('\n') + '\n';
}
