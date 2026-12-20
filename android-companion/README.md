# Seeker ShipCheck — Android companion

On-device companion for the ShipCheck scanner in `../` (CLI) and `../core/`
(shared scanner core). It imports a project ZIP or a built APK, runs the
identical checks as the desktop CLI, shows the digest-stamped findings, can
sign the report digest through Mobile Wallet Adapter (Seed Vault Wallet on
Seeker), and exports the JSON report.

## What it does

- **Import project ZIP** — unzips in memory (common top-folder roots are
  handled), skips `node_modules`/build output, caps at 2000 files and 1 MB
  per text file (same caps as the CLI), and runs the full core scan:
  Expo config, dependencies, secret leaks, manifest hardening, SGT/SIWS
  anti-pattern heuristics.
- **Import APK** — runs the ZIP-structure checks on device (manifest
  present, dex, signature block, `lib/arm64-v8a/`). Binary-manifest checks
  need `aapt`/`aapt2`, which do not exist on-device; those are reported as
  not inspected (`APK005`) instead of silently skipped. Use the desktop CLI
  with `--apk` for manifest-level checks.
- **Connect wallet + sign digest** — `@wallet-ui/react-native-kit` MWA
  connect against Seed Vault (or any MWA wallet), then `signMessage` over a
  canonical attestation string containing the report digest. The signature
  is included in the exported JSON only when it was made for that exact
  digest. Nothing here asks for keys or seed phrases, and connecting never
  moves funds.
- **Export report JSON** — findings, summary, digest, and optional wallet
  attestation, shared through the Android share sheet.

Static heuristics only: a clean report is not a security audit. Always also
run the official `solana-mobile release check`, `doctor`, and `playground`,
and test MWA flows on device with Seed Vault plus a second wallet.

## Run it

Prereqs: Node >= 20, and for a device build the Android SDK + JDK (the
template's `expo run:android` pipeline). A development build is required —
Expo Go cannot load Mobile Wallet Adapter or the document picker natively.

```bash
npm install
npx expo start            # dev server, then open with a dev build
npx expo run:android      # build + install a development build on a device/emulator
```

For wallet flows on a non-Seeker device/emulator, install the Mock MWA
Wallet (`npx solana-mobile@latest device install fakewallet`, device needs
a secure lock screen). On Seeker, Seed Vault Wallet is built in.

Measured local build/run notes (workspace toolchain under the repo-root
`.toolchains/`, nothing system-wide):

- Env: `JAVA_HOME=<repo>/.toolchains/jdk/Contents/Home`,
  `ANDROID_HOME=<repo>/.toolchains/android-sdk`,
  `ANDROID_AVD_HOME=<repo>/.toolchains/avd`, and put `cmdline-tools/latest/bin`,
  `platform-tools`, `emulator`, JDK `bin` on PATH.
- Native project: `CI=1 npx expo prebuild --platform android --no-install`,
  then `./gradlew assembleDebug` / `assembleRelease` in `android/`.
  The debug APK needs a running Metro server (standalone install shows the
  RN bundle redbox); the release APK embeds the JS bundle and runs standalone.
  The template release config signs with the debug keystore — fine for
  sideload testing, not store-submittable.
- Emulator 37.x: boot with `emulator -avd shipcheck -no-window -no-audio`
  (`-no-boot-animation` was removed). An emulator started in the background
  dies when its shell session ends, so boot → install → launch → screenshots
  → `adb emu kill` must all happen in one session. A never-launched app
  restored from a snapshot can sit in `stopped=true` state and refuse intent
  resolution ("Activity class ... does not exist"); fresh install + immediate
  launch in the same session fixes it.
- Verified on the Android 16 emulator with the Mock MWA Wallet (320×640
  viewport — scroll before looking for below-fold buttons; off-screen RN
  children are absent from accessibility dumps): release app launches,
  Connect wallet → AUTHORIZE screen → connected account; Import project
  ZIP via the system picker (Recent → Show roots → Downloads) scans the
  clean fixture to 0 findings with a stable digest; "Sign digest with
  wallet" → wallet SIGN MESSAGE(S) screen → AUTHORIZE shows the signed
  state; "Export report JSON" opens the share sheet with
  `shipcheck-report.json`. The Mock Wallet signature is synthetic (its
  bytes echo the payload), so the sign/verify code path is exercised but
  real Seed Vault Ed25519 signing still needs a physical Seeker.

The MWA app identity in `App.tsx` is
`https://ss1738.github.io/seeker-shipcheck/` with a relative
`icon: 'favicon.png'` (MWA icons resolve against `uri`; an absolute icon
URL was measured to make the Mock Wallet error-close the authorize
session). The site files — `index.html`, `favicon.png`, and
`.well-known/assetlinks.json` binding that origin to this app's release
certificate — live at the **repository root** and are served by GitHub
Pages from this repo (see `../site/README.md`). The final store
icon is in `assets/icon.png` (512×512; the CLI self-scan confirms
`CFG005` is clear).

## Release signing

The release build is signed with a real keystore, not the template debug
key: `release-signing/release.keystore` + `release-signing/key.properties`
(alias `shipcheck-release`, cert `CN=Seeker ShipCheck, O=Seeker ShipCheck,
C=GB`, SHA-256
`83:85:A6:6D:B6:B3:A5:F1:43:5D:DD:4D:AA:AA:79:0A:C5:FF:A4:38:6C:95:B9:03:84:39:6D:A1:DF:65:D5:5F`).
Both files are gitignored — never commit them, and back them up outside
the repo: losing them loses the store identity. Regenerate with
`keytool -genkeypair` (JDK) if ever needed, then update the fingerprint
in `/.well-known/assetlinks.json` at the repo root.

Wiring is a post-prebuild step because `android/` is generated: after
`expo prebuild`, `android/app/build.gradle` carries a
`signingConfigs.release` block reading `../release-signing/key.properties`
(outside the generated tree, so prebuild cannot wipe it) and
`buildTypes.release` uses it. If you re-run prebuild, re-apply that block
(the companion README in git history describes it; the build fails closed
without the properties file). Verify any build with
`apksigner verify --print-certs` from build-tools.

## Layout

- `App.tsx` — wallet connect, import/scan/sign/export flow, findings UI
- `src/scanner-adapter.ts` — ZIP/APK import into the shared core's virtual
  file map, attestation message builder, JSON export
- `../core/scanner.js` — the shared scanner (CLI and app run identical logic)
- `metro.config.js` — watches the parent folder so the shared core resolves
