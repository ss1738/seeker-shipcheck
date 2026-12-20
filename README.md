# Seeker ShipCheck

A zero-dependency Node.js scanner for Solana Mobile / Seeker dApps. It fills the gaps left by the official tooling instead of duplicating it:

| Tool | What it already covers | ShipCheck residue |
|---|---|---|
| `solana-mobile release check` | Evaluated Expo config (name, package, versionCode, icon exists) and APK package/version/debug/signature via `apksigner` | MWA association wiring in the built manifest, credential leaks, SGT/SIWS anti-patterns, source-manifest hardening, APK structure without a configured Android SDK |
| Ship to Seeker (on-device app) | RPC health, MWA connect, devnet transaction, SGT check on the target phone | Everything that must be caught before installing: source and config review |
| MobSF-class scanners | Generic APK static/dynamic analysis | Solana-specific rules (public-env RPC keys, client-side SGT entitlement, partial SIWS payloads, `solana-wallet` association) with no server upload |

ShipCheck is static and heuristic. A clean report is **not** a security audit, and a warning is a prompt to verify, not proof of a defect.

## Usage

```bash
node bin/shipcheck.mjs <projectDir> [--apk path/to/app-release.apk] [--json] [--out report.md] [--strict]
```

- Exit `0`: no errors (warnings allowed unless `--strict`)
- Exit `1`: errors found (or warnings with `--strict`)
- Exit `2`: the scan itself failed

Try the bundled examples:

```bash
node bin/shipcheck.mjs examples/good-app   # passes
node bin/shipcheck.mjs examples/bad-app    # fails with labelled findings
npm test
```

## Checks

Config (`app.json` / `app.config.json`; dynamic TS/JS configs are reported, not evaluated):

- `CFG001` missing app name · `CFG002` missing/invalid/placeholder `android.package` · `CFG003` non-positive `versionCode`
- `CFG004` missing icon · `CFG005` icon is not 512×512 (store listing expectation) · `CFG006` dynamic or missing Expo config · `CFG007` missing version · `CFG008` no deep-link scheme
- `DEP001` no Mobile Wallet Adapter client package in dependencies

Secrets and hardening:

- `SEC001` RPC credential embedded in a public `EXPO_PUBLIC_*` variable (anything public ships to every device)
- `SEC002` private-key material or a hardcoded base58 private key in source
- `SEC003` hardcoded seed phrase / mnemonic in source
- `SEC004` cleartext traffic allowed (source manifest or APK)
- `SEC005` debuggable manifest (source or APK)

Manifest and association:

- `MAN001` sensitive permission declared (SMS, contacts, call log, overlay, install packages, settings write, camera)
- `MAN003` MWA client present but no `solana-wallet` scheme / autoVerify App Link found (source manifest may legitimately defer to a prebuild plugin; the `--apk` check inspects the built manifest when `aapt`/`aapt2` is available)

SIWS / SGT anti-patterns (heuristics, labelled as such in messages):

- `SGT001` Genesis Token check in client-like code without server SIWS verification markers. Entitlement must be decided server-side: server-issued single-use nonce → verify the SIWS signature against that payload (deriving the key from the address being acted on) → look up SGT mints server-side with a private RPC endpoint.
- `SIWS001` `signIn` call with a partial payload nearby (missing `domain` / `nonce` / `version`).

APK structure (`--apk`, no Android SDK required for the zip-level checks):

- `APK001` no `AndroidManifest.xml` · `APK002` no signature (neither a META-INF signature file nor an APK Signing Block, so v2/v3-signed APKs pass) · `APK003` no `classes*.dex` · `APK004` no `lib/arm64-v8a/` · `APK005` `aapt`/`aapt2` unavailable or dump failed (binary-manifest checks skipped, honestly reported; both legacy `aapt` and `aapt2 --file` output formats are parsed)

Reports carry a SHA-256 digest over the findings and summary, so a Merkle-style evidence bundle can later be wallet-signed (Seed Vault) without changing the scan format. Android companion app and wallet-signed reports are the planned next milestone, not part of v0.1.0.

## Always also run

```bash
npx solana-mobile@latest release check            # evaluated Expo config
npx solana-mobile@latest release check --apk android/app/build/outputs/apk/release/app-release.apk
npx solana-mobile@latest doctor                   # dev environment readiness
npx solana-mobile@latest playground               # MWA surface against devnet on device
```

Then test connect/sign flows on a real device with Seed Vault Wallet and at least one second MWA wallet (Phantom or Solflare), per the official publishing checklist.

## Android companion

`android-companion/` is an Expo 58 / React Native app (`io.shipcheck.companion`) that runs the identical scanner core (`core/scanner.js`, shared with this CLI) on-device: import a project ZIP or a built APK, view the same findings and digest, optionally sign the digest through Mobile Wallet Adapter (Seed Vault on Seeker), and export the JSON report. On-device APK scans cover structure/signature/arm64 only — binary-manifest checks need `aapt` and are honestly reported as not inspected (`APK005`); use this CLI with `--apk` for those. See `android-companion/README.md` for run instructions and limits. Measured status: debug and release APKs were built with a workspace-local JDK 21 + Android SDK 36/37 toolchain. The release APK is signed with a real project keystore (`CN=Seeker ShipCheck`; fingerprint and signing setup in `android-companion/README.md` — the keystore itself is gitignored and must be backed up by the owner outside the repo). On an Android 16 emulator with the Mock MWA Wallet, the full companion flow was exercised: connect → import project ZIP → on-device scan → sign report digest → export share sheet. The desktop CLI parses the release APK's binary manifest via `aapt2` (including APK Signing Block detection) with 13/13 tests passing, and the companion's final 512×512 icon clears its own `CFG005` check. The MWA identity site (`https://www.caledren.com/`) is served from this repo's root via GitHub Pages custom domain (`CNAME`: `www.caledren.com`; `index.html`, `favicon.png`, and `.well-known/assetlinks.json` binding the origin to the release certificate fingerprint). DNS is a `www` CNAME to `ss1738.github.io` in Cloudflare — steps and current status in `site/README.md`. Until that record flips, the project URL `https://ss1738.github.io/seeker-shipcheck/` serves the same files. Still open: the Mock Wallet's signature is synthetic, so Seed Vault signing on a physical Seeker remains unverified.

## Tests

`npm test` runs `node --test test/*.test.mjs` (13 tests) — example fixtures (good passes, bad fails with expected IDs), `--strict` behaviour, exit codes, ZIP central-directory parsing against a real archive, APK Signing Block detection, APK structure warnings, and both legacy `aapt` and `aapt2` xmltree parser formats.
