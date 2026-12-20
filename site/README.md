# Seeker ShipCheck identity site (hosting notes)

GitHub Pages serves this repo's **root** directory at
`https://ss1738.github.io/seeker-shipcheck/`, which is the Mobile Wallet
Adapter identity origin declared in `../android-companion/App.tsx`
(`uri` above, `icon: 'favicon.png'` relative to it).

The live hosting files therefore live at the repository root:

- `index.html` — minimal project page at the origin root.
- `favicon.png` — identity icon (64×64, same artwork as the app icon).
- `.well-known/assetlinks.json` — Digital Asset Links binding this origin
  to Android app `io.shipcheck.companion` signed with SHA-256 fingerprint
  `83:85:A6:6D:B6:B3:A5:F1:43:5D:DD:4D:AA:AA:79:0A:C5:FF:A4:38:6C:95:B9:03:84:39:6D:A1:DF:65:D5:5F`
  (the project release keystore; see `../android-companion/README.md` /
  "Release signing"). If the keystore is ever regenerated, update this
  fingerprint in the root `.well-known/assetlinks.json` — wallet
  verification compares it against the installed app's signing
  certificate.

This `site/` folder is documentation only; edit the root files above.

## Verify hosting

```bash
curl https://ss1738.github.io/seeker-shipcheck/.well-known/assetlinks.json
```

returns the JSON described above (measured HTTP 200,
`content-type: application/json`), and `/` serves `index.html`.

Measured caveat (2026-12-20): the Mock MWA Wallet's authorize screen
still reports "Verification failed" for this identity even with the file
live, a validated emulator network, and both apps' state cleared
(`pm clear`). INFERRED cause: the mock wallet fetches
`assetlinks.json` at the **domain root**
(`https://ss1738.github.io/.well-known/assetlinks.json`), which a
project-Pages site under `/seeker-shipcheck/` cannot serve. Fix options
if wallet-side verification display matters: point a custom domain at
this Pages site and update `identity.uri` in `../android-companion/App.tsx`,
or place the same `assetlinks.json` at the root of the
`ss1738.github.io` user-site repo. Connect/authorize/sign flows work
regardless (the mock treats failed verification as advisory). Real Seed
Vault verification behavior on this hosting shape is unmeasured.

Pages source: branch `main`, path `/` (repository root). If the repo is
ever moved to a custom domain, update `identity.uri`/`icon` in
`App.tsx` to match (keep `icon` relative) and serve the same three root
files at the new origin root.
