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

should return the JSON described above, and a wallet authorize screen for
`io.shipcheck.companion` should no longer report "Verification failed"
for this identity.

Pages source: branch `main`, path `/` (repository root). If the repo is
ever moved to a custom domain, update `identity.uri`/`icon` in
`App.tsx` to match (keep `icon` relative) and serve the same three root
files at the new origin root.
