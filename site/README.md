# Seeker ShipCheck identity site (hosting notes)

Production identity origin: **https://www.caledren.com/** (declared in
`../android-companion/App.tsx`; `icon: 'favicon.png'` resolves against
it). GitHub Pages serves this repo's root at that origin via the
custom domain in the repo-root `CNAME` file (`www.caledren.com`).

The apex `caledren.com` is intentionally untouched: it continues to
serve the Caledren site on Vercel. Only `www` carries ShipCheck.

Live hosting files (repository root):

- `index.html` — minimal project page at the origin root.
- `favicon.png` — identity icon (64×64, same artwork as the app icon).
- `.well-known/assetlinks.json` — Digital Asset Links binding this
  origin to Android app `io.shipcheck.companion` signed with SHA-256
  fingerprint
  `83:85:A6:6D:B6:B3:A5:F1:43:5D:DD:4D:AA:AA:79:0A:C5:FF:A4:38:6C:95:B9:03:84:39:6D:A1:DF:65:D5:5F`
  (the project release keystore; see `../android-companion/README.md` /
  "Release signing"). If the keystore is ever regenerated, update this
  fingerprint — wallet verification compares it against the installed
  app's signing certificate.
- `.nojekyll` — required: without it, Pages' Jekyll processing silently
  excludes the `.well-known` dot-directory (measured: assetlinks 404
  while `/` served 200).
- `CNAME` — `www.caledren.com` (Pages custom domain).

This `site/` folder is documentation only; edit the root files above.

## DNS (Cloudflare, one-time)

`caledren.com` DNS lives in Cloudflare (measured NS:
`samara`/`jermaine.ns.cloudflare.com`). For `www`:

- Type **CNAME**, name `www`, target `ss1738.github.io`.
- Replace the existing `www` A record (76.76.21.21 / Vercel) — a name
  cannot hold both CNAME and A records.
- Proxy status **DNS only** (grey cloud): Pages custom domains misbehave
  behind Cloudflare's proxy (certificate/redirect loops).

Until that flip, `dig +short www.caledren.com` still shows the Vercel
address and the custom domain serves nothing; after it, the CNAME
resolves to GitHub Pages and TLS is issued automatically. The
`ss1738.github.io/seeker-shipcheck/` URL then redirects to
`https://www.caledren.com/`.

## Verify hosting

```bash
curl https://www.caledren.com/.well-known/assetlinks.json
```

should return the JSON above (HTTP 200, `application/json`), and a
wallet authorize screen for `io.shipcheck.companion` should no longer
report "Verification failed" for this identity.

Measured history: on the earlier project-Pages URL
(`ss1738.github.io/seeker-shipcheck/`) the file served HTTP 200 at that
path, yet the Mock MWA Wallet still reported "Verification failed" —
consistent with the wallet fetching assetlinks at the origin root,
which a project site under `/seeker-shipcheck/` cannot satisfy. Serving
from the custom-domain root (`www.caledren.com/.well-known/...`) is the
fix for that fetch pattern. Real Seed Vault verification on this shape
remains to be measured on device.
