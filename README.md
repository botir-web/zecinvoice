# ZecInvoice — private Zcash payment requests for freelancers & small businesses

**Track:** Payments, Finance & Commerce · **Event:** Zcash Build Weekend Kazakhstan (19–20 Dec 2026)

**Live demo:** https://tiny-bonbon-cffb14.netlify.app · **Demo video:** _see the Telegram submission_

## Team

| Name | Role | Contact |
|------|------|---------|
| Botirxoja Sayfikhujayev | Product, development | botirxojasayfikhujayev@gmail.com |
| Ali Nurym | Teammate (Kazakhstan) | Telegram @Nemezidam |

## Description

**Problem.** Freelancers and small businesses that want to accept ZEC have no simple way to
send a customer a payment request, track which requests were paid, and do it *without* giving
up the privacy that is the reason to use Zcash in the first place. Payment processors require
accounts and see all your sales; block explorers can't see shielded payments at all.

**Solution.** ZecInvoice is a zero-backend web app:

1. **Create a payment request** — amount in ZEC or local currency (KZT, UZS, USD, RUB, EUR at the live
   CoinGecko rate), description, expiry. A unique invoice id (`INV-XXXXXX`) is placed in the
   **encrypted memo**.
2. **Share it** — a [ZIP-321](https://zips.z.cash/zip-0321) `zcash:` URI, a QR code, and a payer page link
   (Telegram share button included). The invoice data lives in the URL **fragment** (`#…`),
   which browsers never send to any server.
3. **The customer pays** from any ZIP-321 wallet (Zashi, Zingo, Ywallet, Unstoppable…).
4. **Verify the payment privately** — paste the txid (or let the payer send a receipt link, or
   scan recent blocks). The app downloads the *public* raw transaction/block and **trial-decrypts
   it in your browser with your viewing key**. The key never leaves the device. When a note
   decrypts, the app reads the amount and the memo, matches `INV-XXXXXX`, and marks the request
   **PAID / UNDERPAID**.

## Zcash integration

Everything Zcash-specific is implemented from the protocol spec in plain JavaScript
(`src/zcash/`) and checked against the official
[zcash-test-vectors](https://github.com/zcash/zcash-test-vectors):

| Feature | Spec | File |
|---|---|---|
| ZIP-321 payment URIs (amount, base64url memo, label) | ZIP 321 | `src/zip321.js` |
| Unified addresses / UIVK / UFVK decoding, F4Jumble | ZIP 316 | `src/zcash/unified.js` |
| Sapling ivk from FVK (`CRH^ivk`, BLAKE2s) | Protocol §5.4.1.5 | `src/zcash/unified.js` |
| Pallas hash-to-curve (SSWU + 3-isogeny), Sinsemilla, `Commit^ivk` | Protocol §5.4.1.9, §5.4.8.4 | `src/zcash/sinsemilla.js` |
| Orchard & Sapling note decryption (KA, KDF, ChaCha20-Poly1305, ZIP 212 plaintexts) | Protocol §4.20 | `src/zcash/notes.js` |
| **Orchard note-commitment check** (`cmx` recomputed from the decrypted note, so a payer cannot fake the amount inside the ciphertext) | Protocol §5.4.8.4 | `src/zcash/sinsemilla.js` |
| Transaction parsing v4, v5, v6 (Ironwood), v7 (bundle format) + v5 txid | ZIP 225, 229, 248, 244 | `src/zcash/tx.js` |
| Block parsing for chain scanning | Protocol §7.6 | `src/zcash/tx.js` |
| Memo decoding | ZIP 302 | `src/zcash/notes.js` |

**Which rules are enforced by the network and which by the app** (as suggested by the Build
Weekend technical guide):

* *Network:* the payment itself, the amount committed in `cmx`/`cv`, confirmations, expiry height.
* *App (client-side, no operator):* linking a payment to an invoice via the memo id, the
  paid/underpaid decision, invoice expiry. No server exists, so there is no operator to trust —
  only the merchant's own browser.

## Privacy & security

* No backend, no accounts, no analytics. Invoices are stored in the merchant's `localStorage`.
* Payer links carry data in the URL fragment, which is never sent to the hosting server.
* The viewing key is used only inside the browser. Only **public** chain data is fetched
  (raw tx/blocks from Blockchair, ZEC price from CoinGecko). Explorers learn which txid/blocks
  you looked at, not what they contain for you. Scanning whole blocks hides which transaction
  you care about.
* Only viewing keys are accepted; spending keys and seed phrases are never requested.
* All untrusted text (payer page data, memos) is HTML-escaped.
* Forged-ciphertext protection for Orchard via note-commitment recomputation (see above).

## Installation

```bash
git clone https://github.com/botir-web/zecinvoice.git
cd zecinvoice
npm install
```

## Running

```bash
npm run dev       # local dev server (Vite)
npm run build     # static build in dist/ — host anywhere (Netlify, GitHub Pages…)
```

## Testing

```bash
npm test
```

`npm test` first downloads the official vectors from `zcash/zcash-test-vectors` (`scripts/fetch-vectors.mjs`), then runs:

* `test/vectors.test.js` — F4Jumble, UIVK/UFVK parsing, Sapling ivk derivation, Orchard &
  Sapling note encryption vectors, ZIP 244 tx parsing + txid, and a cross-check that ivks
  derived from UFVKs equal the corresponding UIVKs (100+ checks).
* `test/sinsemilla.test.js` — Pallas GroupHash, Sinsemilla, Orchard `Commit^ivk` and
  note commitment (`cmx`) vectors.
* `test/pipeline.test.js` — end-to-end: an Orchard action carrying an invoice memo is
  decrypted, matched to the invoice, and a forged ciphertext is rejected by the cmx check.

Manual test on mainnet: set your unified address + viewing key in *Settings*, create a small
request (e.g. 0.001 ZEC), pay it from Zashi/Zingo, paste the txid → status turns **PAID**.

## Limitations

* Uses the public Blockchair API (free tier ≈ 1 request/s, daily limit). Block scanning is capped at
  40 blocks per run. A raw-hex paste fallback exists. Mainnet only for automatic fetching
  (testnet works via raw-hex paste).
* Txids of v6/v7 transactions are taken from the explorer (ZIP 229/248 txid digests not
  re-implemented); v5 txids are computed and checked locally.
* Note-commitment verification is implemented for Orchard; Sapling (`cmu`, Pedersen) and Ironwood
  (ZIP 2005 plaintexts) notes are accepted on decryption + AEAD tag only.
* Transparent-address requests are matched by amount using public address history (memos
  are not possible on transparent addresses — ZIP 321).
* Invoices live in one browser (export/import JSON available). No multi-device sync by design.
* Confirmation policy is shown, not enforced (ZIP 315 recommends waiting for confirmations
  before delivering high-value goods).

## AI-assisted development (disclosure)

Per the competition rules: this project was built with the help of an AI coding assistant
(Claude, by Anthropic). The AI wrote most of the code under the team's direction; every
cryptographic component was validated against the official Zcash test vectors listed above,
and the team reviewed and tested the application end-to-end. Main points of the code:
`src/zcash/*` implements the protocol pieces listed in the table, `src/verify.js` matches decrypted
notes to invoices, `src/main.js` is the UI.

## License

MIT — see `LICENSE`. Dependencies: `@noble/curves`, `@noble/hashes`, `@noble/ciphers`,
`@scure/base` (MIT), `qrcode` (MIT), Vite (MIT). Test vectors from `zcash/zcash-test-vectors` (MIT/Apache-2.0).
