# Daedalus Bean Bridge (MV3 extension)

A zero-key Manifest V3 browser extension that exposes a
[CIP-30](https://github.com/cardano-foundation/CIPs/blob/master/CIP-0030/README.md)
Cardano wallet provider, `window.cardano.daedalusBean`, backed by your
Daedalus Bean ROCK Pi appliance (LAN `https://bean.local` or Tailscale
`https://<host>.ts.net`).

## Security model — zero keys in the extension

- The extension stores **only** two things in `chrome.storage.local`:
  the appliance origin you configure and the list of dApp origins you have
  approved. It never stores, generates, or transmits wallet secrets of any
  kind — there is no code path that could exfiltrate a key that does not exist here.
- Read calls (`getBalance`, `getUtxos`, addresses, …) proxy to
  `${applianceOrigin}/api/cip30/<method>` with `credentials: 'include'`
  (your appliance session / passkey cookie), `X-Daedalus-Request: 1`
  (CSRF guard), and `X-CIP30-DApp-Origin: <origin>` so the appliance can
  audit and scope every call.
- Signing and submission calls (`enable` on first connect, `signTx`,
  `signData`, `submitTx`) never touch the extension. The background worker
  creates a short-lived request at `${applianceOrigin}/api/cip30/requests`
  and opens `${applianceOrigin}/cip30/approve?req=<id>` — the appliance's
  origin-bound approval page — where **you** review the exact transaction
  and sign with your hardware wallet (WebHID Ledger / Trezor) or the
  testnet vault in the Daedalus web app. The worker polls for your
  decision for up to 180 s, then fails closed as user-declined.
- Permissions are minimal: `storage` + `activeTab`, plus an *optional*
  host permission requested at runtime for exactly the appliance origin
  you save. There is no broad `<all_urls>` data harvesting: the content
  script's match pattern exists only to inject the CIP-30 provider so
  dApps can find it; it reads no page data.
- Appliance URLs must be `https://` (strictly validated). Plain
  `http://` is accepted only for `localhost` / `127.0.0.1` when you
  explicitly tick the dev-only checkbox in the popup.

## Install (unpacked, Chrome / Brave)

1. Build/serve the Daedalus Bean appliance as described in the repo
   `PLAN.md`, and make sure `https://bean.local` (or your Tailscale name)
   opens the Daedalus web app and that you can log in there.
2. Open `chrome://extensions` (or `brave://extensions`).
3. Enable **Developer mode**.
4. Choose **Load unpacked** and select this `extension/daedalus-bean-bridge/`
   directory.
5. Click the Daedalus Bean toolbar icon, enter your appliance origin
   (e.g. `https://bean.local`), click **Save**, then **Test connection**.
6. Open any CIP-30 dApp (e.g. a testnet swap/DAO) and connect with
   “Daedalus Bean”. The appliance approval page opens; review it, sign
   on your hardware wallet, and return to the dApp.

To disconnect a dApp, open the extension popup and click **Revoke** next
to its origin (one click, immediate).

## Files

| File | Role |
| --- | --- |
| `manifest.json` | MV3 manifest: `storage`/`activeTab`, optional per-origin host permission, `inpage.js` as a web-accessible resource |
| `inpage.js` | Page-world CIP-30 provider (`window.cardano.daedalusBean`), nonce-based `postMessage` relay |
| `content.js` | Isolated-world relay between page and background; validates shape/source/origin |
| `background.js` | Service worker: appliance proxy + origin-bound approval flow (180 s timeout) |
| `popup.html` / `popup.js` / `popup.css` | Configure appliance URL, test `/api/cip30/ping`, manage approved dApp origins |
| `test.mjs` | `node --test` suite (injection, error codes, HTTPS-only, zero-key invariant, approval round-trip) |

## Tests

```sh
node --test extension/daedalus-bean-bridge/test.mjs
```

For Safari / iOS or any extension-free browser, the same appliance speaks
CIP-45 (WebRTC/QR peer-connect) — see `source/web-shim/cip45/`.
