# Daedalus Bean Bridge (MV3 extension)

A zero-key Manifest V3 browser extension that exposes a
[CIP-30](https://github.com/cardano-foundation/CIPs/blob/master/CIP-0030/README.md)
Cardano wallet provider, `window.cardano.daedalusBean`, backed by your
Daedalus Bean ROCK Pi appliance (LAN `https://bean.local` or Tailscale
`https://<host>.ts.net`).

## Security model — zero keys in the extension

- The extension stores appliance settings, approved dApp origins and
  negotiated extensions in `chrome.storage.local`. Each enabled API instance
  compares the network ID and public reward addresses in memory. If they
  change, call `enable()` again after an `APIError` with code `-4`.
- Read calls (`getBalance`, `getUtxos`, addresses, …) proxy to
  `${applianceOrigin}/api/cip30/<method>` with `credentials: 'include'`
  (your appliance session / passkey cookie), `X-Daedalus-Request: 1`
  (CSRF guard), and `X-CIP30-DApp-Origin: <origin>` so the appliance can
  audit and scope every call.
- Signing and submission calls (`enable` on first connect or upgrade, `signTx`,
  `signData`, `submitTx`) require approval on the appliance. The background worker
  creates a short-lived request at `${applianceOrigin}/api/cip30/requests`
  and opens `${applianceOrigin}/cip30/approve?req=<id>` — the appliance's
  origin-bound approval page — where **you** review the exact transaction
  and sign with your hardware wallet (WebHID Ledger / Trezor) or the
  testnet vault in the Daedalus web app. The worker polls for your
  decision for up to 180 s. Timeouts return `APIError` code `-2`.
- Permissions are minimal: `storage` + `activeTab`, plus an *optional*
  host permission requested at runtime for the appliance host
  you save. Requests use the exact configured origin, including its port. There is no broad `<all_urls>` data harvesting: the content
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

## Packaging

Run `node extension/daedalus-bean-bridge/package.mjs` from the repository root.
The extension's `dist/` directory receives two unsigned ZIPs. Chrome uses a
service worker. Firefox uses a background script. To test Firefox locally,
extract the Firefox ZIP and select its `manifest.json` in
`about:debugging#/runtime/this-firefox` under **Load Temporary Add-on**.
Release distribution requires Mozilla signing.

To request governance access, call
`window.cardano.daedalusBean.enable({ extensions: [{ cip: 95 }] })`. Check
`await api.getExtensions()` before calling `api.cip95.getPubDRepKey()`,
`api.cip95.getRegisteredPubStakeKeys()`,
`api.cip95.getUnregisteredPubStakeKeys()` or `api.cip95.signData()`.
Use `api.signTx()` for Conway transactions.

## PeerConnect without the extension

Sign in at `/cip45/connect` on the appliance and paste the dApp’s
`web+cardano://connect/v1?identifier=…` URI. Connecting uses PeerJS
signaling at `0.peerjs.com`. Check the peer identifier with the dApp before
approving access. The displayed peer name is supplied by the peer.
Each connection gets a separate grant. Disconnect to close the channel.

Selecting a network different from the wallet service pauses wallet and
CIP requests. Switch back or run a service configured for the selected
network and its own vault and node socket.

## Browser integration test

Build the wallet with `:bean-wallet:installDist` and set `BEAN_WALLET_BIN`
to the absolute path to its launcher. Install the reference dApp and local
signaling server separately from the production bundle. From the repo root
run the following with Node 24, Chrome and the web build dependencies.

```sh
peer_dir="$(mktemp -d)"
corepack yarn@1.22.21 --cwd "$peer_dir" add --ignore-scripts --non-interactive \
  peer@1.0.2 @fabianbormann/cardano-peer-connect@1.2.21
export BEAN_PEER_CONNECT_JS="$peer_dir/node_modules/@fabianbormann/cardano-peer-connect/dist/index.js"
export BEAN_PEER_SERVER="$peer_dir/node_modules/peer"
node source/web-shim/tests/appliance-e2e-full.mjs --rebuild
```

Chrome uses a temporary profile unless `BEAN_CHROME_PROFILE` is set.
The suite runs the wallet with a mock node and a disposable vault.

The packaged Chrome extension has its own browser E2E. It unpacks
`dist/daedalus-bean-bridge-chrome.zip` into a temp dir, loads it into real
headless Chrome over CDP (`Extensions.loadUnpacked`; branded Chrome 137+
ignores `--load-extension`), and drives the service worker, popup, in-page
provider and appliance approval page against `bean-wallet serve --mock-node`:

```sh
node extension/daedalus-bean-bridge/package.mjs
BEAN_WALLET_BIN=/path/to/bean-wallet node source/web-shim/tests/extension-e2e.mjs
```

Headless Chrome cannot accept the native `chrome.permissions.request` prompt,
so the script pre-sets the appliance origin in `chrome.storage.local` and then
exercises the popup's Test connection, Connected dApps and Revoke paths. It
uses local test services for Kalxas, network control, Tailscale and OTA
staging. It cannot qualify hardware, fleet updates or live submission.
