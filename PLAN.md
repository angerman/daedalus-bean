# Engineering Plan: Authentic Daedalus v11.3.0 Web Appliance on ROCK Pi 4B (`cardano-bean` + `bean-wallet`)

**Target Platform:** `storage.local` — Radxa ROCK Pi 4B (RK3399 @ 1200 MHz, 3.7 GiB RAM, 12 GiB PCIe NVMe swap, SSD1306 OLED, NixOS `aarch64-linux`)  
**Stack:** SE7EN Labs Daedalus v11.3.0 (React / MobX / React-Polymorph SPA) → Caddy TLS Proxy → `bean-wallet` (Java 25 `/v2` + Bridge daemon) → `cardano-bean` (`FullNodeMain`, Java 25, N2C Unix socket + `SnapshotUtxoLsm`)  
**Design Principle:** Preserve the authentic Daedalus UX, themes, flows, and upstream maintainability via a thin `web-shim/` boundary, while keeping zero Node.js runtime on the ROCK Pi and maintaining strict key/process isolation.

---

## 1. Executive Architecture & System Topology

The ROCK Pi 4B runs **no Electron and no Node.js**. Daedalus v11.3.0 is compiled off-box into a static browser SPA (Nix store path) and served by Caddy over mandatory HTTPS. A standalone `bean-wallet` Java 25 daemon exposes both the `cardano-wallet` `/v2/*` REST API and a slim `/api/bridge/*` HTTP/SSE channel (replacing Electron main-process IPC), talking to `cardano-bean` exclusively over the standard Node-to-Client (N2C) Unix domain socket.

```mermaid
flowchart LR
    subgraph Client["User Laptop / Workstation (Browser)"]
        UI["Daedalus v11.3.0 SPA\n(React + MobX + Themes)"]
        Shim["web-shim Layer\n(WebIpcChannel + Fetch + WASM)"]
        Store["Browser Storage\n(localStorage UI Prefs Only)"]
        HW["WebHID / WebUSB / Trezor Bridge\n(Local USB Ledger & Trezor)"]
        UI <--> Shim
        Shim <--> Store
        Shim <--> HW
    end

    subgraph RockPi["Radxa ROCK Pi 4B (NixOS aarch64-linux, 3.7 GiB RAM)"]
        Caddy["Caddy Reverse Proxy (:443)\nTLS 1.3 + mTLS/Session Auth + CSP"]
        Assets["Static Daedalus Web Bundle\n(/nix/store/...-daedalus-web)"]
        Wallet["bean-wallet Daemon (Java 25)\nUID: bean-wallet | unix:/run/bean-wallet/http.sock\n/v2/* REST + /api/bridge/* SSE"]
        Vault[("WalletVault + WalletTxIndex\n/var/lib/bean-wallet (0700)")]
        Node["cardano-bean FullNodeMain (Java 25)\nUID: cardano-bean | N2C Unix Socket\n/run/cardano-bean/node.socket"]
        LSM[("Mithril Snapshot + SnapshotUtxoLsm\n/var/lib/cardano-bean")]
        OLED["bean-oled.py\n(SSD1306 128x64 Status Display)"]

        Caddy -->|"Static / + /assets/*"| Assets
        Caddy <-->|"/v2/* & /api/bridge/*"| Wallet
        Wallet <--> Vault
        Wallet <-->|"N2C: LocalChainSync / LocalStateQuery /\nLocalTxSubmission / LocalTxMonitor"| Node
        Node <--> LSM
        OLED -.->|"Read-Only Status JSON / Unix Sock"| Node
        OLED -.->|"Read-Only Health"| Wallet
    end

    Net(("Cardano Mainnet P2P\n(N2N Peers)"))
    Ext(("Optional Opt-In:\nSMASH / IndexBackfill / DRep Anchor"))

    Shim <==>|"HTTPS / SSE\n(Tailscale or LAN mTLS)"| Caddy
    Node <-->|"N2N TCP"| Net
    Wallet -.->|"Disabled in Sovereign Mode"| Ext
```

### Memory Budget (RK3399, 3.7 GiB Physical RAM + 12 GiB NVMe Swap)

NVMe swap protects against transient spikes, **not** steady-state JVM GC traversal (swapped Java heap causes severe stop-the-world stalls). Fixing `IncrementalStake` is a hard prerequisite.

| Component | Current (Before `IncrementalStake` Fix) | Target A: Post-Fix + Standalone `bean-wallet` JVM *(Recommended)* | Target B: Post-Fix + Shared In-Process JVM |
|---|---:|---:|---:|
| Linux Kernel + systemd + Avahi + OLED + SSH | ~220 MiB | ~220 MiB | ~220 MiB |
| Caddy (TLS + static SPA + reverse proxy) | — | ~45 MiB | ~45 MiB |
| `cardano-bean` Heap (live / `-Xmx`) | ~3,780 MiB *(92% `IncrementalStake`)* | ~450 MiB live (`-Xmx1024m`) | ~580 MiB live (`-Xmx1280m`) |
| `cardano-bean` Off-Heap (Metaspace, JIT, Direct, LSM Cache) | ~350 MiB | ~350 MiB | ~420 MiB |
| `bean-wallet` JVM (`-XX:+UseSerialGC -Xmx320m`) | — | ~240–320 MiB RSS | *(merged above)* |
| **Total Steady-State Active RSS** | **~4,350 MiB (Thrashing Swap)** | **~1,305–1,385 MiB** | **~1,265 MiB** |
| **Free RAM for OS Page Cache (`SnapshotUtxoLsm`)** | **0 MiB (OOM risk)** | **~2,300+ MiB** | **~2,430+ MiB** |

### Standalone JVM vs. Shared In-Process JVM Trade-Off

| Dimension | Standalone `bean-wallet` JVM *(Recommended)* | Shared In-Process JVM (Plugin inside `cardano-bean`) |
|---|---|---|
| **Security Isolation** | **Strong:** `cardano-bean` parses untrusted internet P2P CBOR under UID `cardano-bean` with **zero filesystem access** to `WalletVault` (`0700 bean-wallet`). | **Weak:** Untrusted P2P parser shares address space and OS privileges with decrypted signing keys and `WalletVault`. |
| **Operational Blast Radius** | Wallet HTTP upgrades, bugs, or restarts take ~2s without interrupting `cardano-bean` N2N peers or LSM state. | Any wallet bug or restart tears down the node and forces volatile chain replay. |
| **RAM Delta** | Costs ~120–180 MiB extra fixed JVM overhead (trivial once >2.3 GiB is freed). | Saves ~120–180 MiB. |
| **Node Interface** | Standard N2C Unix socket (remains 100% compatible with Haskell `cardano-node` for testing). | Direct in-process reads of `SnapshotUtxoLsm` (faster bulk scans, tighter coupling). |
| **Verdict** | **Default choice.** Security boundary + restart agility far outweigh ~150 MiB RAM on a 3.7 GiB box once `IncrementalStake` is fixed. | Consider only if `IncrementalStake` fix leaves <1.2 GiB headroom (unlikely). |

---

## 2. De-Electronifying `se7en-labs-inc/daedalus` v11.3.0

### Clean, Upstream-Maintainable Strategy (`source/web-shim/`)

To keep rebasing against upstream SE7EN Labs releases (Conway updates, protocol param tweaks, UI fixes) low-friction, **avoid scattering `if (isWeb)` conditionals across `source/renderer/app/**`**. Instead, isolate all browser adaptations inside a new `source/web-shim/` directory and inject them at compile time via a sibling Webpack config (`source/renderer/webpack.web.config.js`).

#### 1. Key Interception Seams (Webpack 5 `resolve.alias` & `NormalModuleReplacementPlugin`)

| Upstream Module | Web Replacement (`source/web-shim/...`) | Why This Seam Works Cleanly |
|---|---|---|
| `source/renderer/app/ipc/lib/RendererIpcChannel.ts` | `web-shim/ipc/WebIpcChannel.ts` | **Primary seam.** All Daedalus MobX stores invoke Electron IPC through typed `RendererIpcChannel` instances keyed by `source/common/ipc/api.ts` channel names. Intercepting this single class redirects all 35+ channels without editing stores. |
| `source/renderer/app/api/utils/request.ts` | `web-shim/http/fetchRequest.ts` | Replaces Node `https.request` (with local PEM mTLS) with same-origin `fetch('/v2/...', { credentials: 'same-origin' })`, adding `X-Daedalus-Request: 1` and preserving exact `cardano-wallet` error-code parsing and big-integer JSON handling. |
| `electron` | `web-shim/electron-mock.ts` | Stubs residual imports (`ipcRenderer`, `shell`, `clipboard`, `webFrame`). |
| `electron-log` | `web-shim/logger-shim.ts` | Ring-buffered browser logger (`console.*`) with optional batched export for diagnostics download. |
| `source/renderer/app/api/utils/localStorage.ts` (if direct) | `web-shim/storage/browserStorage.ts` | Maps `electron-store` keys to namespaced `localStorage` (`daedalus.v11.*`), optionally mirroring non-sensitive UI prefs to `/api/bridge/prefs`. |
| Hardware wallet Node transports (`@ledgerhq/hw-transport-node-hid`, `@trezor/transport`) | `web-shim/hw/WebHardwareWalletBridge.ts` | Replaces Node native HID/USB modules with `@ledgerhq/hw-transport-webhid` (fallback WebUSB) + `@trezor/connect-web`. |

#### 2. Webpack 5 Target, Polyfills & WASM (`webpack.web.config.js`)
- **`target: 'web'`** (replaces `'electron-renderer'`), `publicPath: '/'`, `HtmlWebpackPlugin` using `source/web-shim/index.html`.
- **Synchronous `window.environment` bootstrap:** Load `<script src="/api/bridge/env.js"></script>` ahead of the main bundle so `global.environment` (`network: 'mainnet'`, `version: '11.3.0'`, `os: 'linux'`, `isMainnet: true`, `isWeb: true`, etc.) is defined before MobX stores instantiate. Using `os: 'linux'` cleanly disables macOS Electron traffic-light titlebar padding and `-webkit-app-region: drag` quirks.
- **Synthetic `TlsConfig`:** Daedalus API methods guard on `this.config` (`TlsConfig`). `WebIpcChannel` immediately emits `{ hostname: location.hostname, port: Number(location.port) || 443, ca: '', cert: '', key: '' }` on startup so all API modules unlock untouched.
- **Node Core Fallbacks (`resolve.fallback`):** `buffer`, `stream` (`stream-browserify`), `events`, `util`, `path` (`path-browserify`), `process` (`process/browser`), `crypto` (`crypto-browserify` / WebCrypto). Explicitly set `fs: false`, `net: false`, `tls: false`, `child_process: false`, `usb: false`, `node-hid: false`.
- **`cardano-js` / `rust-cardano-crypto` / WASM Handling:**
  - Enable `experiments: { asyncWebAssembly: true }`.
  - Resolve `cardano-js` / `@emurgo/cardano-serialization-lib` / `cardano-addresses` to their **browser WASM builds** instead of Node N-API `.node` binaries.
  - Ensure all secret-bearing browser operations (BIP39 mnemonic generation, paper wallet certificate PDF rendering via `pdf-lib`/`pdfkit` browser bundle, Catalyst voting QR encryption) run strictly **client-side in WASM/JS**—never transmit recovery phrases or Catalyst PINs to `/api/bridge/*` for rendering.
- **Asset & SCSS Pipeline:** Reuse upstream `typed-scss-modules`, `react-polymorph` theme rules, and emit `NotoSans`/`RobotoMono` fonts and SVGs via Webpack 5 `asset/resource` with content hashes for immutable Caddy caching.

---

### Complete IPC Channel Triage Matrix (`source/common/ipc/api.ts`)

| Category | Daedalus IPC Channels (`source/common/ipc/api.ts`) | Web Replacement Implementation |
|---|---|---|
| **(a) Server-Backed HTTP/SSE Bridge** (`/api/bridge/*` on ROCK Pi) | `cardano-state-change`, `get-cached-cardano-status`, `set-cached-cardano-status`, `cardano-await-update`, `cardano-restart`, `get-block-replay-progress` | Live node/wallet state machine streamed via `GET /api/bridge/events` (SSE) from `bean-wallet` probing N2C + `/run/cardano-bean/status.json`. `cardano-restart` disabled by default (`403`) or gated behind explicit admin config. |
| | `cardano-tls-config` | `GET /api/bridge/session` returns synthetic same-origin `TlsConfig` once session auth passes. |
| | `get-disk-space-status` | `GET /api/bridge/disk-space` calls `statvfs` on `/var/lib/cardano-bean` so Daedalus reflects the ROCK Pi NVMe's real free space. |
| | `get-logs`, `get-logs-and-compress`, `download-logs` | `GET /api/bridge/logs.tar.gz` streams redacted `cardano-bean` + `bean-wallet` journald logs (plus client ring buffer if uploaded) as a browser file download. |
| | `get-news` / newsfeed fetch | `GET /api/bridge/news` (cached proxy with an appliance privacy toggle; returns empty feed when offline/sovereign mode is active). |
| | `check-drep-anchor` / DRep CIP-119 metadata fetch | `POST /api/bridge/anchor-fetch` fetches external JSON-LD anchor URLs server-side (solving browser CORS), validates Blake2b-256 hash, enforces strict SSRF blocking (no RFC1918/loopback/link-local) + 256 KiB cap + 5s timeout. |
| | `get-state-directory-path`, `open-state-directory` | Returns `/var/lib/cardano-bean` string; `open-state-directory` shows an informational toast noting files live on the ROCK Pi appliance. |
| **(b) Pure Browser APIs** | `get-local-storage`, `set-local-storage`, `unset-local-storage`, `reset-local-storage` (`electron-store`: theme, locale, ToS, formats, read news, wallet sort) | Namespaced `localStorage` (`daedalus.v11.*`) with optional opt-in mirror of non-sensitive UI prefs to `PUT /api/bridge/prefs`. **Zero secrets stored.** |
| | `open-external-url` | `window.open(url, '_blank', 'noopener,noreferrer')` after strict allowlist check (`https:` / `http:` only; reject `javascript:`/`data:`). |
| | `show-open-dialog`, `show-save-dialog` | `<input type="file">` for imports; `Blob` + `<a download>` (or File System Access API `showSaveFilePicker` with fallback) for exports. |
| | `generate-csv`, `generate-transactions-csv`, `generate-rewards-csv` | Client-side UTF-8 CSV generation + `Blob` download. |
| | `generate-pdf`, `generate-paper-wallet-certificate`, `generate-address-pdf`, `generate-voting-pdf` | Client-side `pdf-lib`/`pdfkit` + `qrcode` canvas → `Blob` download (keeps mnemonics/PINs off the server). |
| | `get-address-introspection` | Client-side WASM (`cardano-js` / CSL) with fallback to `GET /v2/addresses/{id}`. |
| | `get-system-locale`, `copy-to-clipboard` | `navigator.language` and `navigator.clipboard.writeText()` (available under HTTPS). |
| **(c) Hardware Wallets** (Browser-Local USB) | `get-hardware-wallet-transport`, `handle-init-ledger-connect`, `get-extended-public-key`, `derive-address`, `show-address`, `sign-transaction-ledger` | **`@ledgerhq/hw-transport-webhid`** (fallback `@ledgerhq/hw-transport-webusb`) + existing `@cardano-foundation/ledgerjs-hw-app-cardano`. Auto-reconnects previously paired devices via `navigator.hid.getDevices()`; binds initial `TransportWebHID.create()` to the Daedalus "Connect Ledger" click gesture. *(Requires HTTPS + Chromium browser.)* |
| | `handle-init-trezor-connect`, `sign-transaction-trezor`, `reset-trezor-action`, `get-hardware-wallet-connection` | **`@trezor/connect-web`** running in the user's browser, talking to local Trezor Suite/Bridge or WebUSB on the **client workstation** (no USB-over-IP to the ROCK Pi). Only public keys and signed CBOR witnesses cross the network to `bean-wallet`. |
| **(d) Stubbed / No-Op Electron Channels** | `get-gpu-status`, `toggle-rts-flags-mode`, `cardano-fault-injection` | Return static benign status (`hardwareAcceleration: 'enabled'`); read-only JVM flags view. |
| | `rebuild-application-menu`, `set-application-menu`, `toggle-ui-mouse-support`, `window-bounds-changed`, `window-close`, `window-minimize`, `show-about-dialog` | No-op (except `set-window-title` → `document.title` and `show-about-dialog` → in-app modal trigger). |
| | `check-for-updates`, `download-update`, `install-update`, `manual-update-status`, `postpone-update`, `report-request` (Zendesk) | Disabled / always report up-to-date (updates are managed declaratively via NixOS rebuilds; diagnostics use local download). |

---

### Authentic Startup & Sync UX Without `cardano-launcher`

Daedalus's `NetworkStatusStore` drives its iconic loading/syncing screens from two signals: Electron `CardanoNodeStates` events + `GET /v2/network/information`. We preserve this state machine authentically:

1. **Node Cold Start / LSM Open / Volatile Replay:** `cardano-bean` writes an atomic status file `/run/cardano-bean/status.json` (`{ phase: "loading_lsm" | "replaying" | "syncing" | "ready", replayProgressPct, tipSlot, tipBlock, epoch }`). While N2C socket is not yet accepting connections, `bean-wallet` emits `CardanoNodeStates.STARTING` over SSE and `/v2/network/information` reports `sync_progress: { status: "syncing", progress: { quantity: replayProgressPct, unit: "percent" } }` → Daedalus renders **"Starting Cardano node..." / "Verifying blockchain..."**.
2. **Tip Catch-Up:** Once N2C connects (`LocalChainSync` + `LocalStateQuery`), `bean-wallet` emits `CardanoNodeStates.RUNNING`. `sync_progress` computes `(node_tip.slot_number / expected_wall_clock_slot) * 100` (using Shelley/Conway slot-time math, capped at `99.99%` until `|wall_slot - node_tip.slot| <= 60` and `LocalChainSync` enters `MsgAwaitReply`). Daedalus shows its authentic **"Syncing blocks (99.4%)"** screen with live epoch/slot updates.
3. **Synced Steady State:** `sync_progress.status = "ready"`. Daedalus transitions straight to the wallet dashboard. Refreshing a browser tab while the ROCK Pi is already synced skips loading in `<1.5s`.
4. **Node Restart Resilience:** Because `bean-wallet.service` uses `Wants=` (not `Requires=`) on `cardano-bean.service`, a node restart pushes `CardanoNodeStates.STOPPED` → `STARTING` → `RUNNING` over SSE, triggering Daedalus's authentic "Reconnecting to node..." overlay without dropping the browser session.

---

## 3. `bean-wallet` → `cardano-wallet` `/v2` Compatibility Layer

Implement the HTTP/SSE server directly inside `bean-wallet` using **Java 25 Virtual Threads + JDK `jdk.httpserver`** (zero extra servlet/Netty RAM bloat; ~15 MiB overhead; SSE over chunked HTTP/1.1 handled natively behind Caddy's HTTP/2 front-end). All JSON payloads must match `cardano-wallet` v2 conventions (`{ "quantity": N, "unit": "lovelace" | "percent" | ... }`, 40-char hex `blake2b_160(accountXPub)` wallet IDs, ISO-8601 UTC timestamps, and canonical error codes like `not_enough_money`, `wrong_encryption_passphrase`, `utxo_too_small`, `wallet_already_exists` so Daedalus's `react-intl` error catalog translates them accurately).

### Tiered Endpoint Implementation Map

#### Tier 0 — Boot, Network & Sync (Unlocks Loading Screen → Onboarding)
| Endpoint | `bean-wallet` Backing Components & Notes |
|---|---|
| `GET /v2/network/information` | `LocalStateQueryClient` (`GetChainPoint`, `GetEpochNo`, `GetCurrentEra`, `GetSystemStart`) + wall-clock slot calculation → `sync_progress`, `node_tip`, `network_tip`, `next_epoch`, `node_era`. |
| `GET /v2/network/clock` | Reads local `chronyc` / kernel NTP offset (cached 60s) → `{ status: "available", offset: { quantity, unit: "microsecond" } }`. |
| `GET /v2/network/parameters` | `ProtocolParams` via `LocalStateQueryClient` (`GetCurrentPParams`) + static Mainnet/Preprod genesis constants (`slot_length`, `epoch_length`, `security_parameter`, `eras`, `execution_unit_prices`, `maximum_token_bundle_size`). |
| `GET /v2/settings`, `PUT /v2/settings` | Persists `pool_metadata_source` (`"none"` / `"direct"` / SMASH URL) via `AtomicFiles`. |
| `GET /v2/wallets`, `GET /v2/byron-wallets`, `GET /v2/shared-wallets` | Returns live wallet list (and `[]` for Byron/Shared in Tiers 0–2 so Daedalus startup polls succeed cleanly). |

#### Tier 1 — Core Wallets, Addresses, Balance, Send, Fees & Tx History (MVP Daily Driver)
| Endpoint | `bean-wallet` Backing Components & Notes |
|---|---|
| `POST /v2/wallets` | Create/restore via `Bip39` + `Bip32Ed25519` + `HdWallet` + `DerivationScheme`, encrypt into `WalletVault` (`AtomicFiles`), register with `SyncEngine`. **Also accept `account_public_key` without mnemonic/passphrase** for watch-only & hardware wallets. |
| `GET /v2/wallets/{id}`, `PUT /v2/wallets/{id}`, `DELETE /v2/wallets/{id}` | Live balances (`available`, `reward`, `total`) from `LocalStateQueryClient` UTxOs minus `MempoolUtxos` locked inputs plus `StakeInfo` rewards; wallet sync state from `SyncEngine`. |
| `PUT /v2/wallets/{id}/passphrase` | Verifies `old_passphrase`, re-encrypts `WalletVault` atomically. |
| `GET /v2/wallets/{id}/statistics/utxos` | Logarithmic UTxO histogram computed from wallet's live UTxO set (powers Daedalus Settings → UTxO Distribution). |
| `GET /v2/wallets/{id}/addresses` (`?state=used\|unused`) | `AddressBuilder` (`m/1852'/1815'/0'/0/i`) up to `address_pool_gap` past highest used index (`WalletTxIndex` + live UTxOs). |
| `GET /v2/addresses/{addressId}` | `Bech32` / `AddressBuilder` introspection (used by Daedalus Send form for live recipient validation). |
| `POST /v2/wallets/{id}/payment-fees` | Dry-run `CoinSelector` + `TransactionBuilder` against `ProtocolParams` → `{ estimated_min, estimated_max, minimum_coins, deposit }`. |
| `POST /v2/wallets/{id}/transactions` | Transient in-memory `WalletVault` decrypt (zeroed `byte[]` in `finally`) → `CoinSelector` → `TransactionBuilder` → `TxCborEncoder` → `Signer` → `WalletSubmitter` (`LocalTxSubmission`) → pending entry in `MempoolView`. |
| `POST /v2/wallets/{id}/transactions-construct`, `.../transactions-sign`, `.../transactions-submit`, `POST /v2/proxy/transactions` | Decoupled 3-step pipeline required by Daedalus v11.3.0 & hardware wallets (`transactions-construct` returns unsigned CBOR + exact derivation paths; `proxy/transactions` submits externally signed CBOR). |
| `GET /v2/wallets/{id}/transactions`, `GET .../transactions/{txId}`, `DELETE .../transactions/{txId}` | Merges `MempoolView` (status `"pending"`) + `WalletTxIndex` / `TxHistory` (status `"in_ledger"`, confirmation `depth`). `DELETE` drops expired pending txs. |

#### Tier 2 — Staking, Pools, Rewards & SMASH/Metadata
| Endpoint | `bean-wallet` Backing Components & Notes |
|---|---|
| `GET /v2/stake-pools?stake=<lovelace>` | Combines `RegisteredPools`, `PoolRegistration`, and `LocalStateQueryClient` (`GetPoolParams`, `GetStakeDistribution`, `GetNonMyopicMemberRewards`), cached per epoch + refreshed asynchronously so RK3399 answers in `<1.5s` (never recomputing 3,000 pools per HTTP request!). |
| `GET/POST /v2/stake-pools/maintenance-actions`, `GET /v2/smash/health` | Manages local disk cache of pool metadata (SMASH or direct URL fetch, strictly obeying `pool_metadata_source`). |
| `GET /v2/wallets/{id}/delegation-fees` | Dry-run `StakeCertTx` + `CertificateBuilder` (auto-detects whether stake key is registered via `StakeInfo` to include/omit 2 ADA key deposit). |
| `PUT /v2/stake-pools/{poolId}/wallets/{id}`, `DELETE /v2/stake-pools/*/wallets/{id}` | Executes `DelegateVerb` / `UnstakeVerb` (`StakeCertTx` + reward withdrawal on undelegate). |
| `GET /v2/wallets/{id}/keys/stake/public` | Exposes stake public key (`m/1852'/1815'/0'/2/0`) for delegation & Catalyst UI. |

#### Tier 3 — Multi-Assets, Conway Governance / DReps, Voting & Hardware Wallets
| Endpoint | `bean-wallet` Backing Components & Notes |
|---|---|
| `GET /v2/wallets/{id}/assets`, `GET /v2/wallets/{id}/assets/{policyId}/{assetName}` | Aggregates multi-asset UTxOs via `UtxoParser`; optional locally-cached Cardano Token Registry metadata enrichment. Extends `CoinSelector` + `TransactionBuilder` with Conway `coinsPerUTxOByte` min-UTxO enforcement. |
| **Conway Governance / DReps** (`transactions-construct` with vote delegation certs + DRep query helpers) | Extends `CertificateBuilder` with Conway `VoteDelegCert` (`AlwaysAbstain`, `AlwaysNoConfidence`, `KeyHash`/`ScriptHash` DRep) and `StakeVoteDelegCert`; queries `LocalStateQuery` (`GetDRepState`, `GetGovState`, `GetDRepStakeDistr`); enriches `GET /v2/wallets/{id}` with active vote delegation; verifies CIP-119 metadata via `/api/bridge/anchor-fetch`. |
| **Catalyst Voting** (`POST /v2/wallets/{id}/keys/stake`, CIP-36 metadata) | Uses standard `transactions-construct` / `sign` / `submit` with auxiliary metadata labels `61284`/`61285`. |
| **Hardware Wallet Key Endpoints** (`GET /v2/wallets/{id}/keys/account/public`, `GET /v2/wallets/{id}/keys/{role}/{index}`) | Supplies public keys & derivation paths needed for on-device Ledger/Trezor address verification (`showAddress`) and witness construction. |

---

### Critical Mithril / Snapshot History Gap (Architecture & UX)

Because `cardano-bean` bootstraps from a Mithril snapshot + `SnapshotUtxoLsm` (10.75M live UTxOs) and does **not** retain 200+ GiB of Byron–Babbage historical blocks on the ROCK Pi:

1. **What Is 100% Trustless & Immediate:**
   - Exact live ADA balance, native token balances, UTxO set, delegation state, and unwithdrawn reward balance (`LocalStateQuery` against local `SnapshotUtxoLsm` + ledger state).
   - All **forward** transaction history from the snapshot point / wallet registration onward (`ChainFollower` + `WalletTxIndex` + `MempoolView`).
2. **Hidden Pitfall — Address Discovery Gap on Restored Wallets:**
   - Standard `cardano-wallet` expands its 20-address pool gap by seeing historical *spent* addresses during full-chain replay. On a snapshot-only node, if indices `0..19` were all previously used and completely spent (0 live UTxOs) while funds reside at index `25`, a naive `0..19` UTxO query will miss those funds and report `0 ADA`.
   - **Mitigation:** On wallet restore (and via a "Deep Scan +100 Addresses" button in Wallet Settings), `bean-wallet` issues a batched `LocalStateQuery` (`GetUTxOByAddress`) over an expanded initial discovery window (`0..99` external + `0..99` internal—200 point lookups against `SnapshotUtxoLsm` complete in milliseconds), advancing the high-water mark past the highest address with live UTxOs. If optional backfill is enabled, historical used indices set the exact gap watermark immediately.
3. **Three Explicit History Modes:**
   - **Mode A — Sovereign Snapshot-Only *(Default)*:** Zero external API calls, zero address privacy leakage. Live balances are exact; tx history begins at the Mithril snapshot epoch.
   - **Mode B — Opt-In Backfill (`IndexBackfillClient`):** User explicitly configures an external or self-hosted indexer (Koios / Blockfrost / self-hosted Kupo or DbSync) in Settings. `IndexBackfillClient` performs a one-shot backfill of pre-snapshot tx history, used-address indices, and historical epoch rewards into local `WalletTxIndex`, then hands off seamlessly to local `ChainFollower` with no ongoing third-party queries.
   - **Mode C — Full Local Archive *(Future)*:** If attached to larger NVMe storage with full historical blocks, `ChainFollower` populates full history natively from slot 0 with zero API changes.
4. **Honest UI Surfacing:**
   - **Never fabricate synthetic "opening balance" transactions** in `GET /v2/wallets/{id}/transactions` (it breaks CSV exports, tax accounting, and tx ID lookups).
   - Instead, render a clean, dismissible status banner inside the Daedalus **Transactions** and **Rewards** tabs via `web-shim`:
     > *Sovereign Snapshot Mode: Balances and UTxOs are 100% verified by your local `cardano-bean` node. Transaction history is recorded from Epoch {N} (snapshot point). [Backfill Prior History (Optional)]*

---

## 4. Security Model for a Browser-Served Full-Node Wallet on LAN

### Threat Model Delta vs. Desktop Electron Daedalus

| Threat Vector | Desktop Electron Daedalus | Browser-Served ROCK Pi Appliance |
|---|---|---|
| **Network Exposure** | Loopback `127.0.0.1:8090` only; per-launch ephemeral mTLS cert. | Reachable over LAN / Tailnet; exposed to other devices on the Wi-Fi/Ethernet segment. |
| **Passphrase / Mnemonic Transit** | Local loopback TLS. | Crosses network inside JSON POST bodies (`/v2/wallets`, `/transactions`). Unencrypted HTTP is completely unacceptable. |
| **Browser Attack Surface** | Isolated Electron renderer with custom protocol. | Shares browser engine with other tabs & browser extensions; vulnerable to CSRF, DNS rebinding, and malicious extensions if unhardened. |
| **Physical Appliance Theft** | Encrypted desktop disk (`FileVault`/LUKS). | Small single-board computer easily pocketed; NVMe holds `WalletVault` at rest. |

### Concrete Defense-in-Depth Hardening

1. **Mandatory TLS 1.3 (Zero Plaintext HTTP):**
   - **Preferred Deployment (Tailscale):** Bind Caddy strictly to the `tailscale0` interface (`443`) using `tailscale cert` (valid Let's Encrypt cert over WireGuard). Eliminates all LAN attack surface and satisfies browser secure-context requirements for WebHID/WebUSB/WebAuthn/Clipboard with zero manual CA trust prompts.
   - **Offline LAN Deployment:** Caddy `tls internal` with a locally generated Root CA imported once onto trusted client devices, serving `https://bean.local` / `https://storage.local`. Plaintext port 80 does only a 308 redirect (or is closed entirely).
2. **Two-Layer Authentication Gate:**
   - **Layer 1 — Appliance Access:**
     - **Option A *(Strongest for LAN)*:** Caddy **Client mTLS** (`client_auth { mode require_and_verify ... }`) — unauthenticated LAN hosts fail the TLS handshake before reaching Caddy routes or seeing the SPA.
     - **Option B *(Convenient)*:** WebAuthn Passkey or Argon2id appliance password issuing an `HttpOnly; Secure; SameSite=Strict` session cookie (15–30 min idle timeout, rate-limited to 5 attempts/min on `/api/bridge/login`).
   - **Layer 2 — Transaction Authorization:** Spending/delegating still requires either the per-wallet `WalletVault` spending passphrase (never cached in RAM or browser storage) or physical button confirmation on Ledger/Trezor.
3. **Browser, CSRF & DNS-Rebinding Lockdown (Caddy + `bean-wallet`):**
   - **Strict CSP:**
     `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`
     *(Extend `connect-src` with `https://connect.trezor.io http://127.0.0.1:21325` only when Trezor support is enabled in appliance config.)*
   - **No CORS (`Access-Control-Allow-Origin` omitted).**
   - **Host & Origin Validation:** Reject any request whose `Host` header is not in the explicit allowlist (`bean.local`, `storage.local`, `<tailnet-fqdn>`) — defeats DNS rebinding. Reject all mutating requests (`POST`/`PUT`/`DELETE`/`PATCH`) unless `Sec-Fetch-Site: same-origin` (or exact `Origin` match) **and** custom header `X-Daedalus-Request: 1` are present — defeats cross-site CSRF.
   - **Zero Secrets in Browser Storage:** `localStorage` holds only UI preferences. Never persist passphrases, mnemonics, or API tokens in `localStorage`/`sessionStorage`. Recommend opening Daedalus in a dedicated extension-free browser profile (or PWA app window).
4. **Daemon, Key & Network Isolation on ROCK Pi:**
   - **`bean-wallet` listens only on Unix socket `/run/bean-wallet/http.sock`** (`0660 bean-wallet:caddy`) — zero listening TCP ports.
   - **UID Isolation:** `/var/lib/bean-wallet` is `0700 bean-wallet:bean-wallet`, completely unreadable by `cardano-bean` or `caddy`.
   - **Sovereign Kernel Airgap:** When `enableExternalBackfill = false` and `poolMetadataSource = "none"`, `bean-wallet.service` runs with `PrivateNetwork=true` + `RestrictAddressFamilies=AF_UNIX` — the kernel mathematically forbids outbound TCP/UDP from the wallet process!
   - **Hardware-Wallet / Watch-Only Mode *(Recommended for Mainnet Savings)*:** Support a `--no-hot-wallets` flag in `bean-wallet` that rejects `mnemonic_sentence` on `POST /v2/wallets` and allows only `account_public_key` wallets. All signing happens on USB Ledger/Trezor plugged into the user's laptop — even a full root compromise of the ROCK Pi cannot steal funds.
   - **At-Rest & Audit Hygiene:** Verify `WalletVault` uses Argon2id (tuned for ~300–500 ms on RK3399 A72) + AES-256-GCM/ChaCha20-Poly1305; optionally back `/var/lib/bean-wallet` with LUKS/fscrypt. Log all auth events and state-mutating endpoints to journald with strict redaction of `passphrase`, `old_passphrase`, `new_passphrase`, and `mnemonic_sentence`.

---

## 5. NixOS Appliance Packaging on ROCK Pi 4B (`cardano-bean-rockpi.nix`)

### Build & Deploy Discipline
- **Never compile Webpack or Gradle on the RK3399.** Build `daedalus-web` (platform-independent static bundle) and `bean-wallet` (Java 25 fat JAR / `jlink` image) via Nix flakes on a fast host/CI and deploy atomically with `nixos-rebuild switch --target-host storage.local`.

### Service Architecture, Limits & Sandboxing (`cardano-bean-rockpi.nix`)

```nix
{ config, lib, pkgs, daedalus-web, bean-wallet, ... }:
{
  users.groups.cardano-n2c = {};
  users.users.bean-wallet = {
    isSystemUser = true;
    group = "bean-wallet";
    extraGroups = [ "cardano-n2c" ]; # Access to /run/cardano-bean/node.socket only
  };
  users.groups.bean-wallet = {};

  # 1. cardano-bean (tuned post-IncrementalStake fix)
  systemd.services.cardano-bean.serviceConfig = {
    MemoryHigh = "1600M";
    MemoryMax = "2048M";
    OOMScoreAdjust = -200;
    # Ensure /run/cardano-bean/node.socket is group-owned by cardano-n2c (0660)
  };

  # 2. bean-wallet HTTP/SSE daemon (isolated from P2P node)
  systemd.services.bean-wallet = {
    description = "Cardano Bean Wallet (/v2 + Daedalus Web Bridge)";
    after = [ "cardano-bean.service" ];
    wants = [ "cardano-bean.service" ]; # Stay up during node restarts for UX overlay
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      User = "bean-wallet";
      Group = "bean-wallet";
      StateDirectory = "bean-wallet";
      StateDirectoryMode = "0700";
      RuntimeDirectory = "bean-wallet";
      RuntimeDirectoryMode = "0750";
      ExecStart = lib.concatStringsSep " " [
        "${pkgs.temurin-bin-25}/bin/java"
        "-XX:+UseCompactObjectHeaders"
        "-XX:+UseSerialGC"
        "-Xms64m -Xmx320m"
        "-XX:MaxMetaspaceSize=96m"
        "-XX:ReservedCodeCacheSize=48m"
        "-jar ${bean-wallet}/share/bean-wallet/bean-wallet.jar"
        "serve"
        "--unix-socket /run/bean-wallet/http.sock"
        "--node-socket /run/cardano-bean/node.socket"
        "--node-status-file /run/cardano-bean/status.json"
        "--vault-dir /var/lib/bean-wallet"
        "--allowed-hosts bean.local,storage.local"
      ];
      MemoryHigh = "384M";
      MemoryMax = "512M";
      CPUQuota = "150%";
      Restart = "on-failure";
      RestartSec = "3s";
      # Hardened systemd sandbox
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      PrivateDevices = true;
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectControlGroups = true;
      CapabilityBoundingSet = "";
      SystemCallFilter = [ "@system-service" "~@privileged" "~@resources" ];
      # Set PrivateNetwork = true & RestrictAddressFamilies = "AF_UNIX" in sovereignMode
      RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
    };
  };

  # 3. Caddy TLS reverse proxy + static Daedalus SPA
  users.users.caddy.extraGroups = [ "bean-wallet" ];
  services.caddy = {
    enable = true;
    virtualHosts."bean.local, storage.local" = {
      extraConfig = ''
        tls internal # Or Tailscale cert when bound to tailscale0
        header {
          Strict-Transport-Security "max-age=31536000"
          X-Content-Type-Options "nosniff"
          X-Frame-Options "DENY"
          Referrer-Policy "no-referrer"
          Content-Security-Policy "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
        }
        handle /api/bridge/events {
          reverse_proxy unix//run/bean-wallet/http.sock {
            flush_interval -1
          }
        }
        handle /v2/* {
          reverse_proxy unix//run/bean-wallet/http.sock
        }
        handle /api/bridge/* {
          reverse_proxy unix//run/bean-wallet/http.sock
        }
        handle {
          root * ${daedalus-web}/share/daedalus-web
          try_files {path} /index.html
          file_server {
            precompressed br gzip
          }
        }
      '';
    };
  };
  systemd.services.caddy.serviceConfig = {
    MemoryHigh = "96M";
    MemoryMax = "160M";
  };

  # 4. mDNS discovery (storage.local + bean.local alias + HTTPS service advertisement)
  services.avahi = {
    enable = true;
    nssmdns4 = true;
    publish = { enable = true; addresses = true; userServices = true; };
    extraServiceFiles.daedalus-web = ''
      <?xml version="1.0" standalone='no'?>
      <!DOCTYPE service-group SYSTEM "avahi-service.dtd">
      <service-group>
        <name>Daedalus on Cardano Bean</name>
        <service><type>_https._tcp</type><port>443</port></service>
      </service-group>
    '';
  };
}
```

### SSD1306 OLED Integration (`bean-oled.py`)
Extend `bean-oled.py` to poll `cardano-bean`'s `/run/cardano-bean/status.json` and a read-only local endpoint `/api/bridge/oled-status` (on the Unix socket, returning aggregate non-sensitive telemetry only—**never wallet names, addresses, or balances**):
- **Line 1:** `BEAN SYNCED  E:524` *(or `BEAN 98.4%   E:524`)*
- **Line 2:** `BLK 11245678  1.3G` *(block height + system RSS)*
- **Line 3:** `https://bean.local` *(or Tailscale FQDN + active web sessions `WEB:1`)*
- **Line 4:** `49C 1.2GHz  WAL:OK` *(or alerts: `LOW DISK`, `TX PEND`, `WAL:DOWN`)*

---

## 6. Phased Delivery Roadmap & Verification Gates

### Phase 0 — Prerequisite: `IncrementalStake` RAM Fix & Headroom Verification
- **Deliverables:** Replace `IncrementalStake`'s 9.5M-entry in-heap `HashMap` in `cardano-bean` with off-heap LSM / compacted primitive storage; add atomic `/run/cardano-bean/status.json` emitter; configure `cardano-n2c` Unix socket group permissions.
- **Acceptance Tests:** 24-hour mainnet soak test on `storage.local` crossing at least one ledger snapshot/epoch transition; JFR live-set audit; N2C `LocalStateQuery` benchmark (`GetUTxOByAddress` × 200 addresses, `GetCurrentPParams`).
- **Go / No-Go Gate:**
  - `cardano-bean` live heap ≤ 600 MiB, total RSS ≤ 1.4 GiB (leaving ≥ 2.0 GiB physical RAM free).
  - Zero swap thrashing (`vmstat` `si`/`so` ≈ 0 pages/s).
  - N2C `LocalStateQuery` p95 latency < 250 ms.

### Phase 1 — De-Electronified Daedalus Web Shell + Tier 0 Boot & Sync
- **Deliverables:** Add `source/web-shim/` and `webpack.web.config.js` to SE7EN Labs Daedalus v11.3.0; implement `bean-wallet serve` HTTP/SSE skeleton + Tier 0 `/v2` endpoints + `/api/bridge/{env.js,events,disk-space,logs.tar.gz}`; deploy behind Caddy HTTPS on ROCK Pi (Preprod or Mainnet).
- **Acceptance Tests:**
  - Cold-start `cardano-bean` and watch browser progress cleanly through Daedalus's authentic "Starting node..." → "Syncing blocks X.XX%" → "Add Wallet" screen.
  - Verify theme switching, locale switching, ToS acceptance (`localStorage`), disk-space status accuracy, and compressed log download.
  - Restart `cardano-bean` mid-session and confirm "Reconnecting..." overlay activates and recovers automatically.
- **Go / No-Go Gate:**
  - Upstream diff audit: `< 50` lines modified outside `source/web-shim/` and `webpack.web.config.js`.
  - Zero fatal browser console errors on Chrome, Firefox, and Safari.
  - Combined `bean-wallet` + Caddy RSS ≤ 400 MiB on ROCK Pi.

### Phase 2 — `bean-wallet` `/v2` Tier 1: Core Daily-Driver Wallet (Preprod → Mainnet)
- **Deliverables:** Full Tier 1 `/v2` REST implementation backed by `WalletVault`, `Bip39`/`HdWallet`, `AddressBuilder`, `CoinSelector`, `TransactionBuilder`, `Signer`, `WalletSubmitter`, `ChainFollower`, `MempoolView`, and `WalletTxIndex`; canonical `cardano-wallet` error-code mapper; expanded 100-address initial UTxO discovery scan; honest "Sovereign Snapshot Mode" UI banner; contract test suite against Daedalus v11.3.0 TypeScript API fixtures.
- **Acceptance Tests (Preprod first, then small-value Mainnet):**
  - Create a 24-word wallet in Daedalus UI, verify mnemonic confirmation, receive ADA, observe balance & UTxO histogram update within 1 block.
  - Estimate fees, send ADA (both self-transfer and external), track `pending` → `in_ledger` depth progression, verify CSV and PDF exports download client-side.
  - Restore a wallet whose only live UTxO sits past index 20 (with indices `0..19` spent to 0) and confirm expanded discovery finds the exact balance.
  - Trigger wrong passphrase, insufficient funds, and invalid address errors and verify authentic localized Daedalus error UI.
- **Go / No-Go Gate:**
  - 100% balance & UTxO parity against `cardano-cli query utxo`.
  - Zero plaintext passphrases or mnemonics in journald logs, `localStorage`, or proxy logs.
  - 48-hour continuous sync soak test with flat `bean-wallet` heap (no leaks).

### Phase 3 — Staking, Pools, Rewards, Multi-Assets & Optional History Backfill
- **Deliverables:** Tier 2 staking endpoints (`DelegateVerb`, `UnstakeVerb`, `StakeCertTx`, `StakeInfo`, epoch-cached `GET /v2/stake-pools` + SMASH/direct metadata cache); multi-asset UTxO parsing/display/send with Conway `coinsPerUTxOByte` min-UTxO calculation + optional Token Registry cache; opt-in `IndexBackfillClient` UI toggle for pre-snapshot history.
- **Acceptance Tests:**
  - Open Daedalus Staking Center, adjust stake ranking slider, search pools, delegate a Preprod wallet, verify delegation certificate on-chain, then undelegate and confirm 2 ADA deposit return.
  - Send and receive a native token + ADA bundle; verify min-UTxO validation.
  - Enable backfill on a historical wallet to verify pre-snapshot tx population; disable backfill + SMASH and verify **zero** outbound packets from `bean-wallet` (`tcpdump` / `PrivateNetwork=true`).
- **Go / No-Go Gate:**
  - `GET /v2/stake-pools` p95 latency < 1.5s on RK3399 without stalling `cardano-bean` block processing.
  - Sovereign Mode passes with zero UI breakage when external metadata/backfill is off.

### Phase 4 — Conway Governance (DReps), WebHID Hardware Wallets & Appliance Hardening
- **Deliverables:** Conway vote delegation (`VoteDelegCert` / `StakeVoteDelegCert`, `GetDRepState`/`GetGovState`) + SSRF-safe `/api/bridge/anchor-fetch` for CIP-119 DRep metadata; Catalyst CIP-36 voting flow; WebHID/WebUSB Ledger & Trezor Connect Web integration + `--no-hot-wallets` watch-only mode; full `cardano-bean-rockpi.nix` deployment (mTLS or Passkey auth, CSP/CSRF/Host enforcement, Avahi mDNS, `bean-oled.py` status).
- **Acceptance Tests:**
  - Pair physical Ledger (WebHID in Chromium) and/or Trezor (Trezor Connect Web) on client laptop → create watch-only wallet on ROCK Pi → verify receive address on hardware screen → construct, hardware-sign, and submit tx with zero private keys on ROCK Pi.
  - Delegate voting power to Abstain / No Confidence / active DRep on Preprod and confirm CIP-119 anchor renders in Daedalus Governance tab.
  - Security verification suite: confirm unauthenticated LAN requests fail (mTLS alert or 401), cross-origin `fetch` CSRF fails, forged `Host` header (DNS rebinding) returns 403, CSP reports zero violations, and `systemd-analyze security bean-wallet` reports hard isolation.
- **Go / No-Go Gate:**
  - `systemd-analyze security` exposure score ≤ 2.5 for both `cardano-bean` and `bean-wallet`.
  - Total steady-state ROCK Pi RAM ≤ 2.0 GiB of 3.7 GiB (≥ 1.7 GiB free for OS page cache).
  - End-to-end hardware-wallet spend + DRep vote delegation verified on-chain.

---

## 7. Key Risks, Trade-offs & Open Decisions

Decisions to lock in **before Phase 1 starts**:

1. **Access & TLS Topology (Tailscale vs. Pure Offline LAN):**
   - *Tailscale (`tailscale0` + `tailscale cert`)* gives zero LAN exposure, trusted Let's Encrypt HTTPS out of the box (seamless WebHID/WebAuthn), and remote access from anywhere—at the cost of depending on Tailscale/Headscale coordination.
   - *Pure Offline LAN (`bean.local` + Caddy internal CA + Client mTLS)* has zero external dependencies, but requires installing the root CA + client cert once per laptop/phone.
   - **Decision needed:** Which is the primary transport? (Both can be supported via a NixOS option.)
2. **Hot Wallets on Appliance vs. Hardware/Watch-Only First:**
   - Supporting hot `WalletVault` wallets gives 100% Daedalus feature parity (create/restore 24-word wallets in browser), while enforcing `--no-hot-wallets` (hardware/watch-only) eliminates key-theft risk from ROCK Pi compromise entirely.
   - **Decision needed:** Enable hot wallets by default on Testnet/Preprod and default to `--no-hot-wallets` (explicit opt-in flag for hot wallets) on Mainnet?
3. **`cardano-wallet` Schema Exactness Risk (Biggest Phase 2–4 Integration Risk):**
   - Daedalus v11.3.0's TypeScript/MobX layer makes rigid assumptions about `cardano-wallet` JSON field names, nullable shapes, and Conway governance schemas—minor mismatches cause silent MobX parse failures or blank screens.
   - **Mitigation:** Before writing `bean-wallet`'s `/v2` serializers, extract golden JSON fixtures directly from Daedalus v11.3.0's `source/renderer/app/api/*/types.ts` (and a reference `cardano-wallet` OpenAPI spec) and gate CI with contract tests.
4. **Hardware Wallet Browser Constraint:**
   - WebHID/WebUSB for Ledger works **only in Chromium browsers** (Chrome, Brave, Edge, Arc), not Safari or Firefox. Trezor works cross-browser when Trezor Suite/Bridge runs locally.
   - **Decision needed:** Confirm Chromium-for-Ledger (with an explicit UI hint on Safari/Firefox) is acceptable.
5. **Stake Pool Ranking Performance on RK3399:**
   - Calculating non-myopic member rewards across ~3,000 mainnet pools in real time on a 1.2 GHz ARM CPU can spike latency if triggered on every slider drag.
   - **Mitigation:** Precompute & cache pool metadata + stake distribution per epoch inside `bean-wallet`, and debounce/memoize `stake`-parameterized reward ranking in memory (~5 MiB cache) so slider interaction stays snappy without touching `cardano-bean`.
6. **HTTP Runtime Choice in `bean-wallet`:**
   - JDK 25 `jdk.httpserver` + Virtual Threads + SSE keeps dependencies minimal (~15 MiB RSS) and covers every Daedalus requirement cleanly (since Daedalus IPC push is server→client). Only pull in Undertow/Jetty if bidirectional WebSockets become necessary later.
