# bean-daedalus — Agent Instructions

## Mission
Build **authentic SE7EN Labs Daedalus v11.3.0** (`https://github.com/se7en-labs-inc/daedalus`, branch `master`) as a de-Electronified static browser SPA served from a Radxa ROCK Pi 4B (`storage.local`, NixOS `aarch64-linux`, 3.7 GiB RAM) behind Caddy TLS, backed by `cardano-bean` + `bean-wallet`.

Read [PLAN.md](./PLAN.md) in full before making architectural decisions.

## Locked-In Design Decisions
- **Transport & Access:** Support **both LAN** (`https://bean.local` / `storage.local` via Caddy `tls internal`) **and Tailscale** (`tailscale0` + `tailscale cert`), fronted by **multi-user authentication** (per-user Argon2id password / WebAuthn Passkey sessions with `HttpOnly; Secure; SameSite=Strict` cookies, optional per-user client mTLS certs, per-user audit trail, and optional per-user wallet scoping/RBAC).
- **Mainnet Key Posture:** Default to `--no-hot-wallets` on Mainnet (hardware/watch-only wallets only to start; configurable flag so the default can be flipped later). Enable hot `WalletVault` wallets on Preprod/Testnet.
- **Hardware Wallets:** Ledger via WebHID/WebUSB (Chromium, with explicit UI hint on Safari/Firefox) and Trezor via `@trezor/connect-web` (cross-browser via local Trezor Suite/Bridge).
- **Default Git Branch:** Always `master` (never `main`).

## Sibling Repositories
- `~/Projects/iohk/cardano-bean` — `FullNodeMain` (Java 25, N2C Unix socket, `SnapshotUtxoLsm`)
- `~/Projects/bitgongjakso/bean-ops/bean-wallet` — Java 25 wallet engine (`HdWallet`, `WalletVault`, `SyncEngine`, `ChainFollower`, `TransactionBuilder`, `LocalStateQueryClient`, `IndexBackfillClient`, etc.)
- `~/Projects/zw3rk/infra/ops/appliance/cardano-bean-rockpi.nix` — ROCK Pi 4B NixOS appliance module

## Hard Engineering Invariants
1. **Upstream Maintainability:** Isolate all de-Electronification inside `source/web-shim/` and `source/renderer/webpack.web.config.js` (`< 50` lines modified outside those paths) so rebasing SE7EN Labs Daedalus releases stays painless.
2. **Zero Node.js / Electron on ROCK Pi:** Build `daedalus-web` off-box via Nix; run `bean-wallet serve` using JDK 25 `jdk.httpserver` + Virtual Threads + SSE on a Unix domain socket (`/run/bean-wallet/http.sock`).
3. **Honest Snapshot History:** Never fabricate synthetic opening-balance transactions. Implement expanded 100-address initial UTxO discovery on restore, honest "Sovereign Snapshot Mode" UI banner, and opt-in `IndexBackfillClient` history backfill.
4. **Security:** Mandatory TLS 1.3, no CORS, strict CSP, Host/Origin allowlist + `X-Daedalus-Request: 1` CSRF guard, zero secrets in `localStorage` or logs, `cardano-bean` and `bean-wallet` under separate OS UIDs.
5. **Phased Gates:** Complete and verify each phase's Go/No-Go gate in `PLAN.md` before starting the next phase.
