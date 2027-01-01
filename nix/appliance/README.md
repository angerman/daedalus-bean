# bean-daedalus — NixOS Appliance Packaging (Phase 4)

Statically served, de-Electronified Daedalus v11.3.0 on the Radxa ROCK Pi 4B,
backed by `cardano-bean` + `bean-wallet`. Everything here lives in
`nix/appliance/`; no upstream Daedalus files are modified. Design source:
[PLAN.md](../../PLAN.md) Sections 4–5; service names, users, and paths match
the production appliance module `cardano-bean-rockpi.nix` (infra repo).

| File | Purpose |
|---|---|
| `daedalus-web.nix` | Pure static derivation: pre-built `dist/web` → `/share/daedalus-web`, optional gzip/brotli precompression. No Node.js/Electron in the runtime closure. |
| `bean-daedalus-module.nix` | NixOS module `services.bean-daedalus.*`: `bean-wallet` daemon (Unix socket only, hardened sandbox), Caddy TLS 1.3 vhosts (LAN + Tailscale), Avahi `_https._tcp` advertisement. |
| `bean-oled-wallet-status.py` | Zero-dependency OLED status client: `GET /api/bridge/oled-status` over `/run/bean-wallet/http.sock` → 4-line SSD1306 summary. Aggregate telemetry only — never wallet names, addresses, or balances. Run `--self-test` for its unit tests. |
| `images/` | Flashable SD images for ROCK Pi 4B / RPi 4 / RPi 5 / ROCK 5B: zero-SSH drop-pubkey activation, signed atomic OTA with boot-count rollback, DATA partition contract. See `images/README.md`. |

## Wiring it into a host configuration

Both packages are built **off-box** (never Webpack/Gradle on the RK3399) and
deployed atomically. In the appliance host config (e.g. the infra repo's
ROCK Pi configuration):

```nix
let
  pkgs = import <nixpkgs> { system = "aarch64-linux"; };
  daedalusWeb = pkgs.callPackage ./nix/appliance/daedalus-web.nix {
    distDir = ./dist/web; # pre-built off-box; default is ../../dist/web
  };
  beanWallet = pkgs.callPackage <off-box bean-wallet package>; # provides share/bean-wallet/bean-wallet.jar
in {
  imports = [ ./nix/appliance/bean-daedalus-module.nix ];

  services.bean-daedalus = {
    enable = true;
    network = "mainnet";        # "mainnet" | "preprod" | "preview"
    daedalusWebPackage = daedalusWeb;
    beanWalletPackage = beanWallet;
    # jdkPackage defaults to pkgs.temurin-bin-25
  };
}
```

Deploy with `nixos-rebuild switch --target-host storage.local`.

## Transports: LAN and/or Tailscale

Both may be enabled at once; the port-443 listener is shared and Caddy picks
the vhost by SNI/hostname.

**LAN (default).** Caddy serves `https://bean.local` / `https://storage.local`
(`lanHosts`) with its internal CA (`tls internal`), and Avahi advertises
“Daedalus on Cardano Bean” over mDNS. On each client, import Caddy's root CA
once — on the appliance:

```sh
sudo cp /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt /tmp/
```

…then install that file in the client OS/browser trust store. Plaintext HTTP
is never served.

**Optional client mTLS (strongest LAN auth).** Issue one client certificate
per device from a CA you keep off the appliance, copy the CA file over, and:

```nix
services.bean-daedalus.enableClientMtls = true;
services.bean-daedalus.clientCaFile = "/etc/caddy/client-ca.crt";
```

Unauthenticated LAN hosts now fail the TLS handshake (`require_and_verify`)
before seeing the SPA. This stacks with the in-app login below.

**Tailscale.** Set `enableTailscale = true` and
`tailscaleFqdn = "bean.<tailnet>.ts.net"`. The module enables
`services.tailscale`, binds the vhost to `tailscale0`, and provisions the
certificate with `tailscale cert` via `bean-daedalus-tailscale-cert.service`
(runs before Caddy at boot). Renew with:

```sh
sudo systemctl restart bean-daedalus-tailscale-cert.service caddy.service
```

## Appliance users (login gate)

Application users are managed with the `bean-wallet` operator CLI **on the
appliance** (passwords are Argon2id-hashed in the vault; sessions are
`HttpOnly; Secure; SameSite=Strict` cookies issued by `/api/bridge/login`):

```sh
bean-wallet user add <username>     # prompts for the password
bean-wallet user list
bean-wallet user remove <username>
sudo systemctl restart bean-wallet  # if your build loads users at startup
```

Use the `bean-wallet` from your deployed package (store path) if it is not on
the operator's `PATH`.

## `--no-hot-wallets` toggle

On mainnet the module defaults to `noHotWallets = true`: bean-wallet runs
with `--no-hot-wallets`, rejects mnemonic creation/restore, and accepts only
watch-only/hardware wallets (signing happens on the client's Ledger/Trezor —
even full ROCK Pi compromise cannot steal funds). On preprod/preview the
default is hot wallets allowed. Override explicitly:

```nix
services.bean-daedalus.noHotWallets = false; # mainnet WalletVault hot wallets
# verify what the daemon actually got:
systemctl cat bean-wallet | grep -o -- '--\(no\|allow\)-hot-wallets'
systemctl show bean-wallet -p ExecStart
```

Trezor Connect Web is off unless `enableTrezorConnect = true`, which extends
the CSP `connect-src` with `https://connect.trezor.io http://127.0.0.1:21325`.
Ledger WebHID needs Chromium (Chrome/Brave/Edge/Arc); Safari/Firefox see an
explicit hint in the UI.

## Sovereign mode (default on)

`sovereignMode = true` (default) passes `--sovereign-mode` and launches
bean-wallet with `PrivateNetwork=true` + `RestrictAddressFamilies=AF_UNIX`:
the kernel forbids outbound TCP/UDP from the wallet process entirely. Turn
it off only if you enable external history backfill / pool metadata fetch.

## Verification

```sh
# Nix + Python syntax (run in the repo root; safe on any host)
nix-instantiate --parse nix/appliance/daedalus-web.nix
nix-instantiate --parse nix/appliance/bean-daedalus-module.nix
python3 -m py_compile nix/appliance/bean-oled-wallet-status.py
python3 nix/appliance/bean-oled-wallet-status.py --self-test

# On the appliance (Phase 4 gate: exposure score <= 2.5)
systemd-analyze security bean-wallet.service
systemd-analyze security caddy.service
systemctl status bean-wallet caddy cardano-bean-mainnet

# Endpoint over the Unix socket (what the OLED client uses)
curl --unix-socket /run/bean-wallet/http.sock http://bean.local/api/bridge/oled-status
python3 nix/appliance/bean-oled-wallet-status.py   # prints the 4 OLED lines
```

Negative checks worth running after bring-up: an unauthenticated LAN request
fails (mTLS alert or 401), a cross-origin mutating `fetch` fails (no CORS +
`X-Daedalus-Request` guard), and a forged `Host` header returns 403.
