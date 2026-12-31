# bean-daedalus SD card images — zero-SSH, signed OTA, rollback

Build on an aarch64-linux builder with the static web bundle and both
Gradle installDist directories. The Pi runs Java 25 and Caddy.

```sh
export DAEDALUS_WEB_DIST="$PWD/dist/web"
export BEAN_WALLET_DIST="$HOME/Projects/bitgongjakso/bean-ops-daedalus-wallet/bean-wallet/build/install/bean-wallet"
export CARDANO_BEAN_DIST="$HOME/Projects/iohk/cardano-bean/node-app/build/install/node-app"
nix build --impure .#images.rockpi4b   # or rpi4 / rpi5 / rock5b
```

The stock image uses mainnet. Supply a compatible extlinux-capable SPI
U-Boot on the ROCK Pi 4B before booting. The image does not flash SPI.
Provision the DATA drive below, including the node snapshot under
`cardano-bean/snapshot` and a wallet administrator in the
`bean-wallet` vault. Keep both private and owned by their service users.
Authentication and secure cookies are mandatory. Mainnet hot wallets
are disabled. For custom packages or networks, import `default.nix`
with your own `extraModules` in place of `off-box.nix`.

| File | Purpose |
|---|---|
| `common-appliance-image.nix` | Shared base: imports the appliance module + dropkey + OTA, DATA mount contract, zram, TTY1/OLED first-boot display, compressed `sdImage`. |
| `rockpi4b.nix` / `rpi4.nix` / `rpi5.nix` / `rock5b.nix` | Board profiles (memory limits, zram %, image name). |
| `default.nix` | `lib.nixosSystem` per board; aliased as `.#images.<board>` in `flake.nix`. |
| `zero-ssh-dropkey.nix` | Zero-SSH default (no sshd, port 22 closed) + physical drop-pubkey activation. |
| `signed-ota-rollback.nix` | Signed OTA check/apply units + 90 s post-boot healthcheck with rollback reboot. |
| `scripts/validate-dropkey.py` | Strict drop-key validator/installer (stdlib only). |
| `scripts/daedalus-ota.py` | Manifest/signature verifier, `--check` / `--apply`, healthcheck probe (stdlib only, pure-Python Ed25519). |
| `scripts/test_appliance_scripts.py` | `python3 -m unittest` suite for both scripts. |
| `check-images.nix` | `nix-instantiate --eval --strict` proof all boards evaluate with invariants intact. |

## Zero-SSH + drop-pubkey activation

At boot `services.openssh.enable = false`; the firewall allows only
`443/tcp`, `5353/udp` (mDNS) and the `tailscale0` interface. To enable SSH
once, with physical access, write a public key to the boot partition:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/bean-appliance
# copy the .pub file onto the FAT boot partition as:
#   daedalus-ssh.pub     (shredded after successful install)
#   daedalus-ssh.keep    (optional sibling marker: keep the file instead)
```

`daedalus-dropkey-ssh.service` validates size (≤4096 B), type
(`ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, `ssh-rsa` ≥2048-bit),
wire encoding, and rejects authorized_keys options, shell metacharacters,
private keys and oversize/multi-key abuse. On success it installs
`/run/daedalus-ssh/authorized_keys` (0600), opens `22/tcp` dynamically and
starts a hardened sshd (key-only, `PermitRootLogin prohibit-password`,
no forwarding/X11). Invalid or absent file: sshd never starts.

## Signed OTA + boot-count rollback

`daedalus-ota-check.timer` runs `daedalus-ota.py --check`: verifies the
Ed25519 signature on `manifest.json` against baked-in release keys
(`services.bean-daedalus-ota.trustedReleasePubkeys`), rejects expired /
downgrade / low-RAM manifests, and writes `/run/daedalus-ota/status.json`
(read by `source/web-shim/ui/ApplianceUpdateBanner.ts`). It never reboots.
Install happens only after explicit operator confirmation
(`POST /api/appliance/update/apply`, `X-Daedalus-Request: 1` ->
`daedalus-ota.py --apply --confirm`), which records the booted
generation as the rollback target, installs the new generation as the
boot default (`switch-to-configuration boot`), and arms `triesLeft = 2`.
`daedalus-boot-healthcheck.service` then requires caddy + bean-wallet
(+ cardano-bean unless `nodeRequired = false` in light-kalxas mode)
active and `https://localhost:8443/healthz` (verified with Caddy’s local CA) — a Caddy-owned endpoint, never
the SPA fallback — within 90 s. A failed check consumes a try. When the budget runs out,
the unit selects the recorded previous generation and reboots.
This requires userspace to start. It cannot recover a pre-systemd boot failure.

The operator must first import the candidate system closure into the Nix
store. Apply checks `nix-store --verify-path` and compares the signed
`sha256` to the recursive `nix-hash --type sha256` of that system path.
The check timer does not download or install a closure.

State lives on ONE DATA partition mounted at `/var/lib/daedalus-data`
(ext4, label `DATA`, required mount — an absent partition fails the
boot closed instead of running stateless on the SD rootfs). The four
state dirs (`cardano-bean`, `bean-wallet`, `caddy`, `daedalus-ota`) are
bind-mounted from DATA subdirectories created by
`daedalus-data-dirs.service`. Provisioning: create a `DATA`-labelled
ext4 partition on the NVMe/USB drive before first boot; nothing else
creates it for you.

There is intentionally no secondary privileged helper path in this
tree: every root action runs through `daedalus-appliance-helper.py`
over the pinned AF_UNIX socket, and `test_appliance_helper.py` carries
a regression guard that fails the suite if such a bypass is ever added.

## Verification

```sh
python3 -m unittest nix/appliance/images/scripts/test_appliance_scripts.py
nix-instantiate --eval --strict nix/appliance/images/check-images.nix
nix-instantiate --eval --strict nix/appliance/check-nixos-module.nix
./node_modules/.bin/jest source/web-shim/tests --no-coverage
```
