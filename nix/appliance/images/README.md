# bean-daedalus SD card images — zero-SSH, signed OTA, rollback

Flashable, reproducible NixOS `aarch64-linux` SD images for the Daedalus
appliance. Build off-box; no Node.js/Electron runs on the appliance.

```sh
nix build .#images.rockpi4b   # or rpi4 / rpi5 / rock5b
# -> .img.zst (zstd-compressed); flash with zstd -d | dd, or balenaEtcher
```

Off-box packages (`daedalusWebPackage`, `beanWalletPackage`) are required,
exactly as in `../bean-daedalus-module.nix`; supply them via
`images/default.nix` `extraModules` from your host configuration.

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
`daedalus-ota.py --apply --confirm`), which stages the generation with
`triesLeft = 2`. `daedalus-boot-healthcheck.service` then requires
caddy + bean-wallet + cardano-bean active and `https://127.0.0.1/healthz`
within 90 s; failure reboots into the previous known-good generation.
Wallet/node/Caddy state lives on the separate DATA partition
(`/var/lib/cardano-bean`, `/var/lib/bean-wallet`, `/var/lib/caddy`).

## Verification

```sh
python3 -m unittest nix/appliance/images/scripts/test_appliance_scripts.py
nix-instantiate --eval --strict nix/appliance/images/check-images.nix
nix-instantiate --eval --strict nix/appliance/check-nixos-module.nix
./node_modules/.bin/jest source/web-shim/tests --no-coverage
```
