# appliance-integration-test.nix — Stage 2 Part 1 appliance integration test.
#
# Two layers in one file:
#
#   eval  — pure evaluation assertions over all four board images
#           (aarch64-linux, dummy off-box packages), runnable anywhere:
#             nix-instantiate --eval --strict -E \
#               '(import ./nix/appliance/images/appliance-integration-test.nix { }).eval'
#           => { rockpi4b = true; rpi4 = true; rpi5 = true; rock5b = true; }
#           (forced by check-images.nix on every board check; select
#           `.eval` — deep-forcing the whole file overflows the evaluator
#           stack on the VM derivation)
#
#   test  — a real NixOS VM test (testers.nixosTest). Linux-execution only;
#           `system` selects the VM architecture (the appliance logic under
#           test is board-independent). CI runs it as
#           checks.x86_64-linux.appliance-vm-test (perSystem/appliance.nix);
#           on an aarch64-linux builder (KVM or TCG):
#             nix build --impure -L --no-link --expr \
#               '(import ./nix/appliance/images/appliance-integration-test.nix {
#                   system = "aarch64-linux"; }).test'
#           Not runnable through macOS nix-linux-builder: its VirtioFS
#           /nix/store enforces file modes even for root, so derivations
#           that copy a store file and then write to it (Caddyfile-formatted,
#           linux-*-modules) fail with "Permission denied" before the VM starts.
#
# Nodes:
#   appliance — the functional modules only (no SD-image layer): zero-SSH
#               default + drop-pubkey activation; Tailscale Option A invalid
#               drop-file fails closed; Option B as the bean-wallet user
#               through the socket helper; OTA check fail-closed status;
#               Caddy /api/appliance/* + /api/cip30/* routes and no CORS.
#   image     — common-appliance-image.nix as the boards use it, with a
#               loop-backed DATA disk: the ONE-DATA-mount + bind contract
#               must reach local-fs.target without an ordering cycle (N-1);
#               then a signed OTA manifest for a second generation (the
#               `ota-candidate` specialisation) is applied THROUGH the real
#               daedalus-ota-apply unit: a failing bootloader install must
#               persist `stage-failed` (never stay `staged`), and a good
#               apply must run `switch-to-configuration boot` under the unit
#               sandbox, select the candidate as the extlinux default and
#               record the booted generation as the rollback target (P0-3).
#               The boot-healthcheck is kept but not scheduled: the dummy
#               bean-wallet jar can never be healthy.
{ nixpkgs ? builtins.getFlake "github:nixos/nixpkgs/nixos-25.11"
, system ? "x86_64-linux"       # VM test system (any Linux the builder runs)
}:
let
  lib = nixpkgs.lib;
  boardSystem = "aarch64-linux";    # board image evaluation system
  has = needle: haystack: lib.strings.hasInfix needle haystack;
  joinList = xs: lib.concatStringsSep " " (lib.toList xs);

  # RFC 8032 test vector 1 key pair: TEST ONLY, the seed is public.
  testReleaseSeed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
  testReleasePub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

  mkDummies = pkgs: {
    beanWallet = pkgs.runCommand "bean-wallet-dummy" { } ''
      mkdir -p $out/share/bean-wallet && touch $out/share/bean-wallet/bean-wallet.jar
    '';
    daedalusWeb = pkgs.runCommand "daedalus-web-dummy" { } ''
      mkdir -p $out/share/daedalus-web && touch $out/share/daedalus-web/index.html
    '';
  };

  # ---- Layer 1: board evaluation assertions --------------------------------
  boardPkgs = import nixpkgs { system = boardSystem; };
  boardDummies = mkDummies boardPkgs;
  images = import ./default.nix {
    inherit nixpkgs lib;
    extraModules = [{
      services.bean-daedalus = {
        beanWalletPackage = boardDummies.beanWallet;
        daedalusWebPackage = boardDummies.daedalusWeb;
      };
    }];
  };

  checkBoard = cfg:
    let
      c = cfg.config;
      svc = c.systemd.services.bean-wallet.serviceConfig;
      helper = c.systemd.services.daedalus-appliance-helper.serviceConfig;
      caddyfile = lib.concatStringsSep "\n"
        (lib.mapAttrsToList (_: v: v.extraConfig) c.services.caddy.virtualHosts);
      bootstrap = c.systemd.services.daedalus-tailscale-bootstrap;
    in
    lib.all (x: x) [
      (lib.all (a: a.assertion) c.assertions)
      # Zero-SSH default.
      (c.services.openssh.enable == false)
      (!(lib.elem 22 c.networking.firewall.allowedTCPPorts))
      (bootstrap.unitConfig.ConditionPathExists == "/boot/firmware/daedalus-tailscale.env")
      (c.systemd.services.daedalus-dropkey-ssh.unitConfig.ConditionPathExists
        == "/boot/firmware/daedalus-ssh.pub")
      # bean-wallet appliance flags + preserved sandbox.
      (has "--ota-status-file /run/daedalus-ota/status.json" svc.ExecStart)
      (has "--ota-bin /run/current-system/sw/bin/daedalus-ota" svc.ExecStart)
      (has "--tailscale-status-file /run/daedalus-tailscale/status.json" svc.ExecStart)
      (has "--tailscale-bin /run/current-system/sw/bin/daedalus-tailscale" svc.ExecStart)
      (svc.NoNewPrivileges == true)
      (svc.ProtectSystem == "strict")
      (lib.elem "/run/daedalus-appliance" svc.ReadOnlyPaths)
      # Root socket helper: both pinned direct helpers + finalize baked in.
      (has "daedalus-appliance-helper.py daemon" helper.ExecStart)
      (has "daedalus-tailscale-direct" helper.ExecStart)
      (has "daedalus-ota-direct" helper.ExecStart)
      (has "daedalus-tailscale-cert-finalize" helper.ExecStart)
      (helper.NoNewPrivileges == true)
      (helper.RuntimeDirectoryMode == "0750")
      # Caddy routes + TLS paths + zero CORS.
      (has "handle /api/appliance/*" caddyfile)
      (has "handle /api/cip30/*" caddyfile)
      # P1-4: /api/network/* must reach bean-wallet, not the SPA fallback.
      (has "handle /api/network/*" caddyfile)
      (has "handle /api/bridge/events" caddyfile)
      (has "unix//run/bean-wallet/http.sock" caddyfile)
      (!(has "Access-Control-Allow-Origin" caddyfile))
      (has "tls internal" caddyfile)
      # Cert finalize on bootstrap: 0640 + reload wired by ExecStartPost.
      (has "daedalus-tailscale-cert-finalize" (joinList (bootstrap.serviceConfig.ExecStartPost or "")))
      # Atomic OTA status + boot-count healthcheck wiring.
      (builtins.hasAttr "daedalus-boot-healthcheck" c.systemd.services)
      (has "daedalus-boot-healthcheck"
        (joinList (c.systemd.services.daedalus-boot-healthcheck.serviceConfig.ExecStart or "")))
      (c.services.bean-daedalus-ota.statusFile == "/run/daedalus-ota/status.json")
      (c.services.bean-daedalus-tailscale.statusFile == "/run/daedalus-tailscale/status.json")
      (c.services.bean-daedalus-tailscale.certFile == "/var/lib/caddy/tailscale.crt")
    ];

  evalResult = lib.mapAttrs (_: checkBoard) (lib.removeAttrs images [ "default" ]);

  # ---- Layer 2: NixOS VM test (Linux execution only) ------------------------
  testPkgs = import nixpkgs { inherit system; };
  testDummies = mkDummies testPkgs;

  # Writes a signed release manifest for <candidate> into <dir>, exactly as
  # release tooling would: the sha256 is the NAR hash --apply re-computes.
  otaTestManifest = pkgs: pkgs.writeShellScriptBin "ota-test-manifest" ''
    set -eu
    cand=$1; dir=$2
    sha=$(nix-hash --type sha256 "$cand")
    ${pkgs.python3}/bin/python3 - "$cand" "$sha" "$dir" <<'PY'
    import datetime, importlib.util, json, sys
    spec = importlib.util.spec_from_file_location("ota", "${./scripts/daedalus-ota.py}")
    ota = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ota)
    cand, sha, out = sys.argv[1:4]
    manifest = {
        "version": "1.0.1",
        "release_date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "channel": "stable",
        "nix_store_path": cand,
        "sha256": sha,
        "min_ram_mb": 256,
        "changelog": "VM test candidate",
    }
    raw = json.dumps(manifest, sort_keys=True).encode()
    sig = ota.ed25519_sign(bytes.fromhex("${testReleasePub}"), bytes.fromhex("${testReleaseSeed}"), raw)
    open(out + "/manifest.json", "wb").write(raw)
    open(out + "/manifest.json.minisig", "wb").write(sig.hex().encode())
    PY
  '';

  test = testPkgs.testers.nixosTest {
    name = "bean-daedalus-appliance";
    nodes.appliance = { pkgs, lib, ... }: {
      imports = [
        ../bean-daedalus-module.nix
        ./zero-ssh-dropkey.nix
        ./tailscale-onboarding.nix
        ./signed-ota-rollback.nix
      ];
      services.bean-daedalus = {
        enable = true;
        beanWalletPackage = testDummies.beanWallet;
        daedalusWebPackage = testDummies.daedalusWeb;
        enableTailscale = false; # LAN tls-internal vhost serves pre-pairing
      };
      services.bean-daedalus-ota = {
        enable = true;
        # Local nonexistent manifest: --check fails closed instantly.
        manifestUrl = "/nonexistent/manifest.json";
        signatureUrl = "/nonexistent/manifest.json.minisig";
      };
      services.bean-daedalus-dropkey-sshd.enable = true;
      services.bean-daedalus-tailscale.enable = true;
      # Retain the production unit for inspection without scheduling it in this VM.
      systemd.services.daedalus-boot-healthcheck.wantedBy = lib.mkForce [ ];
      environment.systemPackages = [ pkgs.dosfstools pkgs.openssh ];
      # VM-test harness sets a root hashedPasswordFile; clear it so the
      # dropkey zero-SSH posture (locked root) wins without conflict.
      users.users.root.hashedPassword = lib.mkForce "!";
      users.users.root.hashedPasswordFile = lib.mkForce null;
      users.allowNoPasswordLogin = true; # as in common-appliance-image.nix
      systemd.services.daedalus-tty1-display.enable = false;
      networking.hostName = "appliance-test";
      system.stateVersion = "25.11";
    };

    nodes.image = { config, pkgs, lib, ... }: {
      imports = [ ./common-appliance-image.nix ];
      services.bean-daedalus-image = {
        board = "vm";
        imageVersion = "1.0.0"; # the manifest below offers 1.0.1
      };
      services.bean-daedalus = {
        beanWalletPackage = testDummies.beanWallet;
        daedalusWebPackage = testDummies.daedalusWeb;
      };
      services.bean-daedalus-ota = {
        manifestUrl = "/var/lib/daedalus-ota/manifest.json";
        signatureUrl = "/var/lib/daedalus-ota/manifest.json.minisig";
        trustedReleasePubkeys = [ testReleasePub ];
        # The real command is `systemctl reboot`; leave a receipt instead.
        rebootCommand = "touch /run/daedalus-ota/reboot-requested";
      };

      # qemu-vm.nix replaces `fileSystems` wholesale (mkVMOverride), so the
      # DATA contract must enter through virtualisation.fileSystems.
      virtualisation.fileSystems = config.services.bean-daedalus-image.dataFileSystems;
      virtualisation.emptyDiskImages = [ 256 ]; # /dev/vdb: the DATA drive
      # Provision the DATA drive as an operator would (ext4, label DATA),
      # before stage 2 resolves /dev/disk/by-label/DATA. Scripted stage 1.
      boot.initrd.extraUtilsCommands = ''
        copy_bin_and_libs ${pkgs.e2fsprogs}/bin/mke2fs
      '';
      boot.initrd.postDeviceCommands = ''
        if [ -z "$(blkid -o value -s TYPE /dev/vdb || true)" ]; then
          mke2fs -q -t ext4 -L DATA /dev/vdb
        fi
      '';

      # `nix-env --set` / `nix-store --verify-path` need the Nix database.
      virtualisation.writableStore = true;
      # As sd-image-aarch64.nix: extlinux is the only boot loader, so
      # switch-to-configuration boot installs /boot/extlinux/extlinux.conf.
      boot.loader.grub.enable = false;
      # The OTA candidate: a second system generation inside the closure.
      specialisation.ota-candidate.configuration = {
        environment.etc."daedalus-ota-candidate".text = "candidate\n";
      };

      systemd.services.daedalus-boot-healthcheck.wantedBy = lib.mkForce [ ];
      systemd.services.daedalus-tty1-display.enable = false;
      environment.systemPackages = [ (otaTestManifest pkgs) pkgs.e2fsprogs ];
      users.users.root.hashedPassword = lib.mkForce "!";
      users.users.root.hashedPasswordFile = lib.mkForce null;
      networking.hostName = "image-test";
    };

    testScript = ''
      start_all()

      machine = appliance
      machine.wait_for_unit("multi-user.target")
      machine.wait_for_open_port(443)
      with subtest("Appliance boot, helper and onboarding"):
        # --- Zero-SSH default -------------------------------------------
        machine.fail("systemctl is-active sshd.service")
        machine.fail("systemctl is-active sshd.socket")
        machine.fail("ss -tln | grep -q ':22 '")
        machine.succeed("ss -tln | grep -q ':443 '")
        machine.succeed("systemctl cat daedalus-dropkey-ssh | grep -q daedalus-ssh.pub")

        # --- Caddy routes, no CORS ---------------------------------------
        machine.succeed("grep -Fq 'handle /api/appliance/*' /etc/caddy/Caddyfile")
        machine.succeed("grep -Fq 'handle /api/cip30/*' /etc/caddy/Caddyfile")
        machine.succeed("grep -Fq 'handle /api/network/*' /etc/caddy/Caddyfile")
        machine.fail("grep -q Access-Control-Allow-Origin /etc/caddy/Caddyfile")

        # --- Helper socket + pinned daemon wiring -------------------------
        machine.succeed("test -S /run/daedalus-appliance/helper.sock")
        machine.succeed("systemctl cat daedalus-appliance-helper | grep -q daedalus-tailscale-direct")
        machine.succeed("systemctl cat daedalus-appliance-helper | grep -q daedalus-ota-direct")
        machine.succeed("systemctl cat bean-wallet | grep -q -- '--tailscale-bin /run/current-system/sw/bin/daedalus-tailscale'")
        machine.succeed("systemctl cat bean-wallet | grep -q -- '--ota-status-file /run/daedalus-ota/status.json'")

        # --- Drop-pubkey activation ---------------------------------------
        machine.succeed("mkdir -p /boot/firmware && truncate -s 32M /tmp/fat && mkfs.vfat /tmp/fat")
        machine.succeed("mount -o loop /tmp/fat /boot/firmware && mountpoint /boot/firmware")
        machine.succeed('ssh-keygen -t ed25519 -N "" -f /root/testkey -q')
        machine.succeed("cp /root/testkey.pub /boot/firmware/daedalus-ssh.pub")
        machine.succeed("systemctl start daedalus-dropkey-ssh")
        machine.wait_for_open_port(22)
        machine.succeed("test \"$(stat -c %a /run/daedalus-ssh/authorized_keys)\" = 600")
        machine.succeed("test ! -e /boot/firmware/daedalus-ssh.pub")  # shredded
        machine.succeed("systemctl stop sshd-dropkey")

        # --- Tailscale Option A: invalid drop-file fails closed -----------
        machine.succeed("printf 'BOGUS=junk\\n' > /boot/firmware/daedalus-tailscale.env")
        machine.fail("systemctl start daedalus-tailscale-bootstrap")
        machine.succeed("test -f /boot/firmware/daedalus-tailscale.env")  # untouched
        machine.succeed("test -f /run/daedalus-tailscale/status.json")
        machine.fail("grep -q tskey /run/daedalus-tailscale/status.json")
        machine.succeed("test \"$(stat -c %a /run/daedalus-tailscale/status.json)\" = 644")

        # --- Tailscale Option B as bean-wallet through the socket helper --
        machine.succeed("runuser -u bean-wallet -- daedalus-tailscale --status")
        machine.succeed("runuser -u bean-wallet -- cat /run/daedalus-tailscale/status.json")

        # --- OTA: fail-closed check writes secret-free readable status ----
        machine.fail("systemctl start daedalus-ota-check")
        machine.succeed("test -f /run/daedalus-ota/status.json")
        machine.succeed("grep -q signatureVerified /run/daedalus-ota/status.json")
        machine.succeed("runuser -u bean-wallet -- cat /run/daedalus-ota/status.json")
        machine.succeed("systemctl cat daedalus-boot-healthcheck | grep -q healthcheck")

        # --- Sovereign sandbox preserved on bean-wallet -------------------
        machine.succeed("systemctl show bean-wallet -p NoNewPrivileges | grep -q 'NoNewPrivileges=yes'")

      with subtest("Image: DATA contract reaches local-fs without an ordering cycle (P0-4/N-1)"):
        image.wait_for_unit("multi-user.target")
        image.succeed("systemctl is-active local-fs.target")
        image.succeed("systemctl is-active daedalus-data-dirs.service")
        # systemd logs "Found ordering cycle on ..." and deletes a job when
        # the data-dirs unit is ordered after tmpfiles-setup (PrivateTmp).
        image.fail("journalctl -b | grep -i 'ordering cycle'")
        image.fail("systemctl show daedalus-data-dirs.service -p After | grep -q systemd-tmpfiles-setup.service")
        image.succeed("systemctl is-active systemd-tmpfiles-setup.service")
        for d in ["daedalus-data", "cardano-bean", "bean-wallet", "caddy", "daedalus-ota"]:
            image.succeed(f"mountpoint -q /var/lib/{d}")
        image.succeed("findmnt -n -o SOURCE /var/lib/daedalus-data | grep -q vdb")
        image.succeed("findmnt -n -o SOURCE /var/lib/bean-wallet | grep -q '\\[/bean-wallet\\]'")
        image.succeed("test \"$(stat -c %U /var/lib/bean-wallet)\" = bean-wallet")
        # The OTA runtime dir still comes from tmpfiles (the job was not dropped).
        image.succeed("test -d /run/daedalus-ota && test -d /run/nixos")

      with subtest("Image: OTA stage failure persists stage-failed, never staged (P0-3)"):
        booted = image.succeed("readlink -f /run/booted-system").strip()
        cand = image.succeed("readlink -f /run/current-system/specialisation/ota-candidate").strip()
        assert cand.startswith("/nix/store/") and cand != booted, (booted, cand)
        image.succeed("mkdir -p /nix/var/nix/profiles")
        image.succeed(f"ota-test-manifest {cand} /var/lib/daedalus-ota")
        image.succeed("systemctl start daedalus-ota-check")
        image.succeed("grep -q '\"updateAvailable\": true' /run/daedalus-ota/status.json")
        # Make the bootloader install fail: /boot is immutable.
        image.succeed("mkdir -p /boot && chattr +i /boot")
        image.fail("systemctl start daedalus-ota-apply.service")
        image.succeed("grep -q '\"status\": \"stage-failed\"' /var/lib/daedalus-ota/boot-counter.json")
        image.succeed(f"test \"$(readlink -f /nix/var/nix/profiles/system)\" = {booted}")
        image.fail("test -e /run/daedalus-ota/reboot-requested")
        image.succeed("chattr -i /boot")

      with subtest("Image: OTA apply selects the candidate through the real unit (P0-3)"):
        image.succeed("systemctl start daedalus-ota-apply.service")
        image.succeed("grep -q '\"status\": \"staged\"' /var/lib/daedalus-ota/boot-counter.json")
        image.succeed(f"grep -q '\"previousGeneration\": \"{booted}\"' /var/lib/daedalus-ota/boot-counter.json")
        image.succeed(f"test \"$(cat /var/lib/daedalus-ota/previous-generation)\" = {booted}")
        image.succeed(f"test \"$(readlink -f /nix/var/nix/profiles/system)\" = {cand}")
        # The candidate is the extlinux default entry.
        image.succeed(
            f"sed -n '/^LABEL nixos-default$/,/APPEND/p' /boot/extlinux/extlinux.conf | grep -Fq 'init={cand}/init'")
        image.succeed("test -f /run/nixos/switch-to-configuration.lock")
        image.succeed("test -e /run/daedalus-ota/reboot-requested")
        # A second apply is refused while one is staged.
        image.fail("systemctl start daedalus-ota-apply.service")
        image.succeed("journalctl -u daedalus-ota-apply | grep -q 'already staged'")
    '';
  };
in
{
  eval = evalResult;
  inherit test;
}
