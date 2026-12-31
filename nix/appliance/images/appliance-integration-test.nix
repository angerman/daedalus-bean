# appliance-integration-test.nix — Stage 2 Part 1 appliance integration test.
#
# Two layers in one file:
#
#   eval  — pure evaluation assertions over all four board images
#           (aarch64-linux, dummy off-box packages), runnable anywhere:
#             nix-instantiate --eval --strict -E \
#               '(import ./nix/appliance/images/appliance-integration-test.nix).eval'
#           => { rockpi4b = true; rpi4 = true; rpi5 = true; rock5b = true; }
#           (also forced by check-images.nix on every board check;
#           select `.eval` — deep-forcing the whole file overflows the
#           evaluator stack on the VM derivation)
#
#   test  — a real NixOS VM test (testers.nixosTest); its drvPath
#           evaluates on macOS, but it is only executable on Linux
#           (x86_64 VM; the appliance logic under test is board-independent):
#             nix build --impure --expr \
#               '(import ./nix/appliance/images/appliance-integration-test.nix).test'
#           The VM node imports the functional appliance modules (not the
#           SD-image layer, already covered by check-images.nix), masks
#           only the boot-healthcheck (dummy bean-wallet jar can never be
#           healthy; its unit/script wiring is asserted in both layers).
#
# VM assertions: zero-SSH default + drop-pubkey activation; Tailscale
# Option A invalid drop-file fails closed (untouched file, secret-free
# 0644 status); Option B end-to-end as the bean-wallet user through the
# socket helper; OTA check fail-closed status + atomic boot-healthcheck
# wiring; Caddy /api/appliance/* + /api/cip30/* routes and no CORS.
let
  nixpkgs = builtins.getFlake "github:nixos/nixpkgs/nixos-25.11";
  lib = nixpkgs.lib;
  system = "x86_64-linux";          # VM test system (Linux CI only)
  boardSystem = "aarch64-linux";    # board image evaluation system
  has = needle: haystack: lib.strings.hasInfix needle haystack;
  joinList = xs: lib.concatStringsSep " " (lib.toList xs);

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
    '';
  };
in
assert lib.all (x: x) (lib.attrValues evalResult);
{
  eval = evalResult;
  inherit test;
}
