# check-images.nix — NixOS evaluation check for the board SD images.
#
# Self-contained proof that every board in ./default.nix evaluates
# cleanly for aarch64-linux with dummy off-box packages (store paths
# only; nothing is built), and that the hardened invariants hold:
# zero-SSH default (no 22/tcp in the firewall), dropkey + OTA +
# healthcheck units present, DATA mounts declared, zstd-compressed
# sdImage.
#
#   nix-instantiate --eval --strict nix/appliance/images/check-images.nix
#   => { rockpi4b = true; rpi4 = true; rpi5 = true; rock5b = true; }
let
  system = "aarch64-linux";
  nixpkgsFlake = builtins.getFlake "github:nixos/nixpkgs/nixos-25.11";
  nixpkgs = import nixpkgsFlake { inherit system; };
  inherit (nixpkgsFlake) lib;

  dummyBeanWalletPackage = nixpkgs.runCommand "bean-wallet-dummy" { } ''
    mkdir -p $out/share/bean-wallet
    touch $out/share/bean-wallet/bean-wallet.jar
  '';
  dummyDaedalusWebPackage = nixpkgs.runCommand "daedalus-web-dummy" { } ''
    mkdir -p $out/share/daedalus-web
    touch $out/share/daedalus-web/index.html
  '';
  dummyCardanoBeanPackage = nixpkgs.runCommand "cardano-bean-dummy" { } ''
    mkdir -p $out/bin && touch $out/bin/cardano-bean
  '';

  images = import ./default.nix {
    nixpkgs = nixpkgsFlake;
    inherit lib;
    extraModules = [{
      services.bean-daedalus = {
        beanWalletPackage = dummyBeanWalletPackage;
        daedalusWebPackage = dummyDaedalusWebPackage;
      };
    }];
  };

  has = needle: haystack: lib.strings.hasInfix needle haystack;

  checkBoard = board: cfg:
    let
      c = cfg.config;
      dropkeyUnit = c.systemd.services.daedalus-dropkey-ssh;
      healthUnit = c.systemd.services.daedalus-boot-healthcheck;
    in
    lib.all (x: x) [
      (lib.all (a: a.assertion) c.assertions)
      (c.networking.hostName == board)
      # Zero-SSH default posture.
      (c.services.openssh.enable == false)
      (c.users.mutableUsers == false)
      (!(lib.elem 22 c.networking.firewall.allowedTCPPorts))
      (lib.elem 443 c.networking.firewall.allowedTCPPorts)
      (lib.elem 5353 c.networking.firewall.allowedUDPPorts)
      # Dropkey activation unit + hardened sshd unit exist.
      (builtins.hasAttr "daedalus-dropkey-ssh" c.systemd.services)
      (builtins.hasAttr "sshd-dropkey" c.systemd.services)
      (dropkeyUnit.unitConfig.ConditionPathExists == "/boot/firmware/daedalus-ssh.pub")
      # OTA check/apply + boot healthcheck units exist.
      (builtins.hasAttr "daedalus-ota-check" c.systemd.services)
      (builtins.hasAttr "daedalus-ota-apply" c.systemd.services)
      (builtins.hasAttr "daedalus-boot-healthcheck" c.systemd.services)
      (has "daedalus-boot-healthcheck" (lib.concatStringsSep " "
        (lib.toList (healthUnit.serviceConfig.ExecStart or ""))))
      # Zero-SSH Tailscale onboarding: tailscaled on (WireGuard UDP
      # 41641), bootstrap drop-file + weekly cert-renew units present,
      # 22/tcp still absent, tailscale0 pinned as the trusted iface.
      (c.services.tailscale.enable == true)
      (c.services.tailscale.openFirewall == true)
      (lib.elem 41641 c.networking.firewall.allowedUDPPorts)
      (builtins.hasAttr "daedalus-tailscale-bootstrap" c.systemd.services)
      (builtins.hasAttr "daedalus-tailscale-cert-renew" c.systemd.services)
      (builtins.hasAttr "daedalus-tailscale-cert-renew" c.systemd.timers)
      (has "daedalus-tailscale.env" (lib.concatStringsSep " "
        (lib.toList (c.systemd.services.daedalus-tailscale-bootstrap.serviceConfig.ExecStart or ""))))
      (has "--renew-cert" (lib.concatStringsSep " "
        (lib.toList (c.systemd.services.daedalus-tailscale-cert-renew.serviceConfig.ExecStart or ""))))
      (c.networking.firewall.trustedInterfaces == [ "tailscale0" ])
      # Persistent data contract: ONE DATA mount + subdir bind-mounts (P0-4).
      # Required mounts (no nofail): absent DATA fails the boot closed.
      (builtins.hasAttr "/var/lib/daedalus-data" c.fileSystems)
      (c.fileSystems."/var/lib/daedalus-data".device == "/dev/disk/by-label/DATA")
      (c.fileSystems."/var/lib/daedalus-data".fsType == "ext4")
      (!builtins.elem "nofail" (c.fileSystems."/var/lib/daedalus-data".options or [ ]))
      (builtins.hasAttr "/var/lib/cardano-bean" c.fileSystems)
      (builtins.hasAttr "/var/lib/bean-wallet" c.fileSystems)
      (builtins.hasAttr "/var/lib/caddy" c.fileSystems)
      (builtins.hasAttr "/var/lib/daedalus-ota" c.fileSystems)
      (builtins.elem "bind" (c.fileSystems."/var/lib/cardano-bean".options or [ ]))
      (builtins.elem "bind" (c.fileSystems."/var/lib/bean-wallet".options or [ ]))
      (builtins.elem "bind" (c.fileSystems."/var/lib/caddy".options or [ ]))
      (c.fileSystems."/var/lib/cardano-bean".device == "/var/lib/daedalus-data/cardano-bean")
      (c.fileSystems."/var/lib/bean-wallet".device == "/var/lib/daedalus-data/bean-wallet")
      (c.fileSystems."/var/lib/caddy".device == "/var/lib/daedalus-data/caddy")
      (builtins.hasAttr "daedalus-data-dirs" c.systemd.services)
      # N-1: PrivateTmp would add an implicit After=systemd-tmpfiles-setup
      # (itself After=local-fs.target) -> ordering cycle with Before=local-fs.
      (!(c.systemd.services.daedalus-data-dirs.serviceConfig ? PrivateTmp))
      (c.systemd.services.daedalus-data-dirs.before == [ "local-fs.target" ])
      # P0-3: switch-to-configuration boot needs /run/nixos writable.
      (lib.elem "/run/nixos" c.systemd.services.daedalus-ota-apply.serviceConfig.ReadWritePaths)
      (lib.elem "/run/nixos" c.systemd.services.daedalus-boot-healthcheck.serviceConfig.ReadWritePaths)
      (lib.elem "d /run/nixos 0755 root root -" c.systemd.tmpfiles.rules)
      # Dropkey runs only on the mounted firmware partition (P1-2).
      (c.systemd.services.daedalus-dropkey-ssh.unitConfig.RequiresMountsFor == "/boot/firmware")
      (builtins.hasAttr "/boot/firmware" c.fileSystems)
      (c.systemd.services.daedalus-tailscale-bootstrap.unitConfig.RequiresMountsFor == "/boot/firmware")
      (c.systemd.services.daedalus-data-dirs.unitConfig.DefaultDependencies == false)
      (has "bind 127.0.0.1" c.services.caddy.virtualHosts."https://localhost:8443".extraConfig)
      # OTA healthcheck requires the node unit on these full-node images (P1-4).
      (c.services.bean-daedalus-ota.nodeRequired == true)
      (c.systemd.services.bean-wallet.wants == [ "cardano-bean-mainnet.service" ])
      # P1-1: only the ROCK Pi 4B carries mainline U-Boot in the image.
      ((board == "rockpi4b") == (has "idbloader.img" c.sdImage.postBuildCommands))
      (board != "rockpi4b" || c.sdImage.firmwarePartitionOffset == 16)
      # zram + compressed sdImage.
      (c.services.zram-generator.enable == true)
      (c.sdImage.compressImage == true)
      (c.boot.loader.generic-extlinux-compatible.enable == true)
      # Forcing the derivation path proves the sdImage is buildable
      # (with the dummy packages above) without building it.
      (builtins.isString cfg.config.system.build.sdImage.drvPath)
      (has board c.sdImage.imageBaseName)
      # Mainnet no-hot-wallets default flows through.
      (has "--no-hot-wallets"
        c.systemd.services.bean-wallet.serviceConfig.ExecStart)
    ];
  # Stage 2 Part 1 integration layer (appliance-integration-test.nix):
  # helper-daemon wiring, bean-wallet flags, Caddy routes, cert finalize.
  # Its VM `test` attr is Linux-execution-only and not forced here.
  integration = import ./appliance-integration-test.nix { };

  # P1-4 composed light-kalxas image (rock5b + multi-network module, as
  # the README documents): the active wallet served by bean-daedalus-module
  # must neither order on nor pull in the local mainnet node, and the OTA
  # healthcheck must not require it.
  lightImages = import ./default.nix {
    nixpkgs = nixpkgsFlake;
    inherit lib;
    extraModules = [
      ../multi-network-module.nix
      {
        services.bean-daedalus = {
          beanWalletPackage = dummyBeanWalletPackage;
          daedalusWebPackage = dummyDaedalusWebPackage;
        };
        services.beanDaedalus.multiNetwork = {
          enable = true;
          beanWalletPackage = dummyBeanWalletPackage;
          cardanoBeanPackage = dummyCardanoBeanPackage;
          enabledNetworks = [ "mainnet" "preprod" ];
          activeNetwork = "mainnet";
          defaultMode = "light-kalxas";
        };
      }
    ];
  };
  lightChecks =
    let c = lightImages.rock5b.config; in
    [
      (lib.all (a: a.assertion) c.assertions)
      (c.services.bean-daedalus.nodeRequired == false)
      (c.systemd.services.bean-wallet.wants == [ ])
      (c.systemd.services.bean-wallet.after == [ ])
      (c.services.bean-daedalus-ota.nodeRequired == false)
      (!(lib.elem "cardano-bean-mainnet.service" c.systemd.services.daedalus-boot-healthcheck.after))
      (c.systemd.services.cardano-bean-mainnet.wantedBy == [ ])
    ];
in
assert lib.all (x: x) (lib.mapAttrsToList checkBoard (lib.removeAttrs images [ "default" ]));
assert lib.all (x: x) lightChecks;
assert lib.all (x: x) (lib.attrValues integration.eval);
{
  rockpi4b = true;
  rpi4 = true;
  rpi5 = true;
  rock5b = true;
}
