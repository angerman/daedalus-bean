# common-appliance-image.nix — shared hardened appliance base for all boards.
#
# Imported by each board module (rockpi4b.nix, rpi4.nix, rpi5.nix,
# rock5b.nix). Wires bean-daedalus + zero-SSH dropkey + signed OTA,
# the persistent DATA mount contract, zram swap, first-boot
# OLED/TTY1 setup display, and the compressed sdImage settings.
#
# The caller supplies off-box packages, exactly as bean-daedalus-module
# requires:
#   services.bean-daedalus.daedalusWebPackage / .beanWalletPackage
# Board modules include nixpkgs' sd-image.nix before this file so the
# sdImage.* options exist.
{ config, lib, pkgs, ... }:

let
  cfg = config.services.bean-daedalus-image;
  python = pkgs.python3.withPackages (_: [ ]);

  tty1Display = pkgs.writeShellScriptBin "daedalus-tty1-display" ''
    set -u
    {
      echo "=== Bean Daedalus Appliance (first boot) ==="
      echo "1. Join the same Wi-Fi/Ethernet LAN (or Tailscale)."
      echo "2. Open https://bean.local  (import the Caddy CA on first visit)."
      echo "3. SSH is OFF by default. Physical recovery: drop a public key"
      echo "   as daedalus-ssh.pub on the boot partition and reboot."
      echo "--- live status (bean-oled-wallet-status) ---"
      ${python}/bin/python3 ${../bean-oled-wallet-status.py} \
        --socket /run/bean-wallet/http.sock || true
    } > /dev/tty1 2>/dev/null || true
  '';
in
{
  options.services.bean-daedalus-image = {
    board = lib.mkOption {
      type = lib.types.str;
      description = "Board identifier (rockpi4b, rpi4, rpi5, rock5b).";
    };

    imageVersion = lib.mkOption {
      type = lib.types.str;
      default = "0.0.0";
      description = "Appliance version baked into this image (OTA current version).";
    };

    dataDevice = lib.mkOption {
      type = lib.types.str;
      default = "/dev/disk/by-label/DATA";
      description = ''
        Persistent data partition (NVMe/USB3 SSD/PCIe NVMe by board).
        Decoupled from the rootfs/Nix store so OTA generation swaps
        never touch wallet/node state.
      '';
    };

    tailscaleFqdn = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Tailnet FQDN for the Caddy tailscale0 vhost (tailscale.crt/key).
        Null (default) = LAN tls-internal vhost only; it also serves over
        tailscale0 pre-pairing, and Caddy never blocks on a missing cert
        (placeholder + reload-on-provision in bean-daedalus-module).
      '';
    };

    zramPercent = lib.mkOption {
      type = lib.types.int;
      default = 50;
      description = "zram swap as percent of RAM (services.zramSwap.memoryPercent).";
    };
  };

  imports = [
    ../bean-daedalus-module.nix
    ./zero-ssh-dropkey.nix
    ./tailscale-onboarding.nix
    ./signed-ota-rollback.nix
  ];

  config = {
    networking.hostName = lib.mkDefault cfg.board;

    # --- Appliance stack -----------------------------------------------------
    services.bean-daedalus = {
      enable = true;
      network = lib.mkDefault "mainnet";
      # Appliance-helper flag defaults (bean-daedalus-module owns the
      # daemon + client wrappers; onboarding/OTA modules register their
      # pinned direct helpers). --network-ctl-bin stays unset unless a
      # host config imports multi-network-module.nix and sets it.
      otaStatusFile = lib.mkDefault "/run/daedalus-ota/status.json";
      otaBin = lib.mkDefault "/run/current-system/sw/bin/daedalus-ota";
      tailscaleStatusFile = lib.mkDefault "/run/daedalus-tailscale/status.json";
      tailscaleBin = lib.mkDefault "/run/current-system/sw/bin/daedalus-tailscale";
      enableTailscale = lib.mkDefault (cfg.tailscaleFqdn != null);
      tailscaleFqdn = lib.mkDefault cfg.tailscaleFqdn;
    };
    services.bean-daedalus-ota = {
      enable = true;
      currentVersion = lib.mkDefault cfg.imageVersion;
      nodeServiceName = lib.mkDefault config.services.bean-daedalus.nodeServiceName;
    };
    services.bean-daedalus-dropkey-sshd.enable = true;
    services.bean-daedalus-tailscale.enable = true;

    # --- Persistent data contract (separate DATA partition) ------------------
    fileSystems."/var/lib/cardano-bean" = {
      device = cfg.dataDevice;
      fsType = "ext4";
      options = [ "nofail" ];
    };
    fileSystems."/var/lib/bean-wallet" = {
      device = cfg.dataDevice;
      fsType = "ext4";
      options = [ "nofail" ];
    };
    fileSystems."/var/lib/caddy" = {
      device = cfg.dataDevice;
      fsType = "ext4";
      options = [ "nofail" ];
    };
    # bean-wallet vault stays 0700 bean-wallet (StateDirectoryMode in the
    # bean-daedalus module), regardless of the shared DATA filesystem.

    # --- Low-memory hardening (nixpkgs 25.11: services.zram-generator) ---
    services.zram-generator = {
      enable = true;
      settings.zram0 = {
        zram-size = "min(ram * ${toString cfg.zramPercent} / 100, 4096)";
        compression-algorithm = "zstd";
        swap-priority = 100;
        fs-type = "swap";
      };
    };

    # --- First-boot OLED/TTY1 setup display ------------------------------------
    systemd.services.daedalus-tty1-display = {
      description = "Bean Daedalus first-boot setup instructions on TTY1/OLED";
      after = [ "bean-wallet.service" ];
      wants = [ "bean-wallet.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${tty1Display}/bin/daedalus-tty1-display";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
      };
    };

    # --- SD image ---------------------------------------------------------------
    # Generic extlinux-compatible boot (U-Boot) — the board-neutral
    # default that populates sdImage.populateRootCommands; board files
    # or the infra host config may replace it with vendor firmware.
    boot.loader.generic-extlinux-compatible.enable = lib.mkDefault true;
    sdImage = {
      imageBaseName = lib.mkDefault "bean-daedalus-${cfg.board}";
      compressImage = true; # zstd-compressed flashable image
    };

    # Deliberately passwordless: appliance login is the in-app
    # bean-wallet user gate; recovery is physical-console or the
    # drop-pubkey SSH flow. Satisfies the NixOS no-login assertion.
    users.allowNoPasswordLogin = true;

    time.timeZone = lib.mkDefault "UTC";
    i18n.defaultLocale = lib.mkDefault "en_US.UTF-8";
  };
}
