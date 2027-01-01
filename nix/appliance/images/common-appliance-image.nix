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
# sdImage.* options exist; the sdImage settings below are skipped when
# they do not (the NixOS VM integration test imports this file as a
# plain system so the DATA contract and OTA units run for real).
{ config, lib, pkgs, options, ... }:

let
  cfg = config.services.bean-daedalus-image;

  # Light-kalxas boots no local cardano-bean units (multi-network module),
  # so the OTA healthcheck must not require the node unit there (P1-4).
  # The guard reads the multi-network options only when that module is
  # imported; standalone images always require the node.
  multiNetworkActive =
    if (options.services.beanDaedalus or { }) ? multiNetwork
    then
      config.services.beanDaedalus.multiNetwork.enable
      && config.services.beanDaedalus.multiNetwork.defaultMode == "light-kalxas"
    else false;
  python = pkgs.python3.withPackages (_: [ ]);

  # Persistent data contract: ONE DATA mount + subdir bind-mounts (P0-4).
  # The DATA partition is mounted exactly once at /var/lib/daedalus-data;
  # every state dir bind-mounts a subdirectory of it. All mounts are
  # required: an absent DATA partition fails the boot closed instead of
  # silently running stateless on the SD rootfs (which an OTA generation
  # swap would then wipe). The partition must exist formatted as ext4
  # with the configured label; see README provisioning.
  bindFromData = sub: {
    device = "/var/lib/daedalus-data/${sub}";
    fsType = "none";
    options = [
      "bind"
      "x-systemd.requires-mounts-for=/var/lib/daedalus-data"
      "x-systemd.after=daedalus-data-dirs.service"
      "x-systemd.requires=daedalus-data-dirs.service"
    ];
  };
  dataFileSystems = {
    "/var/lib/daedalus-data" = {
      device = cfg.dataDevice;
      fsType = "ext4";
    };
    "/var/lib/cardano-bean" = bindFromData "cardano-bean";
    "/var/lib/bean-wallet" = bindFromData "bean-wallet";
    "/var/lib/caddy" = bindFromData "caddy";
    "/var/lib/daedalus-ota" = bindFromData "daedalus-ota";
  };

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

    dataFileSystems = lib.mkOption {
      type = lib.types.attrsOf lib.types.attrs;
      readOnly = true;
      default = dataFileSystems;
      defaultText = lib.literalMD "the DATA mount + four bind-mounts";
      description = ''
        The DATA mount contract as `fileSystems` entries (read-only). The
        module applies it to `fileSystems`; nixpkgs' qemu-vm.nix replaces
        `fileSystems` wholesale in VM tests, so the integration test feeds
        this same attrset to `virtualisation.fileSystems`.
      '';
    };
  };

  imports = [
    ../bean-daedalus-module.nix
    ./zero-ssh-dropkey.nix
    ./tailscale-onboarding.nix
    ./signed-ota-rollback.nix
  ];

  config = {
    system.stateVersion = lib.mkDefault "25.11";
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
      # No local node boots in light-kalxas mode: skip the node unit in
      # the post-boot healthcheck instead of reboot-looping (P1-4).
      nodeRequired = lib.mkDefault (!multiNetworkActive);
    };
    # Same rule for the active wallet served by bean-daedalus-module: in
    # light-kalxas the image must not queue a start job for the local
    # mainnet node through bean-wallet.service's Wants= (P1-4).
    services.bean-daedalus.nodeRequired = lib.mkDefault (!multiNetworkActive);
    services.bean-daedalus-dropkey-sshd.enable = true;
    services.bean-daedalus-tailscale.enable = true;

    # --- Persistent data contract (see dataFileSystems above) ----------------
    fileSystems = cfg.dataFileSystems;
    # The bind sources live ON the DATA filesystem, so they must be
    # created after the DATA mount and before local-fs resolves the binds.
    systemd.services.daedalus-data-dirs = {
      description = "Create DATA subdirectories for appliance bind-mounts";
      after = [ "var-lib-daedalus\\x2ddata.mount" ];
      before = [ "local-fs.target" ];
      wantedBy = [ "local-fs.target" ];
      # Mount preparation precedes local-fs and basic.target.
      unitConfig.DefaultDependencies = false;
      unitConfig.RequiresMountsFor = "/var/lib/daedalus-data";
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${pkgs.coreutils}/bin/mkdir -p /var/lib/daedalus-data/cardano-bean /var/lib/daedalus-data/bean-wallet /var/lib/daedalus-data/caddy /var/lib/daedalus-data/daedalus-ota";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        # No PrivateTmp here: systemd (>= 258, src/core/unit.c) gives every
        # PrivateTmp=yes unit an implicit After=systemd-tmpfiles-setup.service
        # regardless of DefaultDependencies, and tmpfiles-setup is itself
        # After=local-fs.target -> an ordering cycle with Before=local-fs.target
        # that systemd breaks by dropping an arbitrary job (N-1). mkdir needs
        # no /tmp anyway.
        ReadWritePaths = [ "/var/lib/daedalus-data" ];
      };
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

    # Deliberately passwordless: appliance login is the in-app
    # bean-wallet user gate; recovery is physical-console or the
    # drop-pubkey SSH flow. Satisfies the NixOS no-login assertion.
    users.allowNoPasswordLogin = true;

    time.timeZone = lib.mkDefault "UTC";
    i18n.defaultLocale = lib.mkDefault "en_US.UTF-8";
  } // lib.optionalAttrs (options ? sdImage) {
    # Only when nixpkgs' sd-image.nix is imported (board images).
    sdImage = {
      imageBaseName = lib.mkDefault "bean-daedalus-${cfg.board}";
      compressImage = true; # zstd-compressed flashable image
    };
  };
}
