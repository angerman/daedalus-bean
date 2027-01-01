# signed-ota-rollback.nix — signed atomic OTA + boot-count rollback.
#
# Persistent data (/var/lib/cardano-bean, /var/lib/bean-wallet,
# /var/lib/caddy) lives on a separate DATA partition bind-mounted over
# the rootfs (see common-appliance-image.nix), so replacing the NixOS
# generation never touches wallet/node state.
#
# daedalus-ota-check (timer) runs scripts/daedalus-ota.py --check: it
# verifies the Ed25519-signed manifest and writes
# /run/daedalus-ota/status.json for the web UI. It NEVER reboots.
# --apply is only reachable via the operator-confirmed UI/API path
# (POST /api/appliance/update/apply in bean-wallet) and stages the new
# generation with tries-left = 2.
#
# daedalus-boot-healthcheck runs at boot: within 90s it requires caddy,
# bean-wallet and the cardano-bean unit active plus
# https://localhost:8443/healthz. Success marks the generation healthy;
# a failed staged generation consumes a userspace boot attempt. No
# automatic recovery is possible before systemd reaches this service.
{ config, lib, pkgs, ... }:

let
  cfg = config.services.bean-daedalus-ota;
  python = pkgs.python3.withPackages (_: [ ]);

  otaScript = "${python}/bin/python3 ${./scripts/daedalus-ota.py}";

  pubkeyArgs =
    lib.concatMapStringsSep " " (k: "--pubkey ${lib.escapeShellArg k}") cfg.trustedReleasePubkeys;

  otaCommonArgs = lib.concatStringsSep " " (lib.filter (s: s != "") [
    "--manifest ${lib.escapeShellArg cfg.manifestUrl}"
    "--signature ${lib.escapeShellArg cfg.signatureUrl}"
    pubkeyArgs
    "--current-version ${lib.escapeShellArg cfg.currentVersion}"
    "--status-file ${lib.escapeShellArg cfg.statusFile}"
    "--state-file /var/lib/daedalus-ota/boot-counter.json"
    "--previous-generation-file /var/lib/daedalus-ota/previous-generation"
    "--tries-left ${toString cfg.bootTriesLeft}"
    "--reboot-command ${lib.escapeShellArg cfg.rebootCommand}"
  ]);

  # Pinned direct helper exec'd ONLY by daedalus-appliance-helper.service
  # for --apply (daemon appends --apply --confirm; manifest/pubkeys/
  # version are baked here from Nix config, never client-supplied).
  otaDirectBin = pkgs.writeShellScriptBin "daedalus-ota-direct" ''
    [ "$#" -eq 2 ] && [ "$1" = --apply ] && [ "$2" = --confirm ] || exit 2
    exec ${pkgs.systemd}/bin/systemctl start daedalus-ota-apply.service
  '';

  healthcheckScript = pkgs.writeShellScriptBin "daedalus-boot-healthcheck" ''
    set -eu
    state_dir=/var/lib/daedalus-ota
    install -d -m 0755 "$state_dir" /run/daedalus-ota
    if ${otaScript} --healthcheck --settle-boot \
         ${lib.optionalString (!cfg.nodeRequired) "--node-unit="} \
         ${lib.optionalString cfg.nodeRequired "--node-unit ${lib.escapeShellArg cfg.nodeServiceName}"} \
         --health-ca-file ${lib.escapeShellArg cfg.healthCaFile} \
         --health-url ${lib.escapeShellArg cfg.healthUrl} \
         --health-timeout ${toString cfg.healthTimeoutSeconds} \
         --reboot-command ${lib.escapeShellArg cfg.rebootCommand}; then
      printf '{"status":"healthy","checkedAt":"%s"}\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$state_dir/boot-health.json.tmp"
      mv "$state_dir/boot-health.json.tmp" "$state_dir/boot-health.json"
      # Python consumed the pending generation before reporting success.
      rm -f "$state_dir/boot-failed"
      ${pkgs.systemd}/bin/systemctl --no-block start boot-complete.target || true
      exit 0
    fi
    printf '{"status":"unhealthy","checkedAt":"%s"}\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$state_dir/boot-health.json"
    touch "$state_dir/boot-failed"
    exit 1
  '';
in
{
  options.services.bean-daedalus-ota = {
    enable = lib.mkEnableOption "signed atomic OTA updates with boot-count rollback" // {
      default = true;
    };

    manifestUrl = lib.mkOption {
      type = lib.types.str;
      default = "https://updates.bean.local/stable/manifest.json";
      description = "Release manifest JSON (local path or http(s) URL).";
    };

    signatureUrl = lib.mkOption {
      type = lib.types.str;
      default = "https://updates.bean.local/stable/manifest.json.minisig";
      description = "Detached Ed25519 signature for the manifest.";
    };

    trustedReleasePubkeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        Baked-in trusted release Ed25519 public keys (hex or base64).
        Empty means every update fails closed (signatureVerified=false).
      '';
    };

    currentVersion = lib.mkOption {
      type = lib.types.str;
      default = "0.0.0";
      description = "Version baked into this image; downgrades/same-version are rejected.";
    };

    channel = lib.mkOption {
      type = lib.types.str;
      default = "stable";
      description = "Release channel served by this appliance.";
    };

    nodeServiceName = lib.mkOption {
      type = lib.types.str;
      default = "cardano-bean-mainnet.service";
      description = "cardano-bean unit the boot healthcheck requires active (ignored when nodeRequired = false).";
    };

    nodeRequired = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether the post-boot healthcheck requires the cardano-bean unit.
        Set to false in light-kalxas mode, which boots no local node:
        requiring it there would fail every boot and reboot-loop the
        appliance (P1-4). Caddy + bean-wallet are always required.
      '';
    };

    healthUrl = lib.mkOption {
      type = lib.types.str;
      default = "https://localhost:8443/healthz";
      description = "Local HTTPS health endpoint probed after boot.";
    };

    healthCaFile = lib.mkOption {
      type = lib.types.str;
      default = "${config.systemd.services.caddy.environment.XDG_DATA_HOME}/caddy/pki/authorities/local/root.crt";
      description = "CA certificate for the dedicated Caddy loopback health endpoint.";
    };

    healthTimeoutSeconds = lib.mkOption {
      type = lib.types.int;
      default = 90;
      description = "Post-boot healthcheck budget before rollback reboot.";
    };

    bootTriesLeft = lib.mkOption {
      type = lib.types.int;
      default = 2;
      description = "Boot-counter tries armed for a newly staged generation.";
    };

    rebootCommand = lib.mkOption {
      type = lib.types.str;
      default = "systemctl reboot";
      description = ''
        Command run after a generation was staged (--apply) and when the
        boot healthcheck rolls back. Override to defer the reboot, e.g.
        to a maintenance window; the VM test points it at a marker file.
      '';
    };

    statusFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/daedalus-ota/status.json";
      description = "Secret-free OTA status JSON for the web UI (0644; bean-wallet reads it via --ota-status-file).";
    };

    checkInterval = lib.mkOption {
      type = lib.types.str;
      default = "daily";
      description = "systemd timer cadence for --check (never auto-applies).";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.bootTriesLeft >= 1 && cfg.bootTriesLeft <= 10;
        message = "services.bean-daedalus-ota.bootTriesLeft must be between 1 and 10.";
      }
      {
        assertion = cfg.healthTimeoutSeconds > 0;
        message = "services.bean-daedalus-ota.healthTimeoutSeconds must be > 0.";
      }
    ];

    systemd.services.daedalus-ota-check = {
      description = "Daedalus OTA check (verify signature, write status; never reboots)";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${otaScript} --check ${otaCommonArgs}";
        StateDirectory = "daedalus-ota";
        RuntimeDirectory = "daedalus-ota";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        UMask = "0022";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ReadWritePaths = [ "/run/daedalus-ota" "/var/lib/daedalus-ota" ];
      };
    };

    systemd.timers.daedalus-ota-check = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.checkInterval;
        RandomizedDelaySec = "1h";
        Persistent = true;
        Unit = "daedalus-ota-check.service";
      };
    };

    # Operator-confirmed apply path. bean-wallet's authenticated
    # POST /api/appliance/update/apply (X-Daedalus-Request: 1) runs:
    #   daedalus-ota.py --apply --confirm ... (see README)
    # The unit exists so the command is pinned, reviewable and logged.
    # Both the apply unit and the boot healthcheck run
    # `<generation>/bin/switch-to-configuration boot` (candidate, or the
    # recorded previous generation on rollback). switch-to-configuration
    # creates and chmods /run/nixos and takes /run/nixos/switch-to-
    # configuration.lock BEFORE installing the bootloader; systemd 258
    # ProtectSystem=strict leaves /run read-only, so without this the
    # generation never became the boot default (P0-3). The directory is
    # created by tmpfiles so the ReadWritePaths bind has a target.
    systemd.tmpfiles.rules = [ "d /run/nixos 0755 root root -" ];

    systemd.services.daedalus-ota-apply = {
      description = "Daedalus OTA apply (only via explicit operator confirmation)";
      path = [ config.nix.package pkgs.systemd ];
      after = [ "daedalus-boot-healthcheck.service" ];
      serviceConfig = {
        Type = "oneshot";
        TimeoutStartSec = "165s";
        ExecStart = "${otaScript} --apply --confirm ${otaCommonArgs}";
        StateDirectory = "daedalus-ota";
        RuntimeDirectory = "daedalus-ota";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        UMask = "0022";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ReadWritePaths = [ "/run/daedalus-ota" "/var/lib/daedalus-ota" "/nix/var/nix" "/boot" "/run/nixos" ];
      };
    };

    systemd.services.daedalus-boot-healthcheck = {
      description = "Daedalus post-boot healthcheck with automatic rollback reboot";
      path = [ config.nix.package pkgs.systemd ];
      after = [ "caddy.service" "bean-wallet.service" ] ++ lib.optional cfg.nodeRequired cfg.nodeServiceName;
      wants = [ "caddy.service" "bean-wallet.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        TimeoutStartSec = "${toString (cfg.healthTimeoutSeconds + 120)}s";
        ExecStart = "${healthcheckScript}/bin/daedalus-boot-healthcheck";
        StateDirectory = "daedalus-ota";
        RuntimeDirectory = "daedalus-ota";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        UMask = "0022";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ReadWritePaths = [ "/run/daedalus-ota" "/var/lib/daedalus-ota" "/nix/var/nix" "/boot" "/run/nixos" ];
      };
    };

    environment.systemPackages = [ healthcheckScript ];

    # bean-wallet wire-up: status file + unprivileged client bin flags, and
    # the pinned direct helper for daedalus-appliance-helper.service.
    services.bean-daedalus.otaStatusFile = lib.mkDefault cfg.statusFile;
    services.bean-daedalus.otaBin = lib.mkDefault "/run/current-system/sw/bin/daedalus-ota";
    services.bean-daedalus.applianceHelper.otaDirectBin =
      lib.mkDefault "${otaDirectBin}/bin/daedalus-ota-direct";

    # Record the baked-in version for --current-version defaulting.
    environment.etc."daedalus-ota/current-version".text = cfg.currentVersion + "\n";
    environment.etc."daedalus-ota/channel".text = cfg.channel + "\n";
  };
}
