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
# https://127.0.0.1/healthz. Success marks the generation healthy;
# failure reboots so the boot counter falls back to the previous
# known-good generation.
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
    "--tries-left ${toString cfg.bootTriesLeft}"
  ]);

  # Pinned direct helper exec'd ONLY by daedalus-appliance-helper.service
  # for --apply (daemon appends --apply --confirm; manifest/pubkeys/
  # version are baked here from Nix config, never client-supplied).
  otaDirectBin = pkgs.writeShellScriptBin "daedalus-ota-direct" ''
    exec ${otaScript} ${otaCommonArgs} "$@"
  '';

  healthcheckScript = pkgs.writeShellScriptBin "daedalus-boot-healthcheck" ''
    set -u
    state_dir=/var/lib/daedalus-ota
    install -d -m 0755 "$state_dir" /run/daedalus-ota
    if ${otaScript} --healthcheck \
         --node-unit ${lib.escapeShellArg cfg.nodeServiceName} \
         --health-url ${lib.escapeShellArg cfg.healthUrl} \
         --health-timeout ${toString cfg.healthTimeoutSeconds}; then
      printf '{"status":"healthy","checkedAt":"%s"}\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$state_dir/boot-health.json.tmp"
      mv "$state_dir/boot-health.json.tmp" "$state_dir/boot-health.json"
      # Mark generation healthy: clear the boot-failure counter so the
      # bootloader keeps this entry as the default.
      rm -f "$state_dir/boot-failed"
      ${pkgs.systemd}/bin/systemctl start boot-complete.target || true
      exit 0
    fi
    printf '{"status":"unhealthy","checkedAt":"%s"}\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$state_dir/boot-health.json"
    touch "$state_dir/boot-failed"
    echo "daedalus-ota: post-boot healthcheck FAILED; rebooting into previous generation" >&2
    ${pkgs.systemd}/bin/systemctl reboot --force || ${pkgs.systemd}/bin/systemctl reboot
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
      description = "cardano-bean unit the boot healthcheck requires active.";
    };

    healthUrl = lib.mkOption {
      type = lib.types.str;
      default = "https://127.0.0.1/healthz";
      description = "Local HTTPS health endpoint probed after boot.";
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
        assertion = cfg.bootTriesLeft >= 1;
        message = "services.bean-daedalus-ota.bootTriesLeft must be >= 1.";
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
    systemd.services.daedalus-ota-apply = {
      description = "Daedalus OTA apply (only via explicit operator confirmation)";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${otaScript} --apply --confirm ${otaCommonArgs} --state-file /var/lib/daedalus-ota/boot-counter.json";
        StateDirectory = "daedalus-ota";
        RuntimeDirectory = "daedalus-ota";
        RuntimeDirectoryMode = "0755";
        UMask = "0022";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ReadWritePaths = [ "/run/daedalus-ota" "/var/lib/daedalus-ota" "/nix" "/boot" ];
      };
    };

    systemd.services.daedalus-boot-healthcheck = {
      description = "Daedalus post-boot healthcheck with automatic rollback reboot";
      after = [ "caddy.service" "bean-wallet.service" cfg.nodeServiceName ];
      wants = [ "caddy.service" "bean-wallet.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        TimeoutStartSec = "${toString (cfg.healthTimeoutSeconds + 30)}s";
        ExecStart = "${healthcheckScript}/bin/daedalus-boot-healthcheck";
        StateDirectory = "daedalus-ota";
        RuntimeDirectory = "daedalus-ota";
        RuntimeDirectoryMode = "0755";
        UMask = "0022";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ReadWritePaths = [ "/run/daedalus-ota" "/var/lib/daedalus-ota" ];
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
