# tailscale-onboarding.nix — zero-SSH Tailscale onboarding.
#
# Enables tailscaled (WireGuard UDP 41641 via openFirewall) with SSH
# staying OFF: the only application port reachable over tailscale0 is
# Caddy on 443/tcp (allowedTCPPorts in zero-ssh-dropkey.nix); port 22
# is never opened. Two onboarding paths, both driven by
# scripts/daedalus-tailscale.py (pinned unit commands below):
#
#   A. Drop-file (pre-boot, physical access): an operator drops
#      /boot/firmware/daedalus-tailscale.env on the boot partition;
#      daedalus-tailscale-bootstrap validates it strictly, runs
#      `tailscale up --ssh=false`, shreds the file, provisions the
#      `tailscale cert` certificate and writes public status JSON to
#      /run/daedalus-tailscale/status.json (zero secrets inside).
#   B. Browser pairing: the authenticated Daedalus UI drives
#      --start-login / --connect-authkey / --disconnect through
#      bean-wallet's /api/appliance/tailscale* endpoints; the authkey
#      path reads the key from stdin only, never argv/log/status.
#
# daedalus-tailscale-cert-renew (weekly timer) re-provisions the
# Let's Encrypt certificate via `tailscale cert` so it stays fresh.
{ config, lib, pkgs, ... }:

let
  cfg = config.services.bean-daedalus-tailscale;
  python = pkgs.python3.withPackages (_: [ ]);
  tailscaleBin = "${config.services.tailscale.package}/bin/tailscale";

  commonArgs = lib.concatStringsSep " " [
    "--tailscale-bin ${lib.escapeShellArg tailscaleBin}"
    "--status-file ${lib.escapeShellArg cfg.statusFile}"
    "--cert-file ${lib.escapeShellArg cfg.certFile}"
    "--key-file ${lib.escapeShellArg cfg.keyFile}"
  ];

  # Direct (privileged) helper: used by the root bootstrap/renew units and
  # exec'd ONLY by daedalus-appliance-helper.service (pinned store path).
  # Deliberately NOT in environment.systemPackages: that name now belongs
  # to bean-wallet's unprivileged socket client (bean-daedalus-module.nix).
  tailscaleHelper = pkgs.writeShellScriptBin "daedalus-tailscale-direct" ''
    exec ${python}/bin/python3 ${./scripts/daedalus-tailscale.py} ${commonArgs} "$@"
  '';

  # After any cert (re)provision: caddy group + 0640 (key never world-
  # readable) and reload Caddy so the real cert replaces any placeholder.
  # No-op while unpaired (files absent), so it can never fail a unit.
  certFinalize = pkgs.writeShellScriptBin "daedalus-tailscale-cert-finalize" ''
    set -u
    if [ -f ${lib.escapeShellArg cfg.certFile} ] && [ -f ${lib.escapeShellArg cfg.keyFile} ]; then
      chgrp caddy ${lib.escapeShellArg cfg.certFile} ${lib.escapeShellArg cfg.keyFile} || true
      chmod 0640 ${lib.escapeShellArg cfg.certFile} ${lib.escapeShellArg cfg.keyFile} || true
      ${pkgs.systemd}/bin/systemctl reload caddy.service >/dev/null 2>&1 || true
    fi
    exit 0
  '';

  hardening = {
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateTmp = true;
    # Status JSON is explicitly secret-free: 0755 dir + 0644 file so the
    # bean-wallet user can always read it (incl. sovereign mode).
    UMask = "0022";
    RuntimeDirectory = "daedalus-tailscale";
    RuntimeDirectoryMode = "0755";
    ReadWritePaths = [
      "/run/daedalus-tailscale"
      "/run/tailscale"
      cfg.certDir
    ];
  };
in
{
  options.services.bean-daedalus-tailscale = {
    enable = lib.mkEnableOption "zero-SSH Tailscale onboarding (drop-file + browser pairing)" // {
      default = true;
    };

    dropFile = lib.mkOption {
      type = lib.types.str;
      default = "/boot/firmware/daedalus-tailscale.env";
      description = "Boot-partition KEY=VALUE drop-file consumed (and shredded) at boot.";
    };

    statusFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/daedalus-tailscale/status.json";
      description = "Public secret-free Tailscale status JSON for the web UI/OLED.";
    };

    certDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/caddy";
      description = "Directory receiving the tailscale cert/key (Caddy DATA dir).";
    };

    certFile = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/caddy/tailscale.crt";
      description = "Certificate file written by `tailscale cert`.";
    };

    keyFile = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/caddy/tailscale.key";
      description = "Key file written by `tailscale cert` (never logged).";
    };
  };

  config = lib.mkIf cfg.enable {
    # --- tailscaled: WireGuard only, SSH stays off --------------------------
    services.tailscale = {
      enable = true;
      openFirewall = true; # UDP 41641 for WireGuard peer traffic
    };
    services.openssh.enable = lib.mkForce false;

    # tailscale0 exists for Caddy on 443/tcp only: 443 is the single
    # application port in allowedTCPPorts (zero-ssh-dropkey.nix) and
    # 22/tcp is never opened -- zero SSH over Tailscale too
    # (`tailscale up --ssh=false` in the helper).
    networking.firewall.trustedInterfaces = lib.mkForce [ "tailscale0" ];
    networking.firewall.allowedTCPPorts = [ 443 ];

    # --- Path A: early-boot drop-file bootstrap -----------------------------
    systemd.services.daedalus-tailscale-bootstrap = {
      description = "Daedalus Tailscale drop-file bootstrap (zero-SSH onboarding)";
      documentation = [ "file:${./README.md}" ];
      after = [ "tailscaled.service" "network-online.target" ];
      wants = [ "tailscaled.service" "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      unitConfig.RequiresMountsFor = "/boot/firmware";
      unitConfig.ConditionPathExists = cfg.dropFile;
      serviceConfig = hardening // {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${tailscaleHelper}/bin/daedalus-tailscale-direct --bootstrap-dropfile ${lib.escapeShellArg cfg.dropFile}";
        ExecStartPost = "${certFinalize}/bin/daedalus-tailscale-cert-finalize";
        ReadWritePaths = hardening.ReadWritePaths ++ [ "/boot/firmware" ];
      };
    };

    # --- Weekly certificate renewal ------------------------------------------
    systemd.services.daedalus-tailscale-cert-renew = {
      description = "Daedalus Tailscale certificate renewal (tailscale cert)";
      after = [ "tailscaled.service" "network-online.target" ];
      wants = [ "tailscaled.service" "network-online.target" ];
      serviceConfig = hardening // {
        Type = "oneshot";
        ExecStart = "${tailscaleHelper}/bin/daedalus-tailscale-direct --renew-cert";
        ExecStartPost = "${certFinalize}/bin/daedalus-tailscale-cert-finalize";
      };
    };

    systemd.timers.daedalus-tailscale-cert-renew = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = "weekly";
        RandomizedDelaySec = "1d";
        Persistent = true;
        Unit = "daedalus-tailscale-cert-renew.service";
      };
    };

    # Path B wire-up: bean-wallet execs the unprivileged client
    # /run/current-system/sw/bin/daedalus-tailscale (bean-daedalus-module),
    # which forwards --start-login|--connect-authkey(stdin)|--disconnect|
    # --status to daedalus-appliance-helper.service; the daemon execs the
    # pinned direct helper below. bean-wallet itself never runs this code.
    services.bean-daedalus.applianceHelper = {
      tailscaleDirectBin = lib.mkDefault "${tailscaleHelper}/bin/daedalus-tailscale-direct";
      tailscaleFinalizeBin = lib.mkDefault "${certFinalize}/bin/daedalus-tailscale-cert-finalize";
    };
    services.bean-daedalus.tailscaleStatusFile = lib.mkDefault cfg.statusFile;
    services.bean-daedalus.tailscaleBin = lib.mkDefault "/run/current-system/sw/bin/daedalus-tailscale";

    environment.systemPackages = [ pkgs.tailscale ];
  };
}
