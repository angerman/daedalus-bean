# zero-ssh-dropkey.nix — hardened zero-SSH posture + drop-pubkey activation.
#
# Default boot posture: services.openssh.enable = false and port 22 is
# NOT in the firewall. SSH exists only after an operator with physical
# access drops a strictly validated public key at
# /boot/firmware/daedalus-ssh.pub (configurable below). The dropkey
# oneshot validates it (scripts/validate-dropkey.py), installs it 0600
# at /run/daedalus-ssh/authorized_keys, shreds the drop file unless the
# sibling .keep marker exists, opens 22/tcp dynamically, and starts a
# hardened sshd (key-only, no forwarding). Invalid/absent file => sshd
# never starts and the file is left untouched with a clear log line.
{ config, lib, pkgs, ... }:

let
  cfg = config.services.bean-daedalus-dropkey-sshd;
  python = pkgs.python3.withPackages (_: [ ]);

  validateDropkey = pkgs.writeShellScriptBin "daedalus-validate-dropkey" ''
    exec ${python}/bin/python3 ${./scripts/validate-dropkey.py} \
      --pubkey-file ${cfg.pubkeyFile} \
      --keep-marker ${cfg.keepMarkerFile} \
      --dest ${cfg.authorizedKeysFile} \
      --apply "$@"
  '';

  # Hardened sshd config, generated only for dropkey activation. This is
  # deliberately NOT services.openssh (which would open the firewall).
  sshdConfig = pkgs.writeText "daedalus-sshd_config" ''
    Port 22
    ListenAddress 0.0.0.0
    ListenAddress ::
    HostKey /run/daedalus-ssh/ssh_host_ed25519_key
    PermitRootLogin prohibit-password
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    ChallengeResponseAuthentication no
    PubkeyAuthentication yes
    AuthenticationMethods publickey
    AuthorizedKeysFile ${cfg.authorizedKeysFile}
    AllowTcpForwarding no
    X11Forwarding no
    PermitTunnel no
    GatewayPorts no
    MaxAuthTries 3
    LoginGraceTime 30
    StrictModes yes
    UsePrivilegeSeparation sandbox
    PidFile /run/daedalus-ssh/sshd.pid
  '';

  sshdDropkey = pkgs.writeShellScriptBin "daedalus-sshd-dropkey" ''
    set -eu
    install -d -m 0700 /run/daedalus-ssh
    if [ ! -f /run/daedalus-ssh/ssh_host_ed25519_key ]; then
      ${config.services.openssh.package or pkgs.openssh}/bin/ssh-keygen \
        -t ed25519 -N "" -f /run/daedalus-ssh/ssh_host_ed25519_key >/dev/null
    fi
    exec ${pkgs.openssh}/bin/sshd -D -f ${sshdConfig} -E /run/daedalus-ssh/sshd.log
  '';
in
{
  options.services.bean-daedalus-dropkey-sshd = {
    enable = lib.mkEnableOption "drop-pubkey SSH activation on the zero-SSH appliance" // {
      default = true;
    };

    pubkeyFile = lib.mkOption {
      type = lib.types.str;
      default = "/boot/firmware/daedalus-ssh.pub";
      description = "Where the operator drops the SSH public key on the boot partition.";
    };

    keepMarkerFile = lib.mkOption {
      type = lib.types.str;
      default = "/boot/firmware/daedalus-ssh.keep";
      description = "If this sibling marker exists, the drop file is kept instead of shredded.";
    };

    authorizedKeysFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/daedalus-ssh/authorized_keys";
      description = "Hardened sshd AuthorizedKeysFile on tmpfs (0600).";
    };
  };

  config = lib.mkIf cfg.enable {
    # --- Zero-SSH default posture -------------------------------------------
    services.openssh.enable = false;
    users.mutableUsers = false;
    # Locked root: no usable password anywhere on the image by default.
    users.users.root.hashedPassword = lib.mkDefault "!";
    security.sudo.wheelNeedsPassword = false; # no wheel users exist by default

    # --- Firewall: 443/tcp + 5353/udp (mDNS) + tailscale0 only --------------
    # Port 22 is intentionally absent; the dropkey unit adds it via nft
    # only after successful validation.
    networking.nftables.enable = true;
    networking.firewall = {
      enable = true;
      allowPing = false;
      allowedTCPPorts = [ 443 ];
      allowedUDPPorts = [ 5353 ];
      trustedInterfaces = [ "tailscale0" ];
    };

    systemd.services.daedalus-dropkey-ssh = {
      description = "Daedalus drop-pubkey SSH activation (zero-SSH by default)";
      documentation = [ "file:${./README.md}" ];
      after = [ "local-fs.target" "network.target" ];
      before = [ "sshd-dropkey.service" ];
      wantedBy = [ "multi-user.target" ];
      # The drop file lives on the firmware (boot) partition: never run
      # against an unmounted /boot/firmware (P1-2).
      unitConfig.RequiresMountsFor = "/boot/firmware";
      unitConfig.ConditionPathExists = cfg.pubkeyFile;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${validateDropkey}/bin/daedalus-validate-dropkey";
        # Only on success (validator exit 0): open 22/tcp dynamically and
        # start the hardened sshd. On rejection the oneshot fails and
        # sshd-dropkey (ConditionPathExists on authorized_keys) never runs.
        ExecStartPost = [
          "+${pkgs.nftables}/bin/nft add rule inet nixos-fw input-allow tcp dport 22 ct state new accept"
          # sshd is ordered after this oneshot. Waiting here would deadlock.
          "+${pkgs.systemd}/bin/systemctl --no-block start sshd-dropkey.service"
        ];
        RuntimeDirectory = "daedalus-ssh";
        RuntimeDirectoryMode = "0700";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ReadWritePaths = [ "/run/daedalus-ssh" "/boot/firmware" ];
      };
    };

    systemd.services.sshd-dropkey = {
      description = "Hardened dropkey sshd (started only after validated drop)";
      after = [ "daedalus-dropkey-ssh.service" "network.target" ];
      unitConfig.ConditionPathExists = cfg.authorizedKeysFile;
      serviceConfig = {
        Type = "simple";
        ExecStart = "${sshdDropkey}/bin/daedalus-sshd-dropkey";
        Restart = "on-failure";
        RestartSec = "3s";
        RuntimeDirectory = "daedalus-ssh";
        RuntimeDirectoryMode = "0700";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ReadWritePaths = [ "/run/daedalus-ssh" ];
      };
    };

    environment.systemPackages = [ validateDropkey pkgs.openssh ];
  };
}
