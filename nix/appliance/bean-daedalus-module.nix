# bean-daedalus-module.nix — Phase 4 NixOS appliance module.
#
# De-Electronified Daedalus web appliance for the Radxa ROCK Pi 4B:
#   Caddy (TLS 1.3, LAN and/or Tailscale) -> static SPA + reverse proxy over
#   the Unix socket /run/bean-wallet/http.sock -> bean-wallet (Java 25,
#   bean-wallet serve) -> cardano-bean over its N2C Unix socket.
#
# This module lives entirely in nix/appliance/ and modifies no upstream
# Daedalus files. Service names, users, paths and limits mirror the real
# appliance module (cardano-bean-rockpi.nix in the infra repo) and PLAN.md
# Sections 4-5. Lock-ins implemented here:
#   * both LAN (tls internal) and Tailscale (tailscale cert) transports,
#     with optional per-device client mTLS on the LAN vhost;
#   * mainnet defaults to --no-hot-wallets (hardware/watch-only only);
#   * sovereign mode: bean-wallet kernel-airgapped (PrivateNetwork +
#     AF_UNIX only) — no outbound network from the wallet process;
#   * strict CSP / no CORS / HSTS; Host+Origin+CSRF checks stay in
#     bean-wallet itself (see --allowed-hosts below);
#   * privileged appliance actions (Tailscale pairing, OTA apply) run
#     ONLY in the root daedalus-appliance-helper daemon over a pinned
#     AF_UNIX socket: bean-wallet keeps NoNewPrivileges=true (even in
#     sovereign PrivateNetwork mode, where AF_UNIX still works) and
#     execs only the unprivileged client wrappers named by --ota-bin /
#     --tailscale-bin. Zero setuid, zero sudo, zero shell.
{ config, lib, pkgs, ... }:

let
  cfg = config.services.bean-daedalus;

  # Hosts bean-wallet accepts in the Host header (DNS-rebinding defence).
  allowedHosts = cfg.lanHosts ++ lib.optional (cfg.tailscaleFqdn != null) cfg.tailscaleFqdn;

  # Null-safe package interpolation: the assertions below produce the real
  # error message when enable = true but a package was not supplied.
  beanWalletJar =
    if cfg.beanWalletPackage == null then "/nonexistent/bean-wallet.jar"
    else "${cfg.beanWalletPackage}/share/bean-wallet/bean-wallet.jar";
  daedalusWebRoot =
    if cfg.daedalusWebPackage == null then "/nonexistent/daedalus-web"
    else "${cfg.daedalusWebPackage}/share/daedalus-web";

  # Strict CSP; Trezor Connect origins are added only when explicitly enabled.
  connectSrc = "connect-src 'self' https://0.peerjs.com wss://0.peerjs.com"
    + lib.optionalString cfg.enableTrezorConnect " https://connect.trezor.io http://127.0.0.1:21325";
  contentSecurityPolicy = lib.concatStringsSep "; " [
    "default-src 'self'"
    "script-src 'self' 'wasm-unsafe-eval'"
    "style-src 'self' 'unsafe-inline'"
    "img-src 'self' data: blob:"
    "font-src 'self'"
    connectSrc
    (if cfg.enableTrezorConnect then "frame-src https://connect.trezor.io" else "frame-src 'none'")
    "frame-ancestors 'none'"
    "base-uri 'none'"
    "form-action 'self'"
    "object-src 'none'"
  ];

  # Shared Caddy header/CSP block (no CORS headers are ever emitted).
  caddyHeaders = ''
    header {
      Strict-Transport-Security "max-age=31536000"
      X-Content-Type-Options "nosniff"
      X-Frame-Options "DENY"
      Referrer-Policy "no-referrer"
      Content-Security-Policy "${contentSecurityPolicy}"
    }
  '';

  # Forward Caddy-verified client cert DN when client mTLS is active; strip any
  # client-supplied header otherwise so untrusted LAN clients cannot spoof it.
  mtlsHeaderDirective =
    if cfg.enableClientMtls then
      "header_up X-Client-Cert-DN {http.request.tls.client.subject}"
    else
      "header_up -X-Client-Cert-DN";

  # API routes + SPA fallback, identical for the LAN and Tailscale vhosts.
  caddyRoutes = ''
    handle /api/bridge/events {
      reverse_proxy unix//run/bean-wallet/http.sock {
        flush_interval -1
        ${mtlsHeaderDirective}
      }
    }
    handle /v2/* {
      reverse_proxy unix//run/bean-wallet/http.sock {
        ${mtlsHeaderDirective}
      }
    }
    handle /api/bridge/* {
      reverse_proxy unix//run/bean-wallet/http.sock {
        ${mtlsHeaderDirective}
      }
    }
    # Appliance control (Tailscale pairing / OTA status+apply). Bean-wallet
    # enforces authentication and CSRF. Neither server grants CORS.
    handle /api/appliance/* {
      reverse_proxy unix//run/bean-wallet/http.sock {
        ${mtlsHeaderDirective}
      }
    }
    handle /api/cip30/* {
      reverse_proxy unix//run/bean-wallet/http.sock {
        ${mtlsHeaderDirective}
      }
    }
    # Network switching (NetworkSwitcher same-origin GET
    # /api/network/kalxas-tip). Without this handle the request falls
    # through to the SPA fallback and returns index.html (P1-4).
    handle /api/network/* {
      reverse_proxy unix//run/bean-wallet/http.sock {
        ${mtlsHeaderDirective}
      }
    }
    # Local health endpoint for the OTA post-boot healthcheck (P0-2):
    # answered by Caddy itself (never proxied, never the SPA fallback),
    # so a 200 proves the TLS + proxy configuration is live.
    handle /healthz {
      respond "ok" 200
    }
    handle {
      root * ${daedalusWebRoot}
      try_files {path} /index.html
      file_server {
        precompressed br gzip
      }
    }
  '';

  # LAN TLS line: plain internal CA, or internal CA + require_and_verify
  # client mTLS (single `tls` directive; client_auth is its subdirective).
  lanTls =
    if cfg.enableClientMtls then ''
      tls internal {
        protocols tls1.3
        client_auth {
          mode require_and_verify
          trusted_ca_cert_file ${cfg.clientCaFile}
        }
      }
    ''
    else ''
      tls internal {
        protocols tls1.3
      }
    '';

  tailscaleCertFile = "/var/lib/caddy/tailscale.crt";
  tailscaleKeyFile = "/var/lib/caddy/tailscale.key";

  python = pkgs.python3.withPackages (_: [ ]);
  helperSocket = cfg.applianceHelper.socketPath;

  # Unprivileged clients bean-wallet execs via --tailscale-bin/--ota-bin.
  # They only translate the pinned CLI shape into one allowlisted socket
  # request; all privileged work happens in the root daemon below.
  tailscaleClient = pkgs.writeShellScriptBin "daedalus-tailscale" ''
    exec ${python}/bin/python3 ${./daedalus-appliance-helper.py} client \
      --kind tailscale --socket ${lib.escapeShellArg helperSocket} -- "$@"
  '';
  otaClient = pkgs.writeShellScriptBin "daedalus-ota" ''
    exec ${python}/bin/python3 ${./daedalus-appliance-helper.py} client \
      --kind ota --socket ${lib.escapeShellArg helperSocket} -- "$@"
  '';

  # Tailscale cert provisioning that can never block Caddy startup:
  # try the real `tailscale cert`; while unpaired (Option B before
  # pairing completes) install a self-signed placeholder at the SAME
  # paths/permissions so the file-based `tls` directive loads. A later
  # real cert overwrites both files and the finalize step reloads Caddy.
  tailscaleCertProvision = pkgs.writeShellScriptBin "bean-daedalus-tailscale-certgen" ''
    set -u
    cert=${lib.escapeShellArg tailscaleCertFile}
    key=${lib.escapeShellArg tailscaleKeyFile}
    mkdir -p "$(dirname "$cert")"
    if ${config.services.tailscale.package}/bin/tailscale cert \
         --cert-file="$cert" --key-file="$key" \
         ${lib.escapeShellArg cfg.tailscaleFqdn}; then
      :
    else
      echo "bean-daedalus: tailscale cert not ready yet; using self-signed placeholder" >&2
    fi
    if [ ! -f "$cert" ] || [ ! -f "$key" ]; then
      ${pkgs.openssl}/bin/openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$key" -out "$cert" -days 30 \
        -subj "/CN=${cfg.tailscaleFqdn}" >/dev/null 2>&1
    fi
    chgrp caddy "$cert" "$key"
    chmod 0640 "$cert" "$key"
  '';
in
{
  options.services.bean-daedalus = {
    enable = lib.mkEnableOption "the Daedalus web appliance (Caddy + bean-wallet)";

    network = lib.mkOption {
      type = lib.types.enum [ "mainnet" "preprod" "preview" "quantum-dingo" ];
      default = "mainnet";
      description = "Cardano network bean-wallet serves. Mainnet defaults to --no-hot-wallets (see noHotWallets).";
    };

    otaStatusFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/daedalus-ota/status.json";
      description = "Secret-free OTA status JSON passed as --ota-status-file (written by daedalus-ota-check; 0644).";
    };

    otaBin = lib.mkOption {
      type = lib.types.str;
      default = "/run/current-system/sw/bin/daedalus-ota";
      description = ''
        Unprivileged client wrapper bean-wallet execs for OTA apply
        (--apply), passed as --ota-bin. Resolves to the pinned
        daedalus-appliance-helper client installed by this module; the
        privileged work runs in daedalus-appliance-helper.service.
      '';
    };

    tailscaleStatusFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/daedalus-tailscale/status.json";
      description = "Secret-free Tailscale status JSON passed as --tailscale-status-file (0644).";
    };

    tailscaleBin = lib.mkOption {
      type = lib.types.str;
      default = "/run/current-system/sw/bin/daedalus-tailscale";
      description = ''
        Unprivileged client wrapper bean-wallet execs for Tailscale
        pairing (--start-login/--connect-authkey/--disconnect/--status),
        passed as --tailscale-bin. Privileged work runs in
        daedalus-appliance-helper.service (NoNewPrivileges preserved).
      '';
    };

    networkCtlBin = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Optional pinned network-switch helper passed as --network-ctl-bin
        (e.g. /run/current-system/sw/bin/bean-daedalus-network-switch from
        multi-network-module.nix, gated by polkit to bean-wallet for the
        per-network cardano-bean/bean-wallet units only). Emitted only
        when non-null.
      '';
    };

    applianceHelper = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Root Unix-socket helper daemon (daedalus-appliance-helper.service)
          executing only the pinned direct helpers below. Disable only on
          single-user rigs where bean-wallet never invokes /api/appliance/*.
        '';
      };

      socketPath = lib.mkOption {
        type = lib.types.str;
        default = "/run/daedalus-appliance/helper.sock";
        description = "Helper socket (0660 root:bean-wallet, peer-uid checked root/bean-wallet).";
      };

      tailscaleDirectBin = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Pinned direct daedalus-tailscale helper (store path) the daemon
          execs. Set by tailscale-onboarding.nix; null = tailscale actions
          fail closed ("not configured") while status-file reads still work.
        '';
      };

      otaDirectBin = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Pinned direct daedalus-ota helper (store path, Nix-baked
          manifest/pubkeys/version) the daemon execs for --apply. Set by
          signed-ota-rollback.nix; null = OTA apply fails closed.
        '';
      };

      tailscaleFinalizeBin = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Pinned cert-finalize script (chgrp caddy + chmod 0640 + Caddy
          reload) run by the daemon after a successful tailscale action.
          Set by tailscale-onboarding.nix.
        '';
      };
    };

    noHotWallets = lib.mkOption {
      type = lib.types.bool;
      description = ''
        Reject hot (mnemonic) wallets: only watch-only / hardware wallets.
        Defaults to true on mainnet and false otherwise; set explicitly to
        override (e.g. --allow-hot-wallets on mainnet for WalletVault).
      '';
    };

    sovereignMode = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Sovereign airgap for bean-wallet: --sovereign-mode plus systemd
        PrivateNetwork=true and RestrictAddressFamilies=['AF_UNIX'], so the
        kernel forbids every outbound TCP/UDP flow from the wallet process.
        Appliance-helper socket traffic is AF_UNIX and both status files are
        plain reads, so sovereign guarantees are unchanged; the root helper
        daemon (not bean-wallet) performs any network-needing OTA fetch.
      '';
    };

    enableLan = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Serve the LAN vhost (Caddy tls internal for lanHosts, port 443).";
    };

    lanHosts = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "bean.local" "storage.local" ];
      description = "Hostnames for the LAN vhost; also bean-wallet's --allowed-hosts.";
    };

    enableTailscale = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Serve a second vhost on tailscale0 using a `tailscale cert` certificate for tailscaleFqdn.";
    };

    tailscaleFqdn = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Tailnet FQDN (e.g. bean.<tailnet>.ts.net) for the Tailscale vhost; required when enableTailscale.";
    };

    enableClientMtls = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Require_and_verify client certificates on the LAN vhost (Layer-1 appliance auth).";
    };

    clientCaFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "CA file used to verify LAN client certificates; required when enableClientMtls.";
    };

    enableTrezorConnect = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Extend CSP connect-src with https://connect.trezor.io http://127.0.0.1:21325 for Trezor Connect Web.";
    };

    daedalusWebPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = ''
        Pre-built static bundle from daedalus-web.nix (callPackage with the
        off-box dist/web). Required when enable = true.
      '';
    };

    beanWalletPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = ''
        bean-wallet package providing share/bean-wallet/bean-wallet.jar
        (built off-box). Required when enable = true.
      '';
    };

    jdkPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.temurin-bin-25;
      description = "JDK 25 runtime used to launch bean-wallet.jar.";
    };

    nodeSocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/cardano-bean/node.socket";
      description = "cardano-bean N2C Unix socket passed as --node-socket.";
    };

    nodeStatusFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/cardano-bean/status.json";
      description = "cardano-bean status file passed as --node-status-file.";
    };

    nodeServiceName = lib.mkOption {
      type = lib.types.str;
      default = "cardano-bean-mainnet.service";
      description = "cardano-bean unit bean-wallet wants=/after= (wants, NOT requires: node restarts must surface the reconnect overlay, not restart the wallet).";
    };

    nodeRequired = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether bean-wallet.service orders on and pulls in nodeServiceName
        at boot. Set to false for light-kalxas images, which boot no local
        node: a Wants= on a unit that will never run used to queue a start
        job for the mainnet node on every boot (P1-4).
      '';
    };

    memoryHigh = lib.mkOption {
      type = lib.types.str;
      default = "384M";
      description = "systemd MemoryHigh for bean-wallet.service.";
    };

    memoryMax = lib.mkOption {
      type = lib.types.str;
      default = "512M";
      description = "systemd MemoryMax for bean-wallet.service.";
    };
  };

  # Locked-in default: hot wallets off on mainnet, on elsewhere. An explicit
  # services.bean-daedalus.noHotWallets setting always wins over this default.
  config = lib.mkMerge [
    { services.bean-daedalus.noHotWallets = lib.mkDefault (cfg.network == "mainnet"); }

    (lib.mkIf cfg.enable {

    assertions = [
      {
        assertion = cfg.enableLan || cfg.enableTailscale;
        message = "services.bean-daedalus: enable at least one transport (enableLan or enableTailscale).";
      }
      {
        assertion = !cfg.enableLan || cfg.lanHosts != [ ];
        message = "services.bean-daedalus.lanHosts must be non-empty when enableLan = true.";
      }
      {
        assertion = !cfg.enableTailscale || cfg.tailscaleFqdn != null;
        message = "services.bean-daedalus.tailscaleFqdn must be set when enableTailscale = true.";
      }
      {
        assertion = !cfg.enableClientMtls || cfg.clientCaFile != null;
        message = "services.bean-daedalus.clientCaFile must be set when enableClientMtls = true.";
      }
      {
        assertion = cfg.daedalusWebPackage != null;
        message = "services.bean-daedalus.daedalusWebPackage must be set (pre-built bundle from daedalus-web.nix).";
      }
      {
        assertion = cfg.beanWalletPackage != null;
        message = "services.bean-daedalus.beanWalletPackage must be set (off-box bean-wallet package).";
      }
    ];

    # --- Identity: three-way UID/group separation ---------------------------
    # cardano-n2c: group owns /run/cardano-bean/node.socket (0660);
    # bean-wallet joins it for N2C only. caddy joins bean-wallet so it can
    # traverse /run/bean-wallet (0750) and connect to http.sock (0660);
    # /var/lib/bean-wallet stays 0700 bean-wallet:bean-wallet, unreadable by
    # both cardano-bean and caddy.
    users.groups.cardano-n2c = { };
    users.groups.bean-wallet = { };
    users.users.bean-wallet = {
      isSystemUser = true;
      group = "bean-wallet";
      extraGroups = [ "cardano-n2c" ];
      home = "/var/lib/bean-wallet";
      createHome = false;
      description = "Cardano Bean Wallet daemon";
    };
    users.users.caddy.extraGroups = [ "bean-wallet" ];

    # --- bean-wallet daemon (Unix socket only, zero listening TCP ports) ----
    systemd.services.bean-wallet = {
      description = "Cardano Bean Wallet (/v2 + Daedalus Web Bridge)";
      documentation = [ "file:${./README.md}" ];
      after = lib.optional cfg.nodeRequired cfg.nodeServiceName;
      # wants, NOT requires: a cardano-bean restart/rebuild must NOT bounce
      # bean-wallet; the SPA shows its reconnect overlay instead.
      wants = lib.optional cfg.nodeRequired cfg.nodeServiceName;
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        User = "bean-wallet";
        Group = "bean-wallet";
        StateDirectory = "bean-wallet";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "bean-wallet";
        RuntimeDirectoryMode = "0750";

        ExecStart = lib.concatStringsSep " " (lib.filter (s: s != "") [
          "${cfg.jdkPackage}/bin/java"
          "-XX:+UseCompactObjectHeaders"
          "-XX:+UseSerialGC"
          "-Xms64m"
          "-Xmx320m"
          "-XX:MaxMetaspaceSize=96m"
          "-XX:ReservedCodeCacheSize=48m"
          "--enable-native-access=ALL-UNNAMED"
          "-jar ${beanWalletJar}"
          "serve"
          "--unix-socket /run/bean-wallet/http.sock"
          "--network ${cfg.network}"
          "--node-socket ${cfg.nodeSocket}"
          "--node-status-file ${cfg.nodeStatusFile}"
          "--vault-dir /var/lib/bean-wallet"
          "--require-auth --secure-cookies"
          "--allowed-hosts ${lib.concatStringsSep "," allowedHosts}"
          (if cfg.noHotWallets then "--no-hot-wallets" else "--allow-hot-wallets")
          (lib.optionalString cfg.sovereignMode "--sovereign-mode")
          "--ota-status-file ${cfg.otaStatusFile}"
          "--ota-bin ${cfg.otaBin}"
          "--tailscale-status-file ${cfg.tailscaleStatusFile}"
          "--tailscale-bin ${cfg.tailscaleBin}"
          (lib.optionalString (cfg.networkCtlBin != null) "--network-ctl-bin ${cfg.networkCtlBin}")
        ]);

        MemoryHigh = cfg.memoryHigh;
        MemoryMax = cfg.memoryMax;
        CPUQuota = "150%";
        Restart = "on-failure";
        RestartSec = "3s";

        # Hardened sandbox — target: systemd-analyze security exposure <= 2.5.
        # MemoryDenyWriteExecute is deliberately NOT set: the JIT needs W^X.
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        ProtectKernelLogs = true;
        ProtectClock = true;
        ProtectHostname = true;
        LockPersonality = true;
        RestrictRealtime = true;
        RestrictNamespaces = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        CapabilityBoundingSet = "";
        SystemCallFilter = [ "@system-service" "~@privileged" "~@resources" ];
        ProtectProc = "invisible";
        ProcSubset = "pid";
        UMask = "0077";
        # Sovereign airgap: with no external backfill/metadata fetch the
        # kernel mathematically forbids outbound TCP/UDP from this process.
        PrivateNetwork = lib.mkIf cfg.sovereignMode true;
        RestrictAddressFamilies =
          if cfg.sovereignMode then [ "AF_UNIX" ]
          else [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        # Read (never write) the secret-free status dirs + helper socket dir.
        # NoNewPrivileges stays true: privilege lives in the root helper
        # daemon, reached over AF_UNIX — works under PrivateNetwork too.
        ReadOnlyPaths = [
          "/run/daedalus-ota"
          "/run/daedalus-tailscale"
          "/run/daedalus-appliance"
        ];
      };
    };

    # Status/socket dirs must exist before ProtectSystem=strict binds them.
    systemd.tmpfiles.rules = [
      "d /run/daedalus-ota 0755 root root -"
      "d /run/daedalus-tailscale 0755 root root -"
      "d /run/daedalus-appliance 0750 root bean-wallet -"
    ];

    # --- Root appliance helper daemon (the only privileged path) -------------
    # Runs as root with NoNewPrivileges=true (no escalation needed or
    # possible), accepts one allowlisted JSON request per connection from
    # peer uids root/bean-wallet only, and execs the pinned direct helpers
    # with Nix-baked argv. Client-supplied paths/args/secrets beyond the
    # authkey (stdin->socket->child-stdin) are rejected fail-closed.
    environment.systemPackages = [ tailscaleClient otaClient ];

    systemd.services.daedalus-appliance-helper = lib.mkIf cfg.applianceHelper.enable {
      description = "Daedalus appliance helper (pinned Tailscale/OTA actions over AF_UNIX)";
      documentation = [ "file:${./README.md}" ];
      after = [ "systemd-tmpfiles-setup.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "simple";
        ExecStart = lib.concatStringsSep " " [
          "${python}/bin/python3"
          "${./daedalus-appliance-helper.py}"
          "daemon"
          "--socket ${lib.escapeShellArg helperSocket}"
          "--tailscale-bin ${lib.escapeShellArg (if cfg.applianceHelper.tailscaleDirectBin == null then "" else cfg.applianceHelper.tailscaleDirectBin)}"
          "--ota-bin ${lib.escapeShellArg (if cfg.applianceHelper.otaDirectBin == null then "" else cfg.applianceHelper.otaDirectBin)}"
          "--ota-status-file ${lib.escapeShellArg cfg.otaStatusFile}"
          "--tailscale-finalize-bin ${lib.escapeShellArg (if cfg.applianceHelper.tailscaleFinalizeBin == null then "" else cfg.applianceHelper.tailscaleFinalizeBin)}"
        ];
        Group = "bean-wallet";
        RuntimeDirectory = "daedalus-appliance";
        RuntimeDirectoryMode = "0750";
        Restart = "on-failure";
        RestartSec = "3s";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        LockPersonality = true;
        RestrictRealtime = true;
        RestrictNamespaces = true;
        RestrictSUIDSGID = true;
        CapabilityBoundingSet = "";
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" "~@privileged" "~@resources" ];
        UMask = "0117";
        # The daemon (never bean-wallet) may need the network for the OTA
        # manifest fetch; tailscale talks to tailscaled over AF_UNIX.
        PrivateNetwork = false;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        ReadWritePaths = [
          "/run/daedalus-appliance"
          "/run/daedalus-ota"
          "/run/daedalus-tailscale"
          "/run/tailscale"
          "/var/lib/caddy"
          "/var/lib/daedalus-ota"
          "/nix"
          "/boot"
        ];
      };
    };

    # --- Caddy: TLS termination, strict headers, SPA + Unix-socket proxy ----
    networking.firewall.allowedTCPPorts = lib.mkIf cfg.enableLan [ 443 ];

    services.caddy = {
      enable = true;
      globalConfig = ''
        servers {
          protocols h1 h2
        }
      '';

      virtualHosts = lib.mkMerge [
        {
          "https://localhost:8443".extraConfig = ''
            bind 127.0.0.1
            tls internal {
              protocols tls1.3
            }
            respond /healthz "ok" 200
            respond 404
          '';
        }
        (lib.mkIf cfg.enableLan {
          "${builtins.head cfg.lanHosts}" = {
            serverAliases = builtins.tail cfg.lanHosts;
            extraConfig = ''
              ${lanTls}
              ${caddyHeaders}
              ${caddyRoutes}
            '';
          };
        })
        (lib.mkIf cfg.enableTailscale {
          "${cfg.tailscaleFqdn}".extraConfig = ''
            bind tailscale0
            tls ${tailscaleCertFile} ${tailscaleKeyFile} {
              protocols tls1.3
            }
            ${caddyHeaders}
            ${caddyRoutes}
          '';
        })
      ];
    };

    systemd.services.caddy = lib.mkMerge [
      {
        environment.XDG_DATA_HOME = "/var/lib/caddy/.local/share";
        serviceConfig = {
          MemoryHigh = "96M";
          MemoryMax = "160M";
        };
      }
      (lib.mkIf cfg.enableTailscale {
        after = [ "bean-daedalus-tailscale-cert.service" ];
        wants = [ "bean-daedalus-tailscale-cert.service" ];
      })
    ];

    # Tailscale transport needs tailscaled up and a `tailscale cert` cert
    # before Caddy starts. Renewal: re-run the oneshot, then restart Caddy
    # (see README.md).
    services.tailscale.enable = lib.mkIf cfg.enableTailscale true;

    systemd.services.bean-daedalus-tailscale-cert = lib.mkIf cfg.enableTailscale {
      description = "Provision Tailscale TLS certificate for Daedalus Web";
      after = [ "tailscaled.service" ];
      wants = [ "tailscaled.service" ];
      before = [ "caddy.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        # Never blocks Caddy: real `tailscale cert` when paired, else a
        # self-signed placeholder at the same paths (0640 caddy:caddy).
        # The LAN `tls internal` vhost serves throughout pre-pairing.
        ExecStart = "${tailscaleCertProvision}/bin/bean-daedalus-tailscale-certgen";
      };
    };

    # --- mDNS: advertise the HTTPS Daedalus service on the LAN --------------
    services.avahi = {
      enable = true;
      nssmdns4 = true;
      publish = {
        enable = true;
        addresses = true;
        userServices = true;
      };
      extraServiceFiles.daedalus-web = ''
        <?xml version="1.0" standalone='no'?>
        <!DOCTYPE service-group SYSTEM "avahi-service.dtd">
        <service-group>
          <name>Daedalus on Cardano Bean</name>
          <service><type>_https._tcp</type><port>443</port></service>
        </service-group>
      '';
    };
    })
  ];
}

