# multi-network-module.nix — Multi-network dual-mode NixOS options.
#
# Parameterized companion to bean-daedalus-module.nix. Defines
# services.beanDaedalus.multiNetwork and generates isolated per-network
# cardano-bean / bean-wallet services, state directories
# (/var/lib/cardano-bean/<net>, /var/lib/bean-wallet/<net>) and a
# network-switch policy helper honouring maxConcurrentLocalNodes
# (default 2 for the 3.7 GiB ROCK Pi 4B; up to 4 on 8 GiB+ boards).
#
# Import alongside bean-daedalus-module.nix; the per-network units here
# are the sovereign full-node units for every enabled network, while
# bean-daedalus-module.nix keeps serving the active network's wallet
# over /run/bean-wallet/http.sock. Light-kalxas mode runs no local
# node: the helper refuses to start beyond the concurrent budget and
# points at light mode instead.
{ config, lib, pkgs, ... }:

let
  cfg = config.services.beanDaedalus.multiNetwork;

  networkIds = [ "mainnet" "preprod" "preview" "quantum-dingo" ];

  magics = {
    mainnet = 764824073;
    preprod = 1;
    preview = 2;
    quantum-dingo = 165;
  };

  cardanoBeanJar =
    if cfg.cardanoBeanPackage == null then "/nonexistent/cardano-bean"
    else "${cfg.cardanoBeanPackage}/bin/cardano-bean";
  beanWalletJar =
    if cfg.beanWalletPackage == null then "/nonexistent/bean-wallet.jar"
    else "${cfg.beanWalletPackage}/share/bean-wallet/bean-wallet.jar";

  nodeServiceFor = net: "cardano-bean-${net}";
  walletServiceFor = net: "bean-wallet-${net}";

  # Strict switch-policy helper: refuses to exceed the concurrent-node
  # budget in full-node mode and falls back to light-kalxas guidance.
  switchHelper = pkgs.writeShellScriptBin "bean-daedalus-network-switch" ''
    #!/bin/sh
    set -eu
    MAX_CONCURRENT=${toString cfg.maxConcurrentLocalNodes}
    ACTIVE_DEFAULT=${cfg.activeNetwork}
    DEFAULT_MODE=${cfg.defaultMode}
    ENABLED="${lib.concatStringsSep " " cfg.enabledNetworks}"
    usage() {
      echo "usage: bean-daedalus-network-switch <network> [--mode full-node|light-kalxas]" >&2
      echo "enabled networks: $ENABLED (default $ACTIVE_DEFAULT/$DEFAULT_MODE)" >&2
      exit 2
    }
    if [ "''${1:-}" = --network ]; then shift; fi
    [ $# -ge 1 ] || usage
    NET=$1; shift
    MODE=$DEFAULT_MODE
    while [ $# -gt 0 ]; do
      case "$1" in
        --mode) MODE=$2; shift 2 ;;
        *) usage ;;
      esac
    done
    case " $ENABLED " in
      *" $NET "*) ;;
      *) echo "error: network '$NET' is not enabled (enabled: $ENABLED)" >&2; exit 1 ;;
    esac
    case "$MODE" in
      full-node|light-kalxas) ;;
      *) echo "error: unknown mode '$MODE'" >&2; exit 1 ;;
    esac
    if [ "$MODE" = full-node ]; then
      RUNNING=0
      for n in $ENABLED; do
        if systemctl is-active --quiet "cardano-bean-$n.service" 2>/dev/null; then
          RUNNING=$((RUNNING+1))
        fi
      done
      WANTED_RUNNING=$RUNNING
      systemctl is-active --quiet "cardano-bean-$NET.service" 2>/dev/null || WANTED_RUNNING=$((RUNNING+1))
      if [ "$WANTED_RUNNING" -gt "$MAX_CONCURRENT" ]; then
        echo "error: refusing to run $WANTED_RUNNING full nodes (maxConcurrentLocalNodes=$MAX_CONCURRENT)" >&2
        echo "hint: switch $NET to light-kalxas mode (zero extra Pi RAM) or stop a running node first" >&2
        exit 1
      fi
      systemctl start "cardano-bean-$NET.service" "bean-wallet-$NET.service"
    else
      echo "light-kalxas: $NET (no local node started)"
      systemctl stop "cardano-bean-$NET.service" 2>/dev/null || true
    fi
  '';

  networkConfigJson = pkgs.writeText "bean-daedalus-multi-network.json" (lib.generators.toJSON { }
    {
      enabledNetworks = cfg.enabledNetworks;
      activeNetwork = cfg.activeNetwork;
      defaultMode = cfg.defaultMode;
      maxConcurrentLocalNodes = cfg.maxConcurrentLocalNodes;
      kalxasEndpoints = cfg.kalxasEndpoints;
      quantumDingoFaucetApiBase = cfg.quantumDingoFaucetApiBase;
      magics = magics;
    });

  # Whether the boot-time mode runs local nodes at all (P1-4): light-kalxas
  # serves from the Kalxas read proxy with no local cardano-bean units.
  fullNodeBoot = cfg.defaultMode == "full-node";

  kalxasUrlsFlag = lib.concatStringsSep "," (lib.mapAttrsToList
    (net: url: "${net}=${url}") cfg.kalxasEndpoints);

  perNetworkNodeService = net: {
    description = "Cardano Bean full node (${net}, magic ${toString magics.${net}})";
    after = [ "network.target" ];
    wantedBy = lib.mkIf (net == cfg.activeNetwork && fullNodeBoot)
      [ "multi-user.target" ];
    serviceConfig = {
      User = "cardano-bean";
      Group = "cardano-n2c";
      StateDirectory = "cardano-bean/${net}";
      StateDirectoryMode = "0700";
      RuntimeDirectory = "cardano-bean-${net}";
      RuntimeDirectoryMode = "0750";
      # Plain argv (no shell line-continuations: systemd splits ExecStart
      # on whitespace, so a stray backslash would become a bogus argument).
      ExecStart = lib.concatStringsSep " " [
        cardanoBeanJar
        "--network ${net}"
        "--db-dir /var/lib/cardano-bean/${net}"
        "--socket /run/cardano-bean-${net}/node.socket"
      ];
      MemoryHigh = "1200M";
      MemoryMax = "1600M";
      Restart = "on-failure";
      RestartSec = "3s";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      UMask = "0077";
    };
  };

  perNetworkWalletService = net: {
    description = "Cardano Bean Wallet (${net}, /v2 + Daedalus Web Bridge)";
    # The local node is a hard boot dependency only in full-node mode
    # (P1-4): light-kalxas boots no cardano-bean units, and the wallet
    # must not order on (or pull in) a unit that will never run.
    after = lib.optional fullNodeBoot "${nodeServiceFor net}.service";
    wants = lib.optional fullNodeBoot "${nodeServiceFor net}.service";
    wantedBy = lib.mkIf (net == cfg.activeNetwork) [ "multi-user.target" ];
    serviceConfig = {
      User = "bean-wallet";
      Group = "bean-wallet";
      StateDirectory = "bean-wallet/${net}";
      StateDirectoryMode = "0700";
      RuntimeDirectory = "bean-wallet-${net}";
      RuntimeDirectoryMode = "0750";
      ExecStart = lib.concatStringsSep " " (lib.filter (s: s != "") [
        "${cfg.jdkPackage}/bin/java"
        "-XX:+UseSerialGC"
        "-Xms64m"
        "-Xmx320m"
        "--enable-native-access=ALL-UNNAMED"
        "-jar ${beanWalletJar}"
        "serve"
        "--unix-socket /run/bean-wallet-${net}/http.sock"
        "--require-auth --secure-cookies"
        "--network ${net}"
        "--magic ${toString magics.${net}}"
        # Boot mode (P1-4): --mode light-kalxas starts bean-wallet serve
        # against the Kalxas read proxy with no local node; only a
        # full-node boot passes the local N2C socket + status file.
        "--mode ${cfg.defaultMode}"
        (lib.optionalString fullNodeBoot "--node-socket /run/cardano-bean-${net}/node.socket")
        (lib.optionalString fullNodeBoot "--node-status-file /run/cardano-bean-${net}/status.json")
        "--vault-dir /var/lib/bean-wallet/${net}"
        # ServeConfig.parse accepts --kalxas-urls (network=url,...);
        # there is still no --kalxas-base flag.
        "--kalxas-urls ${kalxasUrlsFlag}"
        (if net == "mainnet" then "--no-hot-wallets" else "--allow-hot-wallets")
        "--ota-status-file ${cfg.otaStatusFile}"
        "--ota-bin ${cfg.otaBin}"
        "--tailscale-status-file ${cfg.tailscaleStatusFile}"
        "--tailscale-bin ${cfg.tailscaleBin}"
        (lib.optionalString (cfg.networkCtlBin != null) "--network-ctl-bin ${cfg.networkCtlBin}")
      ]);
      MemoryHigh = "384M";
      MemoryMax = "512M";
      Restart = "on-failure";
      RestartSec = "3s";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      PrivateDevices = true;
      CapabilityBoundingSet = "";
      UMask = "0077";
      # Secret-free status reads + helper socket (AF_UNIX) only; the
      # switch helper's systemctl calls are polkit-gated below, so
      # NoNewPrivileges=true is preserved here too.
      ReadOnlyPaths = [
        "/run/daedalus-ota"
        "/run/daedalus-tailscale"
        "/run/daedalus-appliance"
      ];
    };
  };
in
{
  options.services.beanDaedalus.multiNetwork = {
    enable = lib.mkEnableOption "multi-network dual-mode switching (Mainnet/Preprod/Preview/QuantumDingo)";

    enabledNetworks = lib.mkOption {
      type = lib.types.listOf (lib.types.enum networkIds);
      default = [ "mainnet" ];
      description = "Networks the switcher may select. Allowed: mainnet, preprod, preview, quantum-dingo.";
    };

    activeNetwork = lib.mkOption {
      type = lib.types.enum networkIds;
      default = "mainnet";
      description = "Network active at boot; must be in enabledNetworks.";
    };

    defaultMode = lib.mkOption {
      type = lib.types.enum [ "full-node" "light-kalxas" ];
      default = "full-node";
      description = "Boot mode: full-node (sovereign local cardano-bean) or light-kalxas (Kalxas read proxy, no local node).";
    };

    maxConcurrentLocalNodes = lib.mkOption {
      type = lib.types.int;
      default = 2;
      description = ''
        Max simultaneously running local cardano-bean nodes. Default 2
        fits the 3.7 GiB ROCK Pi 4B (Mainnet + one local testnet);
        raise to 4 only on 8 GiB+ boards (e.g. ROCK 5B).
      '';
    };

    kalxasEndpoints = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = {
        mainnet = "https://mainnet.kalxas.rest/api/v1";
        preprod = "https://preprod.kalxas.rest/api/v1";
        preview = "https://preview.kalxas.rest/api/v1";
        quantum-dingo = "https://index.kalxas.com/qd-scan/api/v1";
      };
      description = "Per-network Kalxas light-client API bases.";
    };

    quantumDingoFaucetApiBase = lib.mkOption {
      type = lib.types.str;
      default = "https://quantum-dingo.uplc.dev";
      description = "QuantumDingo faucet/status base (/api/status).";
    };

    cardanoBeanPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing bin/cardano-bean for the per-network node units. Required (non-null) when enable = true in production.";
    };

    beanWalletPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing share/bean-wallet/bean-wallet.jar for the per-network wallet units.";
    };

    jdkPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.temurin-bin-25;
      description = "JDK 25 runtime used to launch bean-wallet.jar.";
    };

    otaStatusFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/daedalus-ota/status.json";
      description = "Secret-free OTA status JSON passed as --ota-status-file to per-network bean-wallet units.";
    };

    otaBin = lib.mkOption {
      type = lib.types.str;
      default = "/run/current-system/sw/bin/daedalus-ota";
      description = "Unprivileged OTA client wrapper passed as --ota-bin (see bean-daedalus-module appliance helper).";
    };

    tailscaleStatusFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/daedalus-tailscale/status.json";
      description = "Secret-free Tailscale status JSON passed as --tailscale-status-file.";
    };

    tailscaleBin = lib.mkOption {
      type = lib.types.str;
      default = "/run/current-system/sw/bin/daedalus-tailscale";
      description = "Unprivileged Tailscale client wrapper passed as --tailscale-bin.";
    };

    networkCtlBin = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = "/run/current-system/sw/bin/bean-daedalus-network-switch";
      description = ''
        Pinned network-switch helper passed as --network-ctl-bin. The
        switcher validates the network enum + concurrency budget itself;
        its systemctl start/stop calls run as the bean-wallet user and are
        authorized by the polkit rule below for the per-network
        cardano-bean-<net>/bean-wallet-<net> units ONLY (no sudo/setuid,
        NoNewPrivileges=true preserved). Null omits the flag.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.enabledNetworks != [ ];
        message = "services.beanDaedalus.multiNetwork.enabledNetworks must be non-empty.";
      }
      {
        assertion = lib.elem cfg.activeNetwork cfg.enabledNetworks;
        message = "services.beanDaedalus.multiNetwork.activeNetwork (${cfg.activeNetwork}) must be in enabledNetworks.";
      }
      {
        assertion = cfg.maxConcurrentLocalNodes >= 1 && cfg.maxConcurrentLocalNodes <= 4;
        message = "services.beanDaedalus.multiNetwork.maxConcurrentLocalNodes must be between 1 and 4 (3.7 GiB ROCK Pi 4B default: 2).";
      }
      {
        assertion = lib.all (net: cfg.kalxasEndpoints ? ${net}) networkIds;
        message = "services.beanDaedalus.multiNetwork.kalxasEndpoints must define all four networks.";
      }
      # Real package inputs are required (P0-1): with null packages the
      # units would interpolate /nonexistent paths and fail only at boot.
      {
        assertion = cfg.cardanoBeanPackage != null;
        message = "services.beanDaedalus.multiNetwork.cardanoBeanPackage must be set (off-box cardano-bean package).";
      }
      {
        assertion = cfg.beanWalletPackage != null;
        message = "services.beanDaedalus.multiNetwork.beanWalletPackage must be set (off-box bean-wallet package).";
      }
    ];

    # --- Identity: cardano-bean and bean-wallet stay under separate UIDs ---
    users.groups.cardano-n2c = { };
    users.groups.cardano-bean = { };
    users.groups.bean-wallet = { };
    users.users.cardano-bean = {
      isSystemUser = true;
      group = "cardano-bean";
      extraGroups = [ "cardano-n2c" ];
      home = "/var/lib/cardano-bean";
      createHome = false;
      description = "Cardano Bean full node";
    };
    users.users.bean-wallet = {
      isSystemUser = true;
      group = "bean-wallet";
      extraGroups = [ "cardano-n2c" ];
      home = "/var/lib/bean-wallet";
      createHome = false;
      description = "Cardano Bean Wallet daemon";
    };

    # --- Isolated per-network state directories ------------------------------
    systemd.tmpfiles.rules =
      lib.flatten (lib.map (net: [
        "d /var/lib/cardano-bean/${net} 0700 cardano-bean cardano-bean -"
        "d /var/lib/bean-wallet/${net} 0700 bean-wallet bean-wallet -"
      ]) cfg.enabledNetworks);

    # --- Isolated per-network node + wallet services -------------------------
    systemd.services = lib.mergeAttrs
      (lib.listToAttrs (lib.map (net: lib.nameValuePair (nodeServiceFor net) (perNetworkNodeService net)) cfg.enabledNetworks))
      (lib.listToAttrs (lib.map (net: lib.nameValuePair (walletServiceFor net) (perNetworkWalletService net)) cfg.enabledNetworks));

    environment.etc."bean-daedalus/multi-network.json".source = networkConfigJson;
    environment.systemPackages = [ switchHelper ];

    # --- Polkit gate for the switch helper -----------------------------------
    # bean-wallet (NoNewPrivileges=true, no sudo) may start/stop ONLY the
    # per-network units, and only those four networks. Everything else
    # (incl. the appliance helper daemon and caddy) stays admin-gated.
    security.polkit.enable = true;
    security.polkit.extraConfig = ''
      polkit.addRule(function(action, subject) {
        if (subject.user == "bean-wallet" &&
            action.id == "org.freedesktop.systemd1.manage-units") {
          var unit = action.lookup("unit");
          if (unit == "cardano-bean-mainnet.service" ||
              unit == "cardano-bean-preprod.service" ||
              unit == "cardano-bean-preview.service" ||
              unit == "cardano-bean-quantum-dingo.service" ||
              unit == "bean-wallet-mainnet.service" ||
              unit == "bean-wallet-preprod.service" ||
              unit == "bean-wallet-preview.service" ||
              unit == "bean-wallet-quantum-dingo.service") {
            return polkit.Result.YES;
          }
        }
      });
    '';
  };
}

