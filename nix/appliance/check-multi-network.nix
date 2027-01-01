# check-multi-network.nix — NixOS eval check for multi-network-module.
#
#   nix-instantiate --eval --strict nix/appliance/check-multi-network.nix
#   => { allFourQuantumLight = true; mainnetOnlyDefaults = true; }
#
# (a) allFourQuantumLight: all 4 networks enabled, QuantumDingo active,
#     light-kalxas default, maxConcurrentLocalNodes = 2.
# (b) mainnetOnlyDefaults: only defaults set — enabledNetworks = [mainnet],
#     activeNetwork = mainnet, defaultMode = full-node, budget = 2.
let
  system = "aarch64-linux";
  nixpkgsFlake = builtins.getFlake "github:nixos/nixpkgs/nixos-25.11";
  nixpkgs = import nixpkgsFlake { inherit system; };
  inherit (nixpkgsFlake) lib;

  dummyBeanWallet = nixpkgs.runCommand "bean-wallet-dummy" { } ''
    mkdir -p $out/share/bean-wallet && touch $out/share/bean-wallet/bean-wallet.jar
  '';
  dummyCardanoBean = nixpkgs.runCommand "cardano-bean-dummy" { } ''
    mkdir -p $out/bin && touch $out/bin/cardano-bean
  '';

  mkConfig = extra: lib.nixosSystem {
    inherit system;
    modules = [

      {
        # Satisfy base NixOS assertions (root fs + bootloader) so the
        # module-assertion predicate below is genuinely true.
        fileSystems."/".device = "/dev/sda1";
        boot.loader.grub.devices = [ "/dev/sda" ];
        system.stateVersion = "25.11";
      }
      ./multi-network-module.nix
      {
        services.beanDaedalus.multiNetwork = {
          enable = true;
          beanWalletPackage = dummyBeanWallet;
          cardanoBeanPackage = dummyCardanoBean;
        } // extra;
      }
    ];
  };

  has = needle: haystack: lib.strings.hasInfix needle haystack;
  servicesOf = cfg: cfg.config.systemd.services;
  tmpfilesOf = cfg: lib.concatStringsSep "\n" cfg.config.systemd.tmpfiles.rules;

  cfgA = mkConfig {
    enabledNetworks = [ "mainnet" "preprod" "preview" "quantum-dingo" ];
    activeNetwork = "quantum-dingo";
    defaultMode = "light-kalxas";
    maxConcurrentLocalNodes = 2;
  };
  mnA = cfgA.config.services.beanDaedalus.multiNetwork;
  tmpA = tmpfilesOf cfgA;

  assertionsA = [
    (lib.all (a: a.assertion) cfgA.config.assertions)
    (mnA.enabledNetworks == [ "mainnet" "preprod" "preview" "quantum-dingo" ])
    (mnA.activeNetwork == "quantum-dingo")
    (mnA.defaultMode == "light-kalxas")
    (mnA.maxConcurrentLocalNodes == 2)
    (mnA.kalxasEndpoints.mainnet == "https://mainnet.kalxas.rest/api/v1")
    (mnA.kalxasEndpoints.preprod == "https://preprod.kalxas.rest/api/v1")
    (mnA.kalxasEndpoints.preview == "https://preview.kalxas.rest/api/v1")
    (mnA.kalxasEndpoints."quantum-dingo" == "https://index.kalxas.com/qd-scan/api/v1")
    (mnA.quantumDingoFaucetApiBase == "https://quantum-dingo.uplc.dev")
    # Per-network node + wallet services for all four networks.
    (builtins.hasAttr "cardano-bean-mainnet" (servicesOf cfgA))
    (builtins.hasAttr "cardano-bean-preprod" (servicesOf cfgA))
    (builtins.hasAttr "cardano-bean-preview" (servicesOf cfgA))
    (builtins.hasAttr "cardano-bean-quantum-dingo" (servicesOf cfgA))
    (builtins.hasAttr "bean-wallet-quantum-dingo" (servicesOf cfgA))
    # Isolated state dirs + UID isolation.
    (has "/var/lib/cardano-bean/quantum-dingo" tmpA)
    (has "/var/lib/bean-wallet/quantum-dingo" tmpA)
    (has "/var/lib/cardano-bean/mainnet" tmpA)
    ((servicesOf cfgA).cardano-bean-quantum-dingo.serviceConfig.User == "cardano-bean")
    ((servicesOf cfgA).bean-wallet-quantum-dingo.serviceConfig.User == "bean-wallet")
    (has "--magic 165" (servicesOf cfgA).bean-wallet-quantum-dingo.serviceConfig.ExecStart)
    (has "--magic 764824073" (servicesOf cfgA).bean-wallet-mainnet.serviceConfig.ExecStart)
    (has "--db-dir /var/lib/cardano-bean/preprod" (servicesOf cfgA).cardano-bean-preprod.serviceConfig.ExecStart)
    (has "--no-hot-wallets" (servicesOf cfgA).bean-wallet-mainnet.serviceConfig.ExecStart)
    (has "--allow-hot-wallets" (servicesOf cfgA).bean-wallet-quantum-dingo.serviceConfig.ExecStart)
    (has "index.kalxas.com/qd-scan/api/v1" (servicesOf cfgA).bean-wallet-quantum-dingo.serviceConfig.ExecStart)
    # ServeConfig.parse accepts --kalxas-urls (network=url,...) and, with
    # the P1-4 wire contract, --mode; there is still no --kalxas-base flag.
    (has "--kalxas-urls mainnet=https://mainnet.kalxas.rest/api/v1,preprod=https://preprod.kalxas.rest/api/v1,preview=https://preview.kalxas.rest/api/v1,quantum-dingo=https://index.kalxas.com/qd-scan/api/v1"
      (servicesOf cfgA).bean-wallet-mainnet.serviceConfig.ExecStart)
    (has "--mode light-kalxas" (servicesOf cfgA).bean-wallet-mainnet.serviceConfig.ExecStart)
    (!has "--kalxas-base" (servicesOf cfgA).bean-wallet-mainnet.serviceConfig.ExecStart)
    # Light-kalxas boot passes NO local node socket/status (P1-4): the
    # wallet must start in light mode without a cardano-bean unit.
    (!has "--node-socket" (servicesOf cfgA).bean-wallet-mainnet.serviceConfig.ExecStart)
    (!has "--node-status-file" (servicesOf cfgA).bean-wallet-mainnet.serviceConfig.ExecStart)
    (!has "--node-socket" (servicesOf cfgA).bean-wallet-quantum-dingo.serviceConfig.ExecStart)
    # Light-kalxas boots no local nodes (P1-4): node units exist but are
    # not wanted at boot, and the wallet does not order on them.
    (((servicesOf cfgA).cardano-bean-mainnet.wantedBy or [ ]) == [ ])
    (((servicesOf cfgA).bean-wallet-mainnet.wants or [ ]) == [ ])
    (((servicesOf cfgA).bean-wallet-mainnet.after or [ ]) == [ ])
    # Stage 2 Part 1: per-net wallet appliance flags + polkit gate.
    (has "--ota-status-file /run/daedalus-ota/status.json" (servicesOf cfgA).bean-wallet-quantum-dingo.serviceConfig.ExecStart)
    (has "--tailscale-bin /run/current-system/sw/bin/daedalus-tailscale" (servicesOf cfgA).bean-wallet-quantum-dingo.serviceConfig.ExecStart)
    (has "--network-ctl-bin /run/current-system/sw/bin/bean-daedalus-network-switch" (servicesOf cfgA).bean-wallet-quantum-dingo.serviceConfig.ExecStart)
    ((servicesOf cfgA).bean-wallet-quantum-dingo.serviceConfig.NoNewPrivileges == true)
    cfgA.config.security.polkit.enable
    (has "cardano-bean-quantum-dingo.service" cfgA.config.security.polkit.extraConfig)
    (has "bean-wallet\" == \"bean-wallet" cfgA.config.security.polkit.extraConfig || has "subject.user == \"bean-wallet\"" cfgA.config.security.polkit.extraConfig)
    # Switch helper + config JSON present.
    (cfgA.config.environment.systemPackages != [ ])
    (builtins.hasAttr "bean-daedalus/multi-network.json" cfgA.config.environment.etc)
  ];

  cfgB = mkConfig { };
  mnB = cfgB.config.services.beanDaedalus.multiNetwork;
  tmpB = tmpfilesOf cfgB;

  assertionsB = [
    (lib.all (a: a.assertion) cfgB.config.assertions)
    (mnB.enabledNetworks == [ "mainnet" ])
    (mnB.activeNetwork == "mainnet")
    (mnB.defaultMode == "full-node")
    (mnB.maxConcurrentLocalNodes == 2)
    (builtins.hasAttr "cardano-bean-mainnet" (servicesOf cfgB))
    (!builtins.hasAttr "cardano-bean-preprod" (servicesOf cfgB))
    (!builtins.hasAttr "cardano-bean-quantum-dingo" (servicesOf cfgB))
    (has "/var/lib/cardano-bean/mainnet" tmpB)
    (!has "/var/lib/cardano-bean/preprod" tmpB)
    # Full-node boot: node unit wanted at boot, wallet orders on it (P1-4),
    # the local N2C socket + status file are passed, and the shared
    # kalxas-urls map is still passed (parser-accepted).
    (lib.elem "multi-user.target" ((servicesOf cfgB).cardano-bean-mainnet.wantedBy or [ ]))
    (lib.elem "cardano-bean-mainnet.service" ((servicesOf cfgB).bean-wallet-mainnet.wants or [ ]))
    (has "--mode full-node" (servicesOf cfgB).bean-wallet-mainnet.serviceConfig.ExecStart)
    (has "--node-socket /run/cardano-bean-mainnet/node.socket" (servicesOf cfgB).bean-wallet-mainnet.serviceConfig.ExecStart)
    (has "--node-status-file /run/cardano-bean-mainnet/status.json" (servicesOf cfgB).bean-wallet-mainnet.serviceConfig.ExecStart)
    (has "--kalxas-urls mainnet=" (servicesOf cfgB).bean-wallet-mainnet.serviceConfig.ExecStart)
  ];
in
assert lib.all (x: x) assertionsA;
assert lib.all (x: x) assertionsB;
{
  allFourQuantumLight = true;
  mainnetOnlyDefaults = true;
}
