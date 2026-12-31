# The three build outputs are supplied by the off-box builder, never by the Pi.
{ pkgs, lib, config, ... }:
let
  input = name: required:
    let
      dir = builtins.getEnv name;
    in
      if !lib.hasPrefix "/" dir || !builtins.pathExists (dir + "/" + required)
      then throw "Set ${name} to the absolute build directory containing ${required} and pass --impure"
      else builtins.path { path = builtins.toPath dir; name = name; };
  web = input "DAEDALUS_WEB_DIST" "index.html";
  wallet = input "BEAN_WALLET_DIST" "lib";
  node = input "CARDANO_BEAN_DIST" "lib";
  cfg = config.services.bean-daedalus;
  nativeLibs = lib.makeLibraryPath [ pkgs.libsodium pkgs.secp256k1 pkgs.blst ];
in {
  services.bean-daedalus = {
    daedalusWebPackage = pkgs.callPackage ../daedalus-web.nix { distDir = web; };
    beanWalletPackage = pkgs.callPackage ../bean-wallet.nix { distDir = wallet; };
  };
  systemd.services.bean-wallet.environment.LD_LIBRARY_PATH = nativeLibs;

  users.groups.cardano-bean = {};
  users.users.cardano-bean = {
    isSystemUser = true;
    group = "cardano-bean";
    extraGroups = [ "cardano-n2c" ];
  };
  systemd.services.cardano-bean-mainnet = {
    description = "Cardano Bean mainnet node";
    wantedBy = [ "multi-user.target" ];
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    environment.LD_LIBRARY_PATH = nativeLibs;
    serviceConfig = {
      User = "cardano-bean";
      Group = "cardano-n2c";
      StateDirectory = "cardano-bean";
      StateDirectoryMode = "0700";
      RuntimeDirectory = "cardano-bean";
      RuntimeDirectoryMode = "0750";
      WorkingDirectory = "/var/lib/cardano-bean";
      UMask = "0007";
      ExecStart = lib.concatStringsSep " " [
        "${cfg.jdkPackage}/bin/java -XX:+UseSerialGC -Xmx1024m --enable-native-access=ALL-UNNAMED"
        "-cp ${node}/lib/* com.zw3rk.bean.node.FullNodeMain"
        "--network mainnet --db-dir /var/lib/cardano-bean/db --socket ${cfg.nodeSocket}"
        "--snapshot /var/lib/cardano-bean/snapshot --peers backbone.cardano.iog.io:3001"
      ];
      Restart = "on-failure";
      RestartSec = "10s";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
    };
  };
  assertions = [{
    assertion = cfg.network == "mainnet" && cfg.nodeServiceName == "cardano-bean-mainnet.service";
    message = "The stock image uses a mainnet node. Supply your own network module for other networks.";
  }];
}
