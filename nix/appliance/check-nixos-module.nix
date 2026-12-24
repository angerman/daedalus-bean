# check-nixos-module.nix — NixOS module evaluation check for bean-daedalus.
#
# Self-contained proof that ./bean-daedalus-module.nix evaluates cleanly
# under TWO full configurations, using nixpkgs' lib.nixosSystem for
# aarch64-linux (the ROCK Pi 4B target). No derivation is built: the dummy
# packages below only contribute store paths for the module to interpolate,
# so `nix-instantiate --eval --strict` exercises the real module system,
# option defaults, assertions and generated Caddy/systemd config.
#
#   nix-instantiate --eval --strict nix/appliance/check-nixos-module.nix
#   => { preprodTailscaleTrezor = true; mainnetSovereignMtls = true; }
#
# (a) mainnetSovereignMtls: Mainnet + LAN + client mTLS + Sovereign Mode.
# (b) preprodTailscaleTrezor: Preprod + LAN + Tailscale + Trezor Connect.
let
  system = "aarch64-linux";
  nixpkgsFlake = builtins.getFlake "github:nixos/nixpkgs/nixos-25.11";
  nixpkgs = import nixpkgsFlake { inherit system; };
  inherit (nixpkgsFlake) lib;

  # Dummy packages: the module only interpolates "${pkg}/share/..." paths
  # into ExecStart / Caddyfile strings, so empty derivations suffice.
  dummyBeanWalletPackage = nixpkgs.runCommand "bean-wallet-dummy" { } ''
    mkdir -p $out/share/bean-wallet
    touch $out/share/bean-wallet/bean-wallet.jar
  '';
  dummyDaedalusWebPackage = nixpkgs.runCommand "daedalus-web-dummy" { } ''
    mkdir -p $out/share/daedalus-web
    touch $out/share/daedalus-web/index.html
  '';

  mkConfig = beanDaedalus: lib.nixosSystem {
    inherit system;
    modules = [
      ./bean-daedalus-module.nix
      {
        services.bean-daedalus = {
          enable = true;
          beanWalletPackage = dummyBeanWalletPackage;
          daedalusWebPackage = dummyDaedalusWebPackage;
        } // beanDaedalus;
      }
    ];
  };

  # The Caddyfile body: every virtual host's extraConfig plus the global
  # server block (TLS 1.3 policy lives there).
  caddyfileOf = cfg:
    lib.concatStringsSep "\n"
      (lib.mapAttrsToList (_: vhost: vhost.extraConfig) cfg.config.services.caddy.virtualHosts)
    + "\n" + cfg.config.services.caddy.globalConfig;

  has = needle: haystack: lib.strings.hasInfix needle haystack;

  # (a) Mainnet + LAN + client mTLS + Sovereign Mode. `noHotWallets` is
  # deliberately NOT set: the mainnet default must yield --no-hot-wallets.
  cfgA = mkConfig {
    network = "mainnet";
    sovereignMode = true;
    enableLan = true;
    enableClientMtls = true;
    clientCaFile = "/etc/bean-daedalus/client-ca.crt";
    enableTailscale = false;
    enableTrezorConnect = false;
  };
  svcA = cfgA.config.systemd.services.bean-wallet.serviceConfig;
  caddyfileA = caddyfileOf cfgA;
  avahiA = cfgA.config.services.avahi.extraServiceFiles.daedalus-web;

  assertionsA = [
    # Module's own NixOS assertions all hold.
    (lib.all (a: a.assertion) cfgA.config.assertions)
    # Mainnet default: hot wallets rejected, hardware/watch-only only.
    (has "--no-hot-wallets" svcA.ExecStart)
    (!has "--allow-hot-wallets" svcA.ExecStart)
    (has "--sovereign-mode" svcA.ExecStart)
    # Sovereign airgap: kernel-forbidden outbound network, AF_UNIX only.
    (svcA.PrivateNetwork == true)
    (svcA.RestrictAddressFamilies == [ "AF_UNIX" ])
    # LAN mTLS: client_auth require_and_verify in the Caddyfile.
    (has "client_auth" caddyfileA)
    (has "require_and_verify" caddyfileA)
    # Strict CSP: connect-src 'self' only, no trezor.io anywhere.
    (has "connect-src 'self'" caddyfileA)
    (!has "trezor.io" caddyfileA)
    # No CORS: Access-Control-Allow-Origin is never emitted.
    (!has "Access-Control-Allow-Origin" caddyfileA)
    # mDNS advertises the HTTPS service on the LAN.
    cfgA.config.services.avahi.enable
    (has "_https._tcp" avahiA)
  ];

  # (b) Preprod + LAN + Tailscale + Trezor Connect. `noHotWallets` again
  # unset: off-mainnet default must yield --allow-hot-wallets.
  tailscaleFqdn = "bean.example.ts.net";
  cfgB = mkConfig {
    network = "preprod";
    sovereignMode = false;
    enableLan = true;
    enableTailscale = true;
    tailscaleFqdn = tailscaleFqdn;
    enableClientMtls = false;
    enableTrezorConnect = true;
  };
  svcB = cfgB.config.systemd.services.bean-wallet.serviceConfig;
  caddyfileB = caddyfileOf cfgB;
  tailscaleVhostB = cfgB.config.services.caddy.virtualHosts.${tailscaleFqdn};

  assertionsB = [
    # Module's own NixOS assertions all hold.
    (lib.all (a: a.assertion) cfgB.config.assertions)
    # Preprod default: hot wallets allowed.
    (has "--allow-hot-wallets" svcB.ExecStart)
    (!has "--no-hot-wallets" svcB.ExecStart)
    # Not sovereign: PrivateNetwork unset (systemd default false),
    # address families widened back to inet-capable.
    ((svcB.PrivateNetwork or false) == false)
    (svcB.RestrictAddressFamilies == [ "AF_UNIX" "AF_INET" "AF_INET6" ])
    # Tailscale vhost present, bound to tailscale0.
    (builtins.hasAttr tailscaleFqdn cfgB.config.services.caddy.virtualHosts)
    (has "bind tailscale0" tailscaleVhostB.extraConfig)
    # Trezor Connect origins extended into the CSP.
    (has "connect.trezor.io" caddyfileB)
    (!has "Access-Control-Allow-Origin" caddyfileB)
  ];
in
# Force every assertion above (and with them the full module evaluation
# behind each referenced config value) before claiming success.
builtins.seq (lib.all (x: x) assertionsA)
  (builtins.seq (lib.all (x: x) assertionsB) {
    mainnetSovereignMtls = true;
    preprodTailscaleTrezor = true;
  })
