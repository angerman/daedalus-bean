# default.nix — board image configurations for `nix build .#images.<board>`.
#
# Usage:
#   nix build .#images.rockpi4b   # -> config.system.build.sdImage
#
# Off-box packages must be supplied (same contract as the
# bean-daedalus module); pass them via the `extraModules` argument
# when importing this file from a host configuration, e.g.:
#   images = import ./nix/appliance/images/default.nix {
#     inherit (builtins) getFlake; # or pass nixpkgs/lib explicitly
#     extraModules = [ { services.bean-daedalus.daedalusWebPackage = ...; ... } ];
#   };
{ nixpkgs ? builtins.getFlake "github:nixos/nixpkgs/nixos-25.11"
, lib ? nixpkgs.lib
, extraModules ? [ ]
, system ? "aarch64-linux"
}:

let
  sdImageModule = "${nixpkgs}/nixos/modules/installer/sd-card/sd-image.nix";

  mkBoard = board: lib.nixosSystem {
    inherit system;
    modules = [
      sdImageModule
      ./${board}.nix
    ] ++ extraModules;
  };
in
{
  rockpi4b = mkBoard "rockpi4b";
  rpi4 = mkBoard "rpi4";
  rpi5 = mkBoard "rpi5";
  rock5b = mkBoard "rock5b";

  # Convenient alias: the canonical ROCK Pi 4B target.
  default = mkBoard "rockpi4b";
}
