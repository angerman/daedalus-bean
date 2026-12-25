# rock5b.nix — Radxa ROCK 5B (RK3588, 8 GiB+, multi-network profile).
{ lib, ... }:
{
  imports = [ ./common-appliance-image.nix ];

  services.bean-daedalus-image = {
    board = "rock5b";
    zramPercent = lib.mkDefault 25;
  };

  services.bean-daedalus = {
    memoryHigh = lib.mkDefault "512M";
    memoryMax = lib.mkDefault "768M";
  };

  sdImage.imageName = lib.mkDefault "bean-daedalus-rock5b.img.zst";
}
