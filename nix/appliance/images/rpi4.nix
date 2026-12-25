# rpi4.nix — Raspberry Pi 4 (4/8 GiB, USB3 SSD data partition).
{ lib, ... }:
{
  imports = [ ./common-appliance-image.nix ];

  services.bean-daedalus-image = {
    board = "rpi4";
    zramPercent = lib.mkDefault 25;
  };

  services.bean-daedalus = {
    memoryHigh = lib.mkDefault "384M";
    memoryMax = lib.mkDefault "512M";
  };

  sdImage.imageName = lib.mkDefault "bean-daedalus-rpi4.img.zst";
}
