# rpi5.nix — Raspberry Pi 5 (4/8 GiB, PCIe NVMe HAT data partition).
{ lib, ... }:
{
  imports = [ ./common-appliance-image.nix ];

  services.bean-daedalus-image = {
    board = "rpi5";
    zramPercent = lib.mkDefault 25;
  };

  services.bean-daedalus = {
    memoryHigh = lib.mkDefault "384M";
    memoryMax = lib.mkDefault "512M";
  };

  sdImage.imageName = lib.mkDefault "bean-daedalus-rpi5.img.zst";
}
