# rockpi4b.nix — Radxa ROCK Pi 4B (RK3399, 3.7 GiB RAM, NVMe data).
#
# RK3399 boot (P1-1): the factory SPI-flash U-Boot loads extlinux.conf
# from the SD card (standard mainline U-Boot extlinux flow). No vendor
# blobs, no dd-written loaders, no maskrom hacks: the image carries only
# the extlinux configuration. If the SPI flash was ever erased, reflash
# stock Radxa SPI U-Boot once, then flash this image.
{ lib, ... }:
{
  imports = [ ./common-appliance-image.nix ];

  boot.loader.generic-extlinux-compatible.enable = lib.mkDefault true;

  services.bean-daedalus-image = {
    board = "rockpi4b";
    zramPercent = lib.mkDefault 50;
  };

  # Tightest memory profile: HK3399/RK3399 3.7 GiB usable (see PLAN.md).
  services.bean-daedalus = {
    memoryHigh = lib.mkDefault "320M";
    memoryMax = lib.mkDefault "448M";
  };

  sdImage.imageName = lib.mkDefault "bean-daedalus-rockpi4b.img.zst";
}
