# rockpi4b.nix — Radxa ROCK Pi 4B (RK3399, 3.7 GiB RAM, NVMe data).
{ lib, ... }:
{
  imports = [ ./common-appliance-image.nix ];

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
