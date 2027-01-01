# rockpi4b.nix — Radxa ROCK Pi 4B (RK3399, 3.7 GiB RAM, NVMe data).
#
# RK3399 boot (P1-1). The BootROM tries SPI NOR first, then eMMC, then
# SD. This image therefore carries nixpkgs' mainline U-Boot for the
# board (ubootRockPi4: idbloader.img at sector 64, u-boot.itb at sector
# 16384, the layout documented in U-Boot doc/board/rockchip/rockchip.rst)
# so a board with an EMPTY or erased SPI flash boots the SD card on its
# own: mainline U-Boot's distro boot finds /boot/extlinux/extlinux.conf
# on the bootable root partition. Boards whose SPI flash holds a vendor
# U-Boot boot THAT loader instead; it must be extlinux-capable (stock
# Radxa SPI U-Boot is) or the SPI flash must be erased so the SD loader
# wins. The image never writes SPI. Which of the two paths a given board
# takes can only be verified on physical hardware (see images/README.md).
{ lib, pkgs, ... }:
let
  # BL31 for the RK3399 without Rockchip's closed HDCP blob: a wallet
  # appliance has no use for HDCP, and the blob-free build is plain BSD-3,
  # so the image needs no unfree allowance at all.
  # `platformCanUseHDCPBlob = false` makes nixpkgs delete hdcp.bin before the
  # build, which also drops `unfreeRedistributable` from meta.license.
  armTrustedFirmwareRK3399Free =
    pkgs.armTrustedFirmwareRK3399.override { platformCanUseHDCPBlob = false; };
  ubootRockPi4Free = pkgs.ubootRockPi4.overrideAttrs (_: {
    BL31 = "${armTrustedFirmwareRK3399Free}/bl31.elf";
  });
in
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

  sdImage = {
    imageName = lib.mkDefault "bean-daedalus-rockpi4b.img.zst";
    # u-boot.itb lives at 8 MiB; the first partition must start after it.
    firmwarePartitionOffset = 16;
    postBuildCommands = ''
      dd if=${ubootRockPi4Free}/idbloader.img of=$img conv=fsync,notrunc bs=512 seek=64
      dd if=${ubootRockPi4Free}/u-boot.itb of=$img conv=fsync,notrunc bs=512 seek=16384
    '';
  };
}
