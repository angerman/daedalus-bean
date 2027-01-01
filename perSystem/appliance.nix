# The appliance's NixOS VM integration test
# (nix/appliance/images/appliance-integration-test.nix): a real boot of the
# functional modules and of common-appliance-image.nix with a DATA disk,
# ending in a signed OTA apply through the real unit. x86_64-linux only:
# that is the system whose checks gate a merge (flake.nix `required`), and
# the flake does not declare aarch64-linux as a supported system. Run the
# same test for aarch64-linux with the --expr form in the test file header.
{inputs, ...}: {
  perSystem = {
    system,
    lib,
    ...
  }: {
    checks = lib.optionalAttrs (system == "x86_64-linux") {
      appliance-vm-test =
        (import ../nix/appliance/images/appliance-integration-test.nix {
          nixpkgs = inputs.nixpkgs;
          inherit system;
        })
        .test;
    };
  };
}
