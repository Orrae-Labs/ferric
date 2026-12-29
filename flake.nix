{
  description = "Ferric web server";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forEachSystem = nixpkgs.lib.genAttrs systems;
      pkgsFor = system: import nixpkgs { inherit system; };
    in
    {
      packages = forEachSystem (
        system:
        let
          pkgs = pkgsFor system;
        in
        {
          ferric = pkgs.callPackage ./nix/package.nix { };
          ferric-bin = pkgs.callPackage ./nix/package-bin.nix { };
          # Prebuilt release binaries by default: fast install,
          # PGO-optimized, version-pinned (see nix/package-bin.nix).
          # Use `.#ferric` for the source build.
          default = self.packages.${system}.ferric-bin;
        }
      );

      overlays.default = final: prev: {
        ferric = final.callPackage ./nix/package.nix { };
        ferric-bin = final.callPackage ./nix/package-bin.nix { };
      };

      nixosModules.default = import ./nix/module.nix;
      nixosModules.ferric = self.nixosModules.default;
    };
}
