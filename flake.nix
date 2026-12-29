{
  description = "slopwall: agentic firewall with random chaos agent. Done at 40C3";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs = { self, nixpkgs }:
    let
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
    in
    {
      packages.x86_64-linux.default = pkgs.callPackage ./package.nix { };
      nixosModules.default = ./slopwall.nix;
      nixosConfigurations.asa = nixpkgs.lib.nixosSystem { modules = [ ./host.nix { nixpkgs.hostPlatform = "x86_64-linux"; } ]; };
      checks.x86_64-linux.vm = pkgs.callPackage ./nix/vm-test.nix { };
    };
}
