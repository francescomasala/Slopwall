{
  description = "slopwall: agentic firewall with random chaos agent. Done at 40C3";

  inputs.nixpkgs.url = "https://channels.nixos.org/nixos-26.11/nixexprs.tar.xz";

  outputs = { self, nixpkgs }:
    let
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
    in
    {
      packages.x86_64-linux.default = pkgs.callPackage ./package.nix { };
      packages.x86_64-linux.iso = pkgs.callPackage ./nix/iso.nix { rev = self.shortRev or self.dirtyShortRev or "senza-revisione"; };
      nixosModules.default = ./slopwall.nix;
      nixosConfigurations.asa = nixpkgs.lib.nixosSystem { modules = [ ./host.nix { nixpkgs.hostPlatform = "x86_64-linux"; } ]; };
      checks.x86_64-linux = {
        iso = pkgs.callPackage ./nix/iso-test.nix { iso = self.packages.x86_64-linux.iso; };
        vm = pkgs.callPackage ./nix/vm-test.nix { };
        suricata = pkgs.callPackage ./nix/vm-suricata.nix { };
        ipsec = pkgs.callPackage ./nix/vm-ipsec.nix { };
        routing = pkgs.callPackage ./nix/vm-routing.nix { };
      };
    };
}
