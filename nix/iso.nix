# Bootable image with slopwall-installa, for legacy BIOS and UEFI. Everything the installation needs is on it: no Internet.
# From a checkout: nix build .#iso      Without flakes: nix-build -E '(import <nixpkgs> { }).callPackage ./nix/iso.nix { }'
{ lib, pkgs, rev ? "senza-revisione" }:
let
  # Not nixosSystem of the flake: the machine evaluates the nixpkgs on the ISO this way, and must come to the same derivations.
  nixos = configuration: (import (pkgs.path + "/nixos") { system = "x86_64-linux"; inherit configuration; }).config;

  source = lib.fileset.toSource {
    root = ../.;
    # All that package.nix reads has to be here too: it is built again on the machine.
    fileset = lib.fileset.unions [ ../host.nix ../slopwall.nix ../package.nix ../Cargo.toml ../Cargo.lock ../src ../rules ../docs/manuale.md ../LICENSE ];
  };

  # A system like the ones the installer builds. The ISO carries it, and what it takes to build the parts that change with the machine.
  sample = nixos ({ modulesPath, ... }: {
    imports = [ ../host.nix (modulesPath + "/installer/scan/not-detected.nix") ];
    users.users.admin.openssh.authorizedKeys.keys = [ "sample" ];
    fileSystems."/boot/efi" = { device = "/dev/disk/by-label/EFI"; fsType = "vfat"; };
    boot.loader.grub = { device = "/dev/sda"; efiSupport = true; efiInstallAsRemovable = true; };
    boot.loader.efi.efiSysMountPoint = "/boot/efi";
    hardware.cpu.intel.updateMicrocode = true;
    hardware.cpu.amd.updateMicrocode = true;
  });
  build = sample.system.build;
  # A file that names everything a derivation is built from. Not inputDerivation, which misses the lists of the initrd.
  inputs = drv: pkgs.writeText "${drv.name}-inputs" (builtins.toJSON drv.drvAttrs);
  offline = [ build.toplevel pkgs.stdenv ] ++ map inputs [
    build.toplevel
    build.etc
    build.initialRamdisk
    build.modulesClosure
    sample.hardware.firmware
    sample.environment.etc."systemd/system".source
    sample.boot.initrd.systemd.contents."/etc/systemd/system".source
    sample.systemd.units."slopwall-gui.service".unit
  ];

  iso = nixos ({ modulesPath, pkgs, ... }: {
    imports = [ (modulesPath + "/installer/cd-dvd/installation-cd-minimal.nix") ];
    isoImage.storeContents = offline;
    isoImage.squashfsCompression = "zstd -Xcompression-level 6";
    isoImage.edition = lib.mkForce "slopwall";
    isoImage.prependToMenuLabel = "slopwall: ";

    # The first entry of the menu too speaks on the serial port. Without one the kernel ignores it.
    # A slow stick or QEMU may need more than the usual 90 seconds to find it, and then there would be no login on it.
    boot.kernelParams = [ "console=tty0" "console=ttyS0,115200n8" "systemd.default_device_timeout_sec=900" ];
    boot.supportedFilesystems.zfs = lib.mkForce false;
    documentation.man.enable = lib.mkForce false;
    documentation.doc.enable = lib.mkForce false;
    documentation.nixos.enable = lib.mkForce false;

    # No network at all: the installer only looks at the cards. So nobody can log in from outside either.
    services.openssh.enable = lib.mkForce false;
    networking.networkmanager.enable = lib.mkForce false;
    networking.useDHCP = false;
    networking.enableIPv6 = false; # the kernel would take an address by itself as soon as the installer switches the cards on
    nix.settings = {
      substituters = lib.mkForce [ ];
      always-allow-substitutes = true; # small files too come from the ISO, instead of being built again with what is not on it
    };

    environment.systemPackages = [
      (pkgs.writeShellApplication {
        name = "slopwall-installa";
        runtimeInputs = with pkgs; [ dosfstools e2fsprogs iproute2 lvm2 mdadm openssh parted util-linux ];
        runtimeEnv = { SRC = source; REV = rev; };
        text = builtins.readFile ./installa.sh;
      })
    ];
    services.getty.helpLine = lib.mkForce ''

      slopwall: per installarlo su questa macchina scrivi  slopwall-installa
    '';
  });
in
iso.system.build.isoImage
