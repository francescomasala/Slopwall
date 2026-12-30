# slopwall on a Cisco ASA 5525-X, and the example for any other machine. Change everything marked CHANGE.
# The installer (nix/installa.sh) leaves this file alone and writes its values in configuration.nix: hence the mkDefault.
# With a flake: nixos-install --flake /mnt/etc/nixos/slopwall#asa
# Without: copy this folder to /etc/nixos/slopwall, then in configuration.nix (and remove networkmanager from it):
#   imports = [ ./hardware-configuration.nix ./slopwall/host.nix ];
# Agent field, optional. As root, paste the Claude API key and press Ctrl-D twice, then restart the GUI:
#   install -Dm600 /dev/stdin /etc/credstore/slopwall.api-key
#   systemctl restart slopwall-gui
{ lib, ... }:
{
  imports = [ ./slopwall.nix ]; # not needed next to the flake's nixosModules.default

  services.slopwall = {
    enable = true;
    # The eight ports are enp3s0 to enp10s0. The one labelled 0 was enp6s0 on the only unit anybody documented.
    # Find the others by moving a cable: ip monitor link. Never enp18s0 (Management): it needs Cisco firmware.
    wan = lib.mkDefault "enp6s0"; # CHANGE after checking
    # wan2 = "enp7s0"; # a second provider as a reserve, if you have one
    # ipv6 = true; # if the provider has it. Read Interfacce: IPv6 in the GUI first
    lan = lib.mkDefault "enp3s0"; # CHANGE after checking
    mgmt = lib.mkDefault "enp4s0"; # CHANGE after checking
    lanAddress = lib.mkDefault "192.168.10.1/24";
    dhcpRange = { from = lib.mkDefault "192.168.10.100"; to = lib.mkDefault "192.168.10.200"; };
    mgmtAddress = lib.mkDefault "192.168.99.1/24"; # no DHCP here: give your computer 192.168.99.2/24
    # Suricata, warnings only. With all the free rules it wants about 3 GB of the 8, and up to 4.3 while it updates them.
    # With 4 GB keep only some of the rules, with less switch it off.
    initial.suricata = { on = true; mode = "ids"; };
  };

  # After the installation: nixos-enter --root /mnt -c 'passwd admin', for sudo and for the console.
  users.users.admin = {
    isNormalUser = true;
    extraGroups = [ "wheel" ];
    openssh.authorizedKeys.keys = lib.mkDefault [ "CHANGE: your ssh public key" ];
  };

  # Legacy BIOS. By id, because /dev/sda may be the USB stick or the 8 GB Cisco flash.
  boot.loader.grub.enable = true;
  boot.loader.grub.device = lib.mkDefault "/dev/disk/by-id/ata-CHANGE"; # CHANGE: ls -l /dev/disk/by-id, the whole disk, without -part
  fileSystems."/" = lib.mkDefault { device = "/dev/disk/by-label/nixos"; fsType = "ext4"; };

  # Console port at 115200 baud, for GRUB, the kernel and the login. The BIOS has its own setting.
  boot.kernelParams = [ "console=tty0" "console=ttyS0,115200n8" ];
  boot.loader.grub.extraConfig = ''
    serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1
    terminal_input --append serial
    terminal_output --append serial
  '';

  system.stateVersion = lib.mkDefault "26.11";
}
