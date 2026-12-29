# Copy this folder to /etc/nixos/slopwall, then in configuration.nix:
#   imports = [ ./hardware-configuration.nix ./slopwall/host.nix ];
# Change everything marked CHANGE. Interface names: ip -br link
{
  imports = [ ./slopwall.nix ];

  services.slopwall = {
    enable = true;
    wan = "enp1s0"; # CHANGE
    lan = "enp2s0"; # CHANGE
    mgmt = "enp9s0"; # CHANGE
    lanAddress = "192.168.10.1/24";
    dhcpRange = "192.168.10.100,192.168.10.200,12h";
    mgmtAddress = "192.168.99.1/24";
  };

  users.users.admin = {
    isNormalUser = true;
    extraGroups = [ "wheel" ];
    openssh.authorizedKeys.keys = [ "CHANGE: your ssh public key" ];
  };

  # Legacy BIOS boot, with a login on the ASA console port at 9600 baud.
  boot.loader.grub.enable = true;
  boot.loader.grub.device = "/dev/sda"; # CHANGE: the disk to install on, not the 8 GB Cisco flash
  boot.kernelParams = [ "console=tty0" "console=ttyS0,9600n8" ];
}
