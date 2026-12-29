# NixOS module. Import it and set the three interfaces: see host.nix.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.slopwall;
  settings = pkgs.writeText "slopwall.json" (builtins.toJSON {
    inherit (cfg) wan lan mgmt;
    leases = "/var/lib/dnsmasq/dnsmasq.leases";
  });
  app = pkgs.runCommand "slopwall" { } ''
    install -Dm644 ${./slopwall.py} $out/slopwall.py
    install -Dm644 ${./index.html} $out/index.html
  '';
  run = mode: "${pkgs.python3}/bin/python3 ${app}/slopwall.py ${mode} ${settings}";
  str = description: lib.mkOption { type = lib.types.str; inherit description; };
  ifname = description: lib.mkOption { type = lib.types.strMatching "[A-Za-z0-9_.-]{1,15}"; inherit description; };
  common = {
    path = [ pkgs.nftables pkgs.iproute2 ];
    serviceConfig = {
      StateDirectory = "slopwall";
      CapabilityBoundingSet = "CAP_NET_ADMIN";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
    };
  };
in
{
  options.services.slopwall = {
    enable = lib.mkEnableOption "slopwall firewall";
    wan = ifname "Internet interface (DHCP).";
    lan = ifname "LAN interface.";
    mgmt = ifname "Management interface: the only one that accepts SSH.";
    lanAddress = str "LAN address, e.g. 192.168.10.1/24.";
    mgmtAddress = str "Management address, e.g. 192.168.99.1/24.";
    dhcpRange = str "LAN DHCP range, e.g. 192.168.10.100,192.168.10.200,12h.";
    dnsServers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "9.9.9.9" "149.112.112.112" ];
      description = "Upstream DNS servers for the LAN.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = lib.allUnique [ cfg.wan cfg.lan cfg.mgmt ];
      message = "slopwall: wan, lan and mgmt must be three different interfaces";
    }];

    networking.firewall.enable = false; # slopwall replaces it
    networking.useNetworkd = true;
    networking.useDHCP = false;
    systemd.network.networks = {
      "10-wan" = { matchConfig.Name = cfg.wan; networkConfig.DHCP = "ipv4"; };
      "10-lan" = { matchConfig.Name = cfg.lan; address = [ cfg.lanAddress ]; networkConfig.ConfigureWithoutCarrier = true; };
      "10-mgmt" = { matchConfig.Name = cfg.mgmt; address = [ cfg.mgmtAddress ]; networkConfig.ConfigureWithoutCarrier = true; };
    };
    systemd.network.wait-online.anyInterface = true;

    services.dnsmasq = {
      enable = true;
      resolveLocalQueries = false;
      settings = {
        interface = cfg.lan;
        bind-dynamic = true;
        no-resolv = true;
        server = cfg.dnsServers;
        dhcp-range = [ cfg.dhcpRange ];
      };
    };

    services.openssh.enable = true;
    services.openssh.settings.PasswordAuthentication = lib.mkDefault false;

    # Rules go in before any interface comes up.
    systemd.services.slopwall-load = lib.recursiveUpdate common {
      description = "slopwall rules";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-pre.target" ];
      before = [ "network-pre.target" "shutdown.target" ];
      after = [ "local-fs.target" ];
      unitConfig.DefaultDependencies = false;
      conflicts = [ "shutdown.target" ];
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; ExecStart = run "load"; };
    };

    systemd.services.slopwall-gui = lib.recursiveUpdate common {
      description = "slopwall GUI";
      wantedBy = [ "multi-user.target" ];
      after = [ "slopwall-load.service" ];
      serviceConfig = {
        ExecStart = run "gui";
        ExecStopPost = run "load"; # drops rules that nobody confirmed
        Restart = "on-failure";
        Group = "wheel"; # wheel can open the socket, nobody else
        UMask = "0007";
        RuntimeDirectory = "slopwall";
        RuntimeDirectoryMode = "0750";
      };
    };
  };
}
