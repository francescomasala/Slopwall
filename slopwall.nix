# NixOS module. Import it and set the three interfaces: see host.nix.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.slopwall;
  slopwall = pkgs.callPackage ./package.nix { };
  settings = pkgs.writeText "slopwall.json" (builtins.toJSON {
    inherit (cfg) wan lan mgmt model initial;
    leases = "${dnsDir}/dnsmasq.leases";
  });
  dnsConf = "/var/lib/slopwall/dnsmasq.conf"; # written by the daemon
  dnsDir = "/var/lib/slopwall-dns";
  suricataDir = "/var/lib/slopwall/suricata"; # written by the daemon, only run/ in it by Suricata
  ipsecDir = "/var/lib/slopwall/ipsec"; # written by the daemon
  routingDir = "/var/lib/slopwall/routing"; # written by the daemon
  run = mode: "${lib.getExe slopwall} ${mode} ${settings}";
  # In place of the rules when `slopwall load` itself dies at boot: SSH from MGMT and nothing else.
  closed = pkgs.writeText "closed.nft" ''
    table inet slopwall {
      chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state established,related accept
        iifname "${cfg.mgmt}" tcp dport 22 accept
      }
      chain forward { type filter hook forward priority filter; policy drop; }
    }
  '';
  str = description: lib.mkOption { type = lib.types.str; inherit description; };
  ifname = description: lib.mkOption { type = lib.types.strMatching "[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}"; inherit description; };
  hardening = {
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateTmp = true;
  };
  # For the two programs that read what strangers send. Hidden: the journal, which the group wheel may read, and the Nix daemon,
  # which builds for anybody.
  sandbox = hardening // {
    PrivateDevices = true;
    ProtectControlGroups = true;
    ProtectKernelModules = true;
    ProtectKernelTunables = true;
    RestrictNamespaces = true;
    LockPersonality = true;
    SystemCallFilter = [ "@system-service" ];
    TemporaryFileSystem = [ "/nix/var:ro" "/var/log:ro" ];
  };
  common = {
    # What the pages call by bare name.
    path = with pkgs; [
      age nftables iproute2 conntrack-tools wireguard-tools dnsmasq dnsutils iputils traceroute tcpdump util-linux suricata strongswan frr
      config.systemd.package config.services.openssh.package config.nix.package
    ];
    serviceConfig = hardening // {
      StateDirectory = "slopwall";
      # RAW: ping and packet capture. The last two: `ss -p`, to name the program behind an open port.
      # Restarting services and rebooting go through systemd, and the journal belongs to root.
      CapabilityBoundingSet = "CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_PTRACE CAP_DAC_READ_SEARCH";
    };
  };
in
{
  options.services.slopwall = {
    enable = lib.mkEnableOption "slopwall firewall";
    wan = ifname "Internet interface (DHCP).";
    wan2 = lib.mkOption {
      type = lib.types.nullOr (lib.types.strMatching "[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}");
      default = null;
      description = "Second Internet interface (DHCP), used when the first one does not answer. Once a config is confirmed in the GUI, it is switched on there: Interfacce: WAN di riserva.";
    };
    ipv6 = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Ask the provider for IPv6 on the first WAN: an address and a prefix for the inside networks (DHCPv6-PD). Once a config is confirmed in the GUI, it is switched on there: Interfacce: IPv6.";
    };
    lan = ifname "LAN interface.";
    mgmt = ifname "Management interface: the only one that accepts SSH.";
    lanAddress = str "LAN address, e.g. 192.168.10.1/24.";
    mgmtAddress = str "Management address, e.g. 192.168.99.1/24.";
    dhcpRange.from = str "First address of the LAN DHCP range, e.g. 192.168.10.100.";
    dhcpRange.to = str "Last address of the LAN DHCP range, e.g. 192.168.10.200.";
    dnsServers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "9.9.9.9" "149.112.112.112" ];
      description = "Upstream DNS servers for the LAN.";
    };
    initial = lib.mkOption {
      type = (pkgs.formats.json { }).type;
      description = "Config used until someone confirms one in the GUI: same keys as the JSON of its backup page. Starts from dhcpRange and dnsServers.";
      example = { chaos = 0; lan_default = "drop"; };
    };
    model = lib.mkOption {
      type = lib.types.str;
      default = "claude-sonnet-5-6";
      description = "Claude model behind the agent field of the GUI.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.allUnique ([ cfg.wan cfg.lan cfg.mgmt ] ++ lib.optional (cfg.wan2 != null) cfg.wan2);
        message = "slopwall: wan, wan2, lan and mgmt must be different interfaces";
      }
      {
        assertion = !config.networking.networkmanager.enable;
        message = "slopwall: remove networking.networkmanager.enable from configuration.nix, slopwall uses systemd-networkd";
      }
      {
        assertion = lib.all (u: !lib.any (lib.hasPrefix "CHANGE") u.openssh.authorizedKeys.keys) (lib.attrValues config.users.users);
        message = "slopwall: put your real SSH public key in place of CHANGE, or nobody gets in";
      }
    ];

    services.slopwall.initial = {
      dhcp = lib.mkDefault [ { iface = "lan"; inherit (cfg.dhcpRange) from to; } ];
      dns.upstream = lib.mkDefault cfg.dnsServers;
    } // lib.optionalAttrs (cfg.wan2 != null) { wan2 = { on = lib.mkDefault true; iface = lib.mkDefault cfg.wan2; }; }
      // lib.optionalAttrs cfg.ipv6 { ipv6.on = lib.mkDefault true; };

    environment.systemPackages = [ slopwall ]; # for: ssh admin@host slopwall mcp

    # The service cannot load modules itself, and some are only asked for by rtnetlink.
    boot.kernelModules = [ "wireguard" "8021q" "sch_htb" "sch_fq_codel" "sch_ingress" "cls_fw" "cls_matchall" "ifb" "act_mirred" "nfnetlink_log" "nfnetlink_queue" "nft_queue" "xfrm_user" "xfrm_interface" "esp4" ];

    networking.firewall.enable = false; # slopwall replaces it
    networking.useNetworkd = true;
    networking.useDHCP = false;
    systemd.network.networks = {
      "10-wan" = { matchConfig.Name = cfg.wan; networkConfig.DHCP = "ipv4"; } // lib.optionalAttrs cfg.ipv6 {
        # Said out loud, because a machine that forwards does not listen to routers by itself. Many providers do not say that they have DHCPv6.
        networkConfig = { DHCP = "yes"; IPv6AcceptRA = true; };
        ipv6AcceptRAConfig.DHCPv6Client = "always";
        dhcpV6Config.PrefixDelegationHint = "::/56"; # slopwall gives it to the inside networks
      };
      "10-lan" = { matchConfig.Name = cfg.lan; address = [ cfg.lanAddress ]; networkConfig.ConfigureWithoutCarrier = true; };
      "10-mgmt" = { matchConfig.Name = cfg.mgmt; address = [ cfg.mgmtAddress ]; networkConfig.ConfigureWithoutCarrier = true; };
    } // lib.optionalAttrs (cfg.wan2 != null) {
      # The metric keeps its default route behind the one of the first WAN (1024). slopwall decides when to use it.
      "10-wan2" = { matchConfig.Name = cfg.wan2; networkConfig.DHCP = "ipv4"; dhcpV4Config.RouteMetric = 2048; };
    };
    # The routes and rules that slopwall adds are not networkd's to remove.
    systemd.network.config.networkConfig = { ManageForeignRoutes = false; ManageForeignRoutingPolicyRules = false; };
    boot.kernel.sysctl."net.ipv6.conf.default.accept_ra" = 0; # nobody on an inside network gives the firewall an IPv6 address
    systemd.network.wait-online.enable = false; # a firewall boots without cables too
    services.resolved.settings.Resolve = { LLMNR = false; MulticastDNS = false; }; # only a client: no open ports on the networks

    services.timesyncd.enable = lib.mkDefault true; # certificates, schedules and the audit log need the right time
    services.journald.settings.Journal.Storage = "persistent";

    services.openssh.enable = true;
    services.openssh.settings = {
      PasswordAuthentication = lib.mkDefault false;
      KbdInteractiveAuthentication = lib.mkDefault false; # the other way to log in with a password
      PermitRootLogin = lib.mkDefault "no";
    };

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
      # Runs before the network starts, unlike OnFailure. Rules that are already there stay.
      postStop = "nft list table inet slopwall >/dev/null || nft -f ${closed}";
    };

    systemd.services.slopwall-gui = lib.recursiveUpdate common {
      description = "slopwall GUI";
      wantedBy = [ "multi-user.target" ];
      after = [ "slopwall-load.service" ];
      serviceConfig = {
        ExecStart = run "gui";
        # Read from /etc/credstore/slopwall.api-key. A name, not an absolute path: a missing absolute path stops the service.
        LoadCredential = "api-key:slopwall.api-key";
        ExecStopPost = run "load"; # drops rules that nobody confirmed
        Restart = "on-failure";
        RestartSec = 3; # slow enough to never reach the start limit (5 in 10 s), which would keep the GUI down
        Group = "wheel"; # wheel can open the socket, nobody else
        UMask = "0007";
        RuntimeDirectory = "slopwall";
        RuntimeDirectoryMode = "0750";
        OOMPolicy = "continue"; # a command that dies for want of memory does not take the GUI along
        ReadWritePaths = [ dnsDir ]; # rotates the DNS log
      };
    };

    users.users.dnsmasq = { isSystemUser = true; group = "dnsmasq"; description = "slopwall DNS and DHCP"; };
    users.groups.dnsmasq = { };
    # Written by dnsmasq after it dropped root, and by the daemon, which is root without the right to ignore permissions.
    systemd.tmpfiles.rules = [ "d ${dnsDir} 0770 root dnsmasq -" ];
    systemd.services.slopwall-dns = {
      description = "slopwall DNS and DHCP";
      wantedBy = [ "multi-user.target" ];
      after = [ "slopwall-load.service" ];
      unitConfig.ConditionPathExists = dnsConf;
      serviceConfig = sandbox // {
        # Starts as root, which can read the config, then becomes the user dnsmasq.
        ExecStart = "${lib.getExe pkgs.dnsmasq} --keep-in-foreground --user=dnsmasq --group=dnsmasq --pid-file= --conf-file=${dnsConf}";
        Restart = "on-failure";
        RestartSec = 3;
        ReadWritePaths = [ dnsDir ];
        CapabilityBoundingSet = "CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SETGID CAP_SETUID";
        RestrictAddressFamilies = "AF_INET AF_INET6 AF_NETLINK AF_PACKET AF_UNIX";
        MemoryDenyWriteExecute = true;
      };
    };

    # No wantedBy: the daemon starts it when there is a tunnel, after a reboot too.
    systemd.services.slopwall-ipsec = {
      description = "slopwall IPsec";
      after = [ "slopwall-load.service" ];
      unitConfig.ConditionPathExists = "${ipsecDir}/swanctl.conf";
      environment.STRONGSWAN_CONF = "${ipsecDir}/strongswan.conf";
      serviceConfig = sandbox // {
        Type = "notify";
        ExecStart = "${pkgs.strongswan}/bin/charon-systemd";
        ExecStartPost = "${pkgs.strongswan}/bin/swanctl --load-all --noprompt --file ${ipsecDir}/swanctl.conf --uri unix:///run/slopwall-ipsec/charon.vici";
        Restart = "on-failure";
        RestartSec = 3;
        TimeoutStartSec = 15; # the daemon waits for it
        TimeoutStopSec = 5;
        RuntimeDirectory = "slopwall-ipsec";
        RuntimeDirectoryMode = "0700";
        UMask = "0077";
        # Root, but with three capabilities, and it sees its config and nothing else of slopwall. The empty /run hides the GUI,
        # D-Bus and systemd, which would obey root. What it gets back: readiness and log.
        TemporaryFileSystem = sandbox.TemporaryFileSystem ++ [ "/run:ro" "/var/lib:ro" ];
        BindReadOnlyPaths = [ ipsecDir "/run/systemd/notify" "/run/systemd/journal" ];
        BindPaths = [ "/run/slopwall-ipsec" ];
        CapabilityBoundingSet = "CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW";
        RestrictAddressFamilies = "AF_INET AF_INET6 AF_NETLINK AF_UNIX";
        MemoryDenyWriteExecute = true;
      };
    };

    # No wantedBy: the daemon starts it when there is a neighbour, after a reboot too.
    systemd.services.slopwall-routing = {
      description = "slopwall BGP and OSPF";
      after = [ "slopwall-load.service" ];
      path = [ pkgs.frr pkgs.iproute2 ];
      unitConfig.ConditionPathExists = "${routingDir}/sessions.conf";
      serviceConfig = sandbox // {
        Type = "notify";
        ExecStart = "${lib.getExe slopwall} routing ${pkgs.frr}/libexec/frr";
        # No route outlives FRR, however it ends.
        ExecStopPost = "${lib.getExe slopwall} routing flush";
        Restart = "on-failure";
        RestartSec = 3;
        TimeoutStartSec = 120; # an old machine after a reboot; the daemon waits for 30, then looks again now and then
        TimeoutStopSec = 10;
        RuntimeDirectory = "slopwall-routing";
        RuntimeDirectoryMode = "0700";
        UMask = "0077";
        # Root, but it sees its config and nothing else of slopwall. FRR wants SYS_ADMIN or it does not start: what that could do is mostly
        # behind the other locks, forwarding and the other kernel parameters included. FRR also wants root in the group of its sockets.
        TemporaryFileSystem = sandbox.TemporaryFileSystem ++ [ "/run:ro" "/var/lib:ro" "/var/lib/frr" ];
        BindReadOnlyPaths = [ routingDir "${routingDir}/group:/etc/group" "/run/systemd/notify" ];
        BindPaths = [ "/run/slopwall-routing:/run/frr" ];
        InaccessiblePaths = [ "-/etc/frr" ]; # mgmtd reads whatever it finds there
        CapabilityBoundingSet = "CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SYS_ADMIN";
        RestrictAddressFamilies = "AF_INET AF_INET6 AF_NETLINK AF_UNIX AF_PACKET";
        MemoryDenyWriteExecute = true;
        MemoryMax = "25%"; # a neighbour that never stops talking
      };
    };

    # No wantedBy: the daemon starts it when the config says so, after a reboot too. While it is down the packets pass unseen.
    systemd.services.slopwall-suricata = {
      description = "slopwall Suricata";
      after = [ "slopwall-load.service" ];
      unitConfig = {
        ConditionPathExists = "${suricataDir}/suricata.yaml";
        StartLimitIntervalSec = 600; # five tries, then it stays down: loading the rules keeps a core busy
        StartLimitBurst = 5;
      };
      serviceConfig = sandbox // {
        ExecStart = "${lib.getExe' pkgs.suricata "suricata"} -c ${suricataDir}/suricata.yaml -q 40 -q 41 -q 42 -q 43";
        Restart = "on-failure";
        RestartSec = 10;
        TimeoutStopSec = 10; # while it loads rules it does not hear SIGTERM: a stop or a reboot would wait 90 seconds
        # A user of its own that sees this folder and nothing else of slopwall, except what CAP_NET_ADMIN shows. The empty /run hides the GUI and D-Bus,
        # which the group could open: it is there to share files and the command socket with the daemon.
        DynamicUser = true;
        Group = "wheel";
        UMask = "0007";
        TemporaryFileSystem = sandbox.TemporaryFileSystem ++ [ "/run:ro" "/var/lib/slopwall:ro" ];
        BindReadOnlyPaths = [ suricataDir ];
        BindPaths = [ "${suricataDir}/run" ]; # alerts and command socket
        AmbientCapabilities = "CAP_NET_ADMIN"; # NFQUEUE
        CapabilityBoundingSet = "CAP_NET_ADMIN";
        RestrictAddressFamilies = "AF_NETLINK AF_UNIX";
        # It has nobody to talk to. io_uring would open connections behind the back of the line above.
        IPAddressDeny = "any";
        SystemCallFilter = sandbox.SystemCallFilter ++ [ "~io_uring_setup io_uring_enter io_uring_register" ];
        # The firewall comes first: never the last quarter of the RAM, never swapped, first to die, last to get a core.
        # Not less: while it reloads it holds the old rules and the new ones.
        MemoryMax = "75%";
        MemorySwapMax = 0;
        OOMScoreAdjust = 1000;
        CoredumpFilter = "elf-headers"; # the packets wait until the last byte of a dump is written
        Nice = 10;
      };
    };
  };
}
