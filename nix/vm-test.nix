# Boots host.nix as a real firewall, with a second machine that plays LAN client, WAN host and management client.
# From a checkout: nix build -L .#checks.x86_64-linux.vm      Without flakes: nix-build -E '(import <nixpkgs> { }).callPackage ./nix/vm-test.nix { }'
{ lib, pkgs, testers }:
let
  keys = import (pkgs.path + "/nixos/tests/ssh-keys.nix") pkgs;
  # The DHCPv6 of the provider: an address for the firewall and a prefix for what is behind it.
  provider6 = pkgs.writeText "kea.json" (builtins.toJSON { Dhcp6 = {
    interfaces-config.interfaces = [ "wan1" ];
    lease-database = { type = "memfile"; persist = false; };
    subnet6 = [ { id = 1; subnet = "2001:db8:1::/64"; interface = "wan1"; pools = [ { pool = "2001:db8:1::1000-2001:db8:1::1fff"; } ];
      pd-pools = [ { prefix = "2001:db8:40c3::"; prefix-len = 48; delegated-len = 56; } ]; } ];
  }; });
  wire = vlan: { inherit vlan; assignIP = false; };
  # Helpers, and the machines up with their wires. Also for vm-suricata.nix.
  prelude = ''
    import json

    api = "curl -sf -m 60 -H 'Content-Type: application/json' http://localhost:8080/api"
    lan, wan, mgmt = ("ip netns exec " + n + " " for n in ("lan", "wan", "mgmt"))
    ssh = "ssh -i /root/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o ConnectTimeout=30 -o ServerAliveInterval=5 -o ServerAliveCountMax=12 "

    def can(who, ip, port):
        return world.execute(f"{who} nc -z -w 5 {ip} {port}")[0] == 0

    def tunnel():
        world.wait_until_succeeds(f"{mgmt} {ssh} -fN -o ExitOnForwardFailure=yes -L 8080:/run/slopwall/gui.sock admin@192.168.99.1", timeout=300)
        world.wait_until_succeeds(f"{mgmt} {api}/state", timeout=120)

    def apply(**changes):
        config = json.loads(world.succeed(f"{mgmt} {api}/state"))["config"] | changes
        world.succeed(f"{mgmt} {api}/apply -d '{json.dumps(config)}'")

    def healthy():
        fw.wait_for_unit("multi-user.target")
        for unit in ("slopwall-load", "slopwall-gui", "slopwall-dns", "sshd", "systemd-networkd", "systemd-timesyncd"):
            fw.wait_for_unit(unit)
        fw.execute("systemctl is-system-running --wait")
        failed = fw.succeed("systemctl --failed --no-legend --plain").strip()
        assert not failed, failed
        fw.fail("journalctl -b -o cat | grep -i 'ordering cycle'")
        stamp = lambda unit, what: int(fw.succeed(f"systemctl show -P {what}TimestampMonotonic {unit}"))
        assert 0 < stamp("slopwall-load", "ExecMainExit") < stamp("systemd-networkd", "ExecMainStart"), "rules come before the network"

    # As the daemon does it: root in its sandbox, with its capabilities and its PATH.
    def daemon(command):
        caps = fw.succeed("systemctl show -P CapabilityBoundingSet slopwall-gui").strip()
        path = fw.succeed("systemctl show -P Environment slopwall-gui | tr ' ' '\\n' | grep ^PATH=").strip()
        return f"systemd-run -q --wait --pipe -E {path} -p CapabilityBoundingSet='{caps}' -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes /bin/sh -ec '{command}'"

    world.start()
    fw.start(allow_reboot=True)
    world.wait_for_unit("multi-user.target")
    world.succeed(
        "install -m600 ${keys.snakeOilEd25519PrivateKey} /root/key",
        "for n in wan lan mgmt; do ip netns add $n; ip link set ''${n}1 netns $n; ip -n $n link set lo up; ip -n $n link set ''${n}1 up; done",
        "ip -n wan addr add 203.0.113.1/24 dev wan1; ip -n wan addr add 9.9.9.9/32 dev lo; ip -n mgmt addr add 192.168.99.2/24 dev mgmt1",
        f"systemd-run -E PATH {wan} dnsmasq -k -C /dev/null --user=root --no-resolv --no-hosts --pid-file= --address=/slop.test/1.2.3.4 --dhcp-range=203.0.113.50,203.0.113.60 --dhcp-leasefile=/tmp/wan-leases",
        f"systemd-run -E PATH {wan} socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR'",
        "printf '#!/bin/sh\\n[ \"$1\" = bound ] || exit 0\\nip addr add $ip/$mask dev lan1; ip route add default via $router; echo $dns > /tmp/dns\\n' > /tmp/lease; chmod +x /tmp/lease",
    )

  '';
in
testers.runNixOSTest {
  name = "slopwall";
  requiredFeatures.kvm = false; # works without it, only slower

  nodes.fw = {
    imports = [ ../host.nix ];
    services.slopwall = { wan = lib.mkForce "wan0"; wan2 = "spare0"; ipv6 = true; lan = lib.mkForce "lan0"; mgmt = lib.mkForce "mgmt0"; };
    services.timesyncd.enable = lib.mkForce true; # the VM module turns it off
    users.users.admin.openssh.authorizedKeys.keys = lib.mkForce [ keys.snakeOilEd25519PublicKey ];
    virtualisation = {
      interfaces = { wan0 = wire 1; lan0 = wire 2; mgmt0 = wire 3; spare0 = wire 4; };
      memorySize = 2048;
      qemu.options = [ "-cpu Nehalem" ]; # the oldest one we promise, no AVX
    };
  };

  nodes.world = {
    virtualisation.interfaces = { wan1 = wire 1; lan1 = wire 2; mgmt1 = wire 3; spare1 = wire 4; };
    networking.useDHCP = false;
    networking.firewall.enable = false;
    environment.systemPackages = with pkgs; [ busybox curl dnsmasq dnsutils jq kea netcat-openbsd openssh socat ];
  };

  passthru = { inherit prelude; };
  testScript = prelude + ''
    with subtest("units, order, nothing failed, no TCP port"):
        healthy()
        fw.fail("ss -Hltnp | grep slopwall")

    with subtest("LAN client: DHCP lease, DNS, NAT"):
        world.wait_until_succeeds("[ -s /tmp/wan-leases ]", timeout=300)
        address = world.succeed("cut -d' ' -f3 /tmp/wan-leases").strip()
        world.wait_until_succeeds(f"{lan} busybox udhcpc -i lan1 -n -q -t 10 -x hostname:frigo -s /tmp/lease", timeout=300)
        world.succeed("ip -n lan -4 addr show lan1 | grep -F 192.168.10.1", "grep -Fx 192.168.10.1 /tmp/dns")
        world.wait_until_succeeds(f"{lan} dig +short slop.test @192.168.10.1 | grep -Fx 1.2.3.4", timeout=120)
        world.succeed(f"{lan} dig +short frigo.lan @192.168.10.1 | grep -F 192.168.10.")
        seen = world.succeed(f"{lan} socat - TCP:203.0.113.1:80").strip()
        assert seen == address, f"the WAN host saw {seen}, not {address}"

    with subtest("SSH only from management"):
        assert can(mgmt, "192.168.99.1", 22)
        for who, ip in ((wan, address), (lan, "192.168.10.1"), (lan, "192.168.99.1")):
            assert not can(who, ip, 22), f"{who} reaches SSH on {ip}"
        assert not can(wan, address, 53)

    with subtest("second WAN: its own lease, there and back"):
        spare = "ip netns exec spare "
        world.succeed(
            "ip netns add spare; ip link set spare1 netns spare; ip -n spare link set lo up; ip -n spare link set spare1 up",
            "ip -n spare addr add 198.51.100.1/24 dev spare1; ip -n spare addr add 9.9.9.9/32 dev lo",
            f"systemd-run -E PATH {spare} dnsmasq -k -C /dev/null --user=root --port=0 --pid-file= --dhcp-range=198.51.100.50,198.51.100.60 --dhcp-leasefile=/tmp/spare-leases",
        )
        world.wait_until_succeeds("[ -s /tmp/spare-leases ]", timeout=300)
        second = world.succeed("cut -d' ' -f3 /tmp/spare-leases").strip()
        fw.wait_until_succeeds("ip route show table 142 | grep -F 'via 198.51.100.1 dev spare0'", timeout=60)
        fw.succeed("ip route get 9.9.9.9 | grep -F 'dev wan0'")
        for port in (22, 53):
            assert not can(spare, second, port)
        world.succeed("ip -n wan link set wan1 down")
        fw.wait_until_succeeds("ip route get 9.9.9.9 | grep -F 'dev spare0'", timeout=120)
        world.wait_until_succeeds(f"{lan} busybox ping -c1 -W5 9.9.9.9", timeout=60)
        for port in (22, 53):
            assert not can(spare, second, port)
        world.succeed("ip -n wan link set wan1 up")
        fw.wait_until_succeeds("ip route get 9.9.9.9 | grep -F 'dev wan0'", timeout=240)
        world.wait_until_succeeds(f"{lan} nc -z -w 5 203.0.113.1 80", timeout=60)

    with subtest("IPv6: address and prefix from the provider, a /64 for the LAN, nothing comes in"):
        world.succeed(
            "mkdir -p /var/lib/kea; ip -n wan addr add 2001:db8:1::1/64 dev wan1 nodad",
            f"systemd-run -E PATH {wan} dnsmasq -k -C /dev/null --user=root --port=0 --pid-file= --interface=wan1 --enable-ra --dhcp-range=2001:db8:1::,ra-only",
            f"systemd-run -E PATH -E KEA_LOCKFILE_DIR=none -E KEA_PIDFILE_DIR=/run {wan} kea-dhcp6 -c ${provider6}",
            *(f"systemd-run -E PATH {wan} socat TCP6-LISTEN:{port},ipv6-v6only,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR'" for port in (80, 81)),
        )
        def global6(run, dev, scope="global"):
            return next(a["local"] for l in json.loads(run(f"-j -6 addr show {dev} scope {scope}")) for a in l["addr_info"] if "local" in a)
        fw6, world6 = (lambda what: fw.succeed("ip " + what)), (lambda what: world.succeed("ip -n " + what))
        def six():
            fw.wait_until_succeeds("ip -6 addr show lan0 | grep -F 'inet6 2001:db8:40c3:'", timeout=240)
            hop = global6(fw6, "wan0", "link")
            world.succeed(f"ip -n wan route replace 2001:db8:40c3::/48 via {hop} dev wan1")
            world.wait_until_succeeds("ip -n lan -6 addr show lan1 scope global | grep -F 'inet6 2001:db8:40c3:'", timeout=240)
            # Without an end of its input socat stays when the other side has hung up.
            world.wait_until_succeeds(f"{lan} socat - 'TCP6:[2001:db8:1::1]:81' </dev/null | grep -F 2001:0db8:40c3", timeout=120)
        six()
        assert can(lan, "2001:db8:1::1", 80)
        inside, lan6, wan6 = global6(lambda what: world6("lan " + what), "lan1"), global6(fw6, "lan0"), global6(fw6, "wan0")
        world.succeed(f"systemd-run -E PATH {lan} nc -6 -lk 80", f"{lan} dig +short slop.test @{lan6} | grep -Fx 1.2.3.4")
        assert can(lan, inside, 80)
        assert not can(wan, inside, 80)
        for ip in (wan6, lan6):
            for port in (22, 53, 547):
                assert not can(wan, ip, port), f"the Internet reaches {ip} port {port}"
        fw.succeed("! ip -6 addr show mgmt0 | grep -F 2001:")

    with subtest("GUI over ssh -L"):
        tunnel()
        assert "slopwall" in world.succeed(f"{mgmt} curl -sf http://localhost:8080/")
        world.succeed(f"{mgmt} curl -sf http://localhost:8080/services/dns/leases | grep -F frigo")

    with subtest("apply, confirm; what nobody confirms goes away"):
        block = {"on": True, "name": "test", "action": "drop", "iface": "lan", "dst": "203.0.113.1", "proto": "tcp", "port": "80"}
        apply(chaos="0", rules=[])
        world.succeed(f"{mgmt} {api}/confirm -d '{{}}'")
        assert can(lan, "203.0.113.1", 80)
        apply(rules=[block])
        assert not can(lan, "203.0.113.1", 80)
        world.wait_until_succeeds(f"{lan} nc -z -w 5 203.0.113.1 80", timeout=120)

    with subtest("kill -9 with unconfirmed rules"):
        apply(rules=[block])
        assert not can(lan, "203.0.113.1", 80)
        fw.succeed("systemctl kill -s KILL slopwall-gui")
        world.wait_until_succeeds(f"{lan} nc -z -w 5 203.0.113.1 80", timeout=30)
        fw.wait_until_succeeds("systemctl is-active slopwall-gui")
        world.wait_until_succeeds(f"{mgmt} {api}/state", timeout=60)

    with subtest("what the pages need, with the capabilities of the daemon"):
        for command in (
            "ip link add wg-t type wireguard; tc qdisc add dev wg-t root handle 1: htb; tc class add dev wg-t parent 1: classid 1:1 htb rate 1mbit; tc qdisc add dev wg-t parent 1:1 fq_codel; ip link del wg-t",
            "ip link add link lan0 name lan0.7 type vlan id 7; ip link del lan0.7",
            "journalctl -b -n 5 | grep .; conntrack -L; ping -c1 -W5 203.0.113.1; tcpdump --version; dig -v; traceroute --version; wg --version; age --version",
            "ss -Hltnup | grep -F sshd; ss -Hlunp | grep -F dnsmasq; findmnt -no SOURCE /; lsblk -J; nix-env -q",
            "sshd -T | grep -xi \"passwordauthentication no\"; sshd -T | grep -xi \"permitrootlogin no\"",
            "systemctl restart slopwall-dns",
        ):
            fw.succeed(daemon(command))
        fw.wait_for_unit("slopwall-dns")
        world.wait_until_succeeds(f"{lan} dig +short slop.test @192.168.10.1 | grep -Fx 1.2.3.4", timeout=60)

    with subtest("reboot from the daemon: the confirmed config is still there"):
        apply(rules=[block])
        world.succeed(f"{mgmt} {api}/confirm -d '{{}}'")
        fw.succeed("sync")
        fw.execute(daemon("systemctl reboot"), check_output=False)
        fw.connected = False
        healthy()
        tunnel()
        assert not can(lan, "203.0.113.1", 80)
        world.wait_until_succeeds(f"{lan} dig +short slop.test @192.168.10.1 | grep -Fx 1.2.3.4", timeout=300)
        world.succeed(f"{lan} dig +short frigo.lan @192.168.10.1 | grep -F 192.168.10.")
        fw.succeed("journalctl -b -1 -u slopwall-gui | grep -F audit:")
        six()
        # The rule names an IPv4 address: for the same port it stops the IPv6 of the whole network.
        assert not can(lan, "2001:db8:1::1", 80)
        assert not can(wan, global6(lambda what: world6("lan " + what), "lan1"), 80)
  '';
}
