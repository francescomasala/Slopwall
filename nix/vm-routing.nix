# BGP and OSPF in the machines of vm-test.nix: the LAN client is a router too, with an FRR of its own that says whatever it likes.
# From a checkout: nix build -L .#checks.x86_64-linux.routing      Without flakes: nix-build -E '(import <nixpkgs> { }).callPackage ./nix/vm-routing.nix { }'
{ callPackage, lib, pkgs }:
let
  base = callPackage ./vm-test.nix { };
  frr = "${pkgs.frr}/libexec/frr";
  bgp = pkgs.writeText "bgpd.conf" ''
    router bgp 65002
     no bgp ebgp-requires-policy
     no bgp network import-check
     neighbor 192.168.10.1 remote-as 4200000001
     neighbor 192.168.10.1 ttl-security hops 1
     neighbor 192.168.10.1 password Segreto-{40C3}#%
     neighbor 192.168.10.1 timers connect 3
     address-family ipv4 unicast
      network 0.0.0.0/0
      network 10.50.0.0/16
      network 192.168.0.0/16
      network 192.168.10.128/25
      network 192.168.99.0/24
      network 192.168.99.2/32
      network 172.16.0.0/12
  '';
  ospf = pkgs.writeText "ospfd.conf" ''
    interface lan1
     ip ospf area 0
     ip ospf authentication message-digest
     ip ospf message-digest-key 1 md5 Segreto-ospf
    router ospf
     redistribute connected
     default-information originate always
  '';
in
base.extend {
  modules = [{
    name = lib.mkForce "slopwall-routing";
    nodes.fw.environment.systemPackages = [ pkgs.nftables pkgs.frr ];
    nodes.world.environment.systemPackages = [ pkgs.frr ];
    nodes.world.users.groups.frrvty.members = [ "root" ];
    testScript = lib.mkForce (base.prelude + ''
      key = "Segreto-{40C3}#%"
      near = "192.168.10.50"
      gui = "http://localhost:8080"

      def state():
          return json.loads(world.succeed(f"{mgmt} {api}/state"))

      def confirm():
          world.succeed(f"{mgmt} {api}/confirm -d '{{}}'")

      def page(path):
          return world.succeed(f"{mgmt} curl -sf -m 60 {gui}{path}")

      def post(path, **fields):
          data = " ".join(f"--data-urlencode '{k}={v}'" for k, v in fields.items())
          return world.succeed(f"{mgmt} curl -s -m 60 -o /tmp/out -w '%{{http_code}}' -H 'Origin: {gui}' {data} {gui}{path}").strip()

      def shows(text, timeout=120):
          for _ in range(timeout // 3):
              seen = page("/live/routing")
              if text in seen:
                  return
              fw.sleep(3)
          raise Exception(f"no {text!r} in {seen}")

      def learned():
          return sorted(r["dst"] for p in ("bgp", "ospf") for r in json.loads(fw.succeed(f"ip -j -4 route show proto {p}") or "[]"))

      def neighbour(conf):
          for d in ("mgmtd", "zebra", "bgpd", "ospfd"):
              world.execute(f"systemctl stop far-{d}; systemctl reset-failed far-{d}")
          world.execute("mkdir -p /run/frr /var/lib/frr; rm -f /run/frr/*; ip -n lan route flush proto bgp; ip -n lan route flush proto ospf")
          for d, file in (("mgmtd", ""), ("zebra", "-f /dev/null"), conf):
              world.succeed(f"systemd-run -E PATH --unit=far-{d} {lan} env -u JOURNAL_STREAM ${frr}/{d} -u root -g root -P 0 --log stdout {file}")
              world.wait_until_succeeds(f"[ -S /run/frr/{d}.vty ]", timeout=90)
              world.succeed("sleep 2")

      healthy()
      tunnel()
      world.succeed(
          f"ip -n lan addr add {near}/24 dev lan1; ip -n lan addr add 10.50.0.1/32 dev lo; ip -n lan route add default via 192.168.10.1",
          f"systemd-run -E PATH {lan} socat TCP-LISTEN:9000,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR'",
      )
      world.wait_until_succeeds("[ -s /tmp/wan-leases ]", timeout=300)
      address = world.succeed("cut -d' ' -f3 /tmp/wan-leases").strip()
      world.succeed(f"ip -n wan route add 10.50.0.0/16 via {address}")

      with subtest("off: no process, no door"):
          apply(chaos="0")
          confirm()
          fw.fail("systemctl is-active slopwall-routing", "nft list table inet slopwall | grep -e 179 -e ospf", "ls /var/lib/slopwall/routing")
          before = fw.succeed("ip -4 route | sort")

      with subtest("the rows from the GUI, and nobody sees the password"):
          assert post("/routing/bgp", do="row-save", asn="4200000001", announce="192.168.10.0/24") == "303", world.succeed("cat /tmp/out")
          assert post("/routing/bgp/neighbors", do="row-save", row="new", on="on", name="core", iface="lan", addr=near, asn="65002", password=key,
                      accept="10.0.0.0/8 192.168.0.0/16", announce="192.168.10.0/24", max="50", note="") == "303", world.succeed("cat /tmp/out")
          assert post("/routing/ospf/interfaces", do="row-save", row="new", iface="lan", area="0", cost="", key="Segreto-ospf", note="") == "303", world.succeed("cat /tmp/out")
          peer, port = state()["draft"]["bgp_peers"][0], state()["draft"]["ospf_ifaces"][0]
          on = dict(routing={"on": True}, bgp=state()["draft"]["bgp"], bgp_peers=[peer])
          neighbour(("bgpd", "-f ${bgp}"))
          apply(**on)
          confirm()
          for path in ("/", "/routing/bgp/neighbors", "/routing/bgp/neighbors?edit=0", "/routing/status", "/live/routing", "/system/log/audit", "/system/config/history", "/api/state"):
              assert "Segreto" not in page(path), path
          fw.fail("journalctl -b -o cat | grep Segreto-", "grep -r Segreto- /var/lib/slopwall --exclude-dir=ipsec-keys --exclude-dir=routing")
          assert fw.succeed("stat -c '%a %U' /var/lib/slopwall/routing /var/lib/slopwall/routing/sessions.conf").split() == ["700", "root", "600", "root"]

      with subtest("the session comes up, and only what a row names gets in"):
          shows("▶ collegato")
          fw.wait_until_succeeds("ip route show proto bgp | grep -F 10.50.0.0/16", timeout=60)
          assert learned() == ["10.50.0.0/16"], learned()
          assert can(mgmt, "192.168.99.1", 22)
          fw.succeed("[ $(sysctl -n net.ipv4.ip_forward) = 1 ]")
          assert sorted(l for l in fw.succeed("ip -4 route").splitlines() if "proto bgp" not in l) == before.splitlines()

      with subtest("the rules decide over a learned route"):
          assert not can(wan, "10.50.0.1", 9000)
          rules = [{"action": "accept", "iface": "wan", "dst": "10.50.0.1", "proto": "tcp", "port": "9000"}]
          apply(rules=rules)
          confirm()
          world.wait_until_succeeds(f"{wan} nc -z -w 3 10.50.0.1 9000", timeout=60)
          for who, ip in ((wan, address), (mgmt, "192.168.99.1")):
              assert not can(who, ip, 179), f"BGP answers on {ip}"

      with subtest("the sandbox: its config and nothing else, and the kernel parameters are read-only"):
          p = fw.succeed("pgrep -x bgpd").strip()
          assert fw.succeed(f"nsenter -t {p} -m /bin/sh -c 'cd /var/lib/slopwall; echo *'").strip() == "routing"
          fw.succeed(f"nsenter -t {p} -m /bin/sh -c '[ ! -e /run/slopwall ] && [ ! -e /run/dbus ] && [ ! -e /run/systemd/private ]'")
          fw.fail(f"nsenter -t {p} -m /bin/sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'")
          for d in ("zebra", "bgpd", "mgmtd"):
              have = int(fw.succeed(f"grep CapBnd /proc/$(pgrep -x {d})/status").split()[1], 16)
              assert not have & ~0x203400, f"{d}: {have:x}"

      with subtest("it dies: the routes go with it, the rest stays, and it comes back with its filters"):
          fw.succeed("systemd-run -E PATH --unit=watch /bin/sh -c 'while sleep 0.2; do ip route show proto bgp | grep -q . || touch /tmp/gone; done'")
          fw.succeed("pkill -9 -x zebra")
          fw.wait_until_succeeds("[ -e /tmp/gone ]", timeout=60)
          fw.succeed("systemctl stop watch")  # without KVM it leaves FRR too little of the machine
          assert can(mgmt, "192.168.99.1", 22)
          fw.wait_until_succeeds("ip route show proto bgp | grep -F 10.50.0.0/16", timeout=120)
          assert learned() == ["10.50.0.0/16"], learned()

      with subtest("what nobody confirms goes away, and off leaves nothing"):
          apply(routing={"on": False})
          fw.fail("systemctl is-active slopwall-routing", "ip route show proto bgp | grep .", "nft list table inet slopwall | grep 179", "ls /var/lib/slopwall/routing/sessions.conf")
          fw.wait_until_succeeds("ip route show proto bgp | grep -F 10.50.0.0/16", timeout=180)
          fw.succeed("nft list table inet slopwall | grep 179")

      with subtest("after a reboot the daemon starts it"):
          fw.succeed("sync")
          fw.reboot()
          healthy()
          tunnel()
          shows("▶ collegato", 240)
          fw.wait_until_succeeds("ip route show proto bgp | grep -F 10.50.0.0/16", timeout=60)
          assert learned() == ["10.50.0.0/16"], learned()
          world.wait_until_succeeds(f"{wan} nc -z -w 3 10.50.0.1 9000", timeout=60)

      with subtest("OSPF with a key"):
          neighbour(("ospfd", "-f ${ospf}"))
          apply(bgp_peers=[], routing={"on": True, "router_id": "192.168.10.1"}, ospf={"accept": "10.0.0.0/8", "announce": "0.0.0.0/0"}, ospf_ifaces=[port | {"on": True}])
          confirm()
          shows("Full", 240)
          fw.wait_until_succeeds("ip route show proto ospf | grep -F 10.50.0.1", timeout=120)
          assert learned() == ["10.50.0.1"], learned()
          world.wait_until_succeeds(f"{lan} vtysh -c 'show ip ospf database external 0.0.0.0' | grep -F 'Advertising Router: 192.168.10.1'", timeout=120)
          world.wait_until_succeeds(f"{wan} nc -z -w 3 10.50.0.1 9000", timeout=60)
          fw.sleep(80)  # a neighbour that is missing becomes a problem after a minute
          assert not [p for p in state()["problems"] if "OSPF" in p or "Routing" in p], state()["problems"]
          apply(routing={"on": False})
          confirm()
          inside = lambda text: [l for l in text.splitlines() if "wan0" not in l]
          assert learned() == [] and inside(fw.succeed("ip -4 route | sort")) == inside(before)
          assert not fw.succeed("systemctl --failed --no-legend --plain").strip()
    '');
  }];
}
