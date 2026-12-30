# IPsec in the machines of vm-test.nix: the WAN host plays the other site, with a second strongSwan that has no XFRM interface, like the crypto map of an ASA.
# From a checkout: nix build -L .#checks.x86_64-linux.ipsec      Without flakes: nix-build -E '(import <nixpkgs> { }).callPackage ./nix/vm-ipsec.nix { }'
{ callPackage, lib, pkgs }:
let
  base = callPackage ./vm-test.nix { };
  # %KEY% changes during the test.
  site = pkgs.writeText "site.conf" ''
    connections {
      fw {
        version = 2
        local_addrs = 203.0.113.1, 8.8.8.8
        proposals = aes256gcm16-prfsha384-ecp384
        local {
          auth = psk
          id = 203.0.113.1
        }
        remote {
          auth = psk
          id = fw.slop.test
        }
        children {
          nets {
            local_ts = 10.77.0.0/24
            remote_ts = 192.168.10.0/24
            esp_proposals = aes256gcm16-ecp384
          }
        }
      }
    }
    secrets {
      ike {
        id = fw.slop.test
        secret = "%KEY%"
      }
    }
  '';
  daemon = pkgs.writeText "strongswan.conf" ''
    charon-systemd {
      install_routes = no
      plugins {
        vici {
          socket = unix:///run/site.vici
        }
      }
    }
  '';
in
base.extend {
  modules = [{
    name = lib.mkForce "slopwall-ipsec";
    nodes.fw.environment.systemPackages = [ pkgs.strongswan pkgs.nftables ];
    nodes.world.environment.systemPackages = [ pkgs.strongswan pkgs.nftables ];
    nodes.world.boot.kernelModules = [ "xfrm_user" "esp4" ];
    testScript = lib.mkForce (base.prelude + ''
      key = "Segreto-{40C3}#%"
      swan = "STRONGSWAN_CONF=${daemon} swanctl --uri unix:///run/site.vici"
      far = "10.77.0.1"
      near = "192.168.10.50"
      gui = "http://localhost:8080"

      def site(key):
          world.execute("systemctl stop site; systemctl reset-failed site; rm -f /run/site.vici")
          world.succeed(
              f"systemd-run --unit=site -E PATH -E STRONGSWAN_CONF=${daemon} {wan} charon-systemd",
              f"sed 's/%KEY%/{key}/' ${site} > /root/site.conf",
          )
          world.wait_until_succeeds(f"{swan} --load-all --noprompt --file /root/site.conf", timeout=30)

      def state():
          return json.loads(world.succeed(f"{mgmt} {api}/state"))

      def confirm():
          world.succeed(f"{mgmt} {api}/confirm -d '{{}}'")

      def reaches(who, ip, port, timeout=90):
          world.wait_until_succeeds(f"{who} nc -z -w 3 {ip} {port}", timeout=timeout)

      def page(path):
          return world.succeed(f"{mgmt} curl -sf -m 60 {gui}{path}")

      def post(path, **fields):
          data = " ".join(f"--data-urlencode '{k}={v}'" for k, v in fields.items())
          return world.succeed(f"{mgmt} curl -s -m 60 -o /tmp/out -w '%{{http_code}}' -H 'Origin: {gui}' {data} {gui}{path}").strip()

      def shows(text, timeout=60):
          for _ in range(timeout // 3):
              seen = page("/live/ipsec")
              if text in seen:
                  return
              fw.sleep(3)
          raise Exception(f"no {text!r} in {seen}")

      def hits(rule):
          return state()["hits"].get(rule, 0)

      healthy()
      tunnel()
      world.wait_until_succeeds("[ -s /tmp/wan-leases ]", timeout=300)
      address = world.succeed("cut -d' ' -f3 /tmp/wan-leases").strip()
      world.succeed(
          f"ip -n lan addr add {near}/24 dev lan1; ip -n lan route add default via 192.168.10.1",
          f"ip -n wan addr add {far}/24 dev lo; ip -n wan addr add 203.0.113.9/24 dev wan1; ip -n wan route add 192.168.10.0/24 via {address} src {far}; ip -n wan route add 192.168.99.0/24 via {address} src {far}",
          f"systemd-run -E PATH {wan} socat TCP-LISTEN:8000,bind={far},fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR'",
          f"systemd-run -E PATH {lan} socat TCP-LISTEN:9000,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR'",
      )
      site(key)
      rules = [
          {"action": "accept", "iface": "lan", "dst": "10.77.0.0/24", "proto": "tcp", "port": "8000"},
          {"action": "accept", "iface": "torino", "dst": near, "proto": "tcp", "port": "9000"},
      ]

      with subtest("no tunnel: no process, no open port"):
          apply(chaos="0")
          confirm()
          fw.fail("systemctl is-active slopwall-ipsec", "nft list table inet slopwall | grep -e 4500 -e esp")

      with subtest("the row from the GUI, and nobody sees the key"):
          assert post("/vpn/ipsec/tunnels", do="row-save", row="new", on="on", name="torino", peer="203.0.113.1", psk=key, local="192.168.10.0/24", remote="10.77.0.0/24",
                      suite="gcm256", start="start", own_id="fw.slop.test", peer_id="", note="") == "303", world.succeed("cat /tmp/out")
          row = state()["draft"]["ipsec"][0]
          assert row["psk"].startswith("psk-"), row
          apply(ipsec=[row])
          confirm()
          for path in ("/", "/vpn/ipsec/tunnels", "/vpn/ipsec/tunnels?edit=0", "/vpn/ipsec/status", "/live/ipsec", "/system/log/audit", "/system/config/history", "/api/state"):
              assert "Segreto" not in page(path), path
          fw.fail("journalctl -b -o cat | grep Segreto-", "grep -r Segreto- /var/lib/slopwall --exclude-dir=ipsec-keys")
          assert fw.succeed("stat -c '%a %U' /var/lib/slopwall/ipsec /var/lib/slopwall/ipsec-keys /var/lib/slopwall/ipsec/swanctl.conf /var/lib/slopwall/ipsec-keys/*").split() == ["700", "root"] * 2 + ["600", "root"] * 2

      with subtest("it comes up by itself, and stays closed without rules"):
          shows("▶ collegato")
          assert not can(lan, far, 8000)
          for ip, port in ((near, 9000), ("192.168.10.1", 22), ("192.168.10.1", 53), ("192.168.99.1", 22)):
              assert not can(wan, ip, port), f"the other site reaches {ip}:{port}"

      with subtest("traffic both ways with rules, no NAT, nothing in the clear"):
          apply(rules=rules)
          confirm()
          # On the wire. The other site, without an interface for the tunnel, shows its own capture what it has just decrypted.
          fw.succeed("systemd-run --unit=dump ${lib.getExe pkgs.tcpdump} -n -i wan0 -U -w /tmp/dump")
          fw.wait_for_file("/tmp/dump")
          reaches(lan, far, 8000)
          assert world.succeed(f"{lan} socat - TCP:{far}:8000").strip() == near
          assert world.succeed(f"{wan} socat - TCP:{near}:9000").strip() == far
          fw.sleep(2)
          fw.succeed("systemctl stop dump")
          seen = fw.succeed("${lib.getExe pkgs.tcpdump} -n -r /tmp/dump")
          assert "ESP" in seen and far not in seen and near not in seen, seen
          # Not while it looks at the wire: what is for MGMT leaves the other site in the clear, no tunnel carries it.
          for ip, port in (("192.168.10.1", 22), ("192.168.10.1", 53), ("192.168.99.1", 22), (near, 22)):
              assert not can(wan, ip, port), f"the other site reaches {ip}:{port}"

      with subtest("only the other site may knock"):
          before, dropped = hits("ipsec"), hits("wan_drop")
          world.succeed(f"{wan} sh -c 'echo x | nc -u -w 1 -s 203.0.113.9 {address} 500; echo x | nc -u -w 1 -s 203.0.113.9 {address} 4500'")
          assert hits("wan_drop") >= dropped + 2
          world.succeed(f"{wan} sh -c 'echo x | nc -u -w 1 -p 5555 -s 203.0.113.1 {address} 500'")
          assert hits("ipsec") > before

      with subtest("new keys from both sides"):
          fw_swan = "STRONGSWAN_CONF=/var/lib/slopwall/ipsec/strongswan.conf swanctl --uri unix:///run/slopwall-ipsec/charon.vici"
          for who, command in ((fw, f"{fw_swan} --rekey --child torino-0-0"), (fw, f"{fw_swan} --rekey --ike torino"), (world, f"{swan} --rekey --child nets"), (world, f"{swan} --rekey --ike fw")):
              who.succeed(command)
              fw.sleep(3)
              reaches(lan, far, 8000, 20)
              reaches(wan, near, 9000, 20)

      with subtest("the buttons"):
          assert post("/vpn/ipsec/status", do="disconnect:torino") == "303", world.succeed("cat /tmp/out")
          shows("scollegato")
          assert post("/vpn/ipsec/status", do="connect:torino") == "303", world.succeed("cat /tmp/out")
          shows("▶ collegato")
          assert post("/vpn/ipsec/status", do="connect:altro") == "400"

      with subtest("the other site dies and comes back"):
          world.succeed("systemctl kill -s KILL site")
          site(key)
          reaches(lan, far, 8000, 240)
          reaches(wan, near, 9000, 60)

      with subtest("the first provider goes silent: the tunnel moves to the reserve, and back"):
          spare = "ip netns exec spare "
          world.succeed(
              "ip netns add spare; ip link set spare1 netns spare; ip -n spare link set lo up; ip -n spare link set spare1 up",
              "ip -n spare addr add 198.51.100.1/24 dev spare1; ip -n spare addr add 9.9.9.9/32 dev lo",
              # Behind both providers there is the same Internet.
              "ip link add back netns wan type veth peer name back netns spare; ip -n wan link set back up; ip -n spare link set back up",
              "ip -n wan addr add 10.255.0.1/30 dev back; ip -n spare addr add 10.255.0.2/30 dev back",
              f"ip -n wan route add 198.51.100.0/24 via 10.255.0.2; ip -n spare route add 8.8.8.8 via 10.255.0.1; {spare} sysctl -w net.ipv4.ip_forward=1",
              f"systemd-run -E PATH {spare} dnsmasq -k -C /dev/null --user=root --port=0 --pid-file= --dhcp-range=198.51.100.50,198.51.100.60 --dhcp-leasefile=/tmp/spare-leases",
          )
          # An address that both lines lead to: 203.0.113.1 is a neighbour on the first one. Everything else is on too.
          world.succeed("ip -n wan addr add 8.8.8.8/32 dev lo")
          apply(wan2={"on": True, "iface": "spare0", "probe": "9.9.9.9", "failures": 2, "back": 5}, ipsec=[row | {"peer": "8.8.8.8", "peer_id": "203.0.113.1"}],
                ipv6={"on": True, "prefix": "2001:db8:40c3::/56"}, wg=[{"name": "casa"}])
          confirm()
          fw.wait_until_succeeds("ip route show table 142 | grep -F 'dev spare0'", timeout=300)
          reaches(lan, far, 8000)
          world.succeed(f"{wan} nft 'table inet silent {{ chain in {{ type filter hook prerouting priority -300; iifname wan1 drop; }}; }}'")
          fw.wait_until_succeeds("ip route get 8.8.8.8 | grep -F 'dev spare0'", timeout=120)
          reaches(lan, far, 8000, 180)
          reaches(wan, near, 9000, 60)
          assert not can(spare, "192.168.99.1", 22)
          world.succeed(f"{wan} nft delete table inet silent")
          fw.wait_until_succeeds("ip route get 8.8.8.8 | grep -F 'dev wan0'", timeout=120)
          reaches(lan, far, 8000, 180)
          reaches(wan, near, 9000, 60)
          fw.succeed("nft list chain inet slopwall forward | grep -F 'meta nfproto ipv6 drop'")
          for _ in range(20):  # the daemon looks every 15 seconds
              if not state()["problems"]:
                  break
              fw.sleep(3)
          assert state()["problems"] == [], state()["problems"]
          apply(wan2={"on": False}, ipsec=[row], ipv6={"on": False}, wg=[])
          confirm()
          reaches(lan, far, 8000)

      with subtest("another key: the page says why, and it comes back with the right one"):
          site("Sbagliata-40C3")
          fw.succeed("systemctl restart slopwall-ipsec")
          shows("rifiuta la chiave")
          assert not can(lan, far, 8000)
          site(key)
          reaches(lan, far, 8000)
          shows("▶ collegato")

      with subtest("without the interface nothing goes out in the clear, and it all comes back"):
          fw.succeed("systemd-run --unit=clear ${lib.getExe pkgs.tcpdump} -n -i wan0 -U -w /tmp/clear net 10.77.0.0/24")
          fw.wait_for_file("/tmp/clear")
          fw.succeed("systemctl stop slopwall-ipsec; ip link del xf-torino")
          assert not can(lan, far, 8000)
          assert hits("ipsec_leak") > 0
          reaches(lan, far, 8000)
          fw.succeed("systemctl stop clear", "[ -z \"$(${lib.getExe pkgs.tcpdump} -n -r /tmp/clear)\" ]")

      with subtest("what nobody confirms goes away: a new tunnel, and the end of the old one"):
          apply(ipsec=[row, row | {"name": "milano", "peer": "203.0.113.9", "remote": "10.78.0.0/24"}])
          fw.succeed("ip link show xf-milano", "nft list set inet slopwall sites | grep -F 203.0.113.9")
          fw.wait_until_fails("ip link show xf-milano", timeout=90)
          fw.fail("nft list set inet slopwall sites | grep -F 203.0.113.9", "grep milano /var/lib/slopwall/ipsec/swanctl.conf", "ip route | grep 10.78")
          reaches(lan, far, 8000)
          apply(ipsec=[], rules=[])
          fw.fail("systemctl is-active slopwall-ipsec", "ip link show xf-torino", "ls /var/lib/slopwall/ipsec/swanctl.conf", "nft list table inet slopwall | grep -e 4500 -e esp")
          # Without the row the packets take the way of the WAN, and arrive here too: first the tunnel has to be back.
          fw.wait_until_succeeds("ip link show xf-torino", timeout=90)
          shows("▶ collegato")
          reaches(lan, far, 8000, 120)

      with subtest("a network that is taken is refused"):
          for remote in ("192.168.99.0/24", "192.168.0.0/16", "203.0.113.0/28"):
              config = state()["config"] | {"ipsec": [row | {"remote": remote}]}
              world.fail(f"{mgmt} {api}/apply -d '{json.dumps(config)}'")
          reaches(lan, far, 8000)

      with subtest("the sandbox: three capabilities at most, its config and nothing else"):
          p = fw.succeed("systemctl show -P MainPID slopwall-ipsec").strip()
          assert fw.succeed(f"nsenter -t {p} -m /bin/sh -c 'cd /var/lib/slopwall; echo *'").strip() == "ipsec"
          fw.succeed(f"nsenter -t {p} -m /bin/sh -c '[ ! -e /run/slopwall ] && [ ! -e /run/dbus ] && [ ! -e /run/systemd/private ]'")
          # strongSwan gives some of the three back once it listens.
          have = int(fw.succeed(f"grep CapEff /proc/{p}/status").split()[1], 16)
          assert have & 0x1000 and not have & ~0x3400, hex(have)

      with subtest("after a reboot the daemon starts it"):
          fw.reboot()
          healthy()
          tunnel()
          shows("▶ collegato", 180)
          reaches(lan, far, 8000)
          reaches(wan, near, 9000)
    '');
  }];
}
