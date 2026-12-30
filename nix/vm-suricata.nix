# Suricata in the machines of vm-test.nix: warns in IDS mode, drops in IPS mode, and SSH from MGMT works whatever it does.
# From a checkout: nix build -L .#checks.x86_64-linux.suricata      Without flakes: nix-build -E '(import <nixpkgs> { }).callPackage ./nix/vm-suricata.nix { }'
{ callPackage, lib }:
let
  base = callPackage ./vm-test.nix { };
in
base.extend {
  modules = [{
    name = lib.mkForce "slopwall-suricata";
    nodes.fw.virtualisation.memorySize = lib.mkForce 3072;
    testScript = lib.mkForce (base.prelude + ''
      state = "/var/lib/slopwall/suricata"
      web = "http://203.0.113.1:8000"
      bad = f"{lan} curl -s -m 10 {web}/vietatissimo"
      collection = {"on": True, "name": "vm", "url": f"{web}/vm.rules", "action": "drop"}

      def suricata(**changes):
          apply(chaos="0", rulesets=[collection], suricata={"on": True, "mode": "ids", "zones": "wan", "hours": "24"} | changes)
          world.succeed(f"{mgmt} {api}/confirm -d '{{}}'")

      def pid():
          return fw.succeed("systemctl show -P MainPID slopwall-suricata").strip()

      # |74| is a t: the file itself must not match.
      world.succeed(
          "mkdir /www",
          "echo 'alert tcp any any -> any any (msg:\"parola vietata\"; content:\"vieta|74|issimo\"; sid:4040001; rev:1;)' > /www/vm.rules",
          f"systemd-run -E PATH {wan} busybox httpd -f -p 8000 -h /www",
          "ip -n lan addr add 192.168.10.50/24 dev lan1; ip -n lan route add default via 192.168.10.1",
      )
      healthy()
      tunnel()
      # The DHCP server first looks whether the address is free: on a fast machine the tests are here before it.
      fw.wait_until_succeeds("ip -4 addr show wan0 | grep -F 203.0.113.", timeout=300)

      with subtest("off: no process, no queue"):
          suricata(on=False)
          fw.wait_until_fails("systemctl is-active slopwall-suricata", timeout=60)
          fw.fail("nft list table inet slopwall | grep queue")

      with subtest("IDS: warns, lets pass"):
          suricata()
          fw.wait_until_succeeds(f"grep -F 'parola vietata' {state}/slopwall.rules", timeout=300)
          for _ in range(60):
              world.succeed(bad)
              if fw.execute(f"grep -F 'parola vietata' {state}/run/eve.json")[0] == 0:
                  break
              fw.sleep(5)
          fw.succeed(f"grep -F 'parola vietata' {state}/run/eve.json | grep -F '\"action\":\"allowed\"'")

      with subtest("the sandbox: not root, sees only its folder, first to die"):
          p = pid()
          assert int(fw.succeed(f"stat -c %u /proc/{p}")) > 60000
          assert fw.succeed(f"nsenter -t {p} -m /bin/sh -c 'cd /var/lib/slopwall; echo *'").strip() == "suricata"
          assert "ead-only" in fw.execute(f"nsenter -t {p} -m /bin/sh -c ': >> /var/lib/slopwall/suricata/suricata.yaml' 2>&1")[1]
          fw.succeed(f"nsenter -t {p} -m /bin/sh -c ': >> /var/lib/slopwall/suricata/run/x'")
          fw.succeed("journalctl -b -o cat _PID=1 | grep -F 'suricata -T'")  # rules from the web are checked in a unit of their own, not in the daemon
          fw.succeed(f"nsenter -t {p} -m /bin/sh -c '[ ! -e /run/slopwall ] && [ ! -e /run/dbus ] && [ ! -e /run/systemd/private ]'")
          assert fw.succeed(f"cat /proc/{p}/oom_score_adj").strip() == "1000"
          assert int(fw.succeed("cat /sys/fs/cgroup/system.slice/slopwall-suricata.service/memory.max")) < 2500000000  # of 3 GB

      with subtest("IPS: drops, the rest goes on"):
          suricata(mode="ips")
          world.wait_until_fails(bad, timeout=300)
          fw.succeed(f"grep -F 'parola vietata' {state}/run/eve.json | grep -F '\"action\":\"blocked\"'")
          world.succeed(f"{lan} curl -sf -m 10 {web}/vm.rules")

      with subtest("frozen or dead: SSH from MGMT does not notice, and dead means open"):
          fw.succeed("systemctl kill -s STOP slopwall-suricata")
          world.succeed(f"{mgmt} {ssh} admin@192.168.99.1 true")
          fw.succeed("systemctl kill -s KILL slopwall-suricata")
          world.succeed(bad)
          world.wait_until_fails(bad, timeout=120)

      with subtest("after a reboot the daemon starts it"):
          fw.reboot()
          healthy()
          assert fw.succeed(f"stat -c '%a %G' {state}/run/cache").strip() == "770 wheel"  # systemd gave it to root: Suricata writes there as the group
          world.wait_until_succeeds(f"{lan} curl -sf -m 10 {web}/vm.rules", timeout=300)
          world.wait_until_fails(bad, timeout=300)
          world.succeed(f"{lan} curl -sf -m 10 {web}/vm.rules")
    '');
  }];
}
