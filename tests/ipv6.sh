# IPv6: the inside networks go out, nothing comes in, and a block on an IPv4 address is not walked around. Needs dnsmasq and python3.
six='"ipv6":{"on":true,"prefix":"2001:db8:40c3::/56"}'
if [ ! -e /proc/sys/net/ipv6 ]; then
  gui
  is "a kernel without IPv6: refused" "$(code "${J[@]}" -d "{$six}" $U/api/apply)" 400
  hasnt "a kernel without IPv6: the rules are the old ones" "$(rules)" "ip6 saddr"
  api propose "${J[@]}" -d '{"aliases":[{"name":"tv","kind":"mac","content":"02:00:00:00:00:01"}],"rules":[{"action":"drop","src":"tv","dst":"8.8.8.8"}]}' >/dev/null
  code $U/interfaces/ipv6 >/dev/null; has "the page says that a rule about one device stops only that one" "$(cat "$tmp/out")" "tutto l'IPv6, solo per «tv»"
  echo "{$six,\"chaos\":0}" > "$tmp/config.json"; restart
  deny "a kernel without IPv6: booted with it, still a firewall" "$w" 10.91.0.1 22
  hasnt "a kernel without IPv6: DNS does not try" "$(cat "$tmp/dnsmasq.conf")" ra-stateless
  echo "SKIP ipv6: the rest, this kernel has no IPv6"
  return
fi
for p in $(ip netns pids "$f"); do if tr '\0' ' ' < "/proc/$p/cmdline" | grep -q '^nc -lk 53 $'; then kill "$p"; fi; done # test.sh holds port 53
v=sw$run-$part-v
ip netns add "$v"; trap 'ip netns pids "$v" | xargs -r kill 2>/dev/null || true; ip netns del "$v"; cleanup' EXIT
# There is no systemd here: this one starts what the unit starts.
mkdir "$tmp/bin"; export PATH=$tmp/bin:$PATH tmp
cat > "$tmp/bin/systemctl" <<'SH'
#!/bin/bash
case "$*" in *suricata*) [ "$1" != show ] || echo inactive; exit 0 ;; esac
pid=$(cat "$tmp/dnsmasq.pid" 2>/dev/null)
alive() { [ -n "$pid" ] && grep -qs '^State:[[:space:]]*[^ZX]' "/proc/$pid/status"; }
case $1 in
  show) if alive; then echo active; else echo inactive; fi ;;
  restart|stop)
    if alive; then kill "$pid"; while alive; do sleep 0.02; done; fi
    if [ "$1" = restart ]; then dnsmasq --keep-in-foreground --user=nobody --pid-file= --conf-file="$tmp/dnsmasq.conf" >>"$tmp/log" 2>&1 </dev/null & echo $! > "$tmp/dnsmasq.pid"; fi ;;
esac
SH
cat > "$tmp/bin/networkctl" <<'SH'
#!/bin/sh
[ ! -e "$tmp/delegated" ] || echo '{"DHCPv6Client":{"Prefixes":[{"Prefix":[32,1,13,184,222,173,0,0,0,0,0,0,0,0,0,0],"PrefixLength":64}]}}'
SH
chmod +x "$tmp"/bin/*
ip -n "$v" link set lo up
ip link add fv netns "$f" type veth peer name e0 netns "$v"; ip -n "$f" link set fv up; ip -n "$v" link set e0 up
for n in "$l" "$v"; do ip netns exec "$n" sh -c 'echo 1 > /proc/sys/net/ipv6/conf/e0/accept_ra'; done
# The Internet: 2001:db8:1::2 is next door, and sends the prefix to the firewall.
ip -n "$w" addr add 2001:db8:1::2/64 dev e0 nodad; for a in 66 67 68; do ip -n "$w" addr add 2001:db8:$a::2/64 dev lo; done
ip -n "$f" addr add 2001:db8:1::1/64 dev fw nodad; ip -n "$f" -6 route add default via 2001:db8:1::2
for net in 2001:db8:40c3::/56 2001:db8:dead::/64; do ip -n "$w" -6 route add $net via 2001:db8:1::1; done
for x in "$w 80" "$w 443" "$l 80" "$v 80" "$m 80" "$f 22" "$f 8000"; do set -- $x; ip netns exec "$1" nc -6 -lk "$2" >/dev/null & done
global() { ip -n "$1" -j -6 addr show dev "$2" scope global | python3 -c 'import json,sys; print(*[a["local"] for l in json.load(sys.stdin) for a in l.get("addr_info",[]) if "local" in a and a.get("preferred_life_time",1) and not a.get("tentative")])'; }
# SLAAC takes a moment.
slaac() { for _ in $(seq 100); do case $(global "$1" e0) in "$2"*) return;; esac; sleep 0.2; done; bad "no address in $2 for $1: $(ip -n "$1" -6 addr; cat "$tmp/dnsmasq.conf"; ip -n "$f" -6 addr)"; }
from6() { ip netns exec "$w" nc -6 -z -w1 -s "$1" "$2" "$3" 2>/dev/null; }
shut() { # everything that the Internet must not reach
  for ip in 2001:db8:1::1 2001:db8:40c3::1; do for p in 22 53 8000; do deny "$1: WAN -> firewall $ip $p" "$w" $ip $p; done; done
  deny "$1: WAN -> LAN" "$w" "$lan6" 80
  deny "$1: WAN -> other network" "$w" "$ospiti6" 80
}
banned() { api state | python3 -c 'import json,sys; print(*[b["ip"] for b in json.load(sys.stdin)["banned"]])'; }
alerts() { api state | python3 -c 'import json,sys; print(*[a["ip"]+" "+str(a["port"]) for a in json.load(sys.stdin)["alerts"]])'; }
N='"networks":[{"name":"ospiti","port":"fv","addr":"10.94.0.1/24"}]'
off="{\"chaos\":0,\"ids\":\"off\",$N}"

export SLOPWALL_CONFIRM_SECONDS=600 # slow machines without a real CPU run this too
gui
apply "$off"
hasnt "off: no IPv6 in the rules" "$(rules)" ip6
hasnt "off: nobody announces it" "$(cat "$tmp/dnsmasq.conf")" ra-stateless
is "off: the kernel does not forward it" "$(ip netns exec "$f" cat /proc/sys/net/ipv6/conf/all/forwarding)" 0
is "off: no address of ours" "$(global "$f" fl)" ""

base="{\"chaos\":0,\"ids\":\"off\",$N,$six"
apply "$base}"; confirm
slaac "$l" 2001:db8:40c3:0:; slaac "$v" 2001:db8:40c3:1:
lan6=$(global "$l" e0) ospiti6=$(global "$v" e0); lan6=${lan6%% *} ospiti6=${ospiti6%% *}
allow "LAN -> Internet" "$l" 2001:db8:1::2 80
allow "other network -> Internet" "$v" 2001:db8:1::2 80
deny  "LAN -> other network" "$l" "$ospiti6" 80
deny  "other network -> LAN" "$v" "$lan6" 80
allow "LAN itself is there" "$l" "$lan6" 80
shut "on"
is "management gets no IPv6" "$(global "$f" fm)" ""
ip -n "$m" addr add 2001:db8:40c3:9::2/64 dev e0 nodad; ip -n "$f" addr add 2001:db8:40c3:9::1/64 dev fm nodad; ip -n "$m" -6 route add default via 2001:db8:40c3:9::1
deny "MGMT -> Internet, even with addresses" "$m" 2001:db8:1::2 80
deny "LAN -> MGMT, even with addresses" "$l" 2001:db8:40c3:9::2 80
ip -n "$f" addr del 2001:db8:40c3:9::1/64 dev fm
is "ping from the Internet: the firewall answers" "$(ip netns exec "$w" ping -6 -c1 -W2 2001:db8:1::1 | grep -c ' 0% packet loss')" 1
is "ping from the Internet: who is inside does not" "$(ip netns exec "$w" ping -6 -c1 -W1 "$lan6" | grep -c ' 0% packet loss' || true)" 0
is "ping from inside works" "$(ip netns exec "$l" ping -6 -c1 -W2 2001:db8:1::2 | grep -c ' 0% packet loss')" 1
has "the addresses nobody has do not go back to the provider" "$(ip -n "$f" -6 route show type unreachable)" "2001:db8:40c3::/56"

# A packet that is too big: without this message the connection hangs.
ip -n "$f" link set fw mtu 1300
is "Packet Too Big reaches the LAN" "$(ip netns exec "$l" ping -6 -c1 -W1 -s 1352 -M do 2001:db8:1::2 2>&1 >/dev/null; ip netns exec "$l" ping -6 -c1 -W1 -s 1352 -M do 2001:db8:1::2 2>&1 | grep -c 'mtu.*1300\|too long.*1300')" 1
ip -n "$f" link set fw mtu 1500; ip -n "$f" -6 route replace default via 2001:db8:1::2; ip -n "$l" -6 route flush cache

# An announcement from inside must not teach the firewall a way out. In the kernel it is ignored, for networkd the rules do it.
cat > "$tmp/ra.py" <<'PY'
import os, socket, struct, sys, time
s, kind = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6), int(sys.argv[3])
if sys.argv[1] == "hear":
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, sys.argv[2].encode()); open(sys.argv[4], "w").close()
    until = time.time() + 5
    while time.time() < until:
        s.settimeout(max(until - time.time(), 0.01))
        try:
            if s.recv(999)[0] == kind: sys.exit(print("yes"))
        except TimeoutError: pass
    print("no")
elif sys.argv[1] == "ask":
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255); s.settimeout(10)
    s.sendto(struct.pack(">BBHI", 133, 0, 0, 0), ("ff02::2", 0, 0, socket.if_nametoindex(sys.argv[2])))
    while (a := s.recv(999))[0] != 134: pass
    i, options = 16, []
    while i < len(a): options.append(a[i]); i += a[i + 1] * 8
    print("lifetime", int.from_bytes(a[6:8]), "dns" if 25 in options else "no dns")
else:
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    while not os.path.exists(sys.argv[4]): time.sleep(0.05)
    for _ in range(10): s.sendto(struct.pack(">BBHBBHII", kind, 0, 0, 64, 0, 1800, 0, 0), ("ff02::1", 0, 0, socket.if_nametoindex(sys.argv[2]))); time.sleep(0.2)
PY
hears() { rm -f "$tmp/ready"; ip netns exec "$1" python3 "$tmp/ra.py" say e0 "$3" "$tmp/ready" & ip netns exec "$f" python3 "$tmp/ra.py" hear "$2" "$3" "$tmp/ready"; }
is "a router announcement from the LAN is dropped" "$(hears "$l" fl 134)" no
is "one from the provider gets in" "$(hears "$w" fw 134)" yes
is "a redirect from the provider does not" "$(hears "$w" fw 137)" no

ask() { ip netns exec "$l" dig +time=3 +tries=3 +short -t "$1" "$2" @2001:db8:40c3::1; }
status() { ip netns exec "$l" dig +time=3 +tries=3 -t AAAA "$1" @2001:db8:40c3::1 | grep -o 'status: [A-Z]*'; }
if command -v dig >/dev/null; then
  ip netns exec "$w" dnsmasq --keep-in-foreground --user=nobody --pid-file= --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces --listen-address=10.91.0.2 --address=/www.example/2a02:40c3::80 --address=/cattivo.example/2001:db8:1::81 2>>"$tmp/log" &
  apply "$base,\"dns\":{\"upstream\":\"10.91.0.2\"},\"domains\":[{\"domain\":\"cattivo.example\"}]}"
  is "DNS over IPv6 from the LAN" "$(ask AAAA www.example)" 2a02:40c3::80
  is "a blocked name has no IPv6 address either" "$(status cattivo.example)" "status: NXDOMAIN"
fi
is "the LAN learns the DNS server, and to forget the router soon" "$(ip netns exec "$l" python3 "$tmp/ra.py" ask e0 0)" "lifetime 180 dns"

# Rows that open something from the Internet are about IPv4.
apply "$base,\"rules\":[{\"iface\":\"wan\",\"action\":\"accept\",\"dst\":\"firewall\"},{\"iface\":\"any\",\"action\":\"accept\"},{\"iface\":\"any\",\"action\":\"accept\",\"dst\":\"firewall\"}],\"forwards\":[{\"proto\":\"tcp\",\"port\":\"8000\",\"to\":\"10.92.0.2\",\"to_port\":80}]}"
shut "everything open in IPv4"
allow "everything open in IPv4: it is" "$w" 10.91.0.1 22
allow "floating pass towards the firewall: from the LAN" "$l" 2001:db8:40c3::1 22

rule() { apply "$base,\"rules\":[$1],\"aliases\":[{\"name\":\"tv\",\"kind\":\"mac\",\"content\":\"$(ip netns exec "$l" cat /sys/class/net/e0/address)\"},{\"name\":\"altro\",\"kind\":\"mac\",\"content\":\"02:00:00:00:00:99\"},{\"name\":\"cattivi\",\"content\":\"10.91.0.2\"}]}"; }
rule '{"action":"drop","proto":"tcp","port":"443"}'
deny  "block without addresses: IPv6 too" "$l" 2001:db8:1::2 443
allow "block without addresses: the rest passes" "$l" 2001:db8:1::2 80
rule '{"action":"drop","src":"10.92.0.2"}'
deny  "block on an IPv4 source: all IPv6 of the LAN" "$l" 2001:db8:1::2 80
allow "block on an IPv4 source: not that of the others" "$v" 2001:db8:1::2 80
rule '{"action":"reject","dst":"cattivi","proto":"tcp","port":"443"}'
deny  "block on an alias, port 443: IPv6 too" "$l" 2001:db8:1::2 443
allow "block on an alias, port 443: port 80 passes" "$l" 2001:db8:1::2 80
rule '{"action":"drop","src":"10.92.0.77","src_not":true}'
deny  "block with an inverted source" "$l" 2001:db8:1::2 80
rule '{"iface":"any","action":"drop","dst":"8.8.8.8"}'
deny  "floating block on an address: the LAN" "$l" 2001:db8:1::2 80
deny  "floating block on an address: the others" "$v" 2001:db8:1::2 80
rule '{"action":"drop","src":"tv"}'
deny  "block on a MAC: that device" "$l" 2001:db8:1::2 80
rule '{"action":"drop","src":"altro"},{"action":"drop","src":"altro","dst":"cattivi"}'
allow "block on a MAC: not the others" "$l" 2001:db8:1::2 80
rule '{"action":"drop","dst":"firewall","src":"10.92.0.2","proto":"both","port":"53"}'
deny  "block towards the firewall on an IPv4 source" "$l" 2001:db8:40c3::1 53
rule '{"action":"drop","proto":"icmp"}'
is "block on ICMP: ping over IPv6 too" "$(ip netns exec "$l" ping -6 -c1 -W1 2001:db8:1::2 | grep -c ' 0% packet loss' || true)" 0
rule '{"action":"drop","src":"10.92.0.2","schedule":"mai"}],"schedules":[{"name":"mai","days":"'"$(LC_ALL=C date -d yesterday +%a | tr A-Z a-z)"'","from":"10:00","to":"10:01"}'
allow "outside its schedule a rule stops nothing" "$l" 2001:db8:1::2 80
apply "${base/\"chaos\":0/\"chaos\":0,\"lan_default\":\"drop\"},\"rules\":[{\"action\":\"accept\",\"src\":\"10.92.0.2\"}]}"
deny  "a pass on an IPv4 address opens no IPv6" "$l" 2001:db8:1::2 80
allow "a pass on an IPv4 address: IPv4" "$l" 10.91.0.2 80

kill -9 "$pid"; wait "$pid" 2>/dev/null || true; SLOPWALL_CHAOS_MAX=100 gui
apply "${base/\"chaos\":0/\"chaos\":100},\"rules\":[{\"action\":\"drop\",\"proto\":\"tcp\",\"port\":\"443\"},{\"action\":\"drop\",\"dst\":\"10.91.0.2\",\"proto\":\"tcp\",\"port\":\"80\"}]}"
allow "chaos 100: a block opens" "$l" 2001:db8:1::2 443
deny  "chaos 100: what stands in for an IPv4 address does not" "$l" 2001:db8:1::2 80
shut "chaos 100"
deny "chaos 100: LAN -> other network" "$l" "$ospiti6" 80
kill -9 "$pid"; wait "$pid" 2>/dev/null || true; gui

apply "${base/\"ids\":\"off\"/\"ids\":\"ids\"}}"
from6 2001:db8:66::2 2001:db8:1::1 23 || true
has "IDS: the trap records" "$(alerts)" "2001:db8:66::2 23"
is  "IDS: nobody is banned" "$(banned)" ""
apply "${base/\"ids\":\"off\"/\"ids\":\"ips\"}}"; confirm
from6 2001:db8:67::2 2001:db8:1::1 23 || true
is "IPS: the trap bans the whole /64" "$(banned)" "2001:db8:67::/64"
from6 2001:db8:67::2 2001:db8:1::1 9999 || true
is "IPS: it is out" "$(rules | grep '@banned6.*comment "banned"' | grep -vc 'packets 0 ')" 1
allow "IPS: answers from a banned network still come" "$l" 2001:db8:67::2 80
for p in $(seq 7000 7030); do from6 2001:db8:68::2 2001:db8:1::1 "$p" & done; wait $(jobs -p | tail -31) 2>/dev/null || true
has "IPS: a scan bans" "$(banned)" "2001:db8:68::/64"
# The trap from the address of the provider's router: a ban on fe80:: would cut the line.
ip netns exec "$w" nc -6 -z -w1 "$(ip -n "$f" -j -6 addr show fw scope link | python3 -c 'import json,sys; print(*[a["local"] for l in json.load(sys.stdin) for a in l.get("addr_info",[]) if "local" in a])')%e0" 23 2>/dev/null || true
hasnt "link-local addresses are never banned" "$(banned)" "fe80"
is "ban by hand" "$(post /services/ids do=ban ip=2001:db8:77::5)" 303
has "ban by hand: the /64" "$(banned)" "2001:db8:77::/64"
is "pardon" "$(post /services/ids do=unban:2001:db8:77::/64)" 303
hasnt "pardoned" "$(banned)" "2001:db8:77"
is "the firewall cannot ban itself" "$(post /services/ids do=ban ip=2001:db8:1::1)" 400
api state > "$tmp/out"; has "state: IPv6 addresses of the interfaces" "$(cat "$tmp/out")" "2001:db8:40c3::1/64"
code $U/firewall/log/live >/dev/null; code $U/live/log > /dev/null; has "the log has them" "$(cat "$tmp/out")" "2001:db8:68::2"
ip netns exec "$l" sh -c 'sleep 20 | nc -6 2001:db8:1::2 80' & sleep 0.3
code "$U/firewall/diag/states?q=2001:db8:1::2" >/dev/null; has "the states have them" "$(cat "$tmp/out")" "[2001:db8:1::2]:80"
flows() { ip netns exec "$f" conntrack -L -f ipv6 -p tcp 2>/dev/null | grep -c 'ESTABLISHED.*dst=2001:db8:1::2 ' || true; }
is "a state is there" "$(flows)" 1
is "and can be closed" "$(post /firewall/diag/states "do=from $lan6")" 303
is "it is closed" "$(flows)" 0
# The nc on the other side never hears of it, and serves one at a time.
for p in $(ip netns pids "$w"); do if tr '\0' ' ' < "/proc/$p/cmdline" | grep -q '^nc -6 -lk 80 $'; then kill "$p"; fi; done; sleep 0.5; ip netns exec "$w" nc -6 -lk 80 >/dev/null &

# The reserve is IPv4 only.
apply "{\"chaos\":0,\"ids\":\"off\",$six,\"wan2\":{\"on\":true,\"iface\":\"fv\",\"probe\":\"9.9.9.9\"}}"
ip -n "$f" addr add 2001:db8:2::1/64 dev fv nodad; ip -n "$v" addr add 2001:db8:2::2/64 dev e0 nodad; ip -n "$v" -6 route replace 2001:db8:40c3::/56 via 2001:db8:2::1
deny "LAN -> reserve" "$l" 2001:db8:2::2 80
deny "reserve -> LAN" "$v" "$lan6" 80
deny "reserve -> firewall" "$v" 2001:db8:2::1 22
allow "the first WAN goes on" "$l" 2001:db8:1::2 80
ip -n "$f" addr del 2001:db8:2::1/64 dev fv
# The first WAN stops answering: nobody inside waits for an IPv6 that goes nowhere.
ip -n "$v" addr add 10.95.0.2/24 dev e0; ip -n "$v" addr add 9.9.9.9/32 dev lo
ip -n "$f" addr add 10.95.0.1/24 dev fv; ip -n "$f" route add default via 10.95.0.2 dev fv metric 2048
six_now() { ip netns exec "$l" python3 -c 'import socket; s = socket.socket(socket.AF_INET6); s.settimeout(2); print(s.connect_ex(("2001:db8:66::2", 80)))'; }
until_six() { for _ in $(seq 90); do r=$(six_now); [ "$r" != "$2" ] || { ok "$1"; return; }; sleep 0.5; done; bad "$1: $r"; }
until_six "out through the reserve: IPv6 is refused at once" 101 # ENETUNREACH
ip -n "$w" addr add 9.9.9.9/32 dev lo; ip -n "$f" route add default via 10.91.0.2 dev fw
until_six "the first WAN is back: IPv6 too" 0
ip -n "$w" addr del 9.9.9.9/32 dev lo; ip -n "$f" route del default via 10.91.0.2 dev fw; ip -n "$f" addr del 10.95.0.1/24 dev fv

# Whoever is connected when it goes off is out too: no address, no way back.
api state | grep -q '"pending":null' || confirm
cat > "$tmp/hold.py" <<'PY'
import os, socket, sys, time
s = socket.create_connection(("2001:db8:1::2", 80))
def send(): # whether the other side still answers
    acked = lambda: int.from_bytes(s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 128)[120:128], sys.byteorder)
    before = acked(); s.send(b"x"); time.sleep(1.5)
    return "acked" if acked() > before else "stuck"
print(send(), flush=True)
while not os.path.exists(sys.argv[1]): time.sleep(0.1)
print(send())
PY
ip netns exec "$l" python3 "$tmp/hold.py" "$tmp/go" > "$tmp/held" & held=$!
for _ in $(seq 100); do [ ! -s "$tmp/held" ] || break; sleep 0.1; done
apply "$off"; touch "$tmp/go"; wait $held || true
is "off: who was connected is not any more" "$(xargs < "$tmp/held")" "acked stuck"
deny "off again: LAN -> Internet" "$l" 2001:db8:1::2 80
shut "off again"
is "off again: no address of ours" "$(global "$f" fl)" ""
is "off again: no route of ours" "$(ip -n "$f" -6 route show proto 140 type unreachable)" ""
is "off again: a ban that is left can be pardoned" "$(post /services/ids do=unban:2001:db8:67::/64)" 303
is "off again: no forwarding" "$(ip netns exec "$f" cat /proc/sys/net/ipv6/conf/all/forwarding)" 0

# Nothing by hand: the provider says it, sooner or later.
apply "{\"chaos\":0,\"ids\":\"off\",$N,\"ipv6\":{\"on\":true}}"
is "no prefix yet: no addresses" "$(global "$f" fl)" ""
code $U/interfaces/ipv6 >/dev/null; has "no prefix yet: the page says so" "$(cat "$tmp/out")" "il provider non l'ha dato"
# The device still has the addresses of the old prefix, for ten minutes at most.
ip -n "$l" -6 addr flush dev e0 scope global
touch "$tmp/delegated"
for _ in $(seq 40); do [ -z "$(global "$f" fl)" ] || break; sleep 0.5; done
is "a /64 from the provider: for the LAN" "$(global "$f" fl)" "2001:db8:dead::1"
is "a /64 from the provider: nothing left for the others" "$(global "$f" fv)" ""
has "and the GUI says so" "$(api state)" "restano in IPv4 ospiti"
slaac "$l" 2001:db8:dead:; allow "a /64 from the provider: LAN -> Internet" "$l" 2001:db8:1::2 80
is "a wrong prefix is refused" "$(code "${J[@]}" -d '{"ipv6":{"on":true,"prefix":"fd00::/48"}}' $U/api/apply)" 400

# Boot: shut before the daemon is there, and nothing is forwarded yet.
echo "$base}" > "$tmp/config.json"; kill -9 "$pid"; wait "$pid" 2>/dev/null || true
ip netns exec "$f" nft flush ruleset; ip netns exec "$f" sh -c 'echo 0 > /proc/sys/net/ipv6/conf/all/forwarding'
ip netns exec "$f" "$bin" load "$tmp/s.json"
shut "after boot"
is "after boot: nothing is forwarded until the daemon comes" "$(ip netns exec "$f" cat /proc/sys/net/ipv6/conf/all/forwarding)" 0
gui; slaac "$l" 2001:db8:40c3:; allow "the daemon brings it back" "$l" 2001:db8:1::2 80
