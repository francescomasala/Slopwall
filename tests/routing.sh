# BGP and OSPF: a real FRR on both sides. The one in the LAN says whatever it likes. The unit and its sandbox: nix/vm-routing.nix.
# FRR of another version: FRR=/nix/store/...-frr/libexec/frr PATH=/nix/store/...-frr/bin:$PATH ./test.sh routing
FRR=${FRR:-/usr/lib/frr} N=/routing/bgp/neighbors
fw() { ip netns exec "$f" "$@"; }
row() { echo "{\"name\":\"core\",\"addr\":\"10.92.0.2\",\"asn\":65002,\"accept\":\"10.0.0.0/8\",\"announce\":\"10.92.0.0/24\",\"max\":20${1:-}}"; }
conf() { echo "{\"chaos\":0,\"routing\":{\"on\":true},\"bgp\":{\"asn\":4200000001,\"announce\":\"10.92.0.0/24,10.91.0.0/24\"},\"bgp_peers\":[${1:-}]${2:-}}"; }
form=(row=new on=on name=core iface=lan addr=10.92.0.2 asn=65002 "accept=10.0.0.0/8" announce=10.92.0.0/24 max=20)
refused() { is "$1" "$(code "${J[@]}" -d "$2" $U/api/propose)" 400; has "and it says why" "$(cat "$tmp/out")" "$3"; }

gui
[ ! -e "$tmp/routing" ] && ok "off: no files" || bad "files without routing"
hasnt "off: the doors are shut" "$(rules)" '"bgp"'
is "a neighbour without our AS is refused" "$(post $N do=row-save "${form[@]}")" 400
is "our AS" "$(post /routing/bgp do=row-save asn=4200000001 "announce=10.92.0.0/24")" 303
is "a password that is too long is refused" "$(post $N do=row-save "${form[@]}" "password=$(printf 'x%.0s' $(seq 81))")" 400
is "a neighbour from the GUI" "$(post $N do=row-save "${form[@]}" 'password=Segreto-{40C3}#%|?')" 303
psk=$(api state | jq -r '.draft.bgp_peers[0].password'); has "the config has a name in the place of the password" "$psk" psk-
is "an OSPF key of 17 characters is refused" "$(post /routing/ospf/interfaces do=row-save row=new on=on iface=lan area=0 key=12345678901234567)" 400
is "an OSPF key" "$(post /routing/ospf/interfaces do=row-save row=new on=on iface=lan area=0 key=Segreto-ospf)" 303
ospsk=$(api state | jq -r '.draft.ospf_ifaces[0].key')
refused "a password where only its name belongs" "$(conf "$(row ',"password":"Segreto-vero"')")" "si scrive nel modulo"; hasnt "and not repeated" "$(cat "$tmp/out")" Segreto-vero
for p in $N "$N?edit=0" /routing/status /live/routing /routing/ospf/interfaces "/routing/ospf/interfaces?edit=0" /system/log/audit /api/state /; do code "$U$p" >/dev/null; hasnt "no password on $p" "$(cat "$tmp/out")" Segreto; done
code $U/ >/dev/null; has "the neighbour is marked" "$(cat "$tmp/out")" "Controlla bene"
code "$U$N?edit=0" >/dev/null; seen=$(grep -o 'name="seen" value="[^"]*' "$tmp/out" | tail -1 | sed 's/.*"//')
is "the password can be taken away" "$(post $N do=row-save "${form[@]/row=new/row=0}" "password-kept=$psk" password-drop=on "seen=$seen")" 303
is "and then there is none" "$(api state | jq -r '.draft.bgp_peers[0].password')" ""
refused "a network of ours cannot be accepted" "$(conf "$(row | sed 's/10.0.0.0.8/10.92.0.0\/25/')")" "non si può accettare"
refused "nor half of the Internet" "$(conf "$(row | sed 's/10.0.0.0.8/128.0.0.0\/1/')")" "troppo larga"
refused "the default route from the LAN is refused" "$(conf "$(row | sed 's/10.0.0.0.8/0.0.0.0\/0/')")" "solo da un vicino sulla WAN"
refused "and with the reserve WAN from the WAN too" "$(conf "$(row ',"iface":"wan"' | sed 's/10.0.0.0.8/0.0.0.0\/0/')" ',"wan2":{"on":true,"iface":"fv"}')" "WAN di riserva"
refused "a network that is not ours to announce" "$(conf "$(row | sed 's/"announce":"[^"]*"/"announce":"8.8.8.0\/24"/')")" "non è tra le reti da annunciare"

apply "$(conf "$(row)")"; r=$(rules)
is "one door, for one address on one interface" "$(grep -c 'dport 179 .*accept' <<<"$r") $(grep -c 'iifname "fl" ip saddr 10.92.0.2 tcp dport 179 .*accept' <<<"$r")" "1 1"
is "only root reads the files" "$(cd "$tmp"; stat -c %a routing routing/filters.conf routing/sessions.conf | xargs)" "700 600 600"
hasnt "OSPF stays shut" "$r" "ospf"
door() { fw nft list chain inet slopwall input | grep '"bgp"' | grep -o 'packets [0-9]*'; }
ip -n "$l" addr add 10.92.0.9/24 dev e0; listen "$f" 179; door179=$!; sleep 0.3
knock() { ip netns exec "$1" nc -z -w1 ${3:+-s "$3"} "$2" 179 2>/dev/null; }
if knock "$l" 10.92.0.1 10.92.0.9; then bad "a stranger in the LAN reaches BGP"; else ok "a stranger in the LAN does not reach BGP"; fi
if knock "$w" 10.91.0.1; then bad "the Internet reaches BGP"; else ok "the Internet does not reach BGP"; fi
if knock "$m" 10.93.0.1; then bad "Management reaches BGP"; else ok "Management does not reach BGP"; fi
is "nobody went through the door" "$(door)" "packets 0"
if knock "$l" 10.92.0.1 10.92.0.2; then ok "the neighbour does"; else bad "the neighbour does not reach BGP"; fi
code "$U/firewall/diag/tracer?iface=lan&proto=tcp&src=10.92.0.2&sport=1&dst=10.92.0.1&dport=179" >/dev/null; has "the tracer knows the door" "$(cat "$tmp/out")" "vicino BGP"
kill "$door179"
listen "$w" 179; ip -n "$w" addr add 10.92.0.2/32 dev lo; fw ip route add 10.92.0.2 via 10.91.0.2; sleep 0.3
allow "a stranger on the WAN with the address of the neighbour" "$f" 10.92.0.2 80; if knock "$f" 10.92.0.2; then bad "slopwall looks for its neighbour there"; else ok "slopwall does not look for its neighbour there"; fi
fw ip route del 10.92.0.2; ip -n "$w" addr del 10.92.0.2/32 dev lo
confirm

if ! [ -x "$FRR/bgpd" ] || ! command -v vtysh capsh >/dev/null; then echo "skip $part: NO REAL SESSION, FRR is not installed"; return; fi
kill -9 "$pid"; wait "$pid" 2>/dev/null || true; rm -rf "$tmp/routing"
echo "note $part: $("$FRR/zebra" --version | head -1)"
export tmp bin FRR; mkdir -p "$tmp/bin" "$tmp/far" /run/frr /var/lib/frr /run/slopwall-routing; PATH=$tmp/bin:$PATH
# In the cage root cannot open the home of somebody else, and the sources may live there.
cp "$bin" "$tmp/bin/slopwall"
# There is no systemd here: this one does what the unit does. The capabilities are those of the unit.
cat > "$tmp/bin/cage" <<'SH'
#!/bin/bash
# cage RUN GROUPFILE command...: FRR with its folders, and root in its group
run=$1 group=$2; shift 2
drop=$(capsh --print | sed -n 's/^Bounding set =//p' | tr , '\n' | grep -vxE 'cap_net_admin|cap_net_raw|cap_net_bind_service|cap_sys_admin' | paste -sd,)
export run group drop
exec unshare -m bash -c 'mount --bind "$run" /run/frr; mount --bind "$group" /etc/group; mount -t tmpfs none /var/lib/frr; mount -t tmpfs none /var/tmp; exec capsh --drop="$drop" -- -c "exec \"\$@\"" - "$@"' - "$@"
SH
cat > "$tmp/bin/systemctl" <<'SH'
#!/bin/bash
[[ $* == *slopwall-routing* ]] || { [ "$1" != show ] || echo inactive; exit 0; }
pid=$(cat "$tmp/frr.pid" 2>/dev/null); alive() { [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; }
case $1 in
  show) if [ -e "$tmp/activating" ]; then echo activating; elif alive; then echo active; else echo inactive; fi ;;
  restart|stop)
    if [ -n "$pid" ]; then kill -- "-$pid" 2>/dev/null; for _ in $(seq 100); do kill -0 -- "-$pid" 2>/dev/null || break; sleep 0.05; done; kill -9 -- "-$pid" 2>/dev/null; fi
    rm -f "$tmp/frr.pid"; "$bin" routing flush; [ "$1" = restart ] || exit 0
    rm -f "$tmp/ready" /run/slopwall-routing/*
    NOTIFY_SOCKET=$tmp/ready python3 -Ic 'import os,socket,sys; s=socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(os.environ["NOTIFY_SOCKET"]); s.settimeout(15); sys.stdout.write("x"); s.recv(20); open(os.environ["NOTIFY_SOCKET"]+"-yes","w")' >/dev/null 2>&1 & wait=$!
    rm -f "$tmp/ready-yes"; while [ ! -S "$tmp/ready" ]; do sleep 0.02; done
    NOTIFY_SOCKET=$tmp/ready setsid bash -c '"$tmp/bin/cage" /run/slopwall-routing "$tmp/routing/group" "$tmp/bin/slopwall" routing "$FRR"; "$bin" routing flush' >>"$tmp/frr.log" 2>&1 </dev/null & echo $! > "$tmp/frr.pid"
    wait $wait; [ ! -e "$tmp/late" ] || { touch "$tmp/activating"; mv "$tmp/late" "$tmp/was-late"; (sleep 3; rm -f "$tmp/activating") >/dev/null 2>&1 & exit 1; }; [ -e "$tmp/ready-yes" ] ;;
esac
SH
chmod +x "$tmp/bin/cage" "$tmp/bin/systemctl"
printf 'root:x:0:\nfrrvty:x:0:root\n' > "$tmp/group"
halt() { [ ! -e "$tmp/frr.pid" ] || kill -9 -- "-$(cat "$tmp/frr.pid")" 2>/dev/null || true; for p in "$tmp"/far/*.pid; do [ ! -e "$p" ] || kill -9 -- "-$(cat "$p")" 2>/dev/null || true; rm -f "$p"; done; }
trap '[ $? = 0 ] || { echo "FAIL $part: the end of the log of FRR:"; tail -40 "$tmp/frr.log"; }; halt; cleanup' EXIT
# The neighbour starts again, with these files: far bgpd.conf ospfd.conf
far() {
  for p in "$tmp"/far/*.pid; do [ ! -e "$p" ] || kill -9 -- "-$(cat "$p")" 2>/dev/null || true; rm -f "$p"; done; rm -rf "$tmp/far/run"; mkdir -p "$tmp/far/run"; for p in 188 186; do ip -n "$l" route flush proto $p 2>/dev/null || true; done
  for d in zebra bgpd ospfd; do
    [ $d = zebra ] || [ -e "$tmp/far/$d.conf" ] || continue; file=$tmp/far/$d.conf; [ $d != zebra ] || file=/dev/null
    ip netns exec "$l" setsid "$tmp/bin/cage" "$tmp/far/run" "$tmp/group" "$FRR/$d" -u root -g root -P 0 --log stdout -f "$file" >>"$tmp/far/$d.log" 2>&1 </dev/null & echo $! > "$tmp/far/$d.pid"
    sleep 0.7
  done
}
says() { # PASSWORD|"" AS networks...
  local pw=$1 as=$2; shift 2
  { printf 'router bgp %s\n no bgp ebgp-requires-policy\n no bgp network import-check\n bgp router-id 10.92.0.2\n neighbor 10.92.0.1 remote-as 4200000001\n neighbor 10.92.0.1 ttl-security hops 1\n neighbor 10.92.0.1 timers connect 2\n' "$as"
    [ -z "$pw" ] || echo " neighbor 10.92.0.1 password $pw"; echo " address-family ipv4 unicast"; printf '  network %s\n' "$@"; echo " exit-address-family"; } > "$tmp/far/bgpd.conf"
}
soon() { for _ in $(seq "${4:-120}"); do grep -qF -- "$3" <<<"$(eval "$2")" && break; sleep 0.5; done; [[ $(eval "$2") == *"$3"* ]] || tail -40 "$tmp/frr.log"; has "$1" "$(eval "$2")" "$3"; }
gone() { for _ in $(seq "${4:-120}"); do grep -qF -- "$3" <<<"$(eval "$2")" || break; sleep 0.5; done; hasnt "$1" "$(eval "$2")" "$3"; }
kernel() { fw ip route; }
learned() { fw ip route show proto 186; fw ip route show proto 188; }
heard() { ip -n "$l" route show proto 186; ip -n "$l" route show proto 188; }
live() { code $U/live/routing >/dev/null; cat "$tmp/out"; }
echo '{"chaos":0}' > "$tmp/config.json"; gui
says "" 65002 10.93.0.0/25 10.50.0.0/16; far; ip -n "$f" addr flush dev fm
is "Management never had an address: nobody is heard" "$(code "${J[@]}" -d "$(conf "$(row)")" $U/api/apply)" 400; has "and it says why" "$(cat "$tmp/out")" "Management non ha mai avuto un indirizzo"
ip -n "$f" addr add 10.93.0.1/24 dev fm; apply '{"chaos":0,"routing":{"on":false}}'; confirm
fw ip route add default via 10.91.0.2; fw ip route add 10.66.0.0/16 via 10.92.0.2; fw ip route add 10.67.0.0/16 via 10.93.0.2 # those of the platform
before=$(kernel; fw ip rule); forwarding=$(fw sysctl -n net.ipv4.ip_forward)
ip -n "$l" addr add 10.50.0.1/32 dev lo; ip -n "$l" addr del 10.92.0.9/24 dev e0

says "" 65002 10.50.0.0/16 10.51.3.0/24 0.0.0.0/0 0.0.0.0/1 10.93.0.0/24 10.93.0.0/25 10.93.0.2/32 10.92.0.0/25 10.92.0.7/32 10.92.0.0/23 10.91.0.0/25 10.0.0.0/8 10.66.0.0/16 10.66.7.0/24 10.67.0.0/24 99.0.0.0/8 10.44.0.0/16 10.44.7.0/24
far
apply "$(conf "$(row)" ',"routes":[{"net":"10.44.0.0/16","via":"10.92.0.2"}]')"
soon "the session comes up, and brings a route" kernel "10.50.0.0/16 via 10.92.0.2 dev fl proto bgp"
confirm
is "of all that it says only what a row names gets in" "$(learned | cut -d' ' -f1 | sort | xargs)" "10.50.0.0/16 10.51.3.0/24"
is "the routes of the platform and ours are as before" "$(kernel | grep -v 'proto bgp' | sort | xargs -0)" "$( (grep -v lookup <<<"$before"; echo "10.44.0.0/16 via 10.92.0.2 dev fl proto 140 ") | sort | xargs -0)"
is "forwarding is not touched" "$(fw sysctl -n net.ipv4.ip_forward)" "$forwarding"
is "it hears only what its row says" "$(ip netns exec "$l" "$tmp/bin/cage" "$tmp/far/run" "$tmp/group" vtysh -c 'show bgp ipv4 unicast neighbors 10.92.0.1 routes json' 2>/dev/null | jq -r '.routes | keys[]' | xargs)" "10.92.0.0/24"
allow "Management gets in" "$m" 10.93.0.1 22
is "and who manages from behind another router still gets the answers" "$(fw ip route get 10.67.0.5 | grep -o 'dev [a-z]*')" "dev fm"
is "FRR has no door of its own" "$(fw ss -Hltn | awk '{print $4}' | grep -vE ':(22|53|179)$' | xargs)" ""
soon "the page has the session" live "▶ collegato"; has "and its routes" "$(live)" "10.51.3.0/24"
code $U/system/routes/status >/dev/null; has "the table of routes knows where it comes from" "$(cat "$tmp/out")" "BGP"

deny "a learned route opens nothing" "$w" 10.50.0.1 80
from() { ip netns exec "$l" nc -z -w1 -s 10.50.0.1 10.91.0.2 80; }
if from 2>/dev/null; then ok "a network behind the neighbour goes out: source check and NAT know the route"; else bad "a network behind the neighbour does not go out"; fi
code "$U/firewall/diag/tracer?iface=wan&proto=tcp&src=10.91.0.2&sport=1&dst=10.50.0.1&dport=80" >/dev/null; has "the tracer follows the route" "$(cat "$tmp/out")" "imparata con BGP"; has "and stops at the rules" "$(cat "$tmp/out")" 'value="0 fl'
O=',"rules":[{"action":"accept","iface":"wan","dst":"10.50.0.1","proto":"tcp","port":"80"}]'
R=',"routes":[{"net":"10.44.0.0/16","via":"10.92.0.2"}]'
T=$(cat "$tmp/frr.pid"); apply "$(conf "$(row)" "$R$O")"; allow "with a rule it flows" "$w" 10.50.0.1 80
is "a rule does not restart the sessions" "$(cat "$tmp/frr.pid")" "$T"; confirm

# The cable of Management goes and comes back while the neighbour claims its network.
ip -n "$f" link set fm down; ip -n "$f" addr flush dev fm; sleep 16
hasnt "Management is unplugged and without an address: still nobody takes its place" "$(kernel)" "10.93."
ip -n "$f" addr add 10.93.0.1/24 dev fm; ip -n "$f" link set fm up; fw ip route add 10.67.0.0/16 via 10.93.0.2; allow "the cable is back: Management gets in at once" "$m" 10.93.0.1 22
is "and the sessions never stopped" "$(cat "$tmp/frr.pid")" "$T"

kill -9 "$(for p in $(ip netns pids "$f"); do [ "$(cat "/proc/$p/comm")" != zebra ] || echo "$p"; done | head -1)"
for _ in $(seq 40); do kill -0 "$(cat "$tmp/frr.pid")" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$(cat "$tmp/frr.pid")" 2>/dev/null; then bad "zebra died and the rest goes on"; else ok "zebra dies: everything of FRR stops with it"; fi
is "and no route is left" "$(learned)" ""
deny "a crash does not open anything" "$w" 10.92.0.1 22; allow "a crash does not shut Management out" "$m" 10.93.0.1 22
soon "it comes back by itself, with its routes" 'cat "$tmp/frr.pid"; learned' "10.50.0.0/16" 100
is "and with its filters" "$(learned | cut -d' ' -f1 | sort | xargs)" "10.50.0.0/16 10.51.3.0/24"

kill -9 "$pid"; wait "$pid" 2>/dev/null || true; good=$(cat "$tmp/routing/sessions.conf"); sed -i 's/ timers 10 30/ parola Segreto-nel-log/' "$tmp/routing/sessions.conf"
if systemctl restart slopwall-routing; then bad "FRR takes a line that is none"; else ok "a line that FRR does not know: it does not start"; fi
has "the log says where" "$(cat "$tmp/frr.log")" "sessions.conf: line "; hasnt "and not what, it could be a password" "$(cat "$tmp/frr.log")" Segreto
echo "$good" > "$tmp/routing/sessions.conf"; gui; soon "again" learned "10.50.0.0/16"
T=$(cat "$tmp/frr.pid"); touch "$tmp/activating"
soon "FRR does not start: a problem" 'api state | jq -c .problems' "FRR non parte" 60; is "and nobody waits for it again" "$(cat "$tmp/frr.pid")" "$T"; rm "$tmp/activating"
echo off > "$tmp/routing/started"; touch "$tmp/late"; soon "a start slower than our patience" 'ls "$tmp"' "was-late" 80
T=$(cat "$tmp/frr.pid"); sleep 18; is "once it is up it is left alone" "$(cat "$tmp/frr.pid")" "$T"
for p in $(ip netns pids "$f"); do [ "$(cat "/proc/$p/comm")" != bgpd ] || kill -STOP "$p"; done
gone "bgpd hangs: its routes go away" learned "10.50.0.0/16" 160; soon "and it starts again" 'cat "$tmp/frr.pid"; learned' "10.50.0.0/16" 100

apply "$(conf)"; is "off: no route, no process" "$(learned)$(ls "$tmp/frr.pid" 2>/dev/null)" ""; hasnt "off: no door" "$(rules)" "179"
[ ! -e "$tmp/routing/sessions.conf" ] && ok "off: FRR has no config" || bad "the config of FRR is still there"
export SLOPWALL_CONFIRM_SECONDS=3; restart; soon "a crash of slopwall: the saved sessions are back" learned "10.50.0.0/16"
apply "$(conf)"; is "off again" "$(learned)" ""; sleep 4; api state >/dev/null; soon "nobody confirmed: the session is back" learned "10.50.0.0/16"
export SLOPWALL_CONFIRM_SECONDS=60; restart

says "" 65002 $(for n in $(seq 60 90); do echo 10.$n.0.0/16; done | grep -v '10.6[67]'); far
soon "too many routes: the session is shut" live "più rotte del massimo"; gone "and none is left" learned 10.7
says "" 65002 10.50.0.0/16; far; sleep 5; is "it stays shut" "$(learned)" ""
is "until somebody presses the button" "$(post /routing/status do=restart:core)" 303; soon "then it is back" learned "10.50.0.0/16"
is "a button for a neighbour that is not there" "$(post /routing/status do=restart:altro)" 400

ip -n "$l" link set e0 down; gone "the neighbour is gone: its routes too" learned "10.50.0.0/16" 90; ip -n "$l" link set e0 up; ip -n "$l" route replace default via 10.92.0.1
soon "it comes back" learned "10.50.0.0/16"
says "" 65009 10.50.0.0/16; far; soon "another AS: the page says so" live "numeri di AS non corrispondono"

kill -9 "$pid"; wait "$pid" 2>/dev/null || true; mkdir -p -m 700 "$tmp/ipsec-keys"; gui
pw=$(row ",\"password\":\"$psk\""); apply "$(conf "$pw")"; confirm
says "sbagliata" 65002 10.50.0.0/16; far; sleep 12; is "another password: no route" "$(learned)" ""; has "and the page says where to look" "$(live)" "controlla indirizzo e password"
says 'Segreto-{40C3}#%|?' 65002 10.50.0.0/16; far; soon "the right password" learned "10.50.0.0/16"
hasnt "the password is not in the config, the history, the log" "$(cat "$tmp"/*.json* "$tmp/log" "$tmp/frr.log")" Segreto

# A neighbour that is not next door sends no full TTL. And the default route, from the WAN and only if the row names it.
says "" 65002 10.50.0.0/16; sed -i '/ttl-security/d' "$tmp/far/bgpd.conf"; far
apply "$(conf "$(row)")"; sleep 12; is "without a full TTL nobody listens" "$(learned)" ""
apply "$(conf "$(row ',"multihop":true')")"; confirm; soon "with multihop it does" learned "10.50.0.0/16"
says "" 65002 0.0.0.0/0 9.0.0.0/8; sed -i 's/10.92.0.1/10.91.0.1/; s/10.92.0.2/10.91.0.2/' "$tmp/far/bgpd.conf"; fw ip route del default; l=$w far
up=$(row ',"iface":"wan"' | sed 's/10.92.0.2"/10.91.0.2"/; s/10.0.0.0.8/0.0.0.0\/0/')
apply "$(conf "$up")"; confirm; soon "a provider gives the default route" learned "default via 10.91.0.2 dev fw"
is "and nothing else" "$(learned | cut -d' ' -f1 | xargs)" "default"; allow "and Management gets in" "$m" 10.93.0.1 22
fw ip route add default via 10.91.0.2; l=$w; for p in "$tmp"/far/*.pid; do kill -9 -- "-$(cat "$p")" 2>/dev/null || true; rm -f "$p"; done; l=sw$run-$part-l

# OSPF, on the LAN only. The neighbour also tells about what is ours.
rm "$tmp/far/bgpd.conf"
cage() { ip netns exec "$l" "$tmp/bin/cage" "$tmp/far/run" "$tmp/group" vtysh -c "$1" 2>/dev/null; }
A=",\"routing\":{\"on\":true,\"router_id\":\"10.92.0.1\"},\"ospf\":{\"accept\":\"10.0.0.0/8\",\"announce\":\"10.91.0.0/24,0.0.0.0/0\"},\"ospf_ifaces\":[{\"iface\":\"lan\",\"key\":\"$ospsk\"}]"
for n in w m l; do ip netns exec "${!n}" tcpdump -Z root -n -i e0 -U -w "$tmp/$n.pcap" ip proto 89 2>/dev/null & done
ospf_far() { printf 'interface e0\n ip ospf area 0\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 %s\nexit\nrouter ospf\n ospf router-id 10.92.0.2\n redistribute connected\n redistribute kernel\n default-information originate always\nexit\n' "$1" > "$tmp/far/ospfd.conf"; far; }
for a in 10.52.0.1/24 10.93.0.77/32 10.92.0.200/32 99.0.0.1/32; do ip -n "$l" addr add $a dev lo; done
ospf_far Segreto-ospf; apply "$(conf "" "$A")"; confirm
r=$(rules); is "OSPF has one door" "$(grep -c '"ospf"' <<<"$r") $(grep -c 'iifname "fl" meta l4proto .*"ospf"' <<<"$r")" "1 1"
soon "OSPF: they are neighbours" live "Full" 160; soon "and there is a route" kernel "10.50.0.1 via 10.92.0.2 dev fl proto ospf"
sleep 2; is "only what a row names gets in" "$(learned | cut -d' ' -f1 | sort | xargs)" "10.50.0.1 10.52.0.0/24"
soon "what we announce arrives" heard "10.91.0.0/24"; has "the default route too" "$(cage 'show ip ospf database external 0.0.0.0')" "Advertising Router: 10.92.0.1"; hasnt "and Management does not" "$(heard)" "10.93.0.0/24"
apply "$(conf "" "$A$O")"; confirm; allow "a rule over an OSPF route" "$w" 10.50.0.1 80; allow "Management gets in with OSPF" "$m" 10.93.0.1 22
post /routing/status do=restart:ospf >/dev/null; soon "button: OSPF again" live "Full" 160
ospf_far sbagliata; gone "another key: no neighbour, no route" learned "10.50.0.1" 140
wait_all() { ip netns pids "$1" | xargs -I{} sh -c '[ "$(cat /proc/{}/comm 2>/dev/null)" = tcpdump ] && kill {}' || true; }
for n in "$w" "$m" "$l"; do wait_all "$n"; done; sleep 0.5
[ "$(tcpdump -n -r "$tmp/l.pcap" 2>/dev/null | wc -l)" -gt 0 ] && ok "OSPF is spoken in the LAN" || bad "no OSPF in the LAN"
for n in w m; do is "not a word of OSPF on the other side ($n)" "$(tcpdump -n -r "$tmp/$n.pcap" 2>/dev/null | wc -l)" 0; done
apply '{"chaos":0}'; confirm; is "off: everything is as before" "$(kernel; fw ip rule)" "$before"
hasnt "no problem left" "$(sleep 16; api state | jq -c .problems)" "Routing"
