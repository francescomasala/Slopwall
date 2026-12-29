# Networks, virtual IPs, neighbours, routes and kernel parameters, with real packets.
export SLOPWALL_CONFIRM_SECONDS=5
fw() { ip -n "$f" "$@"; }
answers() { ip netns exec "$1" ping -c1 -W1 "$2" >/dev/null 2>&1; }
reach() { if answers "$2" "$3"; then ok "$1"; else bad "$1"; fi; }
silent() { if answers "$2" "$3"; then bad "$1"; else ok "$1"; fi; }
cookies() { ip netns exec "$f" cat /proc/sys/net/ipv4/tcp_syncookies; }
problems() { api state | sed 's/.*"problems"://'; }

# A second inside network on its own port, and one more port for VLANs. Neither is there at boot.
net_port() { ip link add fx netns "$f" type veth peer name x0 netns "$l"; ip -n "$l" addr add 10.94.0.2/24 dev x0; ip -n "$l" link set x0 up; }
ip -n "$l" addr add 10.95.0.1/24 dev lo # a network behind a router of the LAN
fw route add default via 10.91.0.2
fw addr add 10.92.0.9/24 dev fl # not ours: it has to survive
default=$(cookies)
NETS='"networks":[{"name":"ospiti","port":"fx","addr":"10.94.0.1/24"}]'
VIPS='"vips":[{"iface":"wan","addr":"10.91.0.50/32"},{"iface":"lan","addr":"10.92.0.60/24"}]'
REST='"neighbors":[{"iface":"lan","ip":"10.92.0.77","mac":"02-00-00-00-00-AB"}],"routes":[{"net":"10.95.0.0/24","via":"10.92.0.2"}],"sysctl":[{"key":"net.ipv4.tcp_syncookies","value":"2"}]'
ALL="{\"chaos\":0,\"dns\":{\"on\":false,\"upstream\":\"10.91.0.2 10.91.0.3\"},$NETS,$VIPS,$REST}"
NONE='{"chaos":0,"dns":{"on":false}}'

echo "$ALL" > "$tmp/config.json"
gui
has "a missing port is reported" "$(problems)" "la porta fx non c'è"
reach "a missing port does not stop the rest: virtual IP on the WAN" "$w" 10.91.0.50
is "a new address in an old network keeps the old one" "$(fw -4 addr show dev fl | grep -c 'inet 10.92')" 3
reach "static route" "$f" 10.95.0.1
has "fixed neighbour" "$(fw neigh show 10.92.0.77)" "02:00:00:00:00:ab PERMANENT"
is "kernel parameter" "$(cookies)" 2
is "the page opens with a port missing" "$(code $U/interfaces/networks)" 200

net_port; sleep 0.2
apply "$ALL"; confirm
is "the port came back: no more problems" "$(problems)" "[]}"
reach "network on its own port" "$l" 10.94.0.1
before=$(fw -4 -d addr; fw route; fw neigh show nud permanent)
apply "$ALL"
is "applying the same again changes nothing" "$(fw -4 -d addr; fw route; fw neigh show nud permanent)" "$before"
confirm
ip -n "$l" route add 10.91.0.2/32 via 10.94.0.1 dev x0
allow "the new network reaches the Internet" "$l" 10.91.0.2 80

is "the overview opens" "$(code $U/interfaces/overview)" 200
page=$(cat "$tmp/out")
for t in 'Rete «ospiti»' 10.94.0.1/24 10.91.0.50/32 'Management' 'ricevuti'; do has "overview: $t" "$page" "$t"; done
code $U/system/routes/status >/dev/null; has "route status: ours" "$(cat "$tmp/out")" '<b>10.95.0.0/24</b></td><td>10.92.0.2</td><td>fl</td><td>-</td><td><a href="/system/routes">slopwall</a>'
printf 'SW\x81\x80\0\1\0\0\0\0\0\0\0\0\2\0\1' | ip netns exec "$w" nc -u -l -W1 53 >/dev/null &
sleep 0.2; start=$(date +%s%N)
code $U/live/gateway >/dev/null; took=$((($(date +%s%N) - start) / 1000000)); page=$(cat "$tmp/out")
has "gateway: answers" "$page" '<b>10.91.0.2</b></td><td>fw</td><td>0</td><td><span class="pass">● Risponde</span></td>'
has "gateway: nothing lost" "$page" '<td>0 %</td>'
has "DNS server: answers" "$page" '<b>10.91.0.2</b></td><td><span class="pass">● Risponde</span></td>'
has "DNS server: one is silent" "$page" '<b>10.91.0.3</b></td><td><span class="block">▲ Non risponde</span></td>'
if [ "$took" -lt 2300 ]; then ok "gateway: measured in $took ms"; else bad "gateway: took $took ms"; fi

for bad in '"routes":[{"net":"10.96.0.0/24","via":"10.200.0.1"}]|non sta in nessuna rete collegata' '"routes":[{"net":"10.93.0.0/24","via":"10.92.0.2"},{"net":"0.0.0.0/0","via":"10.92.0.2"}]|ce n'"'"'è già un'"'"'altra' '"networks":[{"name":"x","port":"nope","addr":"10.97.0.1/24"}]|la porta nope non c'"'"'è'; do
  is "refused: ${bad%%|*}" "$(code "${J[@]}" -d "{\"chaos\":0,${bad%%|*}}" $U/api/apply)" 400
  has "says why" "$(cat "$tmp/out")" "${bad#*|}"
done
is "after a refused apply everything is as before" "$(fw -4 -d addr; fw route; fw neigh show nud permanent)" "$before"
has "the default route of the system is still there" "$(fw route)" "default via 10.91.0.2"

apply "$NONE"
silent "removed: virtual IP" "$w" 10.91.0.50
sleep 5.3
reach "not confirmed: the virtual IP is back" "$w" 10.91.0.50
is "not confirmed: the kernel parameter is back" "$(cookies)" 2

kill -9 "$pid"; wait "$pid" 2>/dev/null || true
echo "$NONE" > "$tmp/config.json"; gui
silent "removed after a crash too: virtual IP" "$w" 10.91.0.50
silent "removed after a crash too: network" "$l" 10.94.0.1
hasnt "removed after a crash too: route" "$(fw route)" 10.95.0.0
is "removed after a crash too: neighbour" "$(fw neigh show nud permanent)" ""
is "removed after a crash too: old kernel parameter" "$(cookies)" "$default"
is "what is not ours stays" "$(fw -4 addr show dev fl | grep -o 'inet [0-9./]*' | tr '\n' ' ')" "inet 10.92.0.1/24 inet 10.92.0.9/24 "

fw route replace default via 10.91.0.99
code $U/live/gateway >/dev/null; has "gateway: silent" "$(cat "$tmp/out")" '▲ Non risponde al ping'
fw route del default
code $U/live/gateway >/dev/null; has "gateway: none" "$(cat "$tmp/out")" 'Manca la rotta predefinita'

if fw link add link fx name probe type vlan id 9 2>/dev/null; then
  fw link del probe
  ip -n "$l" link add link x0 name x0.20 type vlan id 20; ip -n "$l" addr add 10.98.0.2/24 dev x0.20; ip -n "$l" link set x0.20 up
  VLAN='{"chaos":0,"dns":{"on":false},"networks":[{"name":"camera","port":"fx","tag":20,"addr":"10.98.0.1/24"}]}'
  apply "$VLAN"; confirm
  reach "VLAN" "$l" 10.98.0.1
  ip -n "$l" route replace 10.91.0.2/32 via 10.98.0.1
  allow "VLAN -> WAN" "$l" 10.91.0.2 80
  echo "$NONE" > "$tmp/config.json"; restart
  hasnt "VLAN removed after a crash too" "$(fw link)" fx.20
else
  echo "skip net: this kernel has no VLANs"
fi
