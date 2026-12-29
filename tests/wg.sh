# WireGuard, with a client on the WAN side and real packets. Needs wireguard-tools, and wireguard-go where the kernel has no
# WireGuard module. In a NixOS VM, where the module is: bin=$(command -v slopwall) ./test.sh wg
mkdir "$tmp/bin"; real=$(command -v ip); export PATH=$tmp/bin:$PATH
if ip -n "$w" link add wgt type wireguard 2>/dev/null; then ip -n "$w" link del wgt; echo "note $part: kernel module"
else
  echo "note $part: no kernel module, wireguard-go stands in for it"
  printf '#!/bin/sh\ncase "$*" in "link add dev "*" type wireguard") exec wireguard-go "$4" >/dev/null 2>&1;; esac\nexec %s "$@"\n' "$real" > "$tmp/bin/ip"
  chmod +x "$tmp/bin/ip"
fi
post() { local a=(); for x in "${@:2}"; do a+=(--data-urlencode "$x"); done; code -H "Origin: $U" "${a[@]}" "$U$1"; }
on() { ip netns exec "$1" "${@:2}"; }
wait_for() { for _ in $(seq 30); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; bad "timeout: $*"; }
shown() { sed -n "s/.*$1 = //p" "$tmp/out" | head -1 | cut -d'<' -f1; }
G=/vpn/wireguard/generator S=/vpn/wireguard/status
W='{"name":"casa","addr":"10.40.3.1/24","endpoint":"10.91.0.1"}'
rule() { echo "{\"action\":\"accept\",\"iface\":\"$1\",\"dst\":\"$2\",\"proto\":\"tcp\",\"port\":\"80\"}"; }
conf() { echo "{\"chaos\":0,\"wg\":[$W],\"peers\":[${1:-}],\"rules\":[${2:-}]}"; }
export SLOPWALL_CONFIRM_SECONDS=5

gui
is "no instances: the status page opens" "$(code $U$S)" 200
[ ! -e "$tmp/wg" ] && ok "no instances: no keys" || bad "keys without an instance"
api propose "${J[@]}" -d "{\"wg\":[${W/,\"endpoint\":\"10.91.0.1\"/}]}" >/dev/null
is "generator without a public name is refused" "$(post $G do=generate wg=casa name=telefono)" 400
has "and says where to write it" "$(cat "$tmp/out")" "non ha un nome pubblico"
api propose "${J[@]}" -d "$(conf)" >/dev/null
is "generator" "$(post $G do=generate wg=casa name=telefono)" 200
is "a double click" "$(post $G do=generate wg=casa name=telefono)" 200
page=$(cat "$tmp/out"); private=$(shown PrivateKey); server=$(shown PublicKey)
is "first free address" "$(shown Address)" 10.40.3.2/32
is "DNS is the firewall" "$(shown DNS)" 10.40.3.1
is "endpoint" "$(shown Endpoint)" 10.91.0.1:51820
has "QR code" "$page" "<svg"
if command -v zbarimg >/dev/null && command -v python3 >/dev/null; then
  python3 - "$tmp/out" > "$tmp/qr.pgm" <<'PY'
import re, sys
page = open(sys.argv[1]).read()
side = int(re.search(r'viewBox="0 0 (\d+)', page)[1])
dark = {(int(x), int(y)) for x, y in re.findall(r'M(\d+) (\d+)h1v1h-1z', page)}
print("P2", side * 4, side * 4, 255, *(0 if (x // 4, y // 4) in dark else 255 for y in range(side * 4) for x in range(side * 4)))
PY
  has "the QR code reads as the same config" "$(zbarimg -q --raw "$tmp/qr.pgm" 2>/dev/null)" "PrivateKey = $private"
fi
is "a second device" "$(post $G do=generate wg=casa name=portatile)" 200
is "next free address" "$(shown Address)" 10.40.3.3/32
is "one peer per device" "$(api state | grep -o '"key"' | wc -l)" 2
for p in $G $S /vpn/wireguard/peers /vpn/wireguard/instances /; do code "$U$p" >/dev/null; hasnt "client key is gone from $p" "$(cat "$tmp/out")" "$private"; done
hasnt "client key is not in the API" "$(api state)" "$private"
hasnt "client key is not on disk" "$(cat "$tmp"/*.json* "$tmp/log")" "$private"

peer="{\"name\":\"telefono\",\"wg\":\"casa\",\"key\":\"$(on "$w" wg pubkey <<<"$private")\",\"ips\":\"10.40.3.2\n192.168.50.0/24\"}"
apply "$(conf "$peer")"; confirm
secret=$(cat "$tmp/wg/casa.key")
is "private key: only root" "$(stat -c '%a %a' "$tmp/wg/casa.key") $(stat -c %a "$tmp/wg")" "600 600 700"
is "the client got the key of this firewall" "$server" "$(wg pubkey <<<"$secret")"
for p in $G $S /vpn/wireguard/instances; do code "$U$p" >/dev/null; hasnt "firewall key is not on $p" "$(cat "$tmp/out")" "$secret"; done
hasnt "firewall key is not in the API, files or log" "$(api state; cat "$tmp"/*.json* "$tmp/log")" "$secret"
code $U/vpn/wireguard/instances >/dev/null; has "public key is shown" "$(cat "$tmp/out")" "$server"
has "address" "$(on "$f" ip addr show dev wg-casa)" "inet 10.40.3.1/24"
has "route to the network behind the peer" "$(on "$f" ip route)" "192.168.50.0/24 dev wg-casa"

on "$w" ip link add dev "wgc$$" type wireguard
printf '[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = 10.91.0.1:51820\nAllowedIPs = 0.0.0.0/0\n' "$private" "$server" | on "$w" wg setconf "wgc$$" /dev/stdin
on "$w" ip addr add 10.40.3.2/32 dev "wgc$$"; on "$w" ip addr add 192.168.50.1/32 dev lo; on "$w" ip link set "wgc$$" up
on "$w" ip route add 10.40.3.0/24 dev "wgc$$" src 10.40.3.2; on "$w" ip route replace 10.92.0.0/24 dev "wgc$$" src 10.40.3.2
wait_for on "$w" ping -c1 -W1 10.40.3.1; ok "the client reaches the firewall through the tunnel"
allow "tunnel -> DNS" "$w" 10.40.3.1 53
deny  "tunnel -> SSH" "$w" 10.40.3.1 22
deny  "tunnel -> LAN without a rule" "$w" 10.92.0.2 80
code $U$S >/dev/null; has "status: connected" "$(cat "$tmp/out")" "▶ collegato"; has "status: name of the peer" "$(cat "$tmp/out")" telefono
apply "$(conf "$peer" "$(rule casa 10.92.0.2),$(rule lan 192.168.50.0/24)")"; confirm
allow "tunnel -> LAN with a rule" "$w" 10.92.0.2 80
allow "LAN -> network behind the peer with a rule" "$l" 192.168.50.1 80
restart
allow "restart: same key, the tunnel goes on" "$w" 10.92.0.2 80

lan=$(on "$f" ip route show 10.92.0.0/24)
is "a peer cannot take over the LAN" "$(code "${J[@]}" -d "$(conf "${peer/192.168.50.0/10.92.0.0}")" $U/api/apply)" 400
has "and it says why" "$(cat "$tmp/out")" "la rete 10.92.0.0/24 di un peer è già collegata a fl"
is "the LAN is still there" "$(on "$f" ip route show 10.92.0.0/24)" "$lan"
is "the same network twice is refused" "$(code "${J[@]}" -d "$(conf "$peer,${peer/\"key\":\"?/\"key\":\"A}")" $U/api/apply)" 400
has "and it says why" "$(cat "$tmp/out")" "la rete 10.40.3.2 compare due volte"
has "a refused apply leaves the routes" "$(on "$f" ip route)" "192.168.50.0/24 dev wg-casa"

on "$f" ip tuntap add wg-altrui mode tun; on "$f" ip route add 192.168.60.0/24 dev wg-casa
apply "$(conf "${peer/\\n192.168.50.0\/24/}")"
r=$(on "$f" ip route)
hasnt "network removed: route removed" "$r" 192.168.50.0; has "routes of others stay" "$r" 192.168.60.0
apply "$(conf "$peer" | sed 's/10.40.3.1/10.40.3.9/')"
is "new address replaces the old" "$(on "$f" ip -j addr show dev wg-casa | grep -o '"local":"10[^"]*' | cut -d'"' -f4 | xargs)" 10.40.3.9
api rollback "${J[@]}" -d '{}' >/dev/null
allow "rollback: the tunnel is back" "$w" 10.92.0.2 80
apply "{\"chaos\":0,\"wg\":[${W/\{/\{\"on\":false,}],\"peers\":[$peer]}"
hasnt "instance off: interface removed" "$(on "$f" ls /sys/class/net)" wg-casa; has "interfaces of others stay" "$(on "$f" ls /sys/class/net)" wg-altrui
is "the status page opens with nothing on" "$(code $U$S)" 200
port=$(on "$w" wg show "wgc$$" listen-port)
apply "$(conf "${peer/\{/\{\"host\":\"10.91.0.2\",\"port\":\"$port\",}")"
called() { on "$f" wg show wg-casa endpoints | grep -q "10.91.0.2:$port"; }
wait_for called; wait_for on "$f" ping -c1 -W1 10.40.3.2; ok "a peer with an endpoint is called by the firewall"
sleep 5.5
wait_for on "$w" ping -c1 -W1 10.40.3.1; ok "not confirmed: the tunnel comes back with the same key"
printf nope > "$tmp/wg/casa.key"
is "broken key file: apply is refused" "$(code "${J[@]}" -d "$(conf)" $U/api/apply)" 400
is "broken key file: it is not replaced" "$(cat "$tmp/wg/casa.key")" nope
is "broken key file: the page opens" "$(code $U/vpn/wireguard/instances)" 200
