# Where two features meet: a reserve WAN, IPsec, WireGuard and IPv6 in the same config.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
v=sw$run-$part-v P0=psk-0123456789abcdef0123456789abcdef
ip netns add "$v"; trap 'ip netns pids "$v" | xargs -r kill 2>/dev/null || true; ip netns del "$v"; cleanup' EXIT
fw() { ip netns exec "$f" "$@"; }
ip link add fv netns "$f" type veth peer name e0 netns "$v"
ip -n "$f" addr add 10.94.0.1/24 dev fv; ip -n "$f" link set fv up; ip -n "$v" addr add 10.94.0.2/24 dev e0; ip -n "$v" link set e0 up; ip -n "$v" link set lo up
for n in "$w" "$v"; do ip -n "$n" addr add 9.9.9.9/32 dev lo; ip -n "$n" addr add 10.77.0.1/32 dev lo; listen "$n" 80; done
wireguard; xfrm force # its name is not in the other parts: the sockets of wireguard-go in one place for all
page() { code "$U$1" >/dev/null; cat "$tmp/out"; }
soon() { for _ in $(seq 180); do grep -qF -- "$3" <<<"$(eval "$2")" && break; sleep 0.5; done; has "$1" "$(eval "$2")" "$3"; }
mkdir -m 700 "$tmp/ipsec-keys"; printf %s 'Segreto-{40C3}#%' > "$tmp/ipsec-keys/$P0"
six=true; [ -e /proc/sys/net/ipv6 ] || six=false
A="{\"chaos\":0,\"ids\":\"ips\",\"reflection\":true,\"mss_clamp\":true,\"log_default\":true,
  \"wan2\":{\"on\":true,\"iface\":\"fv\",\"probe\":\"9.9.9.9\",\"failures\":1,\"back\":5}, \"ipv6\":{\"on\":$six,\"prefix\":\"2001:db8:40c3::/56\"}, \"suricata\":{\"on\":false},
  \"ipsec\":[{\"name\":\"torino\",\"peer\":\"10.91.0.2\",\"psk\":\"$P0\",\"local\":\"10.92.0.0/24\",\"remote\":\"10.77.0.0/24\"}],
  \"wg\":[{\"name\":\"villa\"}], \"pipes\":[{\"name\":\"tubo\"}], \"shaper\":[{\"pipe\":\"tubo\"}],
  \"onetoone\":[{\"ext\":\"10.91.0.50\",\"int\":\"10.92.0.9\"}], \"outbound\":[{\"src\":\"10.92.0.4\",\"dst\":\"10.20.0.0/16\",\"nonat\":true},{\"src\":\"10.92.0.5\",\"to\":\"10.91.0.50\"},{\"src\":\"10.92.0.6\"}],
  \"rules\":[{\"action\":\"accept\",\"iface\":\"lan\",\"dst\":\"10.77.0.0/24\"},{\"action\":\"drop\",\"iface\":\"torino\",\"log\":true},{\"action\":\"accept\",\"iface\":\"wan\",\"dst\":\"10.92.0.9\",\"port\":80,\"proto\":\"tcp\"}], \"forwards\":[$F]}"

# Boot: `load` before the daemon, without the tunnel and with the reserve as the only way out.
echo "$A" > "$tmp/config.json"
fw "$bin" load "$tmp/s.json"
ip -n "$f" route add default via 10.94.0.2 dev fv metric 2048
allow "boot: the LAN goes out through the reserve" "$l" 9.9.9.9 80
deny "boot: nothing for the other site in the clear, not on the reserve either" "$l" 10.77.0.1 80
for n in "$w" "$v"; do for ip in 10.91.0.1 10.94.0.1; do deny "boot: $ip is shut" "$n" $ip 22; done; done
ip -n "$f" route add default via 10.91.0.2 dev fw
gui
is "everything on: no problems" "$(api state | jq -c .problems)" "[]"
state() { fw ip -br addr | sort; fw ip rule; fw ip route show table all | sort; fw nft -s -t list table inet slopwall | sed 's/# count.*//'; fw tc qdisc show | sed 's/fq_codel [0-9a-f]*:/fq_codel/; s/ direct_packets.*//' | sort; cat "$tmp/ipsec/swanctl.conf" "$tmp/ipsec/strongswan.conf"; }
before=$(state)
same() { local now; now=$(state); if [ "$now" = "$before" ]; then ok "$1"; else diff <(echo "$before") <(echo "$now") || true; bad "$1"; fi; }
has "strongSwan listens on both lines" "$(cat "$tmp/ipsec/strongswan.conf")" "interfaces_use = fw,fv"

# Every translation of the kernel has its row on the page.
nat() { page /firewall/nat | tr -d '\n' | grep -o "<h2>$1.*" | sed 's/<\/table>.*//' | grep -o 'data-label="N."' | wc -l; }
kernel() { fw nft list chain inet slopwall "$1" | grep -v policy | grep -cE 'dnat ip|snat ip|masquerade|accept'; }
is "NAT, in: as many rows as the kernel" "$(nat 1)" "$(kernel prerouting)"
is "NAT, out: as many rows as the kernel" "$(nat 2)" "$(kernel postrouting)"

# A new way to the same network, in one apply and back.
B=$(jq -c '.ipsec = [] | del(.rules[1]) | .routes = [{"net":"10.77.0.0/24","via":"10.92.0.2"}]' <<<"$A"); T0=$(date +%s%N)
is "the tunnel becomes a route" "$(code "${J[@]}" -d "$B" $U/api/apply; [ "$(cat "$tmp/out" | head -c 300)" = '{"ok":true}' ] || cat "$tmp/out" >&2)" 200
B=$(jq -c --arg k "$(wg genkey | wg pubkey)" '.ipsec = [] | del(.rules[1]) | .peers = [{"wg":"villa","key":$k,"ips":"10.77.0.0/24"}]' <<<"$A")
is "and a WireGuard peer" "$(code "${J[@]}" -d "$B" $U/api/apply)" 200
has "the route leads there" "$(fw ip route)" "10.77.0.0/24 dev wg-villa"
is "and an IPsec tunnel again" "$(code "${J[@]}" -d "$A" $U/api/apply)" 200
same "three changes of heart later everything is as before"
confirm

# The first provider goes silent: who is told, through which line, and what the pages say about a stranger on the other one.
cat > "$tmp/ntfy.py" <<'PY'
import http.server, socketserver, sys
class Ntfy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        with open(sys.argv[1], "ab") as f: f.write(self.rfile.read(int(self.headers["Content-Length"])) + b"\n")
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
socketserver.ThreadingTCPServer(("9.9.9.9", 8090), Ntfy).serve_forever() # HTTPServer would first ask DNS for its own name
PY
touch "$tmp/first" "$tmp/second"
ip netns exec "$w" python3 -I "$tmp/ntfy.py" "$tmp/first" & ip netns exec "$v" python3 -I "$tmp/ntfy.py" "$tmp/second" &
N=$(jq -c '.notify = [{"name":"telefono","kind":"ntfy","url":"http://9.9.9.9:8090/x","what":"wan"}]' <<<"$A"); apply "$N"; confirm
sleep 6; printf 'table ip b { chain i { type filter hook prerouting priority -300; policy drop; }; }\n' | ip netns exec "$w" nft -f -
soon "the reserve takes over: whoever asked about the WAN is told, through the reserve" 'cat "$tmp/second"' "riserva"
allow "the LAN goes out" "$l" 9.9.9.9 80; deny "still nothing in the clear" "$l" 10.77.0.1 80
has "the trace says why" "$(page "/firewall/diag/tracer?iface=lan&proto=tcp&src=10.92.0.2&sport=1&dst=10.77.0.1&dport=80")" 'value="100 xf-torino 10.92.0.2 10.77.0.1 80 r0"'
ip netns exec "$v" nc -z -w1 10.94.0.1 81 || true
soon "a line of the reserve can become a rule" 'page "/live/messages?from=firewall"' "iface=wan&amp;proto=tcp&amp;src=10.94.0.2"
oracle() { page "$(page "/live/log?port=$1" | grep -o '/firewall/log/oracle?[^"]*' | head -1 | sed 's/&amp;/\&/g')"; }
has "the Oracle knows the reserve" "$(oracle 81)" "Internet, dalla WAN di riserva (fv)"
echo x | ip netns exec "$v" nc -u -w1 10.94.0.1 500 || true; soon "a stranger that wants IPsec" 'page "/live/log?port=500"' "10.94.0.2"
has "the Oracle says what is missing" "$(oracle 500)" "non dall'altra sede"
ip netns exec "$w" nft delete table ip b
soon "and when it is over" 'cat "$tmp/first"' "prima WAN"
apply "$A"; confirm; same "all is as before"

# Everything goes away and nobody confirms; and the same with a crash in the middle.
gone() { [ "$(fw ip -br link | grep -cE 'xf-|wg-') $(fw ip rule | grep -c '14[012]') $(rules | grep -cE 'esp|ipsec|"fv"')" = "0 0 0" ]; }
apply '{"chaos":0}'; if gone; then ok "off: nothing left of it"; else bad "off: $(fw ip -br link; fw ip rule)"; fi
restart; same "a crash during the trial: everything is as before"
kill -9 "$pid"; wait "$pid" 2>/dev/null || true; SLOPWALL_CONFIRM_SECONDS=2 gui
apply '{"chaos":0}'; gone || bad "off again"; for _ in $(seq 60); do api state | grep -q '"pending":null' && break; sleep 0.5; done
same "nobody confirms: everything is as before"
kill -9 "$pid"; wait "$pid" 2>/dev/null || true; gui
T0=$(date +%s%N); apply "$A"; ms=$((($(date +%s%N) - T0) / 1000000)); echo "note seams: an apply with everything on takes $ms ms"
[ "$ms" -lt 5000 ] && ok "an apply does not take long" || bad "an apply took $ms ms"
