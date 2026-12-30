# A second WAN as a reserve: two providers, the same Internet behind both. A blocked provider still has its cable in.
v=sw$run-$part-v
ip netns add "$v"; trap 'ip netns pids "$v" | xargs -r kill 2>/dev/null || true; ip netns del "$v"; cleanup' EXIT
fw() { ip netns exec "$f" "$@"; }
ip -n "$v" link set lo up
ip link add fv netns "$f" type veth peer name e0 netns "$v"
ip -n "$f" addr add 10.94.0.1/24 dev fv; ip -n "$v" addr add 10.94.0.2/24 dev e0; ip -n "$v" link set e0 up
# 9.9.9.9 is what gets probed. 8.8.8.8 is somebody on the Internet, who comes in from both sides.
for n in "$w" "$v"; do ip -n "$n" addr add 9.9.9.9/32 dev lo; ip -n "$n" addr add 8.8.8.8/32 dev lo; done
from() { ip netns exec "$1" nc -z -w1 -s 8.8.8.8 "$2" "$3" 2>/dev/null; }
in_() { if from "$2" "$3" "$4"; then ok "$1"; else bad "$1"; fi; }
out_() { if from "$2" "$3" "$4"; then bad "$1"; else ok "$1"; fi; }
for p in 80 443; do listen "$v" $p; done; listen "$l" 22; listen "$l" 2222; listen "$m" 22; listen "$f" 8000; sleep 0.2
listen "$w" 9; listen "$v" 22
# The provider that counts the SYN is the one we went through.
line() { local a b; a=$(seen "$w"); b=$(seen "$v"); can "$l" 9.9.9.9 80 || { echo none; return; }; if [ "$(seen "$w")" -gt "$a" ]; then echo prima; elif [ "$(seen "$v")" -gt "$b" ]; then echo riserva; fi; }
for n in "$w" "$v"; do printf 'table ip c { chain i { type filter hook input priority 0; tcp dport 80 tcp flags syn / syn,ack counter; }; }\n' | ip netns exec "$n" nft -f -; done
seen() { ip netns exec "$1" nft list table ip c | grep -o 'packets [0-9]*' | cut -d' ' -f2; }
until_line() { for _ in $(seq 40); do [ "$(line)" != "$2" ] || { ok "$1"; return; }; sleep 0.5; done; bad "$1: $(fw ip rule; fw ip route show table all | head -20)"; }
# Everything that has to be shut on the reserve. A rule from the Internet and a trap are there to be tried.
shut() {
  for p in 22 53 8000; do deny "$1: firewall port $p" "$v" 10.94.0.1 $p; done
  ip -n "$v" route replace 10.92.0.0/24 via 10.94.0.1
  ip -n "$v" route replace 10.93.0.0/24 via 10.94.0.1
  deny "$1: LAN" "$v" 10.92.0.2 80
  deny "$1: management" "$v" 10.93.0.2 22
  deny "$1: SSH on the management address" "$v" 10.93.0.1 22
}
block() { printf 'table ip b { chain i { type filter hook prerouting priority -300; policy drop; }; }\n' | ip netns exec "$1" nft -f -; }
unblock() { ip netns exec "$1" nft delete table ip b; }
flows() { fw conntrack -L -p tcp 2>/dev/null | grep -c "$1" || true; }

W='"wan2":{"on":true,"iface":"fv","probe":"9.9.9.9","failures":1,"back":5}'
FW='"forwards":[{"proto":"tcp","port":8080,"to":"10.92.0.2","to_port":80},{"proto":"tcp","port":2222,"to":"10.92.0.2"}]'
B='"rules":[{"iface":"wan","action":"drop","src":"8.8.4.4"},{"iface":"any","action":"drop","proto":"tcp","port":"443"}]'
OFF="{\"chaos\":0,\"ids\":\"off\",$FW,$B}"
ON="{\"chaos\":0,\"ids\":\"off\",$FW,$B,$W}"

# Boot: `load` runs before there is a network, and the card is shut from its first moment.
echo "$ON" > "$tmp/config.json"
fw "$bin" load "$tmp/s.json"
ip -n "$f" link set fv up
shut "at boot, before the daemon"
ip -n "$f" route add default via 10.91.0.2 dev fw; ip -n "$f" route add default via 10.94.0.2 dev fv metric 2048
before=$(fw ip route)
gui
shut "on, waiting"
# To the logs the reserve is the Internet too: a rule for its packets is a WAN rule.
link() { for _ in $(seq 40); do code "$U/live/$1" >/dev/null; grep -o "$2[^\"]*" "$tmp/out" | sed 's/&amp;/\&/g' | grep "$3" | head -1 | grep . && return; sleep 0.2; done; }
has "a rule for a packet on the reserve" "$(link messages /firewall/rules?edit=new src=10.94.0.2)" "iface=wan&"
code "$U$(link log /firewall/log/oracle? in=fv)" >/dev/null; has "the Oracle knows the reserve" "$(cat "$tmp/out")" "Internet, dalla WAN di riserva (fv)"
is "the first WAN is used" "$(line)" prima
in_ "port forward on the first" "$w" 10.91.0.1 8080
in_ "port forward on the reserve: the answer leaves from there" "$v" 10.94.0.1 8080
ip -n "$v" addr add 8.8.4.4/32 dev lo
if ip netns exec "$v" nc -z -w1 -s 8.8.4.4 10.94.0.1 8080; then bad "a WAN block holds on the reserve"; else ok "a WAN block holds on the reserve"; fi
if ip netns exec "$v" ping -c1 -W1 -I 8.8.8.8 10.94.0.1 >/dev/null; then ok "the firewall answers from the reserve"; else bad "the firewall answers from the reserve"; fi
is "the routes of the platform are as before" "$(fw ip route)" "$before"

ip netns exec "$l" sh -c 'sleep 60 | nc 9.9.9.9 9' & sleep 0.3
is "a connection is open" "$(flows 'ESTABLISHED .*dport=9 .*dst=10.91.0.1 ')" 1
sleep 6 # both probes have an answer by now
block "$w"
until_line "the first provider is gone: out through the reserve" riserva
code "$U/firewall/diag/tracer?iface=lan&proto=tcp&src=10.92.0.2&sport=40000&dst=9.9.9.9&dport=80" >/dev/null
has "the packet tracer says so too" "$(cat "$tmp/out")" 'value="100 fv 10.94.0.1 9.9.9.9 80 default"'
is "connections of the lost WAN are cut" "$(flows 'dst=10.91.0.1 ')" 0
has "the pages say so" "$(code $U/live/wan2; cat "$tmp/out")" 'fv</td><td><span class="pass">● Risponde</span></td><td><b>In uso</b>'
has "the audit log too" "$(cat "$tmp"/audit* 2>/dev/null; code $U/system/log/audit; cat "$tmp/out")" "si esce dalla riserva fv"
shut "in use"
in_ "in use: port forward" "$v" 10.94.0.1 8080
deny "in use: a rule for the LAN holds" "$l" 9.9.9.9 443
restart
is "after a crash still on the reserve" "$(line)" riserva
unblock "$w"
sleep 1; is "it does not come back at the first answer" "$(line)" riserva
until_line "and then it comes back" prima
in_ "back: port forward on the first" "$w" 10.91.0.1 8080
in_ "back: port forward on the reserve" "$v" 10.94.0.1 8080

# IPS, bogons and chaos on the reserve.
apply "{\"chaos\":0,\"ids\":\"ips\",\"trap_ports\":\"23\",$FW,$W}"
in_ "IPS: a stranger gets in" "$v" 10.94.0.1 8080
from "$v" 10.94.0.1 23 || true
out_ "IPS: after a trap on the reserve he is out" "$v" 10.94.0.1 8080
out_ "IPS: and out on the first WAN too" "$w" 10.91.0.1 8080
apply "{\"chaos\":0,\"ids\":\"off\",\"block_bogons\":true,$FW,$W}"
deny "private senders are refused on the reserve" "$v" 10.94.0.1 8080
in_ "public ones are not" "$v" 10.94.0.1 8080
kill -9 "$pid"; wait "$pid" 2>/dev/null || true
export SLOPWALL_CHAOS_MAX=100 SLOPWALL_CONFIRM_SECONDS=15; gui
apply "{\"chaos\":100,\"ids\":\"off\",\"lan_default\":\"accept\",$W}"
shut "chaos at 100"

# Off: an unknown card, also for who was in already. And back again when nobody confirms.
echo "$ON" > "$tmp/config.json"; restart
# On a port of its own: nc serves one at a time, and never hears that the firewall cut the line.
hold() { ip netns exec "$v" sh -c 'sleep 30 | nc -s 8.8.8.8 10.94.0.1 2222' & sleep 0.3; }
hold; is "somebody is in through the reserve" "$(flows 'ESTABLISHED .*dst=10.94.0.1 ')" 1
apply "$OFF"
is "off: whoever was in is out" "$(flows 'ESTABLISHED .*dst=10.94.0.1 ')" 0
shut "off"
out_ "off: no port forward" "$v" 10.94.0.1 8080
in_ "off: the first WAN goes on" "$w" 10.91.0.1 8080
is "off: no rules of ours" "$(fw ip rule | grep -c 'proto 140\|14[01]' || true)" 0
over() { for _ in $(seq 40); do api state | grep -q '"pending":null' && return; sleep 0.5; done; }
over
in_ "not confirmed: the reserve is back" "$v" 10.94.0.1 8080
shut "rolled back"

kill -9 "$pid"; wait "$pid" 2>/dev/null || true
echo "$OFF" > "$tmp/config.json"; gui
apply "$ON"; shut "on trial"; in_ "on trial: port forward" "$v" 10.94.0.1 8080
over; shut "trial over"; out_ "trial over: no port forward" "$v" 10.94.0.1 8080
is "trial over: the routes are as before" "$(fw ip route)" "$before"

# Not a moment open: hammer it while the config goes back and forth.
cat > "$tmp/hammer.py" <<'PY'
import os, select, socket, sys
ports = [("10.94.0.1", 22), ("10.94.0.1", 8000), ("10.92.0.2", 22), ("10.92.0.2", 80), ("10.93.0.1", 22), ("10.94.0.1", 8080)]
tries, live = 0, []
while not os.path.exists(sys.argv[1]):
    for to in ports:
        s = socket.socket(); s.setblocking(False); s.connect_ex(to); live.append((s, to)); tries += 1
    _, done, _ = select.select([], [s for s, _ in live], [], 0.005)
    for s, to in live:
        if s in done and s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0: print("open", *to)
    for s, _ in live[:-600]: s.close()
    live = live[-600:]
print("tries", tries, file=sys.stderr)
PY
ip netns exec "$v" python3 "$tmp/hammer.py" "$tmp/stop" > "$tmp/open" 2> "$tmp/tries" &
hammer=$!
for _ in $(seq 6); do apply "$ON"; apply "$OFF"; done
touch "$tmp/stop"; wait "$hammer"
is "never open while it changes ($(cat "$tmp/tries"))" "$(sort -u "$tmp/open")" "open 10.94.0.1 8080" # that one is forwarded: the hammer does see an open door

for bad in '{"on":true,"iface":"fl"}' '{"on":true,"iface":"fm"}' '{"on":true,"iface":"fw"}' '{"on":true}' '{"on":true,"iface":"nope"}'; do
  is "refused: $bad" "$(code "${J[@]}" -d "{\"wan2\":$bad}" $U/api/apply)" 400
done
is "after a refusal no rules of ours" "$(fw ip rule | grep -c 'proto 140\|14[01]' || true)" 0

# The cable is out: the platform has no route any more, and nobody waits for the probes.
echo "$ON" > "$tmp/config.json"; restart; is "cable in" "$(line)" prima
ip -n "$f" link set fw down; is "cable out: the reserve at once" "$(line)" riserva
sleep 11; ip -n "$f" link set fw up; ip -n "$f" route add default via 10.91.0.2 dev fw
until_line "cable in again" prima
# Too short for the probes to notice: what went out through the reserve meanwhile cannot go on over the first WAN.
echo "${ON/\"failures\":1/\"failures\":60}" > "$tmp/config.json"; restart
ip -n "$f" link set fw down
ip netns exec "$l" sh -c 'sleep 60 | nc 9.9.9.9 22' & sleep 0.3
is "a short cut: a connection through the reserve" "$(flows 'ESTABLISHED .*dst=10.94.0.1 ')" 1
ip -n "$f" link set fw up; ip -n "$f" route add default via 10.91.0.2 dev fw
for _ in $(seq 40); do [ "$(flows 'ESTABLISHED .*dst=10.94.0.1 ')" != 0 ] || break; sleep 0.5; done
is "the cable is back: it is cut" "$(flows 'ESTABLISHED .*dst=10.94.0.1 ')" 0
