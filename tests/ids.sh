# IDS records, IPS also bans. Bans survive an apply, and never cut what is already established.
from() { ip -n "$w" addr add "$1/24" dev e0 2>/dev/null || true; ip netns exec "$w" nc -z -w1 -s "$1" "$2" "$3" 2>/dev/null; }
banned() { api state | python3 -c 'import json,sys; print(*[b["ip"] for b in json.load(sys.stdin)["banned"]])'; }
alerts() { api state | python3 -c 'import json,sys; print(*[a["ip"]+":"+str(a["port"]) for a in json.load(sys.stdin)["alerts"]])'; }
F1='"forwards":[{"proto":"tcp","port":8080,"to":"10.92.0.2","to_port":80}]'
gui
apply "{\"chaos\":0,\"ids\":\"ids\",$F1}"; confirm
from 10.91.0.66 10.91.0.1 23 || true
has "IDS: the honeypot records" "$(alerts)" "10.91.0.66:23"
is  "IDS: nobody is banned" "$(banned)" ""
if from 10.91.0.66 10.91.0.1 8080; then ok "IDS: that address still gets in"; else bad "IDS: that address still gets in"; fi

apply "{\"chaos\":0,\"ids\":\"ips\",$F1}"; confirm
ip netns exec "$w" bash -c 'exec 5<>/dev/tcp/10.91.0.1/8080; sleep 100' & sleep 0.5 # an open connection from 10.91.0.2
from 10.91.0.67 10.91.0.1 445 || true
is "IPS: the honeypot bans" "$(banned)" "10.91.0.67"
if from 10.91.0.67 10.91.0.1 8080; then bad "IPS: a banned address is out"; else ok "IPS: a banned address is out"; fi
allow "IPS: the others get in" "$w" 10.91.0.1 8080
apply "{\"chaos\":1,\"ids\":\"ips\",$F1}"; confirm
is "bans survive an apply" "$(banned)" "10.91.0.67"
for p in $(seq 7000 7030); do from 10.91.0.68 10.91.0.1 "$p" & done; wait $(jobs -p | tail -31) 2>/dev/null || true
has "IPS: a port scan bans" "$(banned)" "10.91.0.68"
has "a port scan is an alert" "$(alerts)" "10.91.0.68:None"

ip -n "$w" addr add 10.91.0.53/24 dev e0
cat > "$tmp/echo.py" <<'P'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.91.0.53", 53))
while True: d, a = s.recvfrom(99); s.sendto(d, a)
P
ip netns exec "$w" python3 "$tmp/echo.py" & sleep 0.5
is "ban by hand" "$(post /services/ids do=ban ip=10.91.0.53)" 303
is "a banned DNS server still answers us" "$(ip netns exec "$l" bash -c 'echo ciao | nc -u -w1 10.91.0.53 53')" ciao
is "the firewall cannot ban itself" "$(post /services/ids do=ban ip=10.91.0.1)" 400
is "pardon" "$(post /services/ids do=unban:10.91.0.53)" 303
hasnt "pardoned" "$(banned)" "10.91.0.53"
apply "{\"chaos\":0,\"ids\":\"ips\",\"trusted\":\"10.91.0.70\",$F1}"
from 10.91.0.70 10.91.0.1 23 || true
hasnt "trusted addresses are never banned" "$(banned)" "10.91.0.70"
apply "{\"chaos\":0,\"ids\":\"ips\",\"forwards\":[{\"proto\":\"tcp\",\"port\":23,\"to\":\"10.92.0.2\",\"to_port\":80}]}"
if from 10.91.0.71 10.91.0.1 23; then ok "a forwarded trap port is not a trap"; else bad "a forwarded trap port is not a trap"; fi
hasnt "and bans nobody" "$(banned)" "10.91.0.71"
for bad in '1.2.3.4 }; flush ruleset' '-1' '999.1.1.1' ''; do is "ban refuses '$bad'" "$(post /services/ids do=ban "ip=$bad")" 400; done
