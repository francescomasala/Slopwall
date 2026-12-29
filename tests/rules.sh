# What the new kinds of rules do to real packets.
S='"chaos":0,"ids":"off"'
ping_() { ip netns exec "$1" ping -c1 -W1 -q "$2" >/dev/null 2>&1; }
ms() { local a; a=$(date +%s%N); can "$1" "$2" "$3" || true; echo $((($(date +%s%N) - a) / 1000000)); }
as() { ip -n "$1" addr add "$2/24" dev e0 2>/dev/null || true; ip netns exec "$1" nc -z -w1 -s "$2" "$3" "$4" 2>/dev/null; }

gui
apply "{$S,\"rules\":[{\"name\":\"rifiuta\",\"action\":\"reject\",\"proto\":\"tcp\",\"port\":\"80,443\"}]}"
deny "reject: closed" "$l" 10.91.0.2 80
t=$(ms "$l" 10.91.0.2 80); if [ "$t" -lt 500 ]; then ok "reject answers at once ($t ms)"; else bad "reject took $t ms"; fi

apply "{$S,\"aliases\":[{\"name\":\"server\",\"content\":[\"10.91.0.2\",\"10.1.0.0/16\"]},{\"name\":\"web\",\"kind\":\"port\",\"content\":\"80\\n8000-8100\"}],\"rules\":[{\"action\":\"drop\",\"proto\":\"tcp\",\"dst\":\"server\",\"port\":\"web\"}]}"
deny  "aliases: address and port" "$l" 10.91.0.2 80
allow "aliases: other ports stay open" "$l" 10.91.0.2 443
apply "{$S,\"aliases\":[{\"name\":\"server\",\"kind\":\"port\",\"content\":\"80\"}],\"rules\":[{\"action\":\"drop\",\"proto\":\"tcp\",\"port\":\"server\"}]}"
deny "an alias can change type" "$l" 10.91.0.2 80
apply "{$S}"
is "aliases that are gone leave the kernel" "$(rules | grep -c 'set a_')" 0 || true

apply "{$S,\"rules\":[{\"action\":\"drop\",\"src\":\"10.92.0.2\",\"src_not\":true}]}"
allow "inverted source: this one passes" "$l" 10.91.0.2 80
if as "$l" 10.92.0.9 10.91.0.2 80; then bad "inverted source: the others do not"; else ok "inverted source: the others do not"; fi

deny "firewall: closed from the LAN" "$l" 10.92.0.1 22
apply "{$S,\"rules\":[{\"action\":\"accept\",\"proto\":\"tcp\",\"dst\":\"firewall\",\"port\":\"22\"},{\"action\":\"drop\",\"proto\":\"tcp\",\"dst\":\"firewall\",\"port\":\"53\"}]}"
allow "firewall: a rule opens it from the LAN" "$l" 10.92.0.1 22
deny  "firewall: not from the WAN" "$w" 10.91.0.1 22
deny  "firewall: a rule can close DNS" "$l" 10.92.0.1 53

apply "{$S,\"forwards\":[{\"proto\":\"tcp\",\"port\":8080,\"to\":\"10.92.0.2\",\"to_port\":80,\"src\":\"10.91.0.9\"}]}"
deny "port forward with a source: not for the others" "$w" 10.91.0.1 8080
if as "$w" 10.91.0.9 10.91.0.1 8080; then ok "port forward with a source: for that one"; else bad "port forward with a source: for that one"; fi
apply "{$S,\"reflection\":true,\"forwards\":[{\"proto\":\"tcp\",\"port\":8080,\"to\":\"10.92.0.2\",\"to_port\":80}],\"rules\":[{\"iface\":\"wan\",\"action\":\"drop\",\"src\":\"10.91.0.9\"}]}"
allow "port forward" "$w" 10.91.0.1 8080
allow "reflection: from the LAN with the public address" "$l" 10.91.0.1 8080
if as "$w" 10.91.0.9 10.91.0.1 8080; then bad "a WAN block comes before the port forward"; else ok "a WAN block comes before the port forward"; fi
is "a WAN pass without a destination is refused" "$(code "${J[@]}" -d '{"rules":[{"iface":"wan","action":"accept"}]}' $U/api/apply)" 400

day=$(LC_ALL=C date +%a | tr A-Z a-z); other=$(LC_ALL=C date -d '+3 days' +%a | tr A-Z a-z)
for d in "$day" "$other"; do
  apply "{$S,\"schedules\":[{\"name\":\"ora\",\"days\":\"$d\",\"from\":\"00:00\",\"to\":\"23:59\"}],\"rules\":[{\"action\":\"drop\",\"schedule\":\"ora\"}]}"
  if [ "$d" = "$day" ]; then deny "schedule: on today" "$l" 10.91.0.2 80; else allow "schedule: off today" "$l" 10.91.0.2 80; fi
done

for v in drop accept; do
  apply "{$S,\"outbound\":[{\"nonat\":true,\"dst\":\"10.91.0.0/24\"}],\"lan_default\":\"$v\"}"
done
has "outbound NAT can be switched off for a network" "$(rules)" 'ip daddr 10.91.0.0/24 counter packets 0 bytes 0 accept comment "o0"'
allow "without NAT the client still gets there" "$l" 10.91.0.2 80
