export SLOPWALL_CONFIRM_SECONDS=20
# Suricata with real packets. There is no systemd here: this systemctl starts what the unit starts. Needs suricata, python3 and iperf3.
mkdir "$tmp/bin"; export PATH=$tmp/bin:$PATH tmp f
cat > "$tmp/bin/systemctl" <<'SH'
#!/bin/bash
[[ $* == *slopwall-suricata* ]] || exit 1
pid=$(cat "$tmp/suricata.pid" 2>/dev/null)
alive() { [ -n "$pid" ] && grep -qs '^State:[[:space:]]*[^ZX]' "/proc/$pid/status"; }
case $1 in
  kill) kill -9 "$pid"; echo kill >> "$tmp/systemctl" ;;
  show) if [ "$3" = MainPID ]; then echo "$pid"; elif alive; then echo active; else echo inactive; fi ;;
  restart|stop)
    echo "$1" >> "$tmp/systemctl"
    if alive; then kill "$pid"; while alive; do sleep 0.05; done; fi
    if [ "$1" = restart ]; then suricata -c "$tmp/suricata/suricata.yaml" -q 40 -q 41 -q 42 -q 43 >>"$tmp/suricata.log" 2>&1 </dev/null & echo $! > "$tmp/suricata.pid"; fi ;;
esac
SH
# All the rules take minutes on an old CPU, and sometimes Suricata does not start: files called slow and broken play that here.
real=$(command -v suricata); export real
cat > "$tmp/bin/suricata" <<'SH'
#!/bin/bash
[ ! -e "$tmp/slow" ] || [[ $* != *slopwall.rules* ]] || sleep 8
[ ! -e "$tmp/broken" ] || [[ $* != *'-q 40'* ]] || exit 1
exec "$real" "$@"
SH
chmod +x "$tmp/bin/systemctl" "$tmp/bin/suricata"
# A kernel without nft_queue: the security table of iptables runs after the filter too, and queues in its place.
if ! ip netns exec "$f" nft 'table inet probe { chain c { queue flags bypass to 40; }; }; delete table inet probe' 2>/dev/null; then
  echo "     $part: no nft_queue in this kernel, iptables queues instead"
  export nft; nft=$(command -v nft)
  cat > "$tmp/bin/nft" <<'SH'
#!/bin/bash
[ "$*" = "-f -" ] || exec "$nft" "$@"
text=$(cat); grep -v 'queue flags' <<<"$text" | "$nft" -f - || exit
iptables-legacy -t security -F
awk '/chain suricata_/ { c = toupper(substr($2, 10)); next } $1 == "}" { c = "" } !c || /type filter/ { next }
  { gsub(/[{},"]/, ""); o = ($1 == "iifname") ? "-i " : ($1 == "oifname") ? "-o " : "" }
  / 53 queue/ { split("udp tcp", p, " "); for (i in p) print c, "-p " p[i], (/dport/ ? "--dport" : "--sport"), 53, "-j NFQUEUE --queue-balance 40:43 --queue-bypass"; next }
  / return/ { print c, o $2, "-j RETURN"; print c, o $3, "-j RETURN" }
  /queue/ { print c, (o ? o $2 : ""), "-j NFQUEUE --queue-balance 40:43 --queue-bypass" }' <<<"$text" | while read -r l; do iptables-legacy -t security -A $l || exit; done
SH
  chmod +x "$tmp/bin/nft"
fi
queues() { rules; ip netns exec "$f" iptables-legacy -t security -S 2>/dev/null | tr A-Z a-z; }
restarts() { grep -c restart "$tmp/systemctl"; }
sock() { python3 -c 'import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1]); f = s.makefile("rw")
for m in ({"version": "0.2"}, {"command": sys.argv[2]}): f.write(json.dumps(m) + "\n"); f.flush(); r = f.readline()
print(json.dumps(json.loads(r)["message"]))' "$tmp/suricata/run/command.sock" "$1"; }
ready() { for _ in $(seq 150); do sock uptime >/dev/null 2>&1 && return; sleep 0.1; done; cat "$tmp/suricata.log"; bad "Suricata does not answer"; }
# Sends a line to port 80 of the other side, prints what comes back.
say() { ip netns exec "$1" timeout 15 python3 -c 'import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 1); s.settimeout(1); s.sendall(sys.argv[3].encode() + b"\n")
print(s.recv(100).decode().strip())' "$2" "$3" "$4" 2>/dev/null || echo silence; }
echoer() { ip netns exec "$1" python3 -c 'import socketserver
class H(socketserver.StreamRequestHandler):
    def handle(self):
        for l in self.rfile: self.wfile.write(l)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.address_family = '"$([ "${3:-4}" = 6 ] && echo 10 || echo 2)"'
socketserver.ThreadingTCPServer(("", '"$2"'), H).serve_forever()' & }
eve() { sleep 0.5; cat "$tmp/suricata/run/eve.json" 2>/dev/null || true; }
echoer "$w" 7000; echoer "$l" 7001

sig() { printf '{"on":true,"name":"%s","rule":"%s tcp any any -> any any (msg:\\"%s\\"; content:\\"%s\\"; sid:%s; rev:1;)"}' "$1" "$2" "$1" "$3" "$4"; }
S="\"sigs\":[$(sig parola alert cattivissimo 4030101),$(sig muro drop vietatissimo 4030102)],\"rulesets\":[]"
C="{\"chaos\":0,$S,\"suricata\":{\"on\":true,\"mode\":\"ids\",\"zones\":\"wan\"}}"

gui
hasnt "off by default: no queue" "$(queues)" queue
is "switched on" "$(code "${J[@]}" -d "$C" $U/api/apply)" 200
confirm; ready
is "nothing recorded yet" "$(eve | grep -c '"event_type":"alert"')" 0
is "IDS: an alert rule lets pass" "$(say "$l" 10.91.0.2 7000 cattivissimo)" cattivissimo
has "IDS: and records" "$(eve)" '"signature":"parola"'
is "IDS: a drop rule lets pass too" "$(say "$l" 10.91.0.2 7000 vietatissimo)" vietatissimo
has "IDS: and records" "$(eve)" '"signature":"muro"'

loaded() { for _ in $(seq 200); do [ -e "$tmp/suricata/loaded" ] && return; sleep 0.1; done; bad "not loaded: $(tail -n 5 "$tmp/suricata.log")"; }
loaded; apply "${C/\"ids\"/\"ips\"}"; sleep 1; loaded
is "IPS: in force once it says so" "$(say "$l" 10.91.0.2 7000 vietatissimo)" silence
touch "$tmp/slow"; api rollback "${J[@]}" -d '{}' >/dev/null; sleep 1
is "not confirmed: nothing is dropped any more, also while the old rules load" "$(say "$l" 10.91.0.2 7000 vietatissimo)" vietatissimo
rm "$tmp/slow"; loaded; apply "${C/\"ids\"/\"ips\"}"; confirm; sleep 1; loaded
D=${C/\"ids\"/\"ips\"}; n=$(restarts); apply "${D/\"sigs\":[/\"sigs\":[$(sig terza drop proibitissimo 4030103),}"; confirm; sleep 1; loaded
is "IPS: one more rule is reloaded without a restart" "$(say "$l" 10.91.0.2 7000 proibitissimo) $(restarts)" "silence $n"
is "IPS: a drop rule drops" "$(say "$l" 10.91.0.2 7000 vietatissimo)" silence
has "IPS: and records the drop" "$(eve)" '"action":"blocked"'
is "IPS: an alert rule lets pass" "$(say "$l" 10.91.0.2 7000 cattivissimo)" cattivissimo
is "IPS: the rest goes on" "$(say "$l" 10.91.0.2 7000 buongiorno)" buongiorno
has "what the page reads: rules" "$(sock ruleset-stats)" '"rules_failed": 0'
# Its threads hand in their numbers every 5 seconds, when a packet comes by.
counters() { sock dump-counters | python3 -c 'import json, sys; c = json.load(sys.stdin); print(c["ips"]["blocked"] > 0, c["decoder"]["pkts"] > 9)'; }
for _ in $(seq 15); do [ "$(counters)" = "True True" ] && break; say "$l" 10.91.0.2 7000 buongiorno >/dev/null; sleep 1; done
is "what the page reads: counters" "$(counters)" "True True"
mv "$tmp/suricata/run/eve.json" "$tmp/suricata/run/eve.old.json"
sleep 16; say "$l" 10.91.0.2 7000 cattivissimo >/dev/null
has "a log that was moved away without a word: Suricata is told later" "$(eve)" '"signature":"parola"'
allow "MGMT SSH" "$m" 10.93.0.1 22
queued() { ip netns exec "$f" awk '{ n += $8 } END { print n }' /proc/net/netfilter/nfnetlink_queue; }
before=$(queued); can "$l" 10.92.0.1 53; [ "$(queued)" -gt "$before" ] && ok "the questions of the devices to the DNS are looked at" || bad "the questions of the devices to the DNS are not looked at"
kill -STOP "$(cat "$tmp/suricata.pid")"; is "Suricata hangs: the traffic waits" "$(say "$l" 10.91.0.2 7000 buongiorno)" silence
for _ in $(seq 45); do can "$l" 10.91.0.2 7000 && break; sleep 1; done
is "until somebody stops it" "$(say "$l" 10.91.0.2 7000 buongiorno)" buongiorno
ready; loaded; is "and it is back" "$(say "$l" 10.91.0.2 7000 vietatissimo)" silence
apply "{\"chaos\":0,$S,\"suricata\":{\"on\":true,\"mode\":\"ips\",\"zones\":\"all\"}}"; confirm; sleep 0.5
before=$(queued); for _ in $(seq 20); do can "$m" 10.93.0.1 22; done
is "MGMT is never queued" "$(($(queued) - before < 10))" 1 # 20 connections are over 100 packets, a little IPv6 chatter is not
can "$l" 10.92.0.1 53
[ "$(queued)" -gt "$before" ] && ok "zone «all»: LAN to the firewall is queued" || bad "zone «all»: LAN to the firewall is not queued"

kill -9 "$(cat "$tmp/suricata.pid")"; sleep 0.3
is "Suricata killed: the network goes on" "$(say "$l" 10.91.0.2 7000 vietatissimo)" vietatissimo
allow "Suricata killed: MGMT SSH" "$m" 10.93.0.1 22

apply "{\"chaos\":0,$S}"; confirm
hasnt "off: no queue" "$(queues)" queue

is "a mistake in a personal rule refuses the apply" "$(code "${J[@]}" -d "${C/content:/nonesiste:}" $U/api/apply)" 400
has "and says which" "$(cat "$tmp/out")" "Regole personali, riga 1 «parola»: "
is "a rule that changes packets is refused" "$(code "${J[@]}" -d "${C/sid:4030102/replace:\\\"tuttocambiato\\\"; sid:4030102}" $U/api/apply)" 400
has "and why" "$(cat "$tmp/out")" "«replace» qui non si può usare"
is "the same number twice is refused" "$(code "${J[@]}" -d "${C/4030102/4030101}" $U/api/apply)" 400

touch "$tmp/broken"; n=$(restarts); apply "$C"; confirm; sleep 33
is "one that does not start is not tried again every 15 seconds" "$(restarts)" "$((n + 1))"
code $U/ >/dev/null; has "and every page says so" "$(cat "$tmp/out")" "Suricata: non parte"
code $U/live/suricata >/dev/null; has "the alerts say that nobody looks now" "$(cat "$tmp/out")" "Adesso Suricata non guarda il traffico"
is "a rule that has nothing to do with it can still be applied" "$(code "${J[@]}" -d "${C/\"chaos\":0/\"chaos\":0,\"rules\":[$R]}" $U/api/apply)" 200; confirm
rm "$tmp/broken"; is "the button starts it again" "$(post /services/suricata do=restart)" 303; ready

# The rest of the firewall works as before, with Suricata on.
B="{\"chaos\":0,\"ids\":\"ips\",\"forwards\":[{\"on\":true,\"name\":\"eco\",\"proto\":\"tcp\",\"port\":8080,\"to\":\"10.92.0.2\",\"to_port\":7001}],$S,\"suricata\":{\"on\":true,\"mode\":\"ips\",\"zones\":\"wan\"}}"
apply "$B"; confirm; ready
is "port forward" "$(say "$w" 10.91.0.1 8080 buongiorno)" buongiorno
is "port forward: a drop rule drops" "$(say "$w" 10.91.0.1 8080 vietatissimo)" silence
can "$w" 10.91.0.1 23 || true
is "who touched a trap is banned" "$(say "$w" 10.91.0.1 8080 buongiorno)" silence

if [ -e /proc/sys/net/ipv6 ]; then
  ip -n "$l" addr add 2001:db8:40c3::2/64 dev e0 nodad; ip -n "$l" -6 route add default via 2001:db8:40c3::1
  ip -n "$f" addr add 2001:db8:1::1/64 dev fw nodad; ip -n "$w" addr add 2001:db8:1::2/64 dev e0 nodad; ip -n "$w" -6 route add 2001:db8:40c3::/56 via 2001:db8:1::1
  echoer "$w" 7006 6; sleep 0.5
  apply "{\"chaos\":0,$S,\"suricata\":{\"on\":true,\"mode\":\"ips\",\"zones\":\"wan\"},\"ipv6\":{\"on\":true,\"prefix\":\"2001:db8:40c3::/56\"}}"; confirm; ready
  for _ in $(seq 100); do grep -q 'HOME_NET: .*2001:db8:40c3::/64' "$tmp/suricata/suricata.yaml" && ready && break; sleep 0.3; done
  has "IPv6: the LAN is at home" "$(grep HOME_NET: "$tmp/suricata/suricata.yaml")" "2001:db8:40c3::/64"
  for _ in $(seq 50); do [ "$(say "$l" 2001:db8:1::2 7006 vietatissimo)" != silence ] || break; sleep 0.5; done
  is "IPv6: a drop rule drops" "$(say "$l" 2001:db8:1::2 7006 vietatissimo)" silence
  is "IPv6: the rest passes" "$(say "$l" 2001:db8:1::2 7006 buongiorno)" buongiorno
fi

speed() { ip netns exec "$l" iperf3 -4 -c 10.91.0.2 -t 2 -J | python3 -c 'import json, sys; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"] / 1e6))'; }
ip netns exec "$w" iperf3 -s >/dev/null 2>&1 & sleep 0.3
with=$(speed); apply "{\"chaos\":0,$S}"; confirm
echo "     $part: $with Mbit/s with Suricata, $(speed) without"
