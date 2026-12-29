# Real blocked packets in the log, remote syslog over UDP and TCP, connections that get cut. Sourced by test.sh.
log() { code "$U/live/log?$1" >/dev/null; cat "$tmp/out"; }
# The kernel hands log entries over within a second.
soon() { for _ in $(seq 30); do grep -qF -- "$3" <<<"$(eval "$2")" && break; sleep 0.1; done; has "$1" "$(eval "$2")" "$3"; }
rss() { awk '/VmRSS/{print $2}' "/proc/$pid/status"; }
S=/firewall/diag/states
gui

can "$w" 10.91.0.1 23 || true
soon "a blocked packet from the WAN is in the log" "log port=23" "10.91.0.1:23"
page=$(log "port=23&verdict=drop&iface=fw&addr=10.91.0.2&text=richiesto")
has "all filters together" "$page" "Da Internet, non richiesto"
has "comic reasons have their own column" "$page" "Motivo di fantasia"
for q in port=24 verdict=accept iface=fl addr=10.91.0.3 text=pippo; do hasnt "filter $q" "$(log "$q")" "10.91.0.1:23"; done
is "the filters stay in the page" "$(code "$U/firewall/log/live?addr=%22%3E%3Cb%3E&port=23"; grep -c '/live/log?verdict=&amp;iface=&amp;addr=%22%3E%3Cb%3E&amp;port=23&amp;text=' "$tmp/out")" 2001

rec=(ip netns exec "$w" timeout 60 python3 -uc '
import socket, sys
if sys.argv[1] == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", 5514))
    while True: print(s.recv(9999).decode())
s = socket.create_server(("", 6514)); f = s.accept()[0].makefile()
for line in f: print(line, end="")')
"${rec[@]}" udp > "$tmp/udp" & "${rec[@]}" tcp > "$tmp/tcp" &
for _ in $(seq 50); do [ "$(ip netns exec "$w" ss -Hlntu | grep -cE ':(5514|6514) ')" = 2 ] && break; sleep 0.1; done
LOGGED="{\"lan_default\":\"accept\",\"chaos\":0,\"rules\":[${R/\"action\"/\"log\":true,\"action\"}],\"forwards\":[${F/\"on\"/\"log\":true,\"on\"}],
  \"syslog\":[{\"host\":\"10.91.0.2\",\"port\":5514,\"proto\":\"udp\",\"what\":\"all\"},{\"host\":\"10.91.0.2\",\"port\":6514,\"proto\":\"tcp\",\"what\":\"all\"}]}"
apply "$LOGGED"; confirm
deny "a rule with a log still blocks" "$l" 10.91.0.2 443
allow "a port forward with a log still works" "$w" 10.91.0.1 8080
soon "the rule has its name, escaped" "log port=443" 'Regola 1: x&quot; accept'
soon "the port forward is in the log" "log verdict=accept" "Port forward 1: web"
for how in udp tcp; do
  soon "syslog over $how" "cat $tmp/$how" "drop rule=\"Regola 1: x' accept\" in=fl out=fw proto=tcp src=10.92.0.2:"
  is "syslog over $how: RFC 5424" "$(grep -cvE '^<1(09|34)>1 [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z [!-~]+ slopwall [0-9]+ (firewall|audit) - .' "$tmp/$how")" 0
done

# A flood of closed ports from the WAN.
can "$w" 10.91.0.1 24 || true; sleep 0.5; before=$(rss)
ip netns exec "$w" python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); end = time.time() + 5; n = 0
while time.time() < end:
    for p in range(1000, 1200): s.sendto(b"x", ("10.91.0.1", p))
    n += 200
print(n)' > "$tmp/sent"
sleep 1.2; after=$(rss)
if [ $((after - before)) -lt 3000 ]; then ok "flood of $(cat "$tmp/sent") packets: memory $before -> $after kB"; else bad "flood: memory $before -> $after kB"; fi
is "the page stays short" "$(log "" | grep -o '<tr>' | wc -l)" 201
code $U/firewall/log/overview >/dev/null; page=$(cat "$tmp/out")
has "overview: who" "$page" '/firewall/log/live?addr=10%2E91%2E0%2E2'
has "overview: bars" "$page" '<svg'
has "overview: interface" "$page" 'iface=fw">fw</a>'

# A connection from the LAN to the WAN that stays open: say sends a line and counts how many times it came out at the other end.
hear() { ip netns exec "$w" timeout 40 nc -l "$1" > "$tmp/heard" & for _ in $(seq 50); do ip netns exec "$w" ss -Hltn "sport = $1" | grep -q . && return; sleep 0.1; done; }
hear 8088; exec 7> >(ip netns exec "$l" timeout 40 nc 10.91.0.2 8088 2>/dev/null); sleep 0.4
say() { echo "$1" >&7; for _ in $(seq 20); do grep -q "^$1$" "$tmp/heard" && break; sleep 0.1; done; grep -c "^$1$" "$tmp/heard" || true; }
is "a connection from the LAN works" "$(say uno)" 1
code "$U$S?q=8088+established" >/dev/null; page=$(cat "$tmp/out")
has "it is in the table" "$page" "10.91.0.2:8088"
has "with NAT" "$page" "esce come 10.91.0.1"
is "a search that finds nothing" "$(code "$U$S?q=8089"; grep -c '10.91.0.2:8088' "$tmp/out")" 2000
kill=$(grep -o 'kill 6 10.92.0.2 10.91.0.2 [0-9]* 8088' <<<"$page")
is "a kill with a forged value is refused" "$(post $S "do=kill 6 -F 10.91.0.2 1 2")" 400
is "kill it" "$(post $S "do=$kill")" 303
is "it is really cut" "$(say due)" 0
is "killing it twice says so" "$(post $S "do=$kill")" 400
has "a kill is in the audit log" "$(cat "$tmp/audit.jsonl")" "Chiusa la connessione -p 6 -s 10.92.0.2"
exec 7>&-

hear 8089; exec 7> >(ip netns exec "$l" timeout 40 nc 10.91.0.2 8089 2>/dev/null); sleep 0.4
is "another connection works" "$(say tre)" 1
is "reset needs the check box" "$(post $S do=reset)" 400
is "reset" "$(post $S do=reset sure=on)" 303
is "after a reset what is allowed goes on" "$(say quattro)" 1
is "kill all from an address" "$(post $S do=from addr=10.92.0.2)" 303
is "they are cut" "$(say cinque)" 0
is "an address that is not one" "$(post $S do=from "addr=-F")" 400
exec 7>&-
code $U/live/states >/dev/null; has "live counters" "$(cat "$tmp/out")" "connessioni su"

# Without conntrack the page opens and says what is missing.
mkdir "$tmp/bin"; for t in nft ip; do ln -s "$(command -v $t)" "$tmp/bin/"; done
kill -9 "$pid"; wait "$pid" 2>/dev/null || true
real=$bin; printf '#!/bin/sh\nexport PATH=%s\nexec %s "$@"\n' "$tmp/bin" "$real" > "$tmp/slopwall"; chmod +x "$tmp/slopwall"; bin=$tmp/slopwall; gui; bin=$real
is "no conntrack: the page opens" "$(code "$U$S")" 200
has "no conntrack: it says so" "$(cat "$tmp/out")" "Manca il comando conntrack (pacchetto conntrack-tools)"
can "$w" 10.91.0.1 25 || true
soon "after a restart the log reads again" "log port=25" "10.91.0.1:25"
