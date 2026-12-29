# What the pages say, against what the kernel does. Sourced by test.sh.
text() { code "$U$1" >/dev/null; sed 's/<[^>]*>/ /g' "$tmp/out" | tr -s ' \n' ' '; }

gui
# In a namespace the kernel refuses this limit.
is "connection limit refused: apply fails" "$(code "${J[@]}" -d '{"chaos":0,"max_states":5000,"rules":[{"action":"drop","proto":"tcp","port":"80"}]}' $U/api/apply)" 400
allow "connection limit refused: its rules do not stay" "$l" 10.91.0.2 80
# A file in its place shows what the firewall writes.
echo 200000 > "$tmp/max"
printf '#!/bin/sh\nmount --bind %s /proc/sys/net/netfilter/nf_conntrack_max && exec %s "$@"\n' "$tmp/max" "$bin" > "$tmp/gui"; chmod +x "$tmp/gui"; bin=$tmp/gui
restart
apply '{"chaos":0,"max_states":5000}'
is "connection limit applied" "$(cat "$tmp/max")" 5000
api rollback "${J[@]}" -d '{}' >/dev/null
is "connection limit rolls back with the rules" "$(cat "$tmp/max")" 200000

can "$w" 10.91.0.1 23 || true; sleep 4; can "$w" 10.91.0.1 23 || true
is "an alert has the time of the last touch" "$(text /live/alerts | grep -c 'trappola 23, [0-3] second')" 1

apply '{"chaos":0,"syslog":[{"host":"10.91.0.99","port":514,"proto":"udp"}]}'
has "ISO: a log server nobody can check is not ok" "$(text /system/compliance)" "Copia dei log altrove attenzione"

has "audit: saved rules" "$(tail -n1 "$tmp/audit.jsonl"; grep avviato "$tmp/audit.jsonl")" "regole salvate caricate"
rm "$tmp/config.json"; restart
has "audit: nothing saved, factory rules" "$(tail -n1 "$tmp/audit.jsonl")" "regole di fabbrica caricate"

can "$w" 10.91.0.1 23 || true
hasnt "the counter of blocks from the Internet includes the trap ports" "$(text /live/hits)" "Bloccati da Internet 0"

ip netns exec "$f" nft delete table inet slopwall
for _ in $(seq 40); do can "$w" 10.91.0.1 22 || break; sleep 0.5; done
deny "rules that someone else removes come back" "$w" 10.91.0.1 22
ip netns exec "$f" nft insert rule inet slopwall input accept
allow "somebody slips a rule in" "$w" 10.91.0.1 22; sleep 16
deny "and it is gone again" "$w" 10.91.0.1 22
has "with a line in the log" "$(cat "$tmp/log")" "Le regole nel kernel non erano più quelle"

hasnt "ISO: no joke certificates on this page" "$(text /system/compliance)" "Certificato da"
has "elsewhere they stay" "$(text /system/firmware)" "Certificato da mio cugino"
