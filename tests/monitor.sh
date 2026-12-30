# The live page, all the logs in one list, the NAT page against the kernel, who uses a name, the manual. Sourced by test.sh.
text() { code "$U$1" >/dev/null; sed 's/<[^>]*>/ /g' "$tmp/out" | tr -s ' \n' ' '; }
soon() { for _ in $(seq 80); do grep -qF -- "$3" <<<"$(eval "$2")" && break; sleep 0.1; done; has "$1" "$(eval "$2")" "$3"; }
opened() { ip netns exec "$f" nft -j list counters table inet slopwall | jq -r ".nftables[]|select(.counter.name==\"new_$1\").counter.packets"; }
# A journal of our own: four lines, one of them the echo of an audit line, one with bytes that are not text.
mkdir "$tmp/bin"
cat > "$tmp/bin/journalctl" <<'S'
#!/bin/sh
now=$(date +%s)000000
case "$*" in *"-p 3"*) worst=3;; *) worst=7;; esac
echo "{\"__REALTIME_TIMESTAMP\":\"$now\",\"PRIORITY\":\"3\",\"SYSLOG_IDENTIFIER\":\"ventola\",\"MESSAGE\":\"cuscinetto <b>rotto</b>\",\"_PID\":\"7\"}"
[ $worst = 3 ] && exit
echo "{\"__REALTIME_TIMESTAMP\":\"$now\",\"PRIORITY\":\"6\",\"SYSLOG_IDENTIFIER\":\"slopwall\",\"MESSAGE\":\"audit: root: eco\"}"
echo "{\"__REALTIME_TIMESTAMP\":\"$now\",\"PRIORITY\":\"6\",\"SYSLOG_IDENTIFIER\":\"strano\",\"MESSAGE\":[104,105,255]}"
echo "not json"
S
chmod +x "$tmp/bin/journalctl"; export PATH=$tmp/bin:$PATH
gui

# Every connection counts once, whatever happens to it later. A blocked one never does.
apply "{\"chaos\":0,\"rules\":[$R]}"; confirm
before=$(opened tcp); udp=$(opened udp)
for _ in 1 2 3; do can "$l" 10.91.0.2 80 || true; done; can "$l" 10.91.0.2 443 || true; can "$w" 10.91.0.1 81 || true
ip netns exec "$l" bash -c 'for n in 1 2; do echo x > /dev/udp/10.91.0.2/99; done'; sleep 0.3
is "three TCP connections through, two blocked" "$(( $(opened tcp) - before ))" 3
is "two UDP flows" "$(( $(opened udp) - udp ))" 2
apply "{\"chaos\":1,\"rules\":[$R]}"; confirm
is "an apply keeps the count" "$(( $(opened tcp) - before ))" 3
apply "{\"chaos\":0,\"rules\":[$R]}"; confirm
( for _ in $(seq 60); do can "$l" 10.91.0.2 80 || true; sleep 0.1; done ) & burst=$!
for _ in $(seq 80); do grep -qE 'Nuove al secondo: [0-9]*[1-9],|Nuove al secondo: 0,[1-9]' <<<"$(text /live/states)" && break; sleep 0.1; done
is "the page has them per second" "$(text /live/states | grep -cE 'Nuove al secondo: ([1-9][0-9]*,|0,[1-9])')" 1
wait $burst
( for _ in $(seq 80); do head -c 100000 /dev/zero; sleep 0.1; done ) | ip netns exec "$l" timeout 9 nc -q1 10.91.0.2 80 >/dev/null 2>&1 &
soon "kbit/s of the LAN" "text /live/links | grep -oE 'LAN \(fl\) 10.92.0.1/24 ● Collegata [0-9.]+ Mbit/s [1-9][0-9.]* ' | head -1 | sed 's/.*Collegata.*/moves/'" moves
has "address and link of the WAN" "$(text /live/links)" "WAN (fw) 10.91.0.1/24 ● Collegata"
soon "CPU and memory" "text /live/load" "Processore: ora"
has "no VPN yet" "$(text /live/vpn)" "Nessuna istanza WireGuard accesa"

# All the logs.
L=/live/messages
can "$w" 10.91.0.1 81 || true; can "$l" 10.91.0.2 443 || true
apply "{\"chaos\":0,\"rules\":[${R/\"action\"/\"log\":true,\"action\"}]}"; confirm; can "$l" 10.91.0.2 443 || true
mkdir -p "$tmp/suricata/run"; cat > "$tmp/suricata/run/eve.json" <<'S'
{"timestamp":"2026-12-29T14:10:04.123456+0100","event_type":"alert","src_ip":"10.91.0.2","src_port":4444,"dest_ip":"10.92.0.2","dest_port":80,"proto":"TCP","alert":{"action":"allowed","signature_id":4030100,"signature":"Firma <i>finta</i>","category":"prova","severity":1}}
S
soon "a blocked packet from the WAN: warning" "text '$L?from=firewall'" "Firewall 4 Avviso 10.91.0.2:"
all=$(text $L)
for want in "Audit 5 Notifica" "Sistema ▲ 3 Errore ventola: cuscinetto &lt;b&gt;rotto&lt;/b&gt;" "strano: hi" "Suricata ▲ 2 Critico 10.91.0.2:4444 10.92.0.2:80 Avvisato: Firma &lt;i&gt;finta&lt;/i&gt;"; do has "all logs together: ${want:0:22}" "$all" "$want"; done
hasnt "the echo of an audit line is not there twice" "$all" "root: eco"
hasnt "severity: only errors" "$(text "$L?level=3")" "Avviso"
has "severity: the error stays" "$(text "$L?level=3")" "cuscinetto"
page=$(text "$L?addr=10.92.0.2")
has "address: the LAN packet" "$page" "10.91.0.2:443"; has "address: the alert" "$page" "Firma"; hasnt "address: nobody else" "$page" "10.91.0.1:81"; hasnt "address: no lines without one" "$page" "cuscinetto"
has "text" "$(text "$L?text=CUSCINETTO")" "ventola"; hasnt "text: the rest is gone" "$(text "$L?text=cuscinetto")" "Audit"
code "$U$L?from=firewall&addr=10.92.0.2" >/dev/null; page=$(cat "$tmp/out")
more=$(grep -o '/monitoring/log?[^"]*#riga' <<<"$page" | head -1 | sed 's/&amp;/\&/g')
code "$U${more%#riga}" >/dev/null; page=$(cat "$tmp/out")
has "details of one row" "$page" "Flag TCP"; has "details: the rule" "$page" "Regola 1: x&quot; accept"
has "a row that is gone" "$(text "/monitoring/log?id=x")" "non è più tra le ultime"
form=$(grep -o '/firewall/rules?edit=new[^"]*' <<<"$page" | head -1 | sed 's/&amp;/\&/g')
is "the form for a rule opens" "$(code "$U$form")" 200; page=$(cat "$tmp/out")
for want in 'name="src" value="10.92.0.2"' 'name="dst" value="10.91.0.2"' 'name="port" value="443"' 'value="tcp" selected' 'value="lan" selected' 'value="accept" selected'; do has "filled in: $want" "$page" "$want"; done
is "nothing saved by itself" "$(api state | jq '.draft.rules|length')" 1
code "$U/firewall/rules?edit=new&src=%22%3E%3Cscript%3E&log=true" >/dev/null
hasnt "a forged link is escaped" "$(cat "$tmp/out")" "<script"; has "a box can be ticked" "$(cat "$tmp/out")" 'name="log" checked'
code "$U$L?from=firewall&addr=10.91.0.1" >/dev/null
has "a packet for the firewall itself" "$(cat "$tmp/out")" "iface=wan&amp;proto=tcp&amp;src=10.91.0.2&amp;dst=firewall&amp;port=81"

# A port forward is no verdict: a rule against that address of the firewall would block nothing, so none is offered.
apply "{\"chaos\":0,\"forwards\":[${F/\"name\"/\"log\":true,\"name\"}]}"; confirm; can "$w" 10.91.0.1 8080
soon "a port forward: translated, not passed" "text '$L?from=firewall'" "Tradotto: Port forward 1: web"
code "$U$L?from=firewall&text=tradotto" >/dev/null; more=$(grep -o '/monitoring/log?[^"]*#riga' "$tmp/out" | head -1 | sed 's/&amp;/\&/g')
code "$U${more%#riga}" >/dev/null; has "its details" "$(cat "$tmp/out")" "Flag TCP"; hasnt "and no rule that would do nothing" "$(cat "$tmp/out")" "edit=new"

# The NAT page says what the kernel does, in its order.
apply '{"chaos":0,"reflection":true,"forwards":[{"name":"uno","port":"8080","to":"10.92.0.2","to_port":80},{"name":"spento","on":false,"port":"82","to":"10.92.0.7"},{"name":"due","port":"8081","to":"10.92.0.3"}],
  "onetoone":[{"ext":"10.91.0.50","int":"10.92.0.9"}],"outbound":[{"src":"10.92.0.4","dst":"10.20.0.0/16","nonat":true},{"src":"10.92.0.5","to":"10.91.0.50"}]}'; confirm
nat() { code $U/firewall/nat >/dev/null; tr -d '\n' < "$tmp/out" | grep -o "<h2>$1.*" | sed 's/<\/table>.*//; s/<\/tr>/\n/g' | grep 'data-label="N."' | sed 's/.*Tradotto: indirizzo"><bdi>\([^<]*\).*/\1/'; }
kernel() { ip netns exec "$f" nft list chain inet slopwall "$1" | grep -v policy | grep -E 'dnat|snat|masquerade|accept' | sed -E 's/.*(dnat|snat) ip to ([0-9.]*).*/\2/; s/.*accept.*/Non tradotto: tiene il suo/; s/.*ct status dnat.*masquerade.*/Indirizzo del firewall in quella rete/; s/.*masquerade.*/Indirizzo della WAN/'; }
is "in: same rows, same order" "$(nat 1 | xargs)" "$(kernel prerouting | xargs)"
is "out: same rows, same order" "$(nat 2 | xargs)" "$(kernel postrouting | xargs)"
is "the row that is off is not there" "$(nat 1 | wc -l)" 5
code $U/firewall/nat >/dev/null
has "a row leads to its form" "$(cat "$tmp/out")" '<a href="/firewall/nat/forward?edit=2">Riga 3: <bdi>due</bdi></a>'
api propose "${J[@]}" -d '{"forwards":[{"name":"due","port":"8081","to":"10.92.0.3"}]}' >/dev/null
code $U/firewall/nat >/dev/null
has "also when it moved in the draft" "$(cat "$tmp/out")" '<a href="/firewall/nat/forward?edit=0">Riga 3: <bdi>due</bdi></a>'
has "a row that the draft changes" "$(cat "$tmp/out")" "cambiata nella bozza"

# Who uses a name.
api propose "${J[@]}" -d '{"reflection":false,"forwards":[],"onetoone":[],"outbound":[],"aliases":[{"name":"nas","content":"10.92.0.9"},{"name":"libero","content":"1.1.1.1"}],"categories":[{"name":"casa"}],"schedules":[{"name":"notte"}],
  "networks":[{"name":"ospiti","port":"fl","tag":20,"addr":"10.0.20.1/24"}],"rules":[{"src":"nas","category":"casa","schedule":"notte"},{"iface":"ospiti","dst":"nas"}]}' >/dev/null
for x in "/firewall/aliases nas" "/firewall/categories casa" "/firewall/schedules notte" "/interfaces/networks ospiti"; do
  set -- $x; code "$U$1" >/dev/null; del=$(button del)
  has "$2: where it is used" "$(cat "$tmp/out")" 'href="/firewall/rules?edit='
  is "$2: in use, stays" "$(post "$1" "do=$del")" 400
  has "$2: and says where" "$(cat "$tmp/out")" "«$2» è in uso in Firewall: Regole, riga"
done
code "$U/firewall/aliases?edit=0" >/dev/null; seen=$(grep -o 'name="seen" value="[^"]*' "$tmp/out" | tail -1 | sed 's/.*"//') # the first one is of the banner
is "no new name while in use" "$(post /firewall/aliases do=row-save row=0 "seen=$seen" name=nas2 kind=net content=10.92.0.9 hours=24)" 400
is "but new content" "$(post /firewall/aliases do=row-save row=0 "seen=$seen" name=nas kind=net content=10.92.0.8 hours=24)" 303
code $U/firewall/aliases >/dev/null; free=$(grep -o 'row-del:1:[0-9a-f]*' "$tmp/out")
is "one that nobody uses goes" "$(post /firewall/aliases "do=$free")" 303
is "what is left" "$(api state | jq -r '.draft.aliases[].name')" nas

# The manual.
for x in "/firewall/rules Firewall: Regole" "/monitoring Monitoraggio: Dal vivo"; do
  code "$U${x%% *}" >/dev/null; to=$(grep -o '/help/manual?p=[^"]*' "$tmp/out" | head -1)
  code "$U$to" >/dev/null; has "manual: ${x#* }" "$(cat "$tmp/out")" "<h2>${x#* }</h2>"
done
has "manual: the table for ASDM" "$(text /help/manual)" "Access Rules Firewall: Regole"
