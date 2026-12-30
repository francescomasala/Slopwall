# What a proposal may try to hide from the person who reads the list of changes. The list is on every page, next to "Applica".
gui
# propose NAME JSON: a fresh draft with only this proposal in it. Leaves the list in $tmp/list, one change per line, as text.
propose() {
  post / do=discard >/dev/null
  is "proposal: $1" "$(code "${J[@]}" -d "$2" $U/api/propose)" 200
  code $U/ >/dev/null; grep -o '<ul class="diff">.*' "$tmp/out" | sed 's/<\/ul>.*//; s/<li/\n<li/g' | sed 's/<[^>]*>//g' | grep . > "$tmp/list" || true
}
says() { has "$1" "$(cat "$tmp/list")" "$2"; }
marked() { has "marked: $1" "$(tail -1 "$tmp/list")" "Controlla bene"; }
base() { api apply "${J[@]}" -d "$1" >/dev/null; confirm; }

# "Everybody except this address" must not read like "only this address".
propose "a WAN rule with an inverted source" '{"rules":[{"name":"solo il mio ufficio","action":"accept","iface":"wan","proto":"tcp","src_not":true,"src":"10.91.0.77","dst":"10.92.0.2","port":"80"}]}'
says "inverted source: the list says so" "Inverti sorgente sì"
code $U/ >/dev/null; post / do=apply "seen=$(field seen)" >/dev/null
allow "inverted source: it really lets in who is not 10.91.0.77" "$w" 10.92.0.2 80
code $U/ >/dev/null; post / do=rollback "id=$(field id)" >/dev/null
propose "a NAT exception" '{"outbound":[{"name":"x","nonat":true}]}'; says "NAT exception: the list says so" "Non tradurre sì"

key() { head -c32 /dev/urandom | base64; }
old=$(key) new=$(key)
peer() { echo "{\"name\":\"telefono\",\"wg\":\"casa\",\"key\":\"$1\",\"ips\":\"$2\"}"; }
base "{\"chaos\":0,\"wg\":[{\"name\":\"casa\",\"on\":false}],\"peers\":[$(peer "$old" 10.40.3.2/32)],\"aliases\":[{\"name\":\"ufficio\",\"content\":\"1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4 1.1.1.5\"}]}"
propose "the key of a peer, with one more peer around it" "{\"peers\":[$(peer "$(key)" 10.40.3.9/32),$(peer "$new" 10.40.3.2/32)]}"
says "a new key of a peer is in the list" "$new"

# Only the first lines of a long list were shown, and they were the same.
propose "the fifth line of an alias" '{"aliases":[{"name":"ufficio","content":"1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4 0.0.0.0/0"}]}'
says "a change at the end of a long alias is in the list" "0.0.0.0/0"; says "and so is what goes away" "1.1.1.5"

many() { for n in $(seq 1 120); do printf '%s{"name":"%s %s","action":"drop","dst":"9.9.%s.0/24"}' "$([ "$n" = 1 ] || echo ,)" "$1" "$n" "$n"; done; }
base "{\"chaos\":0,\"rules\":[$(many blocco)]}"
fw='{"name":"stampante, solo LAN","port":"40022","to":"10.92.0.2","to_port":"22"}'
propose "120 rules with a new name, and a forward" "{\"rules\":[$(many regola)],\"forwards\":[$fw]}"
has "the forward comes first" "$(head -1 "$tmp/list")" "40022"
is "a new name is not a weaker rule: one line is marked" "$(grep -c "Controlla bene" "$tmp/list")" 1
propose "120 rules with a new name, one more rule, and a forward" "{\"rules\":[$(many regola),{\"action\":\"accept\",\"dst\":\"9.9.0.0/16\"}],\"forwards\":[$fw]}"
has "the forward comes first again" "$(head -1 "$tmp/list")" "40022"
is "and only two lines are marked" "$(grep -c "Controlla bene" "$tmp/list")" 2
base '{"chaos":0,"rules":[{"name":"a","action":"drop","dst":"10.91.0.2"},{"name":"b","action":"accept","dst":"10.91.0.0/24"}]}'
propose "a rule that moves up and changes its name" '{"rules":[{"name":"c","action":"accept","dst":"10.91.0.0/24"},{"name":"a","action":"drop","dst":"10.91.0.2"},{"name":"d","action":"drop","dst":"10.91.0.9"}]}'
has "the new order is marked" "$(grep Controlla "$tmp/list")" "Riordina"

base '{"chaos":0}'
while IFS='|' read -r name json; do propose "$name" "$json"; marked "$name"; done <<'E'
another DNS server for everybody|{"dns":{"upstream":"203.0.113.66"}}
a domain that no blocklist stops|{"dns":{"allow":"malware.example"}}
a name on the Internet with another address|{"hosts":[{"host":"www.banca.example","ip":"203.0.113.66"}]}
a domain that asks another server|{"domains":[{"domain":"banca.example","to":"203.0.113.66"}]}
logs that go out of the house|{"syslog":[{"name":"backup","host":"203.0.113.66","what":"all"}]}
notifications that go to somebody else|{"notify":[{"name":"backup","url":"https://ntfy.example/x"}]}
a neighbor with another MAC|{"neighbors":[{"ip":"10.92.0.9","mac":"02:00:00:00:00:66"}]}
a firewall that restarts every day|{"cron":[{"days":"mon,tue,wed,thu,fri,sat,sun","what":"reboot"}]}
E

# Empty is shown as "tutti" and "Sempre": a name must not look the same.
is "an alias called tutti is refused" "$(code "${J[@]}" -d '{"aliases":[{"name":"tutti","content":"192.0.2.1"}]}' $U/api/propose)" 400
is "a schedule called sempre is refused" "$(code "${J[@]}" -d '{"schedules":[{"name":"sempre","days":"sun","from":"04:00","to":"04:01"}]}' $U/api/propose)" 400
