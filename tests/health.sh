# Dashboard, front panel, charts and top talkers, with real traffic.
live() { code "$U/live/$1" >/dev/null; cat "$tmp/out"; }
now() { live traffic | grep -o "<title>LAN (fl)[^<]*"; }
top() { code $U/reporting/traffic >/dev/null; cat "$tmp/out"; }

echo '{"lan_default":"accept","chaos":2,"ids":"ids","dns":{"on":false},"blocklists":[{"url":"https://example.org/x"}],"wg":[],"rules":[{"action":"drop","dst":"9.9.9.9"}]}' > "$tmp/config.json"
gui
sleep 1.5
is "dashboard opens" "$(code $U/)" 200
page=$(cat "$tmp/out")
# The kernel tells about a cable a moment later.
soon() { for _ in $(seq 30); do grep -qF "$3" <<<"$(live "$2")" && break; sleep 0.1; done; has "$1" "$(live "$2")" "$3"; }
blade() { grep -o "<a class=\"blade[^>]*href=\"[^\"]*\".\{0,900\}<b>$1</b> <em>[A-Za-z]*" <<<"$page" | grep -o '[A-Za-z]*$'; }
is "blade: firewall on" "$(blade Firewall)" ON
is "blade: chaos on" "$(blade Caos)" ON
is "blade: IDS on" "$(blade IDS/IPS)" ON
is "blade: DNS off" "$(blade "DNS e DHCP")" OFF
is "blade: lists without DNS are off" "$(blade Blocklist)" OFF
is "blade: WireGuard off" "$(blade WireGuard)" OFF
is "blade: agent without a key off" "$(blade "Agente AI")" OFF
has "blade: counts the rules" "$page" "1 regola, 0 porte aperte"
for name in ports system traffic gateway services log alerts states; do has "dashboard shows $name" "$page" "src=\"/live/$name\""; done
hasnt "no inline style" "$page" "style="

apply '{"chaos":0,"ids":"off"}'; confirm
code $U/ >/dev/null; page=$(cat "$tmp/out")
is "blade follows the running config: chaos" "$(blade Caos)" OFF
is "blade follows the running config: IDS" "$(blade IDS/IPS)" OFF

soon "panel: WAN port linked, with its speed" ports "Porta fw: ruolo WAN, collegata, 10 Gb/s"
ip -n "$w" link set e0 down
soon "panel: cable out" ports "Porta fw: ruolo WAN, scollegata"
ip -n "$w" link set e0 up; ip -n "$w" route replace default via 10.91.0.1
has "system: kernel" "$(live system)" "Linux $(uname -r)"
is "system: last change" "$(live system | grep -oE "Ultima modifica</dt><dd>[^<]*, [0-9]+ (second|minut)[a-z]+ fa" | wc -l)" 1

# 3 MB from the LAN to the WAN, then a trickle over the same connection.
( head -c 3000000 /dev/zero; for _ in $(seq 40); do echo; sleep 0.2; done ) | ip netns exec "$l" nc -w 8 10.91.0.2 80 >/dev/null 2>&1 &
sleep 2.5
now | grep -q 'Ricevuti: [^.]*picco [0-9,]*[^0-9.]*Mbit/s' && ok "live chart: the traffic shows" || bad "live chart: $(now)"
soon "panel: lights blink with traffic" ports "traffico in corso"
sent=$(top | grep -o '10\.92\.0\.2</td><td>[^<]*</td><td>[^<]*' | sed 's/.*>//')
is "top talker: bytes sent by the LAN device" "${sent%,*}" "3"
hasnt "top talker: the firewall itself is not a device" "$(top)" "<td>10.92.0.1</td>"
hasnt "device names are escaped" "$(top)" "<b>nas"
has "device name" "$(top)" "&lt;b&gt;nas"

is "health opens" "$(code $U/reporting/health)" 200
has "health: one sample already" "$(cat "$tmp/out")" "Memoria: ora "
has "health: packets per interface" "$(cat "$tmp/out")" "Pacchetti LAN (fl)"

# Without the tool the page says so. The daemon needs the others, so only conntrack is hidden.
mkdir "$tmp/path"; for t in nft ip sh; do ln -s "$(command -v $t)" "$tmp/path/$t"; done
kill -9 "$pid"; wait "$pid" 2>/dev/null || true
ip netns exec "$f" env PATH="$tmp/path" "$bin" gui "$tmp/s.json" 2>>"$tmp/log" & pid=$!
for _ in $(seq 50); do api state >/dev/null 2>&1 && break; sleep 0.1; done
is "traffic opens without conntrack" "$(code $U/reporting/traffic)" 200
has "and says what is missing" "$(cat "$tmp/out")" "conntrack-tools"
