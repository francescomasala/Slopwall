#!/usr/bin/env bash
# End-to-end tests: throwaway network namespaces, real packets.
# Needs root, cargo, age, nftables, iproute2, curl, netcat-openbsd.
# Usage: ./test.sh [part...]   The parts run side by side, one per core, each in its own namespaces.
set -euo pipefail
cd "$(dirname "$0")"
if [ -z "${bin:-}" ]; then
  cargo build --quiet
  export bin=$PWD/target/debug/slopwall run=$$ # other runs on this machine have other names
  [ $# -gt 0 ] || set -- engine gui $(ls tests | sed -n 's/\.sh$//p')
  # Not all at once: a machine that is too busy fails checks that wait for something.
  printf '%s\n' "$@" | xargs -P "$(nproc)" -n 1 "./$(basename "$0")" || { echo "FAILED"; exit 1; }
  echo "all passed"; exit
fi

part=$1
tmp=$(mktemp -d)
f=sw$run-$part-f w=sw$run-$part-w l=sw$run-$part-l m=sw$run-$part-m # firewall, WAN, LAN, management
cleanup() { for n in "$f" "$w" "$l" "$m"; do ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null || true; ip netns del "$n" 2>/dev/null || true; done; rm -rf "$tmp"; }
trap cleanup EXIT
# A new namespace takes these from the machine, and Docker turns forwarding on: the pretended Internet would send our answers back to us.
for n in "$f" "$w" "$l" "$m"; do ip netns add "$n"; ip -n "$n" link set lo up; ip netns exec "$n" sysctl -qw net.ipv4.ip_forward=0; done
net=1
for n in w l m; do
  ip link add "f$n" netns "$f" type veth peer name e0 netns "${!n}"
  ip -n "$f" addr add "10.9$net.0.1/24" dev "f$n"; ip -n "$f" link set "f$n" up
  ip -n "${!n}" addr add "10.9$net.0.2/24" dev e0; ip -n "${!n}" link set e0 up
  ip -n "${!n}" route add default via "10.9$net.0.1"; net=$((net + 1))
done
echo "1 aa:bb:cc:dd:ee:ff 10.92.0.2 <b>nas</b> *" > "$tmp/leases"
echo "{\"wan\":\"fw\",\"lan\":\"fl\",\"mgmt\":\"fm\",\"leases\":\"$tmp/leases\"}" > "$tmp/s.json"
echo '{"lan_default":"accept","chaos":0,"rules":[],"forwards":[]}' > "$tmp/config.json" # chaos would make the checks flaky
export STATE_DIRECTORY=$tmp RUNTIME_DIRECTORY=$tmp SLOPWALL_CONFIRM_SECONDS=60; [ "$part" != engine ] || SLOPWALL_CONFIRM_SECONDS=2
# Without the systemd of this machine: the tests bring their own systemctl or none. The mount is gone with the process.
nosystemd="$(command -v mount) -t tmpfs none /run/systemd 2>/dev/null; exec \"\$@\""
gui() { ip netns exec "$f" /bin/sh -c "$nosystemd" - "$bin" gui "$tmp/s.json" 2>>"$tmp/log" & pid=$!; for _ in $(seq 50); do api state >/dev/null 2>&1 && return; sleep 0.1; done; cat "$tmp/log"; exit 1; }
restart() { kill -9 "$pid"; wait "$pid" 2>/dev/null || true; gui; }
U=http://localhost
J=(-H 'Content-Type: application/json')
api() { curl -sf --unix-socket "$tmp/gui.sock" "$U/api/$1" "${@:2}"; }
code() { curl -s -o "$tmp/out" -w '%{http_code}' --unix-socket "$tmp/gui.sock" "$@"; }
apply() { [ "$(code "${J[@]}" -d "$1" $U/api/apply)" = 200 ] || { echo "     $part: apply refused: $(head -c 600 "$tmp/out")"; return 1; }; }
confirm() { api confirm "${J[@]}" -d '{}' >/dev/null; }
ok() { echo "ok   $part: $1"; }; bad() { echo "FAIL $part: $1"; cat "$tmp/log"; exit 1; }
can() { ip netns exec "$1" nc -z -w1 "$2" "$3" 2>/dev/null; }
allow() { if can "$2" "$3" "$4"; then ok "$1"; else bad "$1"; fi; }
deny() { if can "$2" "$3" "$4"; then bad "$1"; else ok "$1"; fi; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got $2, want $3"; fi; }
has() { if grep -qF -- "$3" <<<"$2"; then ok "$1"; else bad "$1: no '$3' in ${2:0:3000}"; fi; }
hasnt() { if grep -qF -- "$3" <<<"$2"; then bad "$1: found '$3'"; else ok "$1"; fi; }
rules() { ip netns exec "$f" nft list table inet slopwall; }
# The kernel module, or the program that stands in for it.
wireguard() {
  mkdir "$tmp/bin"; real=$(command -v ip); export PATH=$tmp/bin:$PATH
  if ip -n "$w" link add wgt type wireguard 2>/dev/null; then ip -n "$w" link del wgt; echo "note $part: kernel module"
  else
    echo "note $part: no kernel module, wireguard-go stands in for it"
    printf '#!/bin/sh\ncase "$*" in "link add dev "*" type wireguard") exec wireguard-go "$4" >/dev/null 2>&1;; esac\nexec %s "$@"\n' "$real" > "$tmp/bin/ip"
    chmod +x "$tmp/bin/ip"
  fi
}
# An IPsec tunnel to look at: an interface without Ethernet that carries nothing. With "force" also where the kernel has the real one.
xfrm() {
  if [ "${1:-}" != force ] && ip -n "$w" link add xft type xfrm if_id 1 2>/dev/null; then ip -n "$w" link del xft; echo "note $part: kernel module for XFRM"; return; fi
  echo "note $part: a TUN interface stands in for xfrm_interface"
  mkdir "$tmp/xbin"; local real; hash -r; real=$(command -v ip); export PATH=$tmp/xbin:$PATH; touch "$tmp/xf"
  cat > "$tmp/xbin/ip" <<SH
#!/bin/bash
case "\$*" in
  "link add dev xf-"*) $real tuntap add dev "\$4" mode tun && echo "\$4 \${10}" >> "$tmp/xf" && exec $real link set dev "\$4" mtu "\$6" ;;
  "route add "*" dev xf-"*) [ ! -e "$tmp/noroute" ] || exit 2; exec $real "\$@" ;;
  "-j -d addr") $real -j -d addr | jq --rawfile xf "$tmp/xf" '(\$xf | split("\n") | map(split(" ") | select(length == 2) | {(.[0]): .[1]}) | add // {}) as \$id | map(if \$id[.ifname // ""] then .linkinfo = {info_kind: "xfrm", info_data: {if_id: (\$id[.ifname] | tonumber)}} else . end)' ;;
  *) exec $real "\$@" ;;
esac
SH
  chmod +x "$tmp/xbin/ip"
}
listen() { ip netns exec "$1" nc -lk "$2" >/dev/null & }

R='{"on":true,"name":"x\" accept","action":"drop","src":"10.92.0.0/24","dst":"10.91.0.2","proto":"tcp","port":"443"}'
F='{"on":true,"name":"web","proto":"tcp","port":8080,"to":"10.92.0.2","to_port":80}'
C="{\"lan_default\":\"accept\",\"chaos\":0,\"rules\":[$R],\"forwards\":[$F]}"
for p in "$f 22" "$f 53" "$l 80" "$w 80" "$w 443"; do listen $p; done; sleep 0.3

engine() {
  gui
  allow "default: LAN -> WAN" "$l" 10.91.0.2 80
  allow "default: MGMT -> SSH" "$m" 10.93.0.1 22
  allow "default: LAN -> DNS" "$l" 10.92.0.1 53
  deny  "default: WAN -> SSH" "$w" 10.91.0.1 22
  deny  "default: WAN -> DNS" "$w" 10.91.0.1 53
  deny  "default: LAN -> SSH" "$l" 10.92.0.1 22
  deny  "default: WAN -> LAN" "$w" 10.92.0.2 80
  deny  "default: MGMT -> LAN" "$m" 10.92.0.2 80
  deny  "default: MGMT -> WAN" "$m" 10.91.0.2 80

  apply "$C"
  deny  "rule blocks 443" "$l" 10.91.0.2 443
  allow "rule leaves 80 open" "$l" 10.91.0.2 80
  allow "port forward 8080 -> 80" "$w" 10.91.0.1 8080
  deny  "port forward opens nothing else" "$w" 10.92.0.2 80
  sleep 2
  allow "not confirmed: rules roll back" "$l" 10.91.0.2 443
  deny  "not confirmed: port closes" "$w" 10.91.0.1 8080
  is "confirm after timeout is refused" "$(code "${J[@]}" -d '{}' $U/api/confirm)" 400

  apply "$C"; confirm; sleep 2.3
  deny "confirmed: rules stay" "$l" 10.91.0.2 443
  apply '{"lan_default":"drop","chaos":0,"rules":[],"forwards":[]}'
  deny "default can be drop" "$l" 10.91.0.2 80
  restart
  allow "crash with unconfirmed rules: saved ones return" "$l" 10.91.0.2 80
  deny  "crash: saved block still there" "$l" 10.91.0.2 443

  for bad in '[]' 'nope' '{"rulez":[]}' "${C/10.92.0.0\/24/1.1.1.1 accept; #}" "${C/\"443\"/\"443 accept\"}" "${C/\"tcp\",\"port\":\"443\"/\"any\",\"port\":\"443\"}" "${C/8080/99999}"; do
    is "rejects ${bad:0:28}..." "$(code "${J[@]}" -d "$bad" $U/api/apply)" 400
  done
  apply "${C/\"port\":8080/\"port\":8081}"; ip netns exec "$f" "$bin" load "$tmp/s.json"; confirm
  allow "confirm after a manual load: what is saved is what runs" "$w" 10.91.0.1 8081

  echo '{broken' > "$tmp/config.json"; ip netns exec "$f" "$bin" load "$tmp/s.json" 2>/dev/null
  deny "broken saved config: still firewalled" "$w" 10.91.0.1 22
  restart
  is "broken saved config: the GUI opens" "$(code $U/)" 200
  has "broken saved config: the GUI says so" "$(cat "$tmp/out")" "Girano le regole di fabbrica"
}

# The GUI without a browser: post PATH fields... (the button is a field too: do=...)
post() { local a=(); for x in "${@:2}"; do a+=(--data-urlencode "$x"); done; code -H "Origin: $U" "${a[@]}" "$U$1"; }
field() { grep -o "name=\"$1\" value=\"[^\"]*" "$tmp/out" | head -1 | sed 's/.*"//'; }
discard() { code $U/ >/dev/null; post / do=discard "seen=$(field seen)" >/dev/null; }
button() { grep -o "row-$1:[0-9]*:[0-9a-f]*" "$tmp/out" | head -1; }
rule443=(row=new on=on "name=no web" action=drop iface=lan proto=tcp dst=10.91.0.2 port=443)

gui_part() {
  gui
  is "page opens" "$(code -D "$tmp/head" $U/services/dns/leases)" 200
  page=$(cat "$tmp/out")
  hasnt "device names are escaped" "$page" "<b>nas"
  hasnt "no script" "$page" "<script"
  hasnt "no inline style" "$page" "style="
  has "CSP: nothing by default" "$(cat "$tmp/head")" "default-src 'none'; style-src 'self'"
  hasnt "CSP: no script-src" "$(cat "$tmp/head")" "script-src"
  has "CSP: nobody frames the page" "$(cat "$tmp/head")" "frame-ancestors 'none'"
  for path in $(grep -o 'path: "[^"]*' src/pages/mod.rs | cut -d'"' -f2); do is "opens $path" "$(code "$U$path")" 200; done
  for name in $(grep -o 'Frame { name: "[^"]*' src/pages/mod.rs | cut -d'"' -f2); do is "frame $name" "$(code "$U/live/$name")" 200; done
  for path in / /style.css /live/ports /live/banner/0/0 /api/state /nowhere; do
    is "rejects a foreign Host on $path" "$(code -H 'Host: evil.example' "$U$path")" 403
  done
  for origin in http://evil.example null http://localhost:3000; do
    is "rejects a form from $origin" "$(code -H "Origin: $origin" -d do=discard $U/)" 403
    is "rejects JSON from $origin" "$(code -H "Origin: $origin" "${J[@]}" -d "$C" $U/api/apply)" 403
  done
  is "rejects a form without Origin" "$(code -d do=discard $U/)" 403
  is "rejects JSON sent as text" "$(code -H 'Content-Type: text/plain' -d "$C" $U/api/apply)" 403

  R=/firewall/rules
  is "add a rule" "$(post $R do=row-save "${rule443[@]}")" 303
  is "a double click adds it once" "$(post $R do=row-save "${rule443[@]}"; code $U$R >/dev/null; grep -c 'row-del' "$tmp/out")" "3031"
  allow "the draft is not in force" "$l" 10.91.0.2 443
  is "bad input is refused" "$(post $R do=row-save "${rule443[@]/port=443/port=443x}")" 400
  has "bad input: says why" "$(cat "$tmp/out")" "Firewall: Regole, riga 2, Porta: «443x»"
  has "bad input: typed text is still there" "$(cat "$tmp/out")" 'value="443x"'
  is "input that nft would obey is refused" "$(post $R do=row-save "${rule443[@]/dst=10.91.0.2/dst=1.1.1.1 accept}")" 400
  code $U$R >/dev/null; off=$(button off)
  is "switch it off" "$(post $R "do=$off")" 303
  is "a button of an old page does nothing" "$(post $R "do=$off")" 400
  code $U$R >/dev/null
  is "switch it on" "$(post $R "do=$(button on)")" 303

  for r in "solo wan:wan" "in fondo:lan"; do post $R do=row-save "name=${r%:*}" "iface=${r#*:}" "${rule443[@]}" >/dev/null; done
  is "search finds what the grid shows" "$(for q in blocca Destinazione dst_not; do code "$U$R?q=$q" >/dev/null; grep -c 'row-del' "$tmp/out"; done | xargs)" "1 0 0"
  code "$U$R?iface=lan&q=443" >/dev/null
  code -D "$tmp/head" -H "Origin: $U" --data-urlencode "do=$(button down)" "$U$R?iface=lan&q=443" >/dev/null
  has "a row button keeps tab, search and row" "$(cat "$tmp/head")" "location: $R?iface=lan&q=443#r2"
  is "down goes past the rows of other tabs" "$(api state | grep -o '"draft":.*' | grep -o '"name":"[^"]*' | cut -d'"' -f4 | head -3 | xargs)" "solo wan in fondo no web"

  code $U/ >/dev/null; seen=$(field seen)
  is "apply" "$(post / do=apply "seen=$seen" "why=prova dei test")" 303
  deny "applied rules are in force" "$l" 10.91.0.2 443
  code $U/ >/dev/null; first=$(field id)
  apply "{\"chaos\":0,\"forwards\":[$F]}"
  is "confirm of rules that are gone is refused" "$(post / do=confirm "id=$first")" 400
  hasnt "nothing was saved" "$(cat "$tmp/config.json")" 8080
  code $U/ >/dev/null
  has "the page names the port that is about to stay open" "$(cat "$tmp/out")" "Porta WAN <bdi><b>8080</b></bdi>"
  frame=$(grep -o '/live/banner/[^"]*' "$tmp/out")
  is "confirm of the rules on the page" "$(post / do=confirm "id=$(field id)")" 303
  code "$U$frame" >/dev/null; has "another tab sees the confirm" "$(cat "$tmp/out")" "Confermate"
  has "saved" "$(cat "$tmp/config.json")" 8080

  code $U/ >/dev/null
  is "nothing to apply twice" "$(field seen)" ""
  is "edit something" "$(post $R do=row-save "${rule443[@]}")" 303
  code $U/ >/dev/null; seen=$(field seen)
  api propose "${J[@]}" -d "$C" >/dev/null
  allow "a proposal is not in force" "$l" 10.91.0.2 443
  is "a page older than the proposal cannot apply" "$(post / do=apply "seen=$seen")" 400
  has "the proposal is still there" "$(api state)" 'x\" accept'
  is "a bad proposal is refused" "$(code "${J[@]}" -d "${C/8080/0}" $U/api/propose)" 400
  is "a partial proposal" "$(code "${J[@]}" -d '{"chaos":2}' $U/api/propose)" 200
  has "a partial proposal keeps the rest" "$(api state)" 'x\" accept'
}

if [ "$part" = gui ]; then gui_part; elif [ -f "tests/$part.sh" ]; then . "tests/$part.sh"; else "$part"; fi
