#!/usr/bin/env bash
# End-to-end tests: throwaway network namespaces, real packets.
# Needs root, cargo, nftables, iproute2, curl, netcat-openbsd.
# Usage: ./test.sh [part...]   The parts run side by side, each in its own namespaces.
set -euo pipefail
cd "$(dirname "$0")"
if [ -z "${bin:-}" ]; then
  cargo build --quiet
  export bin=$PWD/target/debug/slopwall
  [ $# -gt 0 ] || set -- engine gui
  pids=(); failed=
  for part in "$@"; do "./$(basename "$0")" "$part" & pids+=($!); done
  for p in "${pids[@]}"; do wait "$p" || failed=1; done
  [ -z "$failed" ] || { echo "FAILED"; exit 1; }
  echo "all passed"; exit
fi

part=$1
tmp=$(mktemp -d)
f=sw-$part-f w=sw-$part-w l=sw-$part-l m=sw-$part-m # firewall, WAN, LAN, management
cleanup() { for n in "$f" "$w" "$l" "$m"; do ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null || true; ip netns del "$n" 2>/dev/null || true; done; rm -rf "$tmp"; }
trap cleanup EXIT
for n in "$f" "$w" "$l" "$m"; do ip netns add "$n"; ip -n "$n" link set lo up; done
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
export STATE_DIRECTORY=$tmp RUNTIME_DIRECTORY=$tmp SLOPWALL_CONFIRM_SECONDS=2
gui() { ip netns exec "$f" "$bin" gui "$tmp/s.json" 2>>"$tmp/log" & pid=$!; for _ in $(seq 50); do api state >/dev/null 2>&1 && return; sleep 0.1; done; cat "$tmp/log"; exit 1; }
restart() { kill -9 "$pid"; wait "$pid" 2>/dev/null || true; gui; }
U=http://localhost
J=(-H 'Content-Type: application/json')
api() { curl -sf --unix-socket "$tmp/gui.sock" "$U/api/$1" "${@:2}"; }
code() { curl -s -o "$tmp/out" -w '%{http_code}' --unix-socket "$tmp/gui.sock" "$@"; }
apply() { api apply "${J[@]}" -d "$1" >/dev/null; }
confirm() { api confirm "${J[@]}" -d '{}' >/dev/null; }
ok() { echo "ok   $part: $1"; }; bad() { echo "FAIL $part: $1"; cat "$tmp/log"; exit 1; }
can() { ip netns exec "$1" nc -z -w1 "$2" "$3" 2>/dev/null; }
allow() { if can "$2" "$3" "$4"; then ok "$1"; else bad "$1"; fi; }
deny() { if can "$2" "$3" "$4"; then bad "$1"; else ok "$1"; fi; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got $2, want $3"; fi; }
has() { if grep -qF -- "$3" <<<"$2"; then ok "$1"; else bad "$1: no '$3' in ${2:0:3000}"; fi; }
hasnt() { if grep -qF -- "$3" <<<"$2"; then bad "$1: found '$3'"; else ok "$1"; fi; }
rules() { ip netns exec "$f" nft list table inet slopwall; }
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

  for bad in '{}' '[]' 'nope' "${C/10.92.0.0\/24/1.1.1.1 accept; #}" "${C/\"443\"/\"443 accept\"}" "${C/\"tcp\",\"port\":\"443\"/\"any\",\"port\":\"443\"}" "${C/8080/99999}"; do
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

# The GUI without a browser. $1 is the pressed button, the rest are fields that come before it.
press() { local a=(); for x in "${@:2}"; do a+=(--data-urlencode "$x"); done; code -H "Origin: $U" "${a[@]}" -d "do=$1" $U/; }
field() { grep -o "name=\"$1\" value=\"[^\"]*" "$tmp/out" | head -1 | sed 's/.*"//'; }
rule443=(row=rules on=on "name=no web" action=drop src= dst=10.91.0.2 proto=tcp port=443 row= lan_default=accept)

gui_part() {
  gui
  is "page opens" "$(code -D "$tmp/head" $U/)" 200
  page=$(cat "$tmp/out")
  hasnt "device names are escaped" "$page" "<b>nas"
  has "device names are shown" "$page" "&lt;b&gt;nas"
  hasnt "no script" "$page" "<script"
  has "CSP: nothing by default" "$(cat "$tmp/head")" "default-src 'none'; style-src 'self'"
  hasnt "CSP: no script-src" "$(cat "$tmp/head")" "script-src"
  has "CSP: nobody frames the page" "$(cat "$tmp/head")" "frame-ancestors 'none'"
  for path in / /style.css /live/ports/0/0 /live/bar/0/0 /api/state; do
    is "rejects a foreign Host on $path" "$(code -H 'Host: evil.example' "$U$path")" 403
  done
  for origin in http://evil.example null http://localhost:3000; do
    is "rejects a form from $origin" "$(code -H "Origin: $origin" -d do=apply -d lan_default=drop $U/)" 403
    is "rejects JSON from $origin" "$(code -H "Origin: $origin" "${J[@]}" -d "$C" $U/api/apply)" 403
  done
  is "rejects a form without Origin" "$(code -d do=apply -d lan_default=drop $U/)" 403
  is "rejects JSON sent as text" "$(code -H 'Content-Type: text/plain' -d "$C" $U/api/apply)" 403

  is "Enter only saves the draft" "$(press save "${rule443[@]}" seen=0 applied=0)" 303
  allow "the draft is not in force" "$l" 10.91.0.2 443
  is "bad input is refused" "$(press apply "${rule443[@]/port=443/port=443x}" seen=0 applied=0)" 400
  has "bad input: says why" "$(cat "$tmp/out")" "Regola 1: la porta deve essere tra 1 e 65535"
  has "bad input: typed text is still there" "$(cat "$tmp/out")" 'value="443x"'
  is "add a row" "$(press add_rule "${rule443[@]}" seen=0 applied=0)" 303
  code $U/ >/dev/null
  is "the new row is there" "$(grep -o 'value="rules"' "$tmp/out" | wc -l)" 2
  is "delete it" "$(press del_rule:1 "${rule443[@]}" row=rules action=drop proto=any row= seen=0 applied=0)" 303

  is "apply" "$(press apply "${rule443[@]}" seen=0 applied=0)" 303
  deny "applied rules are in force" "$l" 10.91.0.2 443
  code $U/ >/dev/null; first=$(field applied)
  is "another tab applies something else" "$(press apply row=forwards on=on proto=tcp port=8080 to=10.92.0.2 to_port=80 row= lan_default=accept seen=0 "applied=$first")" 303
  is "confirm of rules that are gone is refused" "$(press confirm "${rule443[@]}" seen=0 "applied=$first")" 400
  hasnt "nothing was saved" "$(cat "$tmp/config.json")" 8080
  code $U/ >/dev/null
  has "the page names the port that is about to stay open" "$(cat "$tmp/out")" "Porta aperta da Internet: TCP 8080 → 10.92.0.2 porta 80"
  is "confirm of the rules on the page" "$(press confirm "${rule443[@]}" seen=0 "applied=$(field applied)")" 303
  has "saved" "$(cat "$tmp/config.json")" 8080

  api propose "${J[@]}" -d "$C" >/dev/null
  has "a proposal only fills the draft" "$(api state)" '"draft":{"chaos":0,"forwards":[{"name":"web"'
  allow "a proposal is not in force" "$l" 10.91.0.2 443
  is "a page older than the proposal cannot apply" "$(press apply "${rule443[@]/no web/scritto a mano}" seen=0 applied=0)" 400
  has "its typed text is still there" "$(cat "$tmp/out")" 'value="scritto a mano"'
  has "the proposal is still there" "$(api state)" '"name":"x\" accept"'
  is "a bad proposal is refused" "$(code "${J[@]}" -d "${C/8080/0}" $U/api/propose)" 400
}

if [ "$part" = gui ]; then gui_part; else "$part"; fi
