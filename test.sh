#!/usr/bin/env bash
# End-to-end test in throwaway network namespaces. Needs root, cargo, nftables, iproute2, curl, netcat-openbsd.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --quiet
bin=$PWD/target/debug/slopwall
tmp=$(mktemp -d)
cleanup() { for n in w f l m; do ip netns pids "s$n" 2>/dev/null | xargs -r kill 2>/dev/null || true; ip netns del "s$n" 2>/dev/null || true; done; rm -rf "$tmp"; }
trap cleanup EXIT
for n in w f l m; do ip netns add "s$n"; ip -n "s$n" link set lo up; done
net=1
for n in w l m; do
  ip link add "f$n" netns sf type veth peer name e0 netns "s$n"
  ip -n sf addr add "10.9$net.0.1/24" dev "f$n"; ip -n sf link set "f$n" up
  ip -n "s$n" addr add "10.9$net.0.2/24" dev e0; ip -n "s$n" link set e0 up
  ip -n "s$n" route add default via "10.9$net.0.1"; net=$((net + 1))
done
echo "1 aa:bb:cc:dd:ee:ff 10.92.0.2 <b>nas</b> *" > "$tmp/leases"
echo "{\"wan\":\"fw\",\"lan\":\"fl\",\"mgmt\":\"fm\",\"leases\":\"$tmp/leases\"}" > "$tmp/s.json"
echo '{"lan_default":"accept","chaos":0,"rules":[],"forwards":[]}' > "$tmp/config.json" # chaos would make the checks flaky
export STATE_DIRECTORY=$tmp RUNTIME_DIRECTORY=$tmp SLOPWALL_CONFIRM_SECONDS=2
gui() { ip netns exec sf "$bin" gui "$tmp/s.json" 2>>"$tmp/log" & pid=$!; for _ in $(seq 50); do api state >/dev/null 2>&1 && return; sleep 0.1; done; cat "$tmp/log"; exit 1; }
api() { curl -sf --unix-socket "$tmp/gui.sock" "http://localhost/api/$1" "${@:2}"; }
code() { curl -s -o /dev/null -w '%{http_code}' --unix-socket "$tmp/gui.sock" "$@"; }
J=(-H 'Content-Type: application/json')
apply() { api apply "${J[@]}" -d "$1" >/dev/null; }
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; cat "$tmp/log"; exit 1; }
can() { ip netns exec "$1" nc -z -w1 "$2" "$3" 2>/dev/null; }
allow() { if can "$2" "$3" "$4"; then ok "$1"; else bad "$1"; fi; }
deny() { if can "$2" "$3" "$4"; then bad "$1"; else ok "$1"; fi; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got $2, want $3"; fi; }

for p in "sf 22" "sf 53" "sl 80" "sw 80" "sw 443"; do set -- $p; ip netns exec "$1" nc -lk "$2" >/dev/null & done; sleep 0.3
gui
allow "default: LAN -> WAN" sl 10.91.0.2 80
allow "default: MGMT -> SSH" sm 10.93.0.1 22
allow "default: LAN -> DNS" sl 10.92.0.1 53
deny  "default: WAN -> SSH" sw 10.91.0.1 22
deny  "default: WAN -> DNS" sw 10.91.0.1 53
deny  "default: LAN -> SSH" sl 10.92.0.1 22
deny  "default: WAN -> LAN" sw 10.92.0.2 80
deny  "default: MGMT -> LAN" sm 10.92.0.2 80
deny  "default: MGMT -> WAN" sm 10.91.0.2 80

R='{"on":true,"name":"x\" accept","action":"drop","src":"10.92.0.0/24","dst":"10.91.0.2","proto":"tcp","port":"443"}'
F='{"on":true,"name":"web","proto":"tcp","port":8080,"to":"10.92.0.2","to_port":80}'
C="{\"lan_default\":\"accept\",\"chaos\":0,\"rules\":[$R],\"forwards\":[$F]}"
apply "$C"
deny  "rule blocks 443" sl 10.91.0.2 443
allow "rule leaves 80 open" sl 10.91.0.2 80
allow "port forward 8080 -> 80" sw 10.91.0.1 8080
deny  "port forward opens nothing else" sw 10.92.0.2 80
sleep 2
allow "not confirmed: rules roll back" sl 10.91.0.2 443
deny  "not confirmed: port closes" sw 10.91.0.1 8080
is "confirm after timeout is refused" "$(code "${J[@]}" -d '{}' http://localhost/api/confirm)" 400

apply "$C"; api confirm "${J[@]}" -d '{}' >/dev/null; sleep 2.3
deny "confirmed: rules stay" sl 10.91.0.2 443
apply '{"lan_default":"drop","chaos":0,"rules":[],"forwards":[]}'
deny "default can be drop" sl 10.91.0.2 80
kill -9 "$pid"; wait "$pid" 2>/dev/null || true; gui
allow "crash with unconfirmed rules: saved ones return" sl 10.91.0.2 80
deny  "crash: saved block still there" sl 10.91.0.2 443

for bad in '{}' '[]' 'nope' "${C/10.92.0.0\/24/1.1.1.1 accept; #}" "${C/\"443\"/\"443 accept\"}" "${C/\"tcp\",\"port\":\"443\"/\"any\",\"port\":\"443\"}" "${C/8080/99999}"; do
  is "rejects ${bad:0:28}..." "$(code "${J[@]}" -d "$bad" http://localhost/api/apply)" 400
done
is "rejects a foreign Host" "$(code "${J[@]}" -H 'Host: evil.example' -d "$C" http://localhost/api/apply)" 403
is "rejects a cross-site form" "$(code -H 'Content-Type: text/plain' -d "$C" http://localhost/api/apply)" 415
echo '{broken' > "$tmp/config.json"; ip netns exec sf "$bin" load "$tmp/s.json" 2>/dev/null
deny "broken saved config: still firewalled" sw 10.91.0.1 22
echo "all passed"
