# Chaos: 0 is exact, and not even 100 % opens the WAN, the firewall or the management network.
export SLOPWALL_CHAOS_MAX=100
tries() { local n=0; for _ in $(seq "$1"); do can "$2" "$3" "$4" && n=$((n + 1)); done; echo $n; }
gui
apply "$C"
hasnt "chaos 0: no dice in the kernel" "$(rules)" numgen
is "chaos 0: a block always blocks" "$(ip netns exec "$l" bash -c 'n=0; for i in $(seq 40); do (nc -z -w1 10.91.0.2 443 && echo x) & done; wait' | wc -l)" 0
is "chaos 0: a pass always passes" "$(tries 40 "$l" 10.91.0.2 80)" 40
apply "${C/\"chaos\":0/\"chaos\":100}"
allow "chaos 100: the block opens" "$l" 10.91.0.2 443
deny  "chaos 100: the final rule turns around" "$l" 10.91.0.2 80
deny  "chaos 100: a port forward can only be dropped" "$w" 10.91.0.1 8080
allow "chaos 100: management SSH works" "$m" 10.93.0.1 22
for p in 22 53 23 80 443 8080; do deny "chaos 100: WAN -> firewall $p" "$w" 10.91.0.1 $p; done
for p in 22 80; do deny "chaos 100: WAN -> LAN $p" "$w" 10.92.0.2 $p; deny "chaos 100: WAN -> MGMT $p" "$w" 10.93.0.2 $p; deny "chaos 100: LAN -> MGMT $p" "$l" 10.93.0.2 $p; done
deny "chaos 100: LAN -> SSH" "$l" 10.92.0.1 22
deny "chaos 100: MGMT -> LAN" "$m" 10.92.0.2 80
is "chaos above the limit is refused" "$(code "${J[@]}" -d '{"chaos":101}' $U/api/apply)" 400
