# IPsec without strongSwan: the key that nobody sees, what the WAN opens, routes, rollback. Real tunnels need a second machine: nix/vm-ipsec.nix.
export SLOPWALL_CONFIRM_SECONDS=4
if ip -n "$w" link add xft type xfrm if_id 1 2>/dev/null; then ip -n "$w" link del xft; echo "note $part: kernel module"
else
  echo "note $part: no xfrm_interface in this kernel, a bridge stands in for it"
  mkdir "$tmp/bin"; real=$(command -v ip); export PATH=$tmp/bin:$PATH
  cat > "$tmp/bin/ip" <<SH
#!/bin/bash
case "\$*" in
  "link add dev xf-"*) echo "\$4 \${10}" >> "$tmp/xf"; exec $real link add dev "\$4" mtu "\$6" type bridge ;;
  "-j -d addr") $real -j -d addr | jq --rawfile xf "$tmp/xf" '(\$xf | split("\n") | map(split(" ") | select(length == 2) | {(.[0]): .[1]}) | add // {}) as \$id | map(if \$id[.ifname // ""] then .linkinfo = {info_kind: "xfrm", info_data: {if_id: (\$id[.ifname] | tonumber)}} else . end)' ;;
  *) exec $real "\$@" ;;
esac
SH
  chmod +x "$tmp/bin/ip"; touch "$tmp/xf"
fi
P=/vpn/ipsec/tunnels key='Segreto-{40C3}#%'
inside() { ip netns exec "$f" "$@"; }
row() { echo "{\"name\":\"torino\",\"peer\":\"10.91.0.2\",\"psk\":\"$psk\",\"local\":\"10.92.0.0/24\",\"remote\":\"${1:-10.77.0.0/24}\"}"; }
conf() { echo "{\"chaos\":0,\"ipsec\":[$1],\"rules\":[${2:-}]}"; }
form=(row=new on=on name=torino peer=10.91.0.2 local=10.92.0.0/24 remote=10.77.0.0/24 suite=gcm256 start=start)

gui
[ ! -e "$tmp/ipsec" ] && ok "no tunnel: no files" || bad "files without a tunnel"
hasnt "no tunnel: the WAN is closed" "$(rules)" 4500
is "without a key it is refused" "$(post $P do=row-save "${form[@]}")" 400
is "a short key is refused" "$(post $P do=row-save "${form[@]}" psk=corta)" 400
hasnt "and not shown again" "$(cat "$tmp/out")" 'value="corta"'
is "a key where only its name belongs is refused" "$(code "${J[@]}" -d "$(psk=$key row | sed 's/^/{"ipsec":[/; s/$/]}/')" $U/api/propose)" 400
hasnt "and not repeated" "$(cat "$tmp/out")" Segreto
is "a tunnel from the GUI" "$(post $P do=row-save "${form[@]}" "psk=$key")" 303
psk=$(api state | jq -r '.draft.ipsec[0].psk')
has "the config has a name in the place of the key" "$psk" psk-
code "$U$P?edit=0" >/dev/null; seen=$(grep -o 'name="seen" value="[^"]*' "$tmp/out" | tail -1 | sed 's/.*"//')
is "another field changes, the key stays" "$(post $P do=row-save "${form[@]/row=new/row=0}" "psk-kept=$psk" psk= "note=x" "seen=$seen")" 303
is "it is the same key" "$(api state | jq -r '.draft.ipsec[0].psk')" "$psk"
for p in $P "$P?edit=0" "$P?edit=clone:0" /vpn/ipsec/status /live/ipsec /system/log/audit /api/state /; do code "$U$p" >/dev/null; hasnt "the key is not on $p" "$(cat "$tmp/out")" Segreto; done
code $U/ >/dev/null; has "the new tunnel is marked" "$(cat "$tmp/out")" "Controlla bene"

apply "$(conf "$(row)")"; confirm
hasnt "the key is not in the config, the history, the log" "$(cat "$tmp"/*.json* "$tmp/log")" Segreto
is "only root reads the files" "$(cd "$tmp"; stat -c %a ipsec ipsec-keys ipsec/swanctl.conf "ipsec-keys/$psk" | xargs)" "700 700 600 600"
has "strongSwan gets it as hex" "$(cat "$tmp/ipsec/swanctl.conf")" "secret = 0x$(printf %s "$key" | od -An -tx1 | tr -d ' \n')"
has "route into the tunnel, with an address of ours" "$(inside ip route)" "10.77.0.0/24 dev xf-torino proto 50 scope link src 10.92.0.1"
r=$(rules)
is "the WAN opens IKE and ESP for the other site only" "$(grep -c 'iifname "fw" ip saddr @sites .*accept' <<<"$r") $(inside nft list set inet slopwall sites | grep -o 'elements.*')" "2 elements = { 10.91.0.2 }"
hasnt "no NAT into the tunnel" "$(grep -E 'masquerade|snat' <<<"$r")" 'oifname { "xf-torino'
door() { inside nft list chain inet slopwall input | grep 'dport { 500, 4500 }' | grep -o 'packets [0-9]*'; }
knock() { echo x | ip netns exec "$w" nc -u -w1 -s "$1" 10.91.0.1 500 || true; }
ip -n "$w" addr add 10.91.0.9/24 dev e0; knock 10.91.0.9; is "a stranger does not reach IKE" "$(door)" "packets 0"
knock 10.91.0.2; is "the other site does" "$(door)" "packets 1"
inside ip link del xf-torino; ip -n "$w" addr add 10.77.0.1/32 dev lo
apply "$(conf "$(row)" '{"action":"accept","iface":"lan","dst":"10.77.0.0/24"},{"action":"accept","iface":"lan"}')"; inside ip link del xf-torino
inside ip route add default via 10.91.0.2; deny "without the interface nothing goes out in the clear" "$l" 10.77.0.1 80
has "and it is counted" "$(rules | grep ipsec_leak | grep -v 'packets 0')" ipsec_leak
sleep 4.5; inside ip route del default
has "rolled back: the interface is there again" "$(inside ip route)" "10.77.0.0/24 dev xf-torino"

for net in 10.92.0.128/25 10.93.0.0/24 10.88.0.0/13 0.0.0.0/0; do is "remote $net is refused" "$(code "${J[@]}" -d "$(conf "$(row $net)")" $U/api/apply)" 400; done
has "refused: the good route stays" "$(inside ip route)" "10.77.0.0/24 dev xf-torino"
is "a key that is not on this machine is refused" "$(code "${J[@]}" -d "$(conf "$(row | sed "s/$psk/psk-00000000000000000000000000000000/")")" $U/api/apply)" 400
has "and it says so" "$(cat "$tmp/out")" "riscrivila nella riga"

two="$(row),$(row 10.78.0.0/24 | sed 's/torino/milano/; s/10.91.0.2/localhost/')"
apply "$(conf "$two")"; has "a second tunnel" "$(inside ip route)" "10.78.0.0/24 dev xf-milano"
sleep 4.5
hasnt "not confirmed: it is gone" "$(inside ip route; cat "$tmp/ipsec/swanctl.conf")" milano
apply "$(conf "")"
hasnt "no tunnel: interface and route gone" "$(inside ip link; inside ip route)" xf-torino
hasnt "no tunnel: the WAN is closed again" "$(rules)" 4500
[ ! -e "$tmp/ipsec/swanctl.conf" ] && ok "no tunnel: strongSwan has no config" || bad "the config of strongSwan is still there"
