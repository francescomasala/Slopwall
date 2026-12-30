# IPsec: the key that nobody sees, what the WAN opens, routes, rollback. Where the kernel has xfrm_interface and strongSwan is installed also a real
# tunnel with a second strongSwan. The unit and its sandbox: nix/vm-ipsec.nix.
wait=4 # seconds to confirm; more where this may run in an emulated machine
if ip -n "$w" link add xft type xfrm if_id 1 2>/dev/null; then ip -n "$w" link del xft; xfrm=1 wait=20; echo "note $part: kernel module"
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
export SLOPWALL_CONFIRM_SECONDS=$wait
P=/vpn/ipsec/tunnels key='Segreto-{40C3}#%'
expire() { sleep $((wait + 1)); api state >/dev/null; } # which waits for the rollback to end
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
code "$U/firewall/log/oracle?esito=drop&regola=r0&riga=&ora=1798594237758&da=10.77.0.1&a=10.92.0.2&proto=6&sport=4000&dport=80&in=xf-torino&out=fl&byte=60&flag=S" >/dev/null
has "the Oracle knows the tunnel" "$(cat "$tmp/out")" "l'altra sede del tunnel torino (xf-torino)"
hasnt "no NAT into the tunnel" "$(grep -E 'masquerade|snat' <<<"$r")" 'oifname { "xf-torino'
door() { inside nft list chain inet slopwall input | grep 'dport { 500, 4500 }' | grep -o 'packets [0-9]*'; }
knock() { echo x | ip netns exec "$w" nc -u -w1 -s "$1" 10.91.0.1 500 || true; }
ip -n "$w" addr add 10.91.0.9/24 dev e0; knock 10.91.0.9; is "a stranger does not reach IKE" "$(door)" "packets 0"
knock 10.91.0.2; is "the other site does" "$(door)" "packets 1"
inside ip link del xf-torino; ip -n "$w" addr add 10.77.0.1/32 dev lo
apply "$(conf "$(row)" '{"action":"accept","iface":"lan","dst":"10.77.0.0/24"},{"action":"accept","iface":"lan"}')"; inside ip link del xf-torino
inside ip route add default via 10.91.0.2; deny "without the interface nothing goes out in the clear" "$l" 10.77.0.1 80
has "and it is counted" "$(rules | grep ipsec_leak | grep -v 'packets 0')" ipsec_leak
expire; inside ip route del default
has "rolled back: the interface is there again" "$(inside ip route)" "10.77.0.0/24 dev xf-torino"

for net in 10.92.0.128/25 10.93.0.0/24 10.88.0.0/13 0.0.0.0/0; do is "remote $net is refused" "$(code "${J[@]}" -d "$(conf "$(row $net)")" $U/api/apply)" 400; done
has "refused: the good route stays" "$(inside ip route)" "10.77.0.0/24 dev xf-torino"
is "a key that is not on this machine is refused" "$(code "${J[@]}" -d "$(conf "$(row | sed "s/$psk/psk-00000000000000000000000000000000/")")" $U/api/apply)" 400
has "and it says so" "$(cat "$tmp/out")" "riscrivila nella riga"

# The cable of the management network comes back after the tunnel took its addresses.
ip -n "$f" link set fm down; apply "$(conf "$(row 10.93.0.0/24)")"
has "a network without its cable goes unseen" "$(inside ip route)" "10.93.0.0/24 dev xf-torino"
confirm; ip -n "$f" link set fm up; for _ in $(seq 40); do [[ $(inside ip route) == *"10.93.0.0/24 dev xf-"* ]] || break; sleep 0.5; done
hasnt "the cable is back: the tunnel gives way" "$(inside ip route)" "10.93.0.0/24 dev xf-"
allow "and MGMT gets in" "$m" 10.93.0.1 22; has "and the page says so" "$(api state | jq -c .problems)" "si sovrappone"
apply "$(conf "$(row)")"; confirm

two="$(row),$(row 10.78.0.0/24 | sed 's/torino/milano/; s/10.91.0.2/localhost/')"
apply "$(conf "$two")"; has "a second tunnel" "$(inside ip route)" "10.78.0.0/24 dev xf-milano"
has "strongSwan gets the address behind the name, so it never waits for DNS" "$(cat "$tmp/ipsec/swanctl.conf")" "remote_addrs = 127.0.0.1"
expire
hasnt "not confirmed: it is gone" "$(inside ip route; cat "$tmp/ipsec/swanctl.conf")" milano
apply "$(conf "$(row | sed 's/10.91.0.2/sede.invalid/')")"; hasnt "a name that nobody knows: not for strongSwan" "$(cat "$tmp/ipsec/swanctl.conf")" remote_addrs
is "connect to it is refused" "$(post /vpn/ipsec/status do=connect:torino)" 400; has "and it says why" "$(cat "$tmp/out")" "non si trova nel DNS"
apply "$(conf "")"
hasnt "no tunnel: interface and route gone" "$(inside ip link; inside ip route)" xf-torino
hasnt "no tunnel: the WAN is closed again" "$(rules)" 4500
[ ! -e "$tmp/ipsec/swanctl.conf" ] && ok "no tunnel: strongSwan has no config" || bad "the config of strongSwan is still there"

if [ -z "${xfrm:-}" ] || ! command -v charon-systemd swanctl >/dev/null; then echo "skip $part: no real tunnel without xfrm_interface and strongSwan"; return; fi
export tmp far="ip netns exec $w" PATH=$tmp/bin:$PATH; mkdir -p "$tmp/bin" "$tmp/far"
stop() { kill -9 "$(cat "$1" 2>/dev/null)" 2>/dev/null || true; rm -f "$1"; }
trap 'stop "$tmp/charon.pid"; stop "$tmp/far.pid"; cleanup' EXIT
# There is no systemd here: this one does what the unit does. Nor a journal, so no reason for a failure.
cat > "$tmp/bin/systemctl" <<'SH'
#!/bin/bash
[[ $* == *slopwall-ipsec* ]] || { [ "$1" != show ] || echo inactive; exit 0; }
pid=$(cat "$tmp/charon.pid" 2>/dev/null); alive() { [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; }
case $1 in
  show) if alive; then echo active; else echo inactive; fi ;;
  restart|stop)
    if alive; then kill "$pid"; while alive; do sleep 0.05; done; fi
    [ "$1" = restart ] || exit 0
    export STRONGSWAN_CONF=$tmp/ipsec/strongswan.conf; mkdir -p /run/slopwall-ipsec
    charon-systemd >>"$tmp/charon.log" 2>&1 </dev/null & echo $! > "$tmp/charon.pid"
    for _ in $(seq 150); do swanctl --load-all --noprompt --file "$tmp/ipsec/swanctl.conf" --uri unix:///run/slopwall-ipsec/charon.vici >>"$tmp/load.log" 2>&1 && exit; sleep 0.1; done; exit 1 ;;
esac
SH
chmod +x "$tmp/bin/systemctl"
cat > "$tmp/far/strongswan.conf" <<E
charon-systemd {
  load = random nonce openssl kdf kernel-netlink socket-default vici
  install_routes = no
  filelog {
    stderr {
      default = 1
    }
  }
  plugins {
    vici {
      socket = unix://$tmp/far/vici
    }
  }
}
E
site() { # KEY: the other site starts again, with this key and without calling first
  stop "$tmp/far.pid"; rm -f "$tmp/far/vici"; ip netns exec "$w" ip xfrm state flush; ip netns exec "$w" ip xfrm policy flush
  cat > "$tmp/far/swanctl.conf" <<E
connections {
  fw {
    version = 2
    proposals = aes256gcm16-prfsha384-ecp384
    local {
      auth = psk
    }
    remote {
      auth = psk
    }
    children {
      nets {
        local_ts = 10.77.0.0/24
        remote_ts = 10.92.0.0/24
        esp_proposals = aes256gcm16-ecp384
      }
    }
  }
}
secrets {
  ike {
    secret = "$1"
  }
}
E
  STRONGSWAN_CONF=$tmp/far/strongswan.conf $far charon-systemd >>"$tmp/far.log" 2>&1 </dev/null & echo $! > "$tmp/far.pid"
  for _ in $(seq 150); do fars --load-all --noprompt --file "$tmp/far/swanctl.conf" >>"$tmp/far/load.log" 2>&1 && return; sleep 0.1; done; cat "$tmp/far.log"; tail -2 "$tmp/far/load.log"; bad "the other site does not start"
}
fars() { STRONGSWAN_CONF=$tmp/far/strongswan.conf $far swanctl "$@" --uri "unix://$tmp/far/vici"; }
ours() { STRONGSWAN_CONF=$tmp/ipsec/strongswan.conf inside swanctl "$@" --uri unix:///run/slopwall-ipsec/charon.vici; }
up() { for _ in $(seq "${3:-40}"); do can "$1" "$2" 80 && return; done; cat "$tmp/charon.log" "$tmp/far.log" "$tmp/load.log" | tail -60; bad "no way to $2"; }
real='[{"action":"accept","iface":"lan","dst":"10.77.0.0/24"},{"action":"accept","iface":"torino","dst":"10.92.0.2","proto":"tcp","port":"80"}]'
kill -9 "$pid"; wait "$pid" 2>/dev/null || true; echo '{"chaos":0}' > "$tmp/config.json"; site "$key"; gui
ip -n "$w" addr replace 10.77.0.1/24 dev lo; ip -n "$w" route replace 10.92.0.0/24 via 10.91.0.1 src 10.77.0.1
apply "$(conf "$(row)")"; confirm
shown() { for _ in $(seq 40); do code $U/live/ipsec >/dev/null; grep -q "$1" "$tmp/out" && return; sleep 0.5; done; cat "$tmp/charon.log" "$tmp/load.log" "$tmp/out" | tail -60; bad "status without $1"; }
shown "▶ collegato"; ok "the tunnel comes up by itself"
deny "no rule: LAN -> other site" "$l" 10.77.0.1 80; deny "no rule: other site -> LAN" "$w" 10.92.0.2 80
apply "$(conf "$(row)" "${real:1:-1}")"; confirm
ip netns exec "$f" tcpdump -Z root -n -i fw -U -w "$tmp/wire" 2>/dev/null & sleep 1
up "$l" 10.77.0.1; ok "LAN -> other site"; up "$w" 10.92.0.2; ok "other site -> LAN"
deny "other site -> SSH" "$w" 10.92.0.1 22; deny "other site -> DNS" "$w" 10.92.0.1 53; deny "other site -> MGMT" "$w" 10.93.0.2 80
sleep 1; kill $! || bad "tcpdump is gone"; wire=$(tcpdump -n -r "$tmp/wire" 2>/dev/null)
has "on the wire there is ESP" "$wire" "ESP("; hasnt "and nothing in the clear" "$wire" 10.77.0.1
for r in "ours --rekey --child torino-0-0" "ours --rekey --ike torino" "fars --rekey --child nets" "fars --rekey --ike fw"; do $r >/dev/null; sleep 1; up "$l" 10.77.0.1 5; up "$w" 10.92.0.2 5; ok "new keys: $r"; done
is "button: disconnect" "$(post /vpn/ipsec/status do=disconnect:torino)" 303; shown scollegato
is "button: connect" "$(post /vpn/ipsec/status do=connect:torino)" 303; shown "▶ collegato"
site "$key"; up "$l" 10.77.0.1 90; ok "the other site died and came back"
site "another-$key"; is "another key: connect fails" "$(post /vpn/ipsec/status do=disconnect:torino >/dev/null; post /vpn/ipsec/status do=connect:torino)" 400
deny "another key: no traffic" "$l" 10.77.0.1 80
site "$key"; up "$l" 10.77.0.1; ok "the right key again: it comes back with the first packet"
apply "$(conf "$(row)" "${real:1:-1}" | sed 's/"chaos":0/"chaos":5/')"; for _ in $(seq 40); do can "$l" 10.77.0.1 80 || bad "chaos in the tunnel"; done; ok "chaos leaves the tunnel alone"
apply "$(conf "")"; [ ! -e "$tmp/charon.pid" ] || ! kill -0 "$(cat "$tmp/charon.pid")" 2>/dev/null && ok "no tunnel: strongSwan stops" || bad "strongSwan still runs"
expire; up "$l" 10.77.0.1; ok "not confirmed: the tunnel is back"
