# Services, logs, power. There is no systemd in here: fakes in front of PATH write down what they are asked.
mkdir "$tmp/bin"
cat > "$tmp/bin/systemctl" <<'X'
#!/bin/sh
echo "$*" >> "$tmp/asked"
case "$1 $2" in
  "--version "*) echo "systemd 999 (finto)" ;;
  "show -p") shift 3; n=0; for u; do
      [ $n = 0 ] || echo
      n=1; load=loaded; is=active; sub=running
      case $u in slopwall-load) sub=exited ;; slopwall-dns) is=failed sub=failed ;; sshd | slopwall-gui) ;; *) load=not-found is=inactive sub=dead ;; esac
      printf '%s\n' MemoryCurrent=2000000 LoadState=$load ActiveState=$is SubState=$sub StateChangeTimestampMonotonic=1000000
    done ;;
  "show "*) exit 1 ;; # the DNS module asks too: with no unit to start it must not wait for one
  "poweroff "*) echo "bus assente" >&2; exit 1 ;;
esac
X
cat > "$tmp/bin/journalctl" <<'X'
#!/bin/sh
echo "journalctl $*" >> "$tmp/asked"
[ ! -e "$tmp/nojournal" ] || { echo "No journal files were found." >&2; echo "-- No entries --"; exit; }
echo '2026-12-29T13:00:01+0100 fw sshd[1]: Accepted publickey for <b>anna</b>'
echo '2026-12-29T13:00:02+0100 fw slopwall[2]: audit: anna: prova'
X
chmod +x "$tmp"/bin/*
export tmp; PATH=$tmp/bin:$PATH; touch "$tmp/asked"; gui
see() { code "$U$1" > "$tmp/code"; cat "$tmp/code" "$tmp/out"; }

S=/system/diag/services
page=$(see $S)
has "services: those of this system" "$page" 'value="restart:slopwall-dns"'
hasnt "services: not those it lacks" "$page" "NetworkManager"
page=$(see /live/services)
has "services: a failed one shows" "$page" "guasto"
has "services: a oneshot is done, not running" "$page" "fatto"
is "restart DNS" "$(post $S do=restart:slopwall-dns)" 303
has "systemd was asked" "$(cat "$tmp/asked")" "restart slopwall-dns"
has "and it is in the audit log" "$(cat "$tmp/audit.jsonl")" "Riavvia slopwall-dns"
cp "$tmp/asked" "$tmp/before"
for x in stop:sshd stop:slopwall-gui restart:nginx restart:--force reboot:slopwall-dns restart: ''; do is "refuses '$x'" "$(post $S "do=$x")" 400; done
hasnt "refused names never reach systemctl" "$(diff "$tmp/before" "$tmp/asked" | grep -v 'show -p' || true)" ">"

page=$(see /system/log/general)
has "log: newest line first" "$(grep -o 'fw [a-z]*' <<<"$page" | head -1)" "fw slopwall"
has "log: escaped" "$page" "&lt;b&gt;anna"
page=$(see "/system/log/general?unit=sshd&q=ACCEPTED")
has "log: text filter keeps" "$page" "Accepted publickey"
hasnt "log: text filter drops" "$page" "audit: anna"
has "log: unit filter" "$(tail -1 "$tmp/asked")" "-u sshd"
see "/system/log/general?unit=--vacuum-size=1" >/dev/null
hasnt "log: an unknown unit is not passed on" "$(cat "$tmp/asked")" "vacuum"
see /system/log/boot >/dev/null; has "boot log: this boot" "$(tail -1 "$tmp/asked")" "-b"
touch "$tmp/nojournal"; has "log: an unreadable journal says what to do" "$(see /system/log/general)" "sudo journalctl -n 20"

is "activity: twelve rows by CPU and twelve by memory" "$(see /system/diag/activity | grep -o '<td><bdi>' | wc -l)" 24
has "sysctl: value of now" "$(see /system/settings/sysctl)" "<code>net.ipv4.tcp_syncookies</code></td><td><b>$(ip netns exec "$f" cat /proc/sys/net/ipv4/tcp_syncookies)</b>"
page=$(see /system/access)
has "access: who you are" "$page" "<b>root</b> (sei tu)"
has "access: tunnel to the management address" "$page" "ssh -L 8080:$tmp/gui.sock root@10.93.0.1"
page=$(see /system/firmware)
has "firmware: nftables" "$page" "$(nft --version)"
has "firmware: systemd" "$page" "systemd 999"

is "reboot wants the box ticked" "$(post /power/reboot do=go)" 400
sleep 1.3; hasnt "so nothing happens" "$(cat "$tmp/asked")" "reboot"
is "reboot" "$(post /power/reboot do=go sure=yes)" 303
has "reboot: the page says who asked" "$(see /power/reboot)" "Riavvio del firewall: chiesto da root"
is "power off" "$(post /power/off do=go sure=yes)" 303
sleep 1.3; has "reboot: systemd was asked" "$(cat "$tmp/asked")" "reboot"
has "power off: a failure shows" "$(see /power/off)" "bus assente"
has "power is in the audit log" "$(cat "$tmp/audit.jsonl")" "Spegnimento del firewall"
is "GUI restart" "$(post $S do=restart:slopwall-gui)" 303
sleep 1.3; has "GUI restart: without waiting for itself" "$(cat "$tmp/asked")" "restart --no-block slopwall-gui"
