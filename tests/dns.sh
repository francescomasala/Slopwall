export SLOPWALL_CONFIRM_SECONDS=5
# DNS and DHCP with the real dnsmasq and real clients. Needs dnsmasq and python3.
for p in $(ip netns pids "$f"); do if tr '\0' ' ' < "/proc/$p/cmdline" | grep -q '^nc -lk 53 $'; then kill "$p"; fi; done # test.sh holds port 53

export SLOPWALL_CONFIRM_SECONDS=5
# There is no systemd here: this one starts what the unit starts.
mkdir "$tmp/bin"; export PATH=$tmp/bin:$PATH tmp
cat > "$tmp/bin/systemctl" <<'SH'
#!/bin/bash
pid=$(cat "$tmp/dnsmasq.pid" 2>/dev/null)
alive() { [ -n "$pid" ] && grep -qs '^State:[[:space:]]*[^ZX]' "/proc/$pid/status"; }
case $1 in
  show) if alive; then echo active; else echo inactive; fi ;;
  restart|stop)
    echo "$1" >> "$tmp/systemctl"
    if alive; then kill "$pid"; while alive; do sleep 0.02; done; fi
    if [ "$1" = restart ]; then dnsmasq --keep-in-foreground --user=nobody --pid-file= --conf-file="$tmp/dnsmasq.conf" >>"$tmp/log" 2>&1 </dev/null & echo $! > "$tmp/dnsmasq.pid"; fi ;;
esac
SH
chmod +x "$tmp/bin/systemctl"

cat > "$tmp/net.py" <<'PY'
import random, socket, struct, sys
def dns(server, name):
    q = struct.pack(">6H", random.randrange(65536), 0x100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0\0\1\0\1"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1); s.connect((server, 53))
    try: s.send(q); r = s.recv(1500)
    except OSError: return "silence"
    if r[3] & 15: return {3: "NXDOMAIN", 5: "REFUSED"}.get(r[3] & 15, "error")
    # The address is at the end of the last record.
    return socket.inet_ntoa(r[-4:]) if r[7] else "empty"
def dhcp(mac, name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"e0"); s.bind(("", 68))
    hw, xid = bytes.fromhex(mac.replace(":", "")), random.randbytes(4)
    def ask(kind, extra=b""):
        opts = bytes([53, 1, kind]) + (bytes([12, len(name)]) + name if name else b"") + bytes([55, 4, 1, 3, 6, 15]) + extra + b"\xff"
        s.sendto(b"\1\1\6\0" + xid + struct.pack(">HH", 0, 0x8000) + bytes(16) + hw + bytes(202) + b"\x63\x82\x53\x63" + opts, ("255.255.255.255", 67))
        while True:
            r = s.recv(2000)
            if r[4:8] == xid: break
        got, i = {}, 240
        while r[i] != 255:
            got[r[i]] = r[i + 2:i + 2 + r[i + 1]]; i += 2 + r[i + 1]
        return r[16:20], got
    try:
        ip, offer = ask(1)
        ip, got = ask(3, bytes([50, 4]) + ip + bytes([54, 4]) + offer[54])
    except OSError: return "silence"
    a = socket.inet_ntoa
    return f"{a(ip)} mask {a(got[1])} router {a(got[3])} dns {a(got[6])} domain {got[15].decode()}" if got[53] == b"\5" else "refused"
print(dns(*sys.argv[2:]) if sys.argv[1] == "dns" else dhcp(sys.argv[2], sys.argv[3].encode().decode("unicode_escape").encode("latin1")))
PY
ask() { ip netns exec "$l" python3 "$tmp/net.py" dns 10.92.0.1 "$1"; }
lease() { ip netns exec "$l" python3 "$tmp/net.py" dhcp "$1" "$2"; }
server() { ip netns exec "$1" dnsmasq --keep-in-foreground --user=nobody --pid-file= --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces "${@:2}" 2>>"$tmp/log" & }
server "$w" --listen-address=10.91.0.2 --address=/www.example/93.184.216.34 --address=/rebind.example/192.168.1.1 --address=/ads.example/6.6.6.6 --address=/fine.ads.example/1.2.3.4 --address=/gone.example/5.5.5.5 --address=/corp.example/7.7.7.7
server "$l" --listen-address=10.92.0.2 --address=/corp.example/10.92.0.77
restarts() { grep -c restart "$tmp/systemctl"; }

url=https://liste.example/ads.txt
mkdir "$tmp/lists"; list=$tmp/lists/$(printf %s "$url" | sha256sum | cut -d' ' -f1)
printf 'ads.example\ntracker.example\ngone.example\nwww.permesso.example\n' > "$list"
echo '{"count":4,"tried":1,"good":1,"error":null}' > "$list.json"
D='"dns":{"on":true,"upstream":"10.91.0.2","domain":"lan","log":true,"allow":"fine.ads.example\npermesso.example"}'
H='{"on":true,"host":"nas","ip":"10.92.0.50","mac":"02:00:00:00:00:50"},{"on":true,"host":"nas2","ip":"10.92.0.50","mac":"02:00:00:00:00:51"}'
N="{\"chaos\":0,$D,\"dhcp\":[{\"on\":true,\"iface\":\"lan\",\"from\":\"10.92.0.100\",\"to\":\"10.92.0.119\",\"hours\":2}],\"hosts\":[$H],
  \"domains\":[{\"on\":true,\"domain\":\"corp.example\",\"to\":\"10.92.0.2\"},{\"on\":true,\"domain\":\"gone.example\",\"to\":\"\"}],\"blocklists\":[{\"on\":true,\"name\":\"ads\",\"url\":\"$url\"}]}"

gui
apply "$N"; confirm
for _ in $(seq 20); do [ "$(ask www.example)" = silence ] || break; done # a busy machine starts dnsmasq slowly
is "asks the servers of the config" "$(ask www.example)" 93.184.216.34
is "local name" "$(ask nas.lan)" 10.92.0.50
is "short local name" "$(ask nas)" 10.92.0.50
is "unknown local name stays here" "$(ask nessuno.lan)" NXDOMAIN
is "domain override, with a private address" "$(ask intranet.corp.example)" 10.92.0.77
is "domain that must not exist" "$(ask gone.example)" NXDOMAIN
is "blocked domain" "$(ask ads.example)" NXDOMAIN
is "blocked subdomain" "$(ask x.y.ads.example)" NXDOMAIN
is "allowed name under a blocked one" "$(ask fine.ads.example)" 1.2.3.4
hasnt "allowed domain wins with what is under it" "$(cat "$tmp/dnsmasq.blocklist")" permesso
is "private addresses from the Internet are refused" "$(ask rebind.example)" empty
is "nothing for the WAN" "$(ip netns exec "$w" python3 "$tmp/net.py" dns 10.91.0.1 www.example)" silence
hasnt "not even a socket on the WAN" "$(ip netns exec "$f" ss -Hlun)" 10.91.0.1:53

is "DHCP lease" "$(lease 02:00:00:00:00:10 pc-prova | sed 's/10.92.0.1[01][0-9] /range /')" "range mask 255.255.255.0 router 10.92.0.1 dns 10.92.0.1 domain lan"
has "the name of the device resolves" "$(ask pc-prova.lan)" 10.92.0.1
has "static lease" "$(lease 02:00:00:00:00:50 x)" "10.92.0.50 "
has "static lease, second card" "$(lease 02:00:00:00:00:51 y)" "10.92.0.50 "
me=$(cut -d. -f1 /proc/sys/kernel/hostname)
for name in '<b>x' nas wpad wpad.lan localhost "$me" '../../etc' 'a b' '-rf' 'x\n1 02:00:00:00:00:99 6.6.6.6 finto *' '"><script>'; do
  has "hostile name «$name» gets a lease" "$(lease "02:00:00:00:01:$(printf %s "$name" | md5sum | cut -c1-2)" "$name")" "10.92.0.1"
done
is "a device cannot take the name of a host" "$(ask nas.lan)" 10.92.0.50
is "a device cannot be wpad, not even as wpad.lan" "$(ask wpad.lan) $(ask wpad)" "NXDOMAIN NXDOMAIN"
is "a device cannot be localhost or the firewall" "$(ask localhost.lan) $(ask "$me.lan") $(ask "$me")" "NXDOMAIN NXDOMAIN NXDOMAIN"
is "leases page" "$(code $U/services/dns/leases)" 200
page=$(cat "$tmp/out")
has "leases page: device" "$page" "02:00:00:00:00:10"
hasnt "leases page: escaped" "$page" "<b>x"
hasnt "leases page: no made up lease" "$page" "<td>6.6.6.6"
is "report page" "$(code $U/reporting/dns)" 200
has "report: domain" "$(cat "$tmp/out")" "fine.ads.example"
is "blocklist page" "$(code $U/services/dns/blocklists)" 200
has "blocklist page: total" "$(cat "$tmp/out")" "permessi: <b>2</b>"
is "general page" "$(code $U/services/dns/general)" 200
has "general page: running" "$(cat "$tmp/out")" "▶ acceso"
has "general page: counters" "$(cat "$tmp/out")" "10.000"

n=$(restarts); apply "${N/\"chaos\":0/\"chaos\":1}"; confirm
is "nothing changed for dnsmasq: no restart" "$(restarts)" "$n"
is "restart button" "$(post /services/dns/general do=restart)" 303
is "restarted" "$(restarts)" $((n + 1))
is "a range outside the network is refused" "$(code "${J[@]}" -d "${N/10.92.0.119/10.92.7.110}" $U/api/apply)" 400
has "it says why" "$(cat "$tmp/out")" "non sta nella rete di lan"
is "a number is not a name" "$(code "${J[@]}" -d "${N/\"nas\"/\"77\"}" $U/api/apply)" 400
is "the running config is still there" "$(ask nas.lan)" 10.92.0.50
apply "${N/10.92.0.50/10.92.0.60}"
is "applied" "$(ask nas.lan)" 10.92.0.60
for _ in $(seq 20); do sleep 0.5; [ "$(ask nas.lan)" = 10.92.0.50 ] && break; done
is "not confirmed: old names return" "$(ask nas.lan)" 10.92.0.50
apply "${N/10.92.0.50/10.92.0.60}"; restart
is "crash with an unconfirmed config: old names return" "$(ask nas.lan)" 10.92.0.50

apply "${N/\"log\":true/\"log\":false}"; confirm
is "log off: the log is gone" "$(ls "$tmp" | grep -c 'dns.log')" 0
apply "${N/\"on\":true/\"on\":false}"; confirm
is "off: nobody answers" "$(ask nas.lan)" silence
is "off: the unit has nothing to start with" "$(ls "$tmp" | grep -c 'dnsmasq.conf')" 0
is "off: pages open" "$(code $U/services/dns/general)$(code $U/reporting/dns)" 200200

# Somebody else on the port: the apply is refused with a reason, and quickly.
ip netns exec "$f" nc -lk 127.0.0.1 53 >/dev/null & blocker=$!; sleep 0.3
is "dnsmasq cannot start: the apply is refused" "$(code -m 4 "${J[@]}" -d "$N" $U/api/apply)" 400
has "dnsmasq cannot start: it says so" "$(cat "$tmp/out")" "non risponde"
kill "$blocker"

# A long list.
seq -f 'host%.0f.long.example' 200000 > "$list"; echo '{"count":200000,"tried":2,"good":2,"error":null}' > "$list.json"
t=$(date +%s%N); apply "$N"; confirm
echo "     $part: 200000 domains: apply $((($(date +%s%N) - t) / 1000000)) ms, dnsmasq $(awk '/VmRSS/ {print $2 / 1000 " MB"}' "/proc/$(cat "$tmp/dnsmasq.pid")/status")"
is "200000 domains: blocked" "$(ask host199999.long.example)" NXDOMAIN
is "200000 domains: others work" "$(ask www.example)" 93.184.216.34
