# Diagnostics: real pings, connections, captures and magic packets, and input that tries to become an option.
D=/interfaces/diag
out() { cat "$tmp/out"; }
gui

is "ping" "$(post $D/ping do=ping host=10.91.0.2 count=2 iface=)" 200
has "ping: the answer is on the page" "$(out)" "2 received"
has "ping: the form is still filled in" "$(out)" 'name="host" value="10.91.0.2"'
is "ping out of one interface" "$(post $D/ping do=ping host=10.92.0.2 count=1 iface=lan)" 200
has "ping out of one interface: names it" "$(out)" "from 10.92.0.1 fl"
post $D/ping do=ping host=10.91.0.2 count=1 iface=lan >/dev/null
has "ping out of the wrong interface: nobody answers, and it says so" "$(out)" "0 received"
is "ping an unknown name" "$(post $D/ping do=ping host=nessuno.invalid count=1 iface=)" 400

is "port: open" "$(post $D/port do=port host=10.92.0.2 port=80 iface=)" 200; has "port: says open" "$(out)" "Aperta"
post $D/port do=port host=10.92.0.2 port=81 iface=lan >/dev/null; has "port: says closed" "$(out)" "Chiusa"
ip netns exec "$w" nft -f - <<<'table inet t { chain c { type filter hook input priority 0; tcp dport 81 drop; }; }'
post $D/port do=port host=10.91.0.2 port=81 iface=wan >/dev/null; has "port: says filtered" "$(out)" "Nessuna risposta"
post $D/port do=port host=10.91.0.2 port=80 iface=lan >/dev/null; hasnt "port: the interface is respected" "$(out)" "Aperta"

ip netns exec "$l" ping -qi 0.2 -w 25 10.92.0.1 >/dev/null & 
is "capture as text" "$(post $D/capture do=show iface=lan proto=icmp host=10.92.0.0/24 port= count=3 secs=10)" 200
has "capture: real packets" "$(out)" "10.92.0.2 &gt; 10.92.0.1: ICMP echo request"
is "capture as pcap" "$(post $D/capture do=pcap iface=lan proto=icmp host=10.92.0.2 port= count=4 secs=10)" 200
is "capture: the file has the packets" "$(tcpdump -nr "$tmp/out" 2>/dev/null | grep -c ICMP)" 4
SECONDS=0; is "capture without packets" "$(post $D/capture do=pcap iface=wan proto=tcp host=10.99.0.1 port=9 count=1000 secs=1)" 200
has "capture without packets: says so" "$(out)" "Nessun pacchetto"
[ $SECONDS -le 3 ] && ok "capture stops in time" || bad "capture took $SECONDS s"
curl -s --unix-socket "$tmp/gui.sock" -H "Origin: $U" -d 'do=show&iface=wan&proto=udp&host=10.99.0.1&port=9&count=9&secs=3' $U$D/capture > "$tmp/slow" & slow=$!
sleep 0.5; SECONDS=0; apply "$C"; confirm
[ $SECONDS -le 2 ] && kill -0 $slow && ok "rules can change while a capture runs" || bad "a capture blocks the engine"
wait $slow; has "the slow capture ends" "$(cat "$tmp/slow")" "Nessun pacchetto"
has "captures are in the audit log" "$(cat "$tmp/audit.jsonl")" "Cattura pacchetti su fl: icmp and net 10.92.0.2/32"

code $U$D/arp >/dev/null
has "ARP: neighbour" "$(out)" "<td>10.92.0.2</td>"; has "ARP: lease name, escaped" "$(out)" "&lt;b&gt;nas"; has "ARP: interface" "$(out)" "LAN (fl)"
code $U$D/netstat >/dev/null
has "netstat: port" "$(out)" ":53</td>"; has "netstat: program" "$(out)" "<bdi>nc ("; has "netstat: counters" "$(out)" "<td>UDP</td>"

M=02:1a:4b:00:7e:11
is "wake on LAN: add a machine" "$(post /services/wol do=row-save row=new "name=<i>nas" iface=lan mac=$M)" 303
code $U/services/wol >/dev/null; wake=$(grep -o 'wake:[0-9a-f]*' "$tmp/out")
for n in l w; do timeout 3 ip netns exec "${!n}" nc -lu 9 > "$tmp/magic-$n" & done; sleep 0.3
is "wake on LAN: send" "$(post /services/wol "do=$wake")" 200
has "wake on LAN: says what it did" "$(out)" "&lt;i&gt;nas"
sleep 0.5; want=ffffffffffff; for _ in $(seq 16); do want+=${M//:/}; done
is "wake on LAN: the magic packet arrives" "$(od -An -tx1 "$tmp/magic-l" | tr -d ' \n')" "$want"
is "wake on LAN: only on its own network" "$(wc -c < "$tmp/magic-w")" 0
is "wake on LAN: a machine that is gone" "$(post /services/wol do=wake:0000000000000000)" 400

for bad in "" "-f" "--help" "a b" $'a\nb' '"a"' "a;id" '$(id)' "@10.91.0.2" "+short" '"><script>'; do
  for page in ping port trace dns; do
    is "$page refuses ${bad@Q}" "$(post $D/$page do=$page "host=$bad" count=1 port=80 type=A iface= server=)" 400
  done
  hasnt "typed text is escaped" "$(out)" "<script"
done
has "refused text is still in the form" "$(out)" 'value="&quot;&gt;&lt;script&gt;"'
for n in 0 11 -1 999999999999 "1 -f" ""; do is "ping refuses count '$n'" "$(post $D/ping do=ping host=10.91.0.2 "count=$n" iface=)" 400; done
for n in 0 65536 "80 -x"; do is "port refuses port '$n'" "$(post $D/port do=port host=10.91.0.2 "port=$n" iface=)" 400; done
for i in fw -w "wan;id" lo; do is "ping refuses interface '$i'" "$(post $D/ping do=ping host=10.91.0.2 count=1 "iface=$i")" 400; done
is "dns refuses a type of its own" "$(post $D/dns do=dns host=a.test "type=A -f /etc/passwd" server=)" 400
is "dns refuses a server that is an option" "$(post $D/dns do=dns host=a.test type=A "server=-f")" 400
cap=(do=show iface=lan proto= host= port= count=1 secs=1)
for bad in count=1001 count=-1 secs=21 secs=0 iface= iface=any iface=-w proto=-w "proto=tcp or udp" "host=1.1.1.1 or port 1" host=-w host=nas.lan port=0 "port=80 or 1"; do
  a=("${cap[@]}"); for i in "${!a[@]}"; do [ "${a[$i]%%=*}" != "${bad%%=*}" ] || a[$i]=$bad; done
  is "capture refuses '$bad'" "$(post $D/capture "${a[@]}")" 400
done
is "capture refuses a port with ICMP" "$(post $D/capture do=show iface=lan proto=icmp host= port=80 count=1 secs=1)" 400

if command -v dig >/dev/null; then
  ip netns exec "$w" dnsmasq --keep-in-foreground --conf-file=/dev/null --no-resolv --no-hosts --pid-file= --listen-address=10.91.0.2 --bind-interfaces --host-record=nas.test,10.1.2.3 --mx-host=nas.test,posta.test 2>/dev/null & sleep 0.5
  is "dns" "$(post $D/dns do=dns host=nas.test. type=A server=10.91.0.2)" 200; has "dns: the answer" "$(out)" "10.1.2.3"
  post $D/dns do=dns host=nas.test type=MX server=10.91.0.2 >/dev/null; has "dns: record type" "$(out)" "posta.test."
  post $D/dns do=dns host=10.1.2.3 type=A server=10.91.0.2 >/dev/null; has "dns: address to name" "$(out)" "nas.test."
  post $D/dns do=dns host=mx type=A server=10.91.0.2 >/dev/null; has "dns: a name that looks like a type" "$(out)" "opcode: QUERY"; has "dns: asked as a name" "$(out)" ";mx."
else echo "skip diag: dig is not installed"; fi
if command -v traceroute tracepath >/dev/null; then
  is "traceroute" "$(post $D/trace do=trace host=10.91.0.2 iface=)" 200; has "traceroute: the hop" "$(out)" " 10.91.0.2 "
else echo "skip diag: neither traceroute nor tracepath is installed"; fi

mkdir "$tmp/few"; for x in ip nft curl sleep seq cat rm; do ln -s "$(command -v $x)" "$tmp/few/"; done
kill -9 "$pid"; wait "$pid" 2>/dev/null || true; PATH=$tmp/few gui
for t in dns:dig ping:ping trace:tracepath capture:tcpdump netstat:ss; do
  is "without ${t#*:} the page opens" "$(code $U$D/${t%:*})" 200; has "without ${t#*:} it says so" "$(out)" "${t#*:}"
done
is "without ping the button says what is missing" "$(post $D/ping do=ping host=10.91.0.2 count=1 iface=)" 400
has "without ping: names the package" "$(out)" "iputils"
if command -v tracepath >/dev/null; then
  for x in timeout stdbuf tracepath; do ln -s "$(command -v $x)" "$tmp/few/"; done
  is "without traceroute: tracepath does it" "$(post $D/trace do=trace host=10.91.0.2 iface=)" 200; has "tracepath: the hop" "$(out)" " 10.91.0.2 "
  is "tracepath cannot choose the interface" "$(post $D/trace do=trace host=10.91.0.2 iface=lan)" 400
fi
