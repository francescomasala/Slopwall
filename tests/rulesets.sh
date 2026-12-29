# Rule collections: download, one file, what is left out, and the own rules against real traffic. Needs suricata, python3 and tar.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
export SLOPWALL_CONFIRM_SECONDS=20
mkdir "$tmp/www" "$tmp/fake" "$tmp/suricata" "$tmp/logs" "$tmp/tar" "$tmp/tar/sub"
printf '#!/bin/sh\n[ "$1" != show ] || exit 1 # no dnsmasq unit here\necho "$@" >> "%s/systemctl"\n' "$tmp" > "$tmp/fake/systemctl"; printf '#!/bin/sh\ncase " $* " in *" -T "*) echo "$*" >> "%s/tried" ;; esac\nexec %s "$@"\n' "$tmp" "$(command -v suricata)" > "$tmp/fake/suricata"; chmod +x "$tmp/fake/"*; touch "$tmp/tried"
export PATH=$tmp/fake:$PATH
cat > "$tmp/t.yaml" <<Y
%YAML 1.1
---
vars: { address-groups: { HOME_NET: "[10.92.0.0/24]", EXTERNAL_NET: "!\$HOME_NET" }, port-groups: { HTTP_PORTS: "80" } }
default-log-dir: $tmp/logs
default-rule-path: $tmp/suricata
rule-files: [slopwall.rules]
outputs: [{ fast: { enabled: yes, filename: fast.log } }]
logging: { default-log-level: notice, outputs: [{ console: { enabled: yes } }] }
af-packet: [{ interface: fl, cluster-id: 91, cluster-type: cluster_flow, defrag: yes }]
stream: { checksum-validation: no, inline: no }
app-layer: { protocols: { http: { enabled: yes }, tls: { enabled: yes, detection-ports: { dp: 443 } }, dns: { tcp: { enabled: yes, detection-ports: { dp: 53 } }, udp: { enabled: yes, detection-ports: { dp: 53 } } }, ftp: { enabled: yes } } }
Y
cat > "$tmp/serve.py" <<'PY'
import socketserver, sys, http.server
class Web(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        try: body = open(f"{sys.argv[1]}/{self.path[1:]}", "rb").read()
        except OSError: return self.send_error(404)
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("10.91.0.2", 8088), Web).serve_forever()
PY
ip netns exec "$w" python3 -I "$tmp/serve.py" "$tmp/www" &
for _ in $(seq 50); do can "$w" 10.91.0.2 8088 && break; sleep 0.1; done
r() { echo "$1 tcp any any -> any any (msg:\"$2\"; content:\"$2\"; ${4:-}sid:$3; rev:1;)"; }
{ r alert uno 100; r '#alert' spenta 101; r drop scarta 102; r pass zittisce 103; r alert nota 104 'flowbits:set,x; flowbits:noalert; '; r alert rotta 105 'nonesiste:1; '
  echo 'alert http any any -> any any (msg:"lista"; http.host; dataset:isset,cattivi,type string,load sub/cattivi.lst; sid:106; rev:1;)'
  echo 'alert http any any -> any any (msg:"manca"; http.host; dataset:isset,altri,type string,load altri.lst; sid:107; rev:1;)'
  echo 'alert http any any -> any any (msg:"scrive"; http.host; dataset:set,scritti,type string,state scritti.lst; sid:108; rev:1;)'
  echo 'alert http any any -> any any (msg:"programma"; lua:evil.lua; sid:109; rev:1;)'
  # To Suricata the case of a name does not matter.
  r alert riscrive 111 'REPLACE:"riscrivo"; '; r alert ignora 112 'Bypass; '; r alert segna 113 'nfq_set_mark:0x1/0x1; '; r alert vuota 114 'filemd5; '; r alert "$(printf 'lunga%08000d' 0)" 115; r alert muta 116 'NOALERT; '
  echo 'alert tcp any any -> any any (msg:"distratta"; content:"distratta"; sid:117 rev:1;)'
  # What Suricata reads and a careless reader does not see: a second rule behind byte 8191, options without a bracket, a number behind a zero byte.
  printf 'alert tcp any any -> any any (msg:"fila"; sid:120; rev:1;)%*sdrop ip any any -> any any (msg:"nascosta"; sid:121; rev:1;)\n' 8133 ''
  echo 'alert tcp any any -> any any content:"tana"; replace:"buco"; msg:"(aperta"; sid:122; rev:1;)'
  printf 'alert tcp any any -> any any (msg:"nulla"; content:"nulla"; sid:4031000; rev:900;)\0; sid:123;)\n'
  printf 'alert tcp any any -> any any (msg:"due righe"; \\\n content:"a\\;b"; sid:110; rev:1;)\n'; } > "$tmp/tar/a.rules"
echo ZXZpbC5leGFtcGxl > "$tmp/tar/sub/cattivi.lst"; echo 'root::0:0::/:/bin/sh' > "$tmp/tar/passwd"
tar -C "$tmp/tar" --transform='s,^passwd,../../../passwd,' -czPf "$tmp/www/a.tar.gz" a.rules sub/cattivi.lst passwd
{ r alert uno 100; r alert omonima 102; r alert due 200; } > "$tmp/www/b.rules"
head -c 2000 "$tmp/www/a.tar.gz" | head -c 300 > "$tmp/www/cut.tar.gz"; echo ciao > "$tmp/www/none.rules"
head -c 300000000 /dev/zero | gzip -1 > "$tmp/www/bomb.tar.gz"
W=http://10.91.0.2:8088
row() { echo "{\"name\":\"$1\",\"url\":\"$W/$1\",\"action\":\"$2\"}"; }
MINE='drop tcp any any -> any 7777 (msg:\"mia\"; sid:4031000; rev:1;)'
conf() { echo "{\"lan_default\":\"accept\",\"chaos\":0,\"suricata\":{\"on\":true,\"mode\":\"$1\"},\"rulesets\":[$(row a.tar.gz drop),$(row b.rules alert),$(row cut.tar.gz alert),$(row none.rules alert),$(row bomb.tar.gz alert),$(row missing.rules alert)],\"sigs\":[{\"rule\":\"$MINE\"}]}"; }
# A kernel without nft_queue refuses the chains of Suricata, and this part does not need them.
if ! ip netns exec "$f" nft 'table inet probe { chain c { queue flags bypass to 40; }; }; delete table inet probe' 2>/dev/null; then
  nft=$(command -v nft); mkdir -p "$tmp/bin"; export PATH=$tmp/bin:$PATH
  printf '#!/bin/bash\n[ "$*" = "-f -" ] || exec %s "$@"\ngrep -v "queue flags" | %s -f -\n' "$nft" "$nft" > "$tmp/bin/nft"; chmod +x "$tmp/bin/nft"
fi
conf ips > "$tmp/config.json"
[ -s "$tmp/suricata/suricata.yaml" ] || cp "$tmp/t.yaml" "$tmp/suricata/suricata.yaml"
gui
C=/system/settings/cron S=$tmp/suricata/slopwall.rules
run() { post $C do=run:lists >/dev/null; for _ in $(seq 300); do grep -q '"ok"' "$tmp/jobs.json" 2>/dev/null && ! grep -q '"result":null' "$tmp/jobs.json" && break; sleep 0.1; done; sleep 0.3; }
file() { echo "$tmp/lists/$(printf %s "$W/$1" | sha256sum | cut -d' ' -f1)"; }
run
said=$(cat "$tmp/jobs.json")
has "a good archive and a good file" "$said" "Raccolte scaricate: 2"
has "missing file" "$said" "missing.rules: Il server ha risposto con l'errore 404"
has "half an archive" "$said" "cut.tar.gz: Archivio rotto"
has "a bomb" "$said" "bomb.tar.gz: L'archivio aperto supera i 150 MB"
has "a file without rules" "$said" "nemmeno una regola"
has "counts what stays out" "$said" "1 doppie o spente a mano, 1 che spegnono le altre, 11 che qui non si possono usare, 1 rifiutate da Suricata"
is "Suricata tried each collection by itself" "$(grep -c trial.rules "$tmp/tried")" 2

x=$(cat "$S")
has "a collection on Blocca drops in IPS mode" "$x" 'drop tcp any any -> any any (msg:"uno"'
has "one on Avvisa only alerts" "$x" 'alert tcp any any -> any any (msg:"due"'
hasnt "commented rules stay out" "$x" spenta
hasnt "a stranger cannot switch rules off" "$x" zittisce
has "a rule that only takes note never drops" "$x" 'alert tcp any any -> any any (msg:"nota"'
hasnt "Suricata refuses it: out" "$x" rotta
has "a list comes along with its rule" "$x" "load $tmp/suricata/lists/"
has "in capitals too" "$x" 'alert tcp any any -> any any (msg:"muta"'
for n in manca scrive programma riscrive ignora segna vuota; do hasnt "stays out: $n" "$x" "\"$n\""; done
has "a rule on two lines" "$x" 'due righe'
has "a forgotten ; behind the number" "$x" '"distratta"'
has "personal rules" "$x" 'drop tcp any any -> any 7777'
hasnt "stays out: longer than a rule can be" "$x" lunga
for n in fila nascosta aperta nulla; do hasnt "nothing hides from us: $n" "$x" "$n"; done
has "another rule with a number that is taken gets a new one" "$x" 'alert tcp any any -> any any (msg:"omonima"'
is "and every number is there once" "$(grep -o 'sid:[0-9]*;' "$S" | sort | uniq -d)" ""
is "the name of a dataset belongs to its collection" "$(grep -c 'dataset:isset,cattivi' "$S")" 0
is "nothing else came out of the archive" "$(find "$tmp" -name '*passwd*' -not -path "$tmp/tar/*" | wc -l)" 0
is "Suricata loads the file" "$(suricata -T -c "$tmp/t.yaml" -S "$S" -l "$tmp/logs" >/dev/null 2>&1; echo $?)" 0

r alert dopo 300 > "$tmp/www/b.rules"; echo rotto > "$tmp/www/a.tar.gz"; rm "$tmp/jobs.json"; run
has "a broken update keeps the old copy" "$(cat "$S")" '"uno"'
has "a good one goes in" "$(cat "$S")" '"dopo"'
echo broken > "$tmp/suricata/slopwall.rules"; rm "$tmp/jobs.json"; run
is "a file that was damaged is written again" "$(grep -c '"uno"' "$S")" 1
is "to IDS mode" "$(code "${J[@]}" -d "$(conf ids)" $U/api/apply)" 200; confirm; rm "$tmp/jobs.json"; run
hasnt "in IDS mode nothing drops, not even a personal rule" "$(grep -v '^alert ' "$S")" "sid"
before=$(stat -c %Y.%i "$S") tried=$(wc -l < "$tmp/tried"); rm "$tmp/jobs.json"; run
is "nothing new: the file stays as it is" "$(stat -c %Y.%i "$S")" "$before"
is "and Suricata is not asked again" "$(wc -l < "$tmp/tried")" "$tried"
has "the rule is there" "$(cat "$S")" "sid:300;"
apply "$(conf ids | sed 's/"sigs":\[/&{"on":false,"rule":"alert tcp any any -> any any (msg:\\"dopo\\"; sid:300; rev:1;)"},/')"; confirm; rm "$tmp/jobs.json"; run
hasnt "a personal row that is off silences the downloaded rule" "$(cat "$S")" "sid:300;"
has "the file says where the rules come from" "$(cat "$S")" "# $W/b.rules"

# The own rules, with real packets through the firewall.
ip netns exec "$f" suricata -c "$tmp/t.yaml" --af-packet=fl -k none > "$tmp/suri.log" 2>&1 &
cat > "$tmp/talk.py" <<'PY'
import socket, sys, threading
# As a server: reads, answers with what the port says. As a client: sends one line.
if sys.argv[1] == "serve":
    says = {23: b"nas login: ", 21: b"220 ciao\r\n"}
    def one(port):
        s = socket.create_server((sys.argv[2], port))
        while True:
            c, _ = s.accept(); c.settimeout(2)
            try:
                if port in says: c.sendall(says[port])
                c.recv(9000); c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" if port in (80, 2375) else b"ok\r\n"); c.recv(9000)
            except OSError: pass
            c.close()
    for p in (21, 23, 80, 2375, 3333, 4444, 6379): threading.Thread(target=one, args=(p,)).start()
else:
    host, port, data = sys.argv[2], int(sys.argv[3]), sys.argv[4].encode().decode("unicode_escape").encode("latin1")
    if sys.argv[1] == "udp": socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(data, (host, port))
    else:
        s = socket.create_connection((host, port), 3); s.settimeout(1)
        try:
            if port in (21, 23): s.recv(100)
            s.sendall(data); s.recv(9000)
        except OSError: pass
        s.close()
PY
ip netns pids "$w" | while read -r p; do if tr '\0' ' ' < "/proc/$p/cmdline" | grep -q '^nc -lk 80 $'; then kill "$p"; fi; done
ip netns exec "$w" python3 -I "$tmp/talk.py" serve 10.91.0.2 &
for _ in $(seq 100); do grep -q "ngine started" "$tmp/suri.log" && can "$w" 10.91.0.2 6379 && break; sleep 0.1; done
tcp() { ip netns exec "$l" python3 -I "$tmp/talk.py" tcp 10.91.0.2 "$@"; }
udp() { ip netns exec "$l" python3 -I "$tmp/talk.py" udp 10.91.0.2 "$@"; }
get() { tcp "$1" "$2 HTTP/1.1\r\nHost: $3\r\n$4\r\n${5:-}"; }
name() { local n=$1 o= p; while [ -n "$n" ]; do p=${n%%.*}; o+=$(printf '\\x%02x%s' ${#p} "$p"); [ "$n" = "$p" ] && break; n=${n#*.}; done; echo "$o\\x00"; }
ask() { udp 53 "\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00$(name "$1")\\x00\\x${2:-01}\\x00\\x01"; }
get 80 "GET /" web.example "Authorization: Basic YTpi\r\n"
get 80 "POST /login" web.example "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 17\r\n" "user=a&password=b"
get 80 "GET /wpad.dat" web.example ""
get 80 "GET /.env" web.example ""
get 80 "GET /tor/status-vote/current/consensus" tor.example ""
get 80 "GET /" hp.example "User-Agent: HP LaserJet 4000\r\n"
get 80 "GET /cgi?x=/dev/tcp/1.2.3.4/4444" web.example ""
get 2375 "GET /v1.41/containers/json" docker.example ""
tcp 21 "PASS segreta\r\n"
tcp 23 "xc3511\r\n/bin/busybox MIRAI\r\n"
tcp 3333 '{"id":1,"method":"mining.subscribe","params":[]}\n'
tcp 4444 'Microsoft Windows [Version 10.0.19045]\r\n'
tcp 6379 'CONFIG SET dir /root/.ssh\r\n'
tcp 80 '\x16\x03\x00\x00\x2f\x01\x00\x00\x2b\x03\x00aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x00\x00\x04\x00\x0a\x00\xff\x01\x00'
ask wpad.example; ask abcdef.onion
ask aaaaaaaaaabbbbbbbbbbccccccccccddddddddddeeeeeeeeeeffff.t.example
ask aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccccccccccccccccccccccc.t.example
for _ in $(seq 31); do ask t.example 10; done
udp 5355 '\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03nas\x00\x00\x01\x00\x01'
udp 1900 'M-SEARCH * HTTP/1.1\r\n\r\n'
can "$l" 10.91.0.2 445 || true; can "$l" 10.91.0.2 3389 || true; can "$l" 10.91.0.2 9100 || true
sleep 3
for s in 00 01 02 04 05 08 09 10 12 13 14 15 17 18 19 20 21 23 24 25 26 29 30 31 32 33; do has "own rule 40300$s sees it" "$(cat "$tmp/logs/fast.log")" "[1:40300$s:"; done
hasnt "quiet about what did not happen" "$(cat "$tmp/logs/fast.log")" "[1:4030016:"
