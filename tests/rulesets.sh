# Rule collections: download, one file, what is left out, and the own rules against real traffic. Needs suricata, python3 and tar.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
export SLOPWALL_CONFIRM_SECONDS=20
mkdir "$tmp/www" "$tmp/fake" "$tmp/suricata" "$tmp/logs" "$tmp/tar" "$tmp/tar/sub"
printf '#!/bin/sh\necho "$@" >> "%s/systemctl"\n' "$tmp" > "$tmp/fake/systemctl"; chmod +x "$tmp/fake/systemctl"
export PATH=$tmp/fake:$PATH
cat > "$tmp/suricata/suricata.yaml" <<Y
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
  printf 'alert tcp any any -> any any (msg:"due righe"; \\\n content:"a\\;b"; sid:110; rev:1;)\n'; } > "$tmp/tar/a.rules"
echo ZXZpbC5leGFtcGxl > "$tmp/tar/sub/cattivi.lst"; echo 'root::0:0::/:/bin/sh' > "$tmp/tar/passwd"
tar -C "$tmp/tar" --transform='s,^passwd,../../../passwd,' -czPf "$tmp/www/a.tar.gz" a.rules sub/cattivi.lst passwd
{ r alert doppia 100; r alert due 200; } > "$tmp/www/b.rules"
head -c 2000 "$tmp/www/a.tar.gz" | head -c 300 > "$tmp/www/cut.tar.gz"; echo ciao > "$tmp/www/none.rules"
head -c 300000000 /dev/zero | gzip -1 > "$tmp/www/bomb.tar.gz"
W=http://10.91.0.2:8088
row() { echo "{\"name\":\"$1\",\"url\":\"$W/$1\",\"action\":\"$2\"}"; }
MINE='drop tcp any any -> any 7777 (msg:\"mia\"; sid:4031000; rev:1;)' BAD='alert tcp any any -> any 7778 (msg:\"mia rotta\"; nonesiste; sid:4031001; rev:1;)'
conf() { echo "{\"lan_default\":\"accept\",\"chaos\":0,\"suricata\":{\"on\":true,\"mode\":\"$1\"},\"rulesets\":[$(row a.tar.gz drop),$(row b.rules alert),$(row cut.tar.gz alert),$(row none.rules alert),$(row bomb.tar.gz alert),$(row missing.rules alert)],\"sigs\":[{\"rule\":\"$MINE\"},{\"rule\":\"$BAD\"}]}"; }
# A kernel without nft_queue refuses the chains of Suricata, and this part does not need them.
if ! ip netns exec "$f" nft 'table inet probe { chain c { queue flags bypass to 40; }; }; delete table inet probe' 2>/dev/null; then
  nft=$(command -v nft); mkdir -p "$tmp/bin"; export PATH=$tmp/bin:$PATH
  printf '#!/bin/bash\n[ "$*" = "-f -" ] || exec %s "$@"\ngrep -v "queue flags" | %s -f -\n' "$nft" "$nft" > "$tmp/bin/nft"; chmod +x "$tmp/bin/nft"
fi
conf ips > "$tmp/config.json"
gui
C=/system/settings/cron S=$tmp/suricata/slopwall.rules
run() { post $C do=run:lists >/dev/null; for _ in $(seq 300); do grep -q '"ok"' "$tmp/jobs.json" 2>/dev/null && ! grep -q '"result":null' "$tmp/jobs.json" && break; sleep 0.1; done; sleep 0.3; }
file() { echo "$tmp/lists/$(printf %s "$W/$1" | sha256sum | cut -d' ' -f1)"; }
run
said=$(cat "$tmp/jobs.json")
has "a good archive and a good file" "$said" "Raccolte scaricate: 2"
has "missing file" "$said" "missing.rules: Il server ha risposto con l'errore 404"
has "half an archive" "$said" "cut.tar.gz: Archivio rotto"
has "a bomb" "$said" "bomb.tar.gz: L'archivio aperto supera i 250 MB"
has "a file without rules" "$said" "nemmeno una regola"
has "counts what stays out" "$said" "1 doppie o spente a mano, 1 che spengono le altre, 3 senza il loro file o con un programma, 2 rifiutate da Suricata"
has "names the personal rule that Suricata refuses" "$said" "mia rotta"
# The unit's part would compile on activation: here the job does it.
has "the rule is there" "$(cat "$S")" "sid:200;"
off=$(conf ips | sed 's/"sigs":\[/"sigs":[{"on":false,"rule":"alert tcp any any -> any any (msg:\\"due\\"; sid:200; rev:1;)"},/')
apply "$off"; confirm; run
hasnt "a personal row that is off silences the downloaded rule" "$(cat "$S")" "sid:200;"
has "the file says where the rules come from" "$(cat "$S")" "# $W/b.rules"
