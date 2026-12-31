# URL aliases, blocklists and scheduled jobs, against a web server on the WAN side.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
mkdir "$tmp/www" "$tmp/fake"
printf '#!/bin/sh\n[ "$1" != show ] || exit 1 # no dnsmasq unit here\necho "$@" >> "%s/systemctl"\n' "$tmp" > "$tmp/fake/systemctl"; chmod +x "$tmp/fake/systemctl"; touch "$tmp/systemctl"
export PATH=$tmp/fake:$PATH
cat > "$tmp/web.py" <<'PY'
import http.server, socketserver, sys
class Web(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        name = self.path[1:]
        if name == "moved":
            self.send_response(302); self.send_header("Location", "/good"); self.send_header("Content-Length", "0"); return self.end_headers()
        if name == "missing": return self.send_error(404)
        if name == "many": body = "".join(f"1.{i >> 16}.{i >> 8 & 255}.{i & 255}\n" for i in range(200001)).encode()
        elif name == "names2": body = "".join(f"{i:x}.aa\n" for i in range(500001)).encode()
        elif name == "huge": body = b"9.9.9.9\n" * 2700000
        else: body = open(f"{sys.argv[1]}/{name}", "rb").read()
        self.send_response(200); self.send_header("Content-Length", str(len(body) + (name == "cut") * 100)); self.end_headers()
        try: self.wfile.write(body)
        except OSError: pass
socketserver.ThreadingTCPServer(("10.91.0.2", 8088), Web).serve_forever() # HTTPServer would first ask DNS for its own name
PY
ip netns exec "$w" python3 -I "$tmp/web.py" "$tmp/www" &
for _ in $(seq 50); do can "$w" 10.91.0.2 8088 && break; sleep 0.1; done
W=http://10.91.0.2:8088
printf '# lista di prova\n10.91.0.2 # il server\n8.8.8.0/24 ; una rete\n0.0.0.0/0\n0.0.0.0/8\n2001:db8::1\n10.91.0.2\n' > "$tmp/www/good"
echo 4.4.4.4 > "$tmp/www/cut"; echo 'non sono un elenco' > "$tmp/www/junk"; : > "$tmp/www/empty"; echo 7.7.7.7 > "$tmp/www/late"
printf '<!DOCTYPE html>\n1.1.1.1\n' > "$tmp/www/html"; printf '0.0.0.0 ads.example.com\n||tracker.example^\n' > "$tmp/www/names"
alias_() { echo "{\"name\":\"$1\",\"kind\":\"url\",\"content\":\"$W/$2\",\"hours\":24}"; }
now=$(($(date +%s) / 60 * 60)); hm() { date -d "@$1" +%H:%M; }
row() { echo "{\"what\":\"$1\",\"at\":\"$(hm "$2")\",\"days\":\"mon,tue,wed,thu,fri,sat,sun\"}"; }
# Every minute for a while: nobody knows how long a slow machine takes to get here.
CRON=$(for n in $(seq 0 9); do row dns $((now + n * 60)); row reboot $((now + n * 60)); done | paste -sd,)
# The reboot of these minutes was already done: this is the start after it.
for n in $(seq 0 9); do echo "{\"time\":$((now + n * 60)),\"what\":\"reboot\",\"who\":\"x\"}"; done | jq -sc . > "$tmp/jobs.json"
lists_config() { echo "{\"chaos\":0,\"aliases\":[$(alias_ good good),$(alias_ moved moved),$(alias_ missing missing),$(alias_ cut cut),$(alias_ huge huge),$(alias_ many many),$(alias_ html html),$(alias_ junk junk),$(alias_ empty empty),{\"name\":\"fisso\",\"content\":\"10.91.0.0/24\n1.1.1.1\"}$1],\"rules\":[{\"action\":\"drop\",\"dst\":\"good\"}],\"blocklists\":[{\"url\":\"$W/names\"},{\"url\":\"$W/names2\"}],\"cron\":[$CRON]}"; }
lists_config "" > "$tmp/config.json"
gui
A=/firewall/aliases D=/firewall/diag/aliases
set_() { ip netns exec "$f" nft list set inet slopwall "a_$1"; }
page() { code "$U$1" >/dev/null; cat "$tmp/out"; }
state() { page $A | sed 's/.*Liste da URL//' | grep -o "/$1</bdi>.*" | sed 's/<\/tr>.*//'; }

allow "list never downloaded: the alias is empty" "$l" 10.91.0.2 80
has "the page says so" "$(state good)" "Mai"
# A busy machine takes longer than the page waits.
update() { post $A do=update; for _ in $(seq 100); do jq -e '.[0].result' "$tmp/jobs.json" >/dev/null 2>&1 && break; sleep 0.2; done; }
is "update now" "$(update)" 303
deny "a rule with the alias blocks" "$l" 10.91.0.2 80
has "the network of the list is in the kernel" "$(set_ good)" "8.8.8.0/24"
hasnt "0.0.0.0/0 is refused" "$(set_ good)" "0.0.0.0"
has "the page counts the entries" "$(state good)" "<td>2</td>"
has "redirects work" "$(set_ moved)" "8.8.8.0/24"
has "missing file" "$(state missing)" "errore 404"
has "half a file" "$(state cut)" "Download non riuscito"
has "too big" "$(state huge)" "supera i 20 MB"
has "too many addresses" "$(state many)" "il massimo è 200000"
has "a web page is no list" "$(state html)" "pagina web"
has "no valid line" "$(state junk)" "nemmeno un indirizzo"
has "empty file" "$(state empty)" "nemmeno un indirizzo"
for n in missing cut huge many html junk empty; do hasnt "$n: nothing in the kernel" "$(set_ $n)" "elements"; done
has "a blocklist with too many names" "$(cat "$tmp/lists/$(printf %s "$W/names2" | sha256sum | cut -d' ' -f1).json")" "il massimo è 500000"
is "blocklist downloaded" "$(cat "$tmp/lists/$(printf %s "$W/names" | sha256sum | cut -d' ' -f1)")" "$(cat "$tmp/www/names")"

echo 8.8.4.4 > "$tmp/www/good"; update >/dev/null
allow "a new version reaches the kernel" "$l" 10.91.0.2 80
echo '<html>' > "$tmp/www/good"; update >/dev/null
has "a broken version leaves the old one in the kernel" "$(set_ good)" "8.8.4.4"
has "and the page says so" "$(state good)" "Resta in uso la copia di prima"

has "which aliases contain an address" "$(page "$D?ip=10.91.0.7")" "alias=fisso"
hasnt "and which do not" "$(page "$D?ip=10.91.0.7")" "alias=moved"
has "an address in no alias" "$(page "$D?ip=5.5.5.5")" "non è in nessun alias"
has "something else than an address" "$(page "$D?ip=-f")" "non è un indirizzo IPv4"
x=$(page "$D?alias=fisso"); has "contents of an alias, from the kernel" "$x" "<td>10.91.0.0/24</td>"; has "and how many" "$x" "nel kernel: 2"
has "an alias that does not exist" "$(page "$D?alias=%3Cb%3E")" "&lt;b&gt;"

apply "$(lists_config ",$(alias_ late late)")"; confirm
C=/system/settings/cron
is "run now" "$(post $C do=run:dns)" 303
has "it ran" "$(cat "$tmp/systemctl")" "restart slopwall-dns.service"
has "last runs" "$(page $C)" "Riavviati"
is "no reboot button here" "$(post $C do=run:reboot)" 400
for _ in $(seq 80); do set_ late | grep -q 7.7.7.7 && [ "$(wc -l < "$tmp/systemctl")" -ge 2 ] && break; sleep 0.2; done
has "a new alias downloads by itself" "$(set_ late)" "7.7.7.7"
is "the reboot was not repeated" "$(sort -u "$tmp/systemctl")" "restart slopwall-dns.service"
is "a scheduled job ran, never twice in its minute" "$(jq -c '[.[] | select(.what == "dns" and .who != "root") | .time] | [length > 0, length == (unique | length)]' "$tmp/jobs.json")" "[true,true]"
has "it is in the audit log" "$(cat "$tmp/audit.jsonl")" '"who":"pianificazione"'
