# The encrypted copy: a WebDAV-like server with TLS and a password on the WAN side, and the whole way back.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
export SLOPWALL_CONFIRM_SECONDS=5
O=/system/config/offsite B=/system/config/backup I=/system/compliance
W=https://10.91.0.2:8443
mkdir -p "$tmp/dav/fw" "$tmp/admin" "$tmp/ca"
(cd "$tmp/ca"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=ca di prova" -addext basicConstraints=critical,CA:TRUE
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout web.key -out web.csr -subj "/CN=dav"
  printf 'subjectAltName=IP:10.91.0.2\nbasicConstraints=CA:FALSE\n' > ext
  openssl x509 -req -in web.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out web.pem) 2>/dev/null
cat > "$tmp/dav.py" <<'PY'
import base64, http.server, os, socketserver, ssl, sys, time
root = sys.argv[1]
class Dav(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_PUT(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        auth = self.headers.get("Authorization", "")
        with open(root + "/seen", "a") as f: print(self.path, "auth" if auth else "none", file=f)
        good = "Basic " + base64.b64encode("ada:pässw:ord".encode()).decode()
        code = 201
        if self.path.startswith("/slow/"): time.sleep(4)
        if self.path.startswith("/moved/"): code = 302
        elif auth != good: code = 401
        elif not os.path.isdir(os.path.dirname(root + "/dav" + self.path)): code = 409
        else: open(root + "/dav" + self.path, "wb").write(body)
        self.send_response(code); self.send_header("Content-Length", "0")
        if code == 302: self.send_header("Location", "/fw/stolen")
        self.end_headers()
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    def get_request(self):
        s, a = self.socket.accept()
        return tls.wrap_socket(s, server_side=True, do_handshake_on_connect=False), a
    def handle_error(self, *a): pass
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tls.load_cert_chain(root + "/ca/web.pem", root + "/ca/web.key")
Server(("10.91.0.2", 8443), Dav).serve_forever()
PY
ip netns exec "$w" python3 -I "$tmp/dav.py" "$tmp" 2>/dev/null &
for _ in $(seq 50); do can "$w" 10.91.0.2 8443 && break; sleep 0.1; done
# On the computer of the administrator: the firewall never sees this file.
age-keygen -o "$tmp/admin/key.txt" 2>/dev/null; pub=$(age-keygen -y "$tmp/admin/key.txt")
page() { code "$U$1" >/dev/null; cat "$tmp/out"; }
files() { ls "$tmp/dav/fw" | wc -l; }
wait_files() { for _ in $(seq 200); do [ "$(files)" -ge "$1" ] && sleep 0.3 && return; sleep 0.1; done; bad "no file $1 on the server: $(cat "$tmp/offsite/last.json" 2>/dev/null)"; }
newest() { ls "$tmp/dav/fw"/* | tail -1; }
opened() { age -d -i "$tmp/admin/key.txt" "$1"; }
other() { date -d "$1 hours" +%H:%M; } # an hour that is not now
save() { api propose "${J[@]}" -d "$1" >/dev/null; code $U/ >/dev/null; post / do=apply "seen=$(field seen)" >/dev/null; code $U/ >/dev/null; is "confirm" "$(post / do=confirm "id=$(field id)")" 303; }
section() { echo "{\"offsite\":{\"recipient\":\"$1\",\"url\":\"$2\",\"user\":\"ada\",\"at\":\"$(other +2)\"}}"; }
pass='pässw:ord'

SSL_CERT_FILE=$tmp/ca/ca.pem gui
has "nothing set: nothing leaves" "$(page $O)" "Non parte niente."
is "nothing set: no upload" "$(post $O do=run)" 400
is "nothing set: no download" "$(post $O do=download)" 400
is "the private key is refused" "$(post $O do=row-save "recipient=$(grep SECRET "$tmp/admin/key.txt")" "url=$W/fw" user=ada at=03:40)" 400
has "and the page says why" "$(cat "$tmp/out")" "qui non deve arrivare"
is "http is refused" "$(post $O do=row-save "recipient=$pub" "url=http://10.91.0.2/fw" user=ada at=03:40)" 400
is "a port that does not exist is refused" "$(post $O do=row-save "recipient=$pub" "url=https://10.91.0.2:84430/fw" user=ada at=03:40)" 400
is "a password in the address is refused" "$(post $O do=row-save "recipient=$pub" "url=https://ada:x@10.91.0.2/fw" user=ada at=03:40)" 400
is "key, address and user go in the draft" "$(post $O do=row-save "recipient=$pub" "url=$W/fw" user=ada "at=$(other +2)")" 303
out=$(page $O)
is "the list of changes marks all three" "$(grep -o 'Controlla bene' <<<"$out" | wc -l)" 3
is "a password for an address that nobody saw" "$(post $O do=password "url=https://evil.example/" user=ada "password=$pass")" 400
has "a refused password does not empty the form above" "$(cat "$tmp/out")" "value=\"$pub\""
code $U/ >/dev/null; post / do=apply "seen=$(field seen)" >/dev/null
sleep 5.5; is "not confirmed: nothing left" "$(files)" 0

save "$(section "$pub" "$W/fw")"
has "without the password it waits" "$(page $O)" "Manca la password"
has "ISO: and says so" "$(page $I)" "La copia esterna è impostata ma non parte."
is "wrong password" "$(post $O do=password "url=$W/fw" user=ada password=sbagliata)" 303
is "run now" "$(post $O do=run)" 303
has "refused by the server: the page says so" "$(page $O)" "errore 401"
has "ISO: a copy that did not leave is bad" "$(page $I)" "L'ultima copia esterna non è partita"
is "right password" "$(post $O do=password "url=$W/fw" user=ada "password=$pass")" 303
wait_files 1
ok "it leaves by itself, without waiting for tomorrow"
has "dated name" "$(newest)" "slopwall-$(date +%Y-%m-%d)-"
hasnt "the page says it went well" "$(page $O)" "non è riuscito"
has "ISO: a copy elsewhere" "$(page $I)" "Copia cifrata caricata su un altro server"

save "{\"rules\":[$R],\"scan_rate\":31}"
wait_files 2
hasnt "the server cannot read it" "$(strings "$(newest)")" "scan_rate"
if opened "$(newest)" | cmp -s - "$tmp/config.json"; then ok "decrypted, it is what is saved, byte for byte"; else bad "the decrypted copy differs"; fi
opened "$(newest)" > "$tmp/admin/copia.json"; sha=$(sha256sum < "$tmp/config.json")
is "download by hand" "$(post $O do=download)" 200
if opened "$tmp/out" | cmp -s - "$tmp/config.json"; then ok "it opens with the same key"; else bad "the download differs"; fi

save '{"rules":[],"scan_rate":40}'
wait_files 3
allow "the rule is gone" "$l" 10.91.0.2 443
is "restore: paste the decrypted copy" "$(post $B do=restore "json=$(cat "$tmp/admin/copia.json")")" 303
code $U/ >/dev/null; post / do=apply "seen=$(field seen)" >/dev/null; code $U/ >/dev/null; post / do=confirm "id=$(field id)" >/dev/null
is "restore: the same config, byte for byte" "$(sha256sum < "$tmp/config.json")" "$sha"
deny "restore: the rule is in force again" "$l" 10.91.0.2 443
wait_files 4

# As if the last good one were of two days ago: the config is the same, only the day is not.
jq -c '.good-=172800' "$tmp/offsite/last.json" > "$tmp/last" && cat "$tmp/last" > "$tmp/offsite/last.json"
wait_files 5; ok "once a day it leaves with the same config"
sleep 16; is "and then not again" "$(files)" 5

# A new server is prepared in the draft while the old one still works.
api propose "${J[@]}" -d "$(section "$pub" "$W/slow")" >/dev/null
is "password for a server that is only in the draft" "$(post $O do=password "url=$W/slow" user=ada password=sbagliata)" 303
has "the confirmed server keeps its own password" "$(page $O)" "Parte entro 15 secondi"
save "$(section "$pub" "$W/slow")"
mkdir -p "$tmp/dav/slow"; wait_seen() { for _ in $(seq 250); do [ "$(grep -c "$1" "$tmp/seen")" -ge "$2" ] && return; sleep 0.1; done; bad "$1 not asked $2 times"; }
wait_error() { for _ in $(seq 250); do grep -q "$1" "$tmp/offsite/last.json" && return; sleep 0.1; done; bad "no $1"; }
wait_seen /slow/ 1; is "a new password while the old one is on its way" "$(post $O do=password "url=$W/slow" user=ada "password=$pass")" 303
wait_error "errore 401"; wait_seen /slow/ 2; ok "it is tried at once, not after a pause"
sleep 5; ls "$tmp/dav/slow"/*.age >/dev/null && ok "and it goes"
save "{\"scan_rate\":41}"; wait_seen /slow/ 3; SSL_CERT_FILE=$tmp/ca/ca.pem restart
has "killed while it sends: the page knows" "$(page $O)" "non è arrivato in fondo"
sleep 16; is "and it does not start over at once" "$(grep -c /slow/ "$tmp/seen")" 3

save "$(section "$pub" "$W/moved")"
has "another address wants the password again" "$(page $O)" "Manca la password"
post $O do=password "url=$W/moved" user=ada "password=$pass" >/dev/null; : > "$tmp/seen"; post $O do=run >/dev/null
has "a redirect is an error" "$(page $O)" "errore 302"
hasnt "the password does not follow a redirect" "$(cat "$tmp/seen")" "/fw/stolen"
save "$(section "$pub" "$W/nessuna")"
post $O do=password "url=$W/nessuna" user=ada "password=$pass" >/dev/null; post $O do=run >/dev/null
has "a folder that is not there" "$(page $O)" "la cartella non esiste"
has "an error is an error on the ISO page too" "$(page $I)" "non è partita: Il server ha risposto con l'errore 409"
state=$(api state)
for x in "$pass" AGE-SECRET; do
  hasnt "not in the API: $x" "$state" "$x"; hasnt "not on the page: $x" "$(page $O)" "$x"
  is "in one file only: $x" "$(grep -rlF --exclude-dir=admin --exclude=dav.py -e "$x" "$tmp" | sed "s#$tmp/##" | xargs)" "$([ "$x" = AGE-SECRET ] || echo offsite/password.json)"
done
is "that file is closed" "$(stat -c %a "$tmp/offsite" "$tmp/offsite/password.json" | xargs)" "700 600"
unset SSL_CERT_FILE; restart
post $O do=run >/dev/null; has "a certificate from nobody is refused" "$(page $O)" "Caricamento non riuscito"

if age-keygen -pq=true -o "$tmp/admin/pq.txt" 2>/dev/null; then # what age-keygen makes by itself since 1.4
  save "$(section "$(age-keygen -y "$tmp/admin/pq.txt")" "")"
  is "a post-quantum key" "$(post $O do=download)" 200
  if age -d -i "$tmp/admin/pq.txt" "$tmp/out" | cmp -s - "$tmp/config.json"; then ok "it opens with it"; else bad "it does not open with it"; fi
else echo "SKIP offsite: this age has no post-quantum keys"; fi
