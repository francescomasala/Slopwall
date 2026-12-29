# Takes five minutes: a message a minute is what it checks.
# Notifications to an ntfy and a Matrix server, one on the WAN side and one inside. Sourced by test.sh.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
export SLOPWALL_CONFIRM_SECONDS=6
cat > "$tmp/chat.py" <<'PY'
import http.server, json, socketserver, sys, time
class Chat(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def answer(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        with open(sys.argv[2], "a") as f: f.write(json.dumps({"at": time.time(), "how": self.command, "path": self.path, "auth": self.headers["Authorization"], "body": body}) + "\n")
        if self.path == "/slow": time.sleep(20)
        code = 302 if self.path == "/moved" else int(open(sys.argv[3]).read()) if self.path == "/news" else 200
        self.send_response(code)
        if code == 302: self.send_header("Location", "/elsewhere")
        self.send_header("Content-Length", "15")
        try: self.end_headers(); self.wfile.write(b"<b>estraneo</b>")
        except OSError: pass
    do_POST = do_PUT = do_GET = answer
socketserver.ThreadingTCPServer((sys.argv[1], 8090), Chat).serve_forever() # HTTPServer would first ask DNS for its own name
PY
echo 200 > "$tmp/code"; touch "$tmp/wan" "$tmp/in"
ip netns exec "$w" python3 -I "$tmp/chat.py" 10.91.0.2 "$tmp/wan" "$tmp/code" & ip netns exec "$l" python3 -I "$tmp/chat.py" 10.92.0.2 "$tmp/in" "$tmp/code" &
for _ in $(seq 50); do can "$w" 10.91.0.2 8090 && can "$l" 10.92.0.2 8090 && break; sleep 0.1; done
S=http://10.91.0.2:8090 N=/system/settings/notify
page() { code "$U$1" >/dev/null; cat "$tmp/out"; }
# got FILE PATH: the bodies that arrived there. soon NAME FILE PATH TEXT
got() { jq -r --arg p "$2" 'select(.path | startswith($p)) | .body' "$tmp/$1"; }
soon() { for _ in $(seq 200); do grep -qF -- "$4" <<<"$(got "$2" "$3")" && break; sleep 1; done; has "$1" "$(got "$2" "$3")" "$4"; }
row() { post $N do=row-save row=new on=on "$@"; }
token() { post $N do=token "url=$1" "token=$2"; }
try() { local t; t=$(page $N | sed 's/.*Come va//' | grep -o '<bdi>'"$1"'</bdi>.*' | grep -o 'test:[0-9a-f]*' | head -1); post $N "do=$t"; }
# An nft that takes its time when it is told to.
mkdir "$tmp/bin"; printf '#!/bin/sh\ncase "$*" in *" banned") [ ! -e "%s" ] || { mv "%s" "%s"; sleep 3; };; esac\nexec %s "$@"\n' "$tmp/hold" "$tmp/hold" "$tmp/held" "$(command -v nft)" > "$tmp/bin/nft"; chmod +x "$tmp/bin/nft"
PATH=$tmp/bin:$PATH gui
ip -n "$f" link add fd type veth peer name fe
is "a row for ntfy" "$(row name=telefono kind=ntfy "url=$S/news" what=problem what=apply what=rollback what=ban what=wan)" 303
is "a row for Matrix" "$(row name=stanza kind=matrix "url=$S" 'room=!casa:example.org' what=apply what=wan)" 303
is "one inside" "$(row name=casa kind=ntfy url=http://10.92.0.2:8090/in what=wan)" 303
is "a password in the address is refused" "$(row kind=ntfy url=http://io:segreto@10.91.0.2/x what=wan)" 400
is "Matrix without a token" "$(try "$S")" 400
has "it says so" "$(cat "$tmp/out")" "Manca il token"
is "token for ntfy" "$(token "$S/news" tk_segreto1)" 303
is "token for Matrix" "$(token "$S" syt_segreto2)" 303
is "a token that would break the request is refused" "$(token "$S" $'a\r\nX: b')" 400
is "a token for an address that is in no row is refused" "$(token http://10.91.0.2:8090/altro x)" 400
is "a test from the draft" "$(try "$S/news")" 303
is "it arrives with its token" "$(jq -r 'select(.path == "/news") | .how + " " + .auth' "$tmp/wan")" "POST Bearer tk_segreto1"
is "a test for Matrix" "$(try "$S")" 303
x=$(jq -r 'select(.how == "PUT") | .path + " " + .auth + " " + .body' "$tmp/wan")
has "Matrix: the room" "$x" "/_matrix/client/v3/rooms/%21casa%3Aexample%2Eorg/send/m.room.message/slopwall-"
has "Matrix: the token" "$x" "Bearer syt_segreto2"; has "Matrix: the message" "$x" '"msgtype": "m.text"'
is "a button of a row that changed does nothing" "$(post $N do=test:0123456789abcdef)" 400
echo 500 > "$tmp/code"; is "a server with an error" "$(try "$S/news")" 400
has "the page has the number" "$(cat "$tmp/out")" "errore 500"; hasnt "and not what the server wrote" "$(cat "$tmp/out")" "estraneo"; echo 200 > "$tmp/code"

NET='"networks":[{"name":"ospiti","port":"fd","addr":"10.94.0.1/24"}]'
rows=$(api state | jq -c .draft.notify); C0="{\"chaos\":0,\"ids\":\"ips\",$NET,\"notify\":$rows}"
apply "$C0"; sleep 0.2; confirm
soon "rules applied" wan /news "Regole applicate in prova da root"
soon "Matrix gets it too" wan /_matrix "Regole applicate in prova da root"
apply "${C0/\"chaos\":0/\"chaos\":1}"
is "ban by hand" "$(post /services/ids do=ban ip=203.0.113.9)" 303
ip -n "$f" link del fd
soon "nobody confirmed" wan /news "Nessuno ha confermato: tornate le regole di prima"
soon "a ban" wan /news "Indirizzi bannati: 203.0.113.9"
soon "a problem" wan /news "Problema: Interfacce"
is "a message a minute at most" "$(jq -s '[.[] | select(.path == "/news" and (.body | startswith("Messaggio") | not)) | .at] | [.[1:], .[:-1]] | transpose | all(.[0] - .[1] >= 59)' "$tmp/wan")" true
hasnt "only what was chosen: no bans for Matrix" "$(got wan /_matrix)" "bannati"

# The WAN goes: the server inside knows at once, the one outside when it is back.
ip -n "$f" link set fw down; ip -n "$f" link add fd type veth peer name fe
soon "WAN lost, told to the server inside" in /in "WAN persa"
sleep 16; hasnt "the server outside knows nothing yet" "$(got wan /news)" "WAN persa"
for _ in $(seq 100); do page $N | grep -qE "✖ (Invio non riuscito|Il server non ha risposto)" && break; sleep 1; done
is "the page says that it did not get there" "$(page $N | grep -cE "✖ (Invio non riuscito|Il server non ha risposto)")" 1
echo 500 > "$tmp/code"; ip -n "$f" link set fw up
soon "WAN back" in /in "WAN tornata"
soon "tried again" wan /news "WAN persa"
echo 200 > "$tmp/code"
soon "the outage is told afterwards" wan /news "WAN tornata"
soon "the problem is over" wan /news "Risolto: Interfacce"
is "Matrix: an attempt again has the same id and the same text" "$(jq -s '[.[] | select(.how == "PUT")] | group_by(.path) | all(map(.body) | unique | length == 1)' "$tmp/wan")" true

# Secrets, and what a proposal can do.
state=$(api state; api state | jq -r '.config, .draft'); mcp=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_config","arguments":{}}}' | "$bin" mcp)
has "MCP sees the row" "$mcp" "$S/news"
for t in segreto1 segreto2; do
  hasnt "$t is not in the state" "$state" $t; hasnt "$t is not for MCP" "$mcp" $t; hasnt "$t is not on the page" "$(page $N)" $t
  hasnt "$t is not in the audit log" "$(cat "$tmp/audit.jsonl")" $t; hasnt "$t is not in the journal" "$(cat "$tmp/log")" $t
  is "$t is in one closed file" "$(grep -rl $t "$tmp" --include='*' --exclude=wan --exclude=out | xargs stat -c %a)" 600
done
is "in a closed folder" "$(stat -c %a "$tmp/notify")" 700
hasnt "no names of devices" "$(cat "$tmp/wan" "$tmp/in")" nas
has "the test is in the audit log" "$(cat "$tmp/audit.jsonl")" "Notifica di prova verso 10.91.0.2:8090: inviata"
hasnt "the audit log does not name the topic" "$(cat "$tmp/audit.jsonl")" "/news"
touch "$tmp/hold"; for _ in $(seq 200); do [ -e "$tmp/held" ] && break; sleep 0.1; done
row kind=ntfy "url=$S/tardi" what=wan >/dev/null; token "$S/tardi" tk_segreto4 >/dev/null; sleep 4
has "a token saved while the old ones are cleaned up stays" "$(grep -rh . "$tmp/notify")" tk_segreto4
api propose "${J[@]}" -d "{\"notify\":[{\"url\":\"$S/moved\"},{\"url\":\"$S/ladro\"},{\"url\":\"$S/slow\"}]}" >/dev/null
is "a proposal with another address" "$(try "$S/ladro")" 303
is "does not take the token along" "$(jq -r 'select(.path == "/ladro") | .auth' "$tmp/wan")" null
token "$S/moved" tk_segreto3 >/dev/null
is "a redirect is an error" "$(try "$S/moved")" 400
is "and nobody follows it" "$(jq -r 'select(.path == "/elsewhere") | .path' "$tmp/wan")" ""
try "$S/slow" > "$tmp/slow" & t=$!; sleep 0.5; start=$(date +%s%N)
api state >/dev/null; post /firewall/settings do=row-save lan_default=accept >/dev/null
is "a server that never answers holds nobody up" "$((($(date +%s%N) - start) / 1000000000 < 3))" 1
wait $t; is "and has 15 seconds" "$(cat "$tmp/slow")" 400
code $U/ >/dev/null; post / do=apply "seen=$(field seen)" >/dev/null; confirm
for _ in $(seq 40); do [ "$(ls "$tmp/notify" | wc -l)" = 1 ] && break; sleep 1; done
is "the tokens of rows that are gone are gone" "$(grep -rh . "$tmp/notify")" tk_segreto3
is "forget a token" "$(post $N do=forget "url=$S/moved"; ls "$tmp/notify")" 303
