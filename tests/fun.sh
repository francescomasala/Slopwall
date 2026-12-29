# The Oracle with real blocked packets, the look of the congress, two SlopChains compared.
O=/firewall/log/oracle H=/system/config/history
page() { code "$U$1" >/dev/null; cat "$tmp/out"; }
soon() { for _ in $(seq 30); do page "$2" | grep -qF -- "$3" && break; sleep 0.1; done; has "$1" "$(cat "$tmp/out")" "$3"; }
# The link of the newest packet that matches a filter.
ask() { page "/live/log?$1" | grep -o "$O?[^\"]*" | head -1 | sed 's/&amp;/\&/g'; }
gui

has "Oracle: nobody waiting" "$(page $O)" "Niente da mostrare."
can "$w" 10.91.0.1 23 || true
soon "a blocked packet has its link" "/live/log?port=23" "$O?esito=drop&amp;regola=wan%5Fdrop"
out=$(page "$(ask port=23)")
has "WAN: nobody asked for it" "$out" "Nessuna regola lo ha fermato"
has "WAN: the trap port" "$out" "In modalità IDS finisce tra gli allarmi"
has "WAN: what the port is" "$out" "Telnet: accesso remoto in chiaro"
has "WAN: where from" "$out" "Internet (fw)"
has "WAN: where to" "$out" "il firewall stesso"
has "a horoscope too" "$out" "ascendente"
sign() { grep -o '<p class="sign">[^<]*' "$tmp/out"; }
a=$(sign); page "$(ask port=23)" >/dev/null; is "same packet, same sign" "$(sign)" "$a"
has "the overview has links" "$(page /firewall/log/overview)" "$O?esito=drop"

apply "{\"lan_default\":\"accept\",\"chaos\":0,\"ids\":\"ips\",\"rules\":[${R/\"action\"/\"log\":true,\"action\"}]}"
deny "the rule blocks" "$l" 10.91.0.2 443
soon "the rule has a link" "/live/log?port=443" "regola=r0"
link=$(ask port=443); out=$(page "$link")
has "rule: its name, escaped" "$out" 'una delle tue regole: <bdi>Regola 1: x&quot; accept</bdi>'
has "rule: what it says" "$out" "Azione <bdi><b>Blocca</b></bdi>"
has "rule: the port" "$out" "HTTPS: siti web cifrati"
has "rule: from the LAN" "$out" "la rete lan (fl)"
has "IPS: the trap bans" "$(page "$(ask port=23)")" "viene bandito per 60 minuti"
apply "{\"chaos\":0,\"rules\":[{\"name\":\"zufolo\",\"action\":\"drop\",\"port\":1,\"proto\":\"tcp\"}]}"
out=$(page "$link")
has "another rule has that number now: said" "$out" "non è più quella di allora"
hasnt "and not blamed" "$out" "Regola 1: zufolo"
apply '{"chaos":0,"rules":[{"action":"drop","log":true,"iface":"lan","port":443,"proto":"tcp"}]}'
deny "a rule without a name blocks" "$l" 10.91.0.2 443
soon "and has a link" "/live/log?port=443" "Regola 1</bdi>"
bare=$(ask port=443)
has "a rule without a name" "$(page "$bare")" "Lo ha fermato una delle tue regole"
has "off is not always enough" "$(cat "$tmp/out")" "spegnerla non basta"
apply '{"chaos":0,"rules":[{"action":"drop","log":true,"iface":"lan","port":25,"proto":"tcp"}]}'
has "another one without a name is not blamed" "$(page "$bare")" "non è più quella di allora"
for to in $(page "$(sed 's/regola=[^&]*/regola=zufolo/' <<<"$link")" | grep -o 'href="/[^"?]*' | cut -d'"' -f2 | sort -u); do is "Oracle links to $to" "$(code "$U$to")" 200; done
has "Oracle: only what is logged" "$(page $O)" "«Registra»"
hasnt "Oracle takes a changed port" "$(page "$(sed 's/dport=443/dport=80/' <<<"$link")")" "non capisce"
for bad in "da=%3Cb%3Eciao" "regola=%3Cscript%3E" "esito=accept" "flag=pippo" "dport=99999" "in=a%20b%3Cb%3E" "ora=-1"; do
  out=$(page "$O?${bad}&$(cut -d'?' -f2 <<<"$link" | sed "s/\(^\|&\)${bad%%=*}=[^&]*//")")
  has "Oracle refuses $bad" "$out" "non capisce questo indirizzo"
  hasnt "and does not repeat it" "$out" "<b>ciao"
done
is "a date at the end of time" "$(code "$U$(sed 's/ora=[0-9]*/ora=18446744073709551615/' <<<"$link")")" 200
api rollback "${J[@]}" -d '{}' >/dev/null

look() { page / | grep -c '<body class="congress"' || true; }
for mode in always:1 never:0; do
  apply "{\"chaos\":0,\"congress\":\"${mode%:*}\"}"
  is "congress ${mode%:*}" "$(look)" "${mode#*:}"
  is "congress ${mode%:*}: the frames too" "$(page /live/states | grep -c 'congress' || true)" "${mode#*:}"
done
apply '{"chaos":0,"congress":"always"}'; has "congress: a line with the day" "$(page /)" '<p class="today"><b>'
apply '{"chaos":0}'
case $(date +%m%d) in 122[6-9]|123[01]) want=1;; *) want=0;; esac
is "congress by the clock, today" "$(look)" $want
is "a mode that does not exist" "$(code "${J[@]}" -d '{"congress":"forse"}' $U/api/propose)" 400
api rollback "${J[@]}" -d '{}' >/dev/null

mined() { for _ in $(seq 100); do [ "$(grep -c . "$tmp/chain.jsonl" 2>/dev/null)" = "$1" ] && return; sleep 0.1; done; bad "block $1 was not mined"; }
grow() { apply "{\"chaos\":0,\"scan_rate\":$1}"; confirm; mined "$2"; }
duel() { post $H do=duel "chain@$1"; }
is "an empty chain can be downloaded" "$(post $H do=chain) $(wc -c < "$tmp/out")" "200 0"
grow 31 1; grow 32 2; cp "$tmp/chain.jsonl" "$tmp/theirs"; rm "$tmp/chain.jsonl" # that was the other firewall
grow 41 1
is "download the chain" "$(post $H do=chain)" 200
if cmp -s "$tmp/out" "$tmp/chain.jsonl"; then ok "it is the file"; else bad "the download differs"; fi
cp "$tmp/chain.jsonl" "$tmp/ours"
is "a longer one" "$(duel "$tmp/theirs")" 200; out=$(cat "$tmp/out")
has "it wins" "$out" "Vince l'altra catena"
has "its memes are the true ones" "$out" "I meme veri sono i suoi"
has "they never met" "$out" "diverse dal primo blocco"
grow 42 2; duel "$tmp/theirs" >/dev/null; has "same length" "$(cat "$tmp/out")" "Pareggio"
grow 43 3; duel "$tmp/theirs" >/dev/null; has "now ours wins" "$(cat "$tmp/out")" "Vince la tua catena"
duel "$tmp/ours" >/dev/null; has "an old copy of ours" "$(cat "$tmp/out")" "nessuno lo ha riscritto"
cp "$tmp/chain.jsonl" "$tmp/ours"; head -n 2 "$tmp/ours" > "$tmp/chain.jsonl"
duel "$tmp/ours" >/dev/null; has "blocks cut from our end show" "$(cat "$tmp/out")" "con 1 blocco in più alla fine"
cp "$tmp/ours" "$tmp/chain.jsonl"
sed '2s/"meme":"/&<b>falso/' "$tmp/theirs" > "$tmp/forged"
is "a forged one" "$(duel "$tmp/forged")" 200; out=$(cat "$tmp/out")
has "is out" "$out" "il primo errore è alla riga 2"
hasnt "its text is not shown" "$out" "falso"
printf '<script>\n\0\377' > "$tmp/junk"; is "junk" "$(duel "$tmp/junk")" 200; hasnt "junk is not shown" "$(cat "$tmp/out")" "<script"
is "nothing" "$(post $H do=duel chain=)" 400
head -c 5000000 /dev/zero | tr '\0' x > "$tmp/big"; is "too big" "$(duel "$tmp/big")" 400
has "too big: says so" "$(cat "$tmp/out")" "il massimo è 4 MB"
if cmp -s "$tmp/ours" "$tmp/chain.jsonl"; then ok "our chain never changed"; else bad "our chain changed"; fi
