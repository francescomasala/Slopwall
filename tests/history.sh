# Audit log, SlopChain, backup, factory settings, wizard, ISO 27001 page.
export SLOPWALL_CONFIRM_SECONDS=5
H=/system/config/history B=/system/config/backup I=/system/compliance
fake() { printf '#!/bin/sh\n%s\n' "$2" > "$tmp/bin/$1"; chmod +x "$tmp/bin/$1"; }
mkdir "$tmp/bin"; export PATH=$tmp/bin:$PATH
fake sshd 'echo "PasswordAuthentication yes"; echo "permitrootlogin no"; echo "kbdinteractiveauthentication no"; echo "permitemptypasswords no"'
fake systemctl '[ "$1" != show ]' # no dnsmasq unit here
fake chronyc 'echo "C0000201,192.0.2.1,3,1798000000.1,0.0,0.0,0.0,0.0,0.0,0.0,0.1,0.1,64.0,Normal"'
gui
page() { code "$U$1" >/dev/null; cat "$tmp/out"; }
save() { # CONFIG REASON
  api propose "${J[@]}" -d "$1" >/dev/null; code $U/ >/dev/null
  post / do=apply "seen=$(field seen)" "why=$2" >/dev/null; code $U/ >/dev/null
  is "confirm: $2" "$(post / do=confirm "id=$(field id)")" 303
}
mined() { for _ in $(seq 100); do [ "$(grep -c . "$tmp/chain.jsonl" 2>/dev/null)" = "$1" ] && return; sleep 0.1; done; bad "block $1 was not mined"; }

has "no confirm yet" "$(page $H)" "Nessun blocco."
has "no copy yet" "$(page $I)" "Nessuna copia è mai stata scaricata."
save '{"scan_rate":31}' 'per il <b>nas'; mined 1
save "{\"rules\":[$R]}" ''; mined 2
deny "the rule of block 1 is in force" "$l" 10.91.0.2 443
save '{"scan_rate":33}' 'terza'; mined 3
out=$(page $H)
has "the chain is whole" "$out" "Catena integra."
has "reason, escaped" "$out" "per il &lt;b&gt;nas"
has "author" "$out" "<bdi>$(id -un)</bdi>"
has "no reason is said" "$out" "nessun motivo"
is "three configs kept" "$(ls "$tmp/history" | wc -l)" 3
sha=$(jq -r .config "$tmp/chain.jsonl" | head -1)
has "compare with what runs" "$(page "$H?blocco=0")" "<b>Toglie</b>"
is "bring block 0 back" "$(post $H "do=restore:$sha")" 303
deny "only in the draft" "$l" 10.91.0.2 443
code $U/ >/dev/null; post / do=apply "seen=$(field seen)" why=ritorno >/dev/null
allow "applied: the block of rule 443 is gone" "$l" 10.91.0.2 443
sleep 5.2
is "a path is not a block" "$(post $H "do=restore:../config")" 400

cp "$tmp/chain.jsonl" "$tmp/chain.good"
for n in 1 2 3; do for edit in 's/"nonce":/"nonce":1/' 's/"meme":"/"meme":"x/' 's/"time":1/"time":2/'; do
  sed "${n}$edit" "$tmp/chain.good" > "$tmp/chain.jsonl"
  has "chain, line $n, $edit" "$(page $H)" "Catena rotta alla riga $n di"
done; done
has "the ISO page sees the broken chain" "$(page $I)" "Lo storico è stato alterato alla riga 3."
cp "$tmp/chain.good" "$tmp/chain.jsonl"
echo ' ' >> "$tmp/history/$sha.json"
is "an edited old config is refused" "$(post $H "do=restore:$sha")" 400

is "download a copy" "$(post $B do=download)" 200
if cmp -s "$tmp/out" "$tmp/config.json"; then ok "the copy is what is saved"; else bad "the copy differs"; fi
is "paste a copy" "$(post $B do=restore 'json={"chaos":3}')" 303
has "the banner lists what it changes" "$(page $B)" "Caos (%): <bdi>0</bdi> → <bdi><b>3</b></bdi>"
is "paste garbage" "$(post $B do=restore 'json={"chaos":')" 400
is "paste something unknown" "$(post $B do=restore 'json={"regole":[]}')" 400
post / do=discard >/dev/null
is "factory settings" "$(post /system/config/defaults do=defaults)" 303
has "factory settings are in the draft only" "$(api state | jq -c '[.draft.chaos,.config.chaos]')" '["1","0"]'
W=(do=wizard lan_default=drop chaos=0 ids=ips "upstream=9.9.9.9 1.1.1.1" from=10.92.0.100 to=10.92.0.150 list=https://small.oisd.nl/domainswild2)
is "wizard" "$(post /system/config/wizard "${W[@]}")" 303
is "wizard twice" "$(post /system/config/wizard "${W[@]}")" 303
has "wizard: the draft" "$(api state | jq -c '.draft|[.lan_default,.ids,.dns.upstream,(.dhcp|length),.dhcp[0].to,(.blocklists|length)]')" '["drop","ips","9.9.9.9\n1.1.1.1",1,"10.92.0.150",1]'
is "wizard: a DNS server that is none" "$(post /system/config/wizard "${W[@]/9.9.9.9/9.9.9}")" 400
allow "the wizard applied nothing" "$l" 10.91.0.2 80
post / do=discard >/dev/null

out=$(page $I)
has "ISO: a product is not certified" "$out" "non è certificato ISO 27001 e nessun prodotto può esserlo"
has "ISO: default deny, asked to the kernel" "$out" "quello che nessuna regola permette viene bloccato"
has "ISO: chaos 0" "$out" "Il caos è a 0"
has "ISO: clock" "$out" "segue un server di rete"
has "ISO: SSH passwords" "$out" "SSH accetta le password."
has "ISO: management" "$out" "La gestione ha una rete sua: fm."
has "ISO: reasons" "$out" "Modifiche senza un motivo scritto: 1 su 3"
has "ISO: the copy is fresh" "$out" "dopo l'ultima modifica"
has "ISO: the saved config is the last block" "$out" "storico è integro. Blocchi: 3"
fake sshd 'exit 1'; fake chronyc 'echo "7F7F0101,,1,0,0,0,0,0,0,0,0,0,0,Normal"'
save '{"chaos":2}' 'più caos'; mined 4
ip netns exec "$f" nft add chain inet slopwall input '{ policy accept; }'
out=$(page $I)
has "ISO: chaos is never fine" "$out" "Caos al 2%"
has "ISO: a check that cannot run is not ok" "$out" "Controllo non eseguito: "
has "ISO: a clock that follows itself" "$out" "segue solo sé stesso"
has "ISO: accept by default" "$out" "o il criterio di base lascia passare"
is "ISO: report" "$(post $I do=report)" 200
has "report: who and why" "$(cat "$tmp/out")" "più caos"
echo ' ' >> "$tmp/config.json"
has "ISO: config edited by hand" "$(page $I)" "è cambiata fuori da slopwall"

A=/system/log/audit
has "audit: whole" "$(page $A)" "Registro integro."
hasnt "audit: filter" "$(page "$A?q=scaricata")" "Applicata"
cp "$tmp/audit.jsonl" "$tmp/audit.good"
for n in $(seq "$(wc -l < "$tmp/audit.good")"); do
  sed "${n}s/\"who\":\"/&x/" "$tmp/audit.good" > "$tmp/audit.jsonl"
  has "audit: edited line $n" "$(page $A)" "riga $n di audit.jsonl"
done
has "ISO: edited audit log" "$(page $I)" "Il registro è stato alterato: riga $n di audit.jsonl"
