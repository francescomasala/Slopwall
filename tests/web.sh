# What a hostile page, two tabs and a double click can do to the web side.
SLOPWALL_CONFIRM_SECONDS=30 gui
R=/firewall/rules
for a in "$U/" "$U/live/ports" "$U/style.css" "$U/api/state" "$U/nowhere" "-H Host:evil.example $U/" "-X PUT $U/api/apply" "$U/cerca?q=lobby:+licenza" "-H Origin:$U -d do=download $U/system/config/backup"; do
  code -D "$tmp/head" $a >/dev/null
  has "nobody frames ${a/$U}" "$(cat "$tmp/head")" "frame-ancestors"
done

is "a line break in the address" "$(post "$R?iface=lan%0d%0aX-Evil:1" do=row-save "${rule443[@]}")" 303
is "it still leads back to the list" "$(code -D "$tmp/head" -H "Origin: $U" -d "do=$(code $U$R >/dev/null; button off)" "$U$R?iface=lan%26edit=new"; grep -i '^location' "$tmp/head" | cut -d# -f1 | tr -d '\r')" "303location: $R"

api propose "${J[@]}" -d '{"rules":[]}' >/dev/null
for _ in 1 2; do is "a double click, with spaces and a network that gets tidied" "$(post $R do=row-save "${rule443[@]/dst=10.91.0.2/dst= 10.91.0.2/24}")" 303; done
is "adds it once" "$(api state | jq '.draft.rules | length')" 1
code "$U$R?edit=0" >/dev/null; seen=$(grep -o 'name="seen" value="[^"]*' "$tmp/out" | tail -1 | sed 's/.*"//')
for _ in 1 2; do is "the same for an edit" "$(post $R do=row-save row=0 "seen=$seen" on=on "name=altro nome " action=drop iface=lan proto=tcp dst=10.91.0.2 port=443)" 303; done

code $U/ >/dev/null; seen=$(field seen)
api propose "${J[@]}" -d '{"chaos":3}' >/dev/null
is "an old page cannot throw away a proposal it never showed" "$(post / do=discard "seen=$seen") $(api state | jq -r .draft.chaos)" "400 3"
discard
is "a new one can" "$(api state | jq -r .draft.chaos)" 0

# Proposals keep coming while someone applies: what goes in force is what was sent, or nothing.
(while api propose "${J[@]}" -d "{\"forwards\":[$F]}"; do :; done >/dev/null 2>&1) & flood=$!
for _ in $(seq 40); do
  api apply "${J[@]}" -d '{"chaos":0}' >/dev/null 2>&1 || true
  if rules | grep -q 'dport 8080'; then kill $flood; bad "a proposal went in force without anyone applying it"; fi
done
kill $flood; wait $flood 2>/dev/null || true
ok "a proposal never rides on an apply"
api rollback "${J[@]}" -d '{}' >/dev/null

restart
apply '{"chaos":0}'; code $U/ >/dev/null; id=$(field id)
sleep 1; restart
apply "{\"chaos\":0,\"forwards\":[$F]}"
is "a page from before a restart cannot confirm other rules" "$(post / do=confirm "id=$id")" 400
hasnt "nothing was saved" "$(cat "$tmp/config.json")" 8080

# <img src="http://localhost:8080/..."> on any web page can send these.
for path in $(grep 'show: Grid' src/pages/mod.rs | grep -o 'path: "[^"]*' | cut -d'"' -f2); do
  is "an address nobody typed: $path" "$(code "$U$path?edit=new&iface=x")" 200
done

for n in 1 2 3; do
  python3 -I -c 'import json, sys; n = int(sys.argv[1]); print(json.dumps({"aliases": [{"name": f"a{i}", "content": "\n".join(f"10.{i}.{j // 250}.{j % 250 + 1}" for j in range(5000))} for i in range(n * 10)]}))' $n > "$tmp/big.json"
  is "a config full of addresses" "$(code "${J[@]}" -d "@$tmp/big.json" $U/api/propose)" 200
done
discard
is "its backup goes back in through the form" "$(code -H "Origin: $U" -d do=restore --data-urlencode "json@$tmp/big.json" $U/system/config/backup) $(api state | jq '.draft.aliases | length')" "303 30"
