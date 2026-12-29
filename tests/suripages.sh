# The pages of Suricata: hostile alerts, switching a rule off, collections. Needs python3, and suricata for the examples.
mkdir -p "$tmp/suricata/run"
url=$(grep -o 'https://[^"]*' src/rulesets.rs | head -1)
sid() { grep -o "off:[0-9]*" <<<"$1" | sort -u | tr '\n' ' '; }
python3 - "$tmp/suricata/run/eve.json" <<'P'
import json, sys
def alert(second, sid, priority, action, text, src): return json.dumps({"timestamp": f"2026-12-29T14:10:0{second}.123456+0100", "event_type": "alert", "src_ip": src, "src_port": 4000, "dest_ip": "10.91.0.2", "dest_port": 80,
    "proto": "TCP", "app_proto": "http", "alert": {"action": action, "signature_id": sid, "signature": text, "category": "<i>prova</i>", "severity": priority}})
open(sys.argv[1], "w").write("\n".join([alert(1, 2000001, 1, "blocked", "cattivo", "10.92.0.31"), alert(2, 2000002, 3, "allowed", "<script>x</script>" + "A" * 5000, "<b>1</b>"), '{"event_type":"alert"}', '{"rotto']))
P
printf 'alert tcp any any -> any any (msg:"mia"; rev:1; sid:4030001;)\n# %s\nalert tcp any any -> any any (msg:"cattivo"; rev:3; sid:2000001;)\nalert tcp any any -> any any (msg:"altro"; rev:1; sid:2000002;)\n' "$url" > "$tmp/suricata/slopwall.rules"
gui
code "$U/live/suricata" >/dev/null; page=$(cat "$tmp/out")
has "alert: time" "$page" "29/12/2026 14:10:01"
has "alert: dropped" "$page" "Scartato"
has "alert: only recorded" "$page" "Avvisato"
for bad in '<script' '<b>1' '<i>prova' AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA; do hasnt "alert: no ${bad:0:12}" "$page" "$bad"; done
is "filter by priority" "$(code "$U/live/suricata?priority=1"; sid "$(cat "$tmp/out")")" "200off:2000001 "
is "filter by text" "$(code "$U/live/suricata?text=2000002"; sid "$(cat "$tmp/out")")" "200off:2000002 "
is "filter by address" "$(code "$U/live/suricata?addr=10.92.0.31"; sid "$(cat "$tmp/out")")" "200off:2000001 "
draft() { api state | python3 -c "import json,sys; d=json.load(sys.stdin)['draft']; print($1)"; }
is "switch a rule off" "$(post /services/suricata/alerts do=off:2000001; post /services/suricata/alerts do=off:2000001)" 303303
is "it becomes one row, off, with its text" "$(draft '[(r["on"], r["name"], "rev:3" in r["rule"]) for r in d["sigs"]]')" "[(False, 'cattivo', True)]"
code "$U/live/suricata" >/dev/null; has "the page knows" "$(cat "$tmp/out")" "Spenta nella bozza"
is "a rule that is not in use" "$(post /services/suricata/alerts do=off:77)" 400
all=$(draft 'len(d["rulesets"])')
api propose "${J[@]}" -d '{"rulesets":[]}' >/dev/null
is "add the free collections" "$(post /services/suricata/rulesets do=add; post /services/suricata/rulesets do=add; draft 'len(d["rulesets"])')" "303303$all"
if command -v suricata >/dev/null; then
  grep -oP '^\s+r#"\K(alert|drop) .*(?="#)' src/pages/suricata.rs > "$tmp/examples.rules"
  is "two examples" "$(wc -l < "$tmp/examples.rules")" 2
  if suricata -T --user root --group root -S "$tmp/examples.rules" -l "$tmp" --init-errors-fatal >"$tmp/log" 2>&1; then ok "Suricata takes the examples"; else bad "Suricata takes the examples"; fi
else echo "skip suripages: suricata is not installed"; fi
