# What a hostile page, two tabs and a double click can do to the web side.
SLOPWALL_CONFIRM_SECONDS=30 gui
R=/firewall/rules
for a in "$U/" "$U/live/ports" "$U/style.css" "$U/api/state" "$U/nowhere" "-H Host:evil.example $U/" "-X PUT $U/api/apply" "$U/cerca?q=lobby:+licenza" "-H Origin:$U -d do=download $U/system/config/backup"; do
  code -D "$tmp/head" $a >/dev/null
  has "nobody frames ${a/$U}" "$(cat "$tmp/head")" "frame-ancestors"
done
