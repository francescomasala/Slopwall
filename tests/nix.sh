# The key "initial" that the NixOS module writes in the settings: in force until someone confirms a config.
with() { echo "{\"wan\":\"fw\",\"lan\":\"fl\",\"mgmt\":\"fm\",\"leases\":\"$tmp/leases\",\"initial\":$1}" > "$tmp/s.json"; }
rm "$tmp/config.json"
with '{"chaos":0,"lan_default":"drop"}'; gui
deny  "initial config: in force" "$l" 10.91.0.2 80
hasnt "initial config: nothing to complain about" "$(cat "$tmp/log")" "unusable"
apply "$C"; confirm; restart
allow "a confirmed config replaces it" "$l" 10.91.0.2 80
echo '{broken' > "$tmp/config.json"; restart
deny  "broken saved config: the initial one returns" "$l" 10.91.0.2 80
rm "$tmp/config.json"; with '{"chaos":0,"rulez":[]}'; restart
allow "unusable initial config: LAN works with the defaults" "$l" 10.91.0.2 80
deny  "unusable initial config: still firewalled" "$w" 10.91.0.1 22
has   "unusable initial config: the log says so" "$(cat "$tmp/log")" "rulez"
