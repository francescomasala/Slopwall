# What the ruleset does against what the pages say: nothing opens from the Internet unless a row says so.
S='"chaos":0,"ids":"off"'
as() { ip -n "$1" addr add "$2/24" dev e0 2>/dev/null || true; ip netns exec "$1" nc -z -w1 -s "$2" "$3" "$4" 2>/dev/null; }
gui
V='"vips":[{"iface":"wan","addr":"10.91.0.10/32"}],"onetoone":[{"ext":"10.91.0.10","int":"10.92.0.2"}]'
apply "{$S,$V}"
deny  "one-to-one: closed without a WAN rule" "$w" 10.91.0.10 80
apply "{$S,$V,\"rules\":[{\"iface\":\"wan\",\"action\":\"accept\",\"proto\":\"tcp\",\"dst\":\"10.92.0.2\",\"port\":\"80\"}]}"
allow "one-to-one: a WAN rule opens it" "$w" 10.91.0.10 80
apply "{$S,$V,\"forwards\":[$F]}"
allow "one-to-one: port forwards still work" "$w" 10.91.0.1 8080
allow "one-to-one: also on the public address of the host" "$w" 10.91.0.10 8080
deny  "one-to-one: and open nothing else" "$w" 10.91.0.10 80

apply "{$S,\"rules\":[{\"iface\":\"any\",\"action\":\"accept\",\"dst\":\"10.92.0.77\",\"dst_not\":true}]}"
deny "floating pass with an inverted destination: not from the WAN" "$w" 10.92.0.2 80
apply "{$S,\"rules\":[{\"iface\":\"any\",\"action\":\"accept\",\"dst\":\"10.92.0.2\"}]}"
deny "floating pass towards a server: not from the WAN" "$w" 10.92.0.2 80
apply "{$S,\"rules\":[{\"iface\":\"any\",\"action\":\"accept\",\"dst\":\"firewall\"}]}"
deny  "floating pass towards the firewall: not from the WAN" "$w" 10.91.0.1 22
deny  "floating pass towards the firewall: from MGMT only SSH" "$m" 10.93.0.1 53
allow "floating pass towards the firewall: from the LAN" "$l" 10.92.0.1 22
