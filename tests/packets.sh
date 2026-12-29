# What the ruleset does against what the pages say: nothing opens from the Internet unless a row says so.
S='"chaos":0,"ids":"off"'
as() { ip -n "$1" addr add "$2/24" dev e0 2>/dev/null || true; ip netns exec "$1" nc -z -w1 -s "$2" "$3" "$4" 2>/dev/null; }
d=sw$run-$part-d; ip netns add "$d"; trap 'ip netns pids "$d" | xargs -r kill 2>/dev/null; ip netns del "$d"; cleanup' EXIT
ip link add fd netns "$f" type veth peer name e0 netns "$d"; ip -n "$f" link set fd up; ip -n "$d" link set lo up; ip -n "$d" addr add 10.94.0.2/24 dev e0; ip -n "$d" link set e0 up; ip -n "$d" route add default via 10.94.0.1; listen "$d" 80; sleep 0.2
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

N='"chaos":0,"ids":"off","networks":[{"name":"dmz","port":"fd","addr":"10.94.0.1/24"}]'
apply "{$N,\"rules\":[{\"action\":\"accept\"}]}"
deny "pass to anywhere: not to another inside network" "$l" 10.94.0.2 80
apply "{$N,\"rules\":[{\"action\":\"accept\",\"dst\":\"8.8.8.8\",\"dst_not\":true}]}"
deny  "pass to anywhere but one address: not to another inside network either" "$l" 10.94.0.2 80
allow "pass to anywhere but one address: the Internet" "$l" 10.91.0.2 80
apply "{$N,\"rules\":[{\"action\":\"accept\",\"dst\":\"10.94.0.2\"}]}"
allow "a rule that names it opens another inside network" "$l" 10.94.0.2 80
