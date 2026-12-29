# Bandwidth limits, measured by whoever receives. Needs python3.
export SLOPWALL_CONFIRM_SECONDS=5
cat > "$tmp/speed.py" <<'PY'
import socket, struct, sys, threading, time
SECS = 1.5
def tune(s): # a small buffer and a hard close: nothing is left in the pipe for the next measure
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
def fill(s):
    end = time.time() + SECS + 1
    try:
        while time.time() < end: s.send(b"x" * 16384)
    except OSError: pass
def drain(s): # Mbit/s, after the first burst
    start, n = time.time() + .5, 0
    while (now := time.time()) < start + SECS:
        n += len(s.recv(1 << 20)) * (now > start)
    return n * 8 / SECS / 1e6
def serve(s):
    tune(s)
    if s.recv(1) == b"d": fill(s)
    else: s.sendall(b"%.1f" % drain(s)); time.sleep(.2)
    s.close()
def listen(port):
    srv = socket.create_server(("", int(port)))
    while True: threading.Thread(target=serve, args=[srv.accept()[0]], daemon=True).start()
if sys.argv[1] == "serve":
    for port in sys.argv[2:]: threading.Thread(target=listen, args=[port]).start()
else:
    s = socket.create_connection((sys.argv[2], int(sys.argv[3])), 5); tune(s); s.sendall(sys.argv[1].encode())
    if sys.argv[1] == "d": print("%.1f" % drain(s))
    else: threading.Thread(target=fill, args=[s], daemon=True).start(); print(s.recv(20).decode())
PY
speed() { ip netns exec "$l" python3 "$tmp/speed.py" "$1" 10.91.0.2 "$2"; }
between() { if awk "BEGIN { exit !($2 >= $3 && $2 <= $4) }"; then ok "$1 ($2 Mbit/s)"; else bad "$1: $2 Mbit/s, want $3 to $4"; fi; }
queues() { ip netns exec "$f" tc qdisc show; }
sent() { ip netns exec "$f" tc -s class show dev "$1" | awk '/Sent/ { print $2; exit }'; }
# conf DOWN UP SOURCE [more JSON]
conf() { echo "{\"lan_default\":\"accept\",\"chaos\":0,\"pipes\":[{\"name\":\"fermo\"},{\"name\":\"lento\",\"down\":$1,\"up\":$2}],\"shaper\":[{\"name\":\"x\",\"proto\":\"tcp\",\"src\":\"$3\",\"port\":\"5001\",\"pipe\":\"lento\"}],\"aliases\":[{\"name\":\"pc\",\"kind\":\"mac\",\"content\":\"$mac\"}]${4:-}}"; }
mac=$(ip -n "$l" -j link show e0 | grep -o '"address":"[^"]*' | cut -d'"' -f4)
ip netns exec "$w" python3 "$tmp/speed.py" serve 5001 5002 & sleep 0.3
ip netns exec "$f" tc qdisc add dev fm root handle 7: htb # somebody else's

gui
hasnt "no pipes: no queue of ours" "$(queues)" 40c3
free=$(speed d 5001)

apply "$(conf 5 5 10.92.0.0/24)"
has "a pipe makes a queue" "$(queues)" "htb 40c3: dev fw root"
sleep 5.3
hasnt "not confirmed: the queue goes away" "$(queues)" 40c3

apply "$(conf 5 5 10.92.0.0/24)"; confirm
for way in d u; do # at the same time: a full pipe must not hold up the rest
  speed $way 5001 > "$tmp/slow" & job=$!; fast=$(speed $way 5002); wait $job
  between "$way: in a 5 Mbit pipe" "$(cat "$tmp/slow")" 4 5.5
  between "$way: outside, while the pipe is full" "$fast" 100 1e6
done

down=$(sent fl) up=$(sent fw)
[ "$down" -gt 900000 ] && [ "$up" -gt 900000 ] && ok "both directions are counted" || bad "counters: $down $up"
apply "$(conf 5 5 10.92.0.0/24 ",\"rules\":[$R]")"; confirm
[ "$(sent fl)" -ge "$down" ] && [ "$(sent fw)" -ge "$up" ] && ok "another change leaves the counters alone" || bad "counters went back"
restart
[ "$(sent fl)" -ge "$down" ] && [ "$(sent fw)" -ge "$up" ] && ok "a restart leaves the counters alone" || bad "counters went back"
is "status page" "$(code $U/firewall/shaper/status)" 200
page=$(cat "$tmp/out")
for x in "<b>lento</b>" "40c3:2" "5 Mbit/s" "Upload" "Download" "nessuna regola attiva usa: <b>fermo</b>"; do has "status page shows $x" "$page" "$x"; done

apply "$(conf 5 20 pc)"; confirm
between "a device by MAC: download" "$(speed d 5001)" 4 5.5
between "a device by MAC: upload, new limit" "$(speed u 5001)" 16 22

apply '{"lan_default":"accept","chaos":0,"rules":[],"forwards":[],"pipes":[],"shaper":[]}'; confirm
hasnt "no pipes: the queues are gone" "$(queues)" 40c3
has "somebody else's queue is still there" "$(queues)" "htb 7: dev fm root"
between "full speed again" "$(speed d 5001)" 100 1e6

ip netns exec "$f" tc qdisc add dev fw root handle 7: htb
is "a queue of somebody else is not replaced" "$(code "${J[@]}" -d "$(conf 5 5 pc)" $U/api/apply)" 400
has "and the error says where" "$(cat "$tmp/out")" "fw: il limite di banda non entra in funzione"
hasnt "and nothing stays behind" "$(queues)" 40c3
echo "     (without pipes: $free Mbit/s)"
