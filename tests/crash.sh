# What Linux refuses, what hangs, what a crash leaves behind: rules that nobody confirmed never stay.
export SLOPWALL_CONFIRM_SECONDS=2 tmp; mkdir "$tmp/bin"; PATH=$tmp/bin:$PATH
real() { PATH=${PATH#*:} command -v "$1"; }
fake() { printf '#!/bin/sh\n%s\nexec %s "$@"\n' "$2" "$(real "$1")" > "$tmp/bin/$1"; chmod +x "$tmp/bin/$1"; }
gui

# In a namespace this limit belongs to the host, so Linux refuses it. The rules are in the kernel by then.
is "a limit that Linux refuses" "$(code "${J[@]}" -d "{\"chaos\":0,\"max_states\":5000,\"forwards\":[$F]}" $U/api/apply)" 400
deny "a limit that Linux refuses: the rest of that config is gone too" "$w" 10.91.0.1 8080

# The host lets us change it: a file stands in for the limit.
echo 262144 > "$tmp/max"; kill -9 "$pid"; wait "$pid" 2>/dev/null || true
ip netns exec "$f" sh -c "mount --bind $tmp/max /proc/sys/net/netfilter/nf_conntrack_max; exec $bin gui $tmp/s.json" 2>>"$tmp/log" & pid=$!; sleep 1
apply '{"chaos":0,"max_states":5000}'
is "a limit on connections" "$(cat "$tmp/max")" 5000
sleep 2.5
is "not confirmed: the limit of before returns" "$(cat "$tmp/max")" 262144

# tc hangs once: the engine must not wait for it with unconfirmed rules in the kernel.
fake tc '[ -e "$tmp/hung" ] || { touch "$tmp/hung"; sleep 300; }'
is "a command that hangs" "$(code -m 60 "${J[@]}" -d "$C" $U/api/apply)" 400
has "a command that hangs: says which one" "$(cat "$tmp/out")" "tc: nessuna risposta"
deny "a command that hangs: its config is gone" "$w" 10.91.0.1 8080
