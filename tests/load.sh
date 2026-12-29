# Lists so long, or a machine so slow, that nft needs too much time to read every address of every alias.
mkdir "$tmp/slow"
printf '#!/bin/sh\necho "$*" >> "%s/nft.log"\ncase "$*" in *"-t list table"*) ;; *"list table"*) sleep 6 ;; esac\nexec %s "$@"\n' "$tmp" "$(command -v nft)" > "$tmp/slow/nft"; chmod +x "$tmp/slow/nft"
PATH=$tmp/slow:$PATH gui
is "compliance opens" "$(code $U/system/compliance)" 200
has "compliance does not call loaded rules missing" "$(cat "$tmp/out")" "Le regole sono caricate"
: > "$tmp/nft.log"; code $U/live/alerts >/dev/null
has "alerts read the traps" "$(cat "$tmp/nft.log")" "list set inet slopwall honeypot"
hasnt "alerts do not read all the rules every ten seconds" "$(cat "$tmp/nft.log")" "list table"
c=(); for _ in $(seq 60); do curl -s -o /dev/null --unix-socket "$tmp/gui.sock" $U/api/state & c+=($!); done; wait "${c[@]}"
is "sixty requests at once do not leave a heap for every thread" "$(awk '/VmSize/ { print ($2 > 1000000) }' "/proc/$pid/status")" 0
