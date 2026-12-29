# Lists so long, or a machine so slow, that nft needs too much time to read every address of every alias.
mkdir "$tmp/slow"
printf '#!/bin/sh\ncase "$*" in *"-t list table"*) ;; *"list table"*) sleep 6 ;; esac\nexec %s "$@"\n' "$(command -v nft)" > "$tmp/slow/nft"; chmod +x "$tmp/slow/nft"
PATH=$tmp/slow:$PATH gui
is "compliance opens" "$(code $U/system/compliance)" 200
has "compliance does not call loaded rules missing" "$(cat "$tmp/out")" "Le regole sono caricate"
