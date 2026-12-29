# Style sheet and fonts come out of the binary, and the browser may keep them. Pages it may not.
gui
is "a page" "$(code -D "$tmp/head" $U/)" 200
has "pages are never kept" "$(cat "$tmp/head")" no-store
sheet=$(grep -o '/style.css?[0-9a-f]*' "$tmp/out")
is "its style sheet" "$(code -D "$tmp/head" "$U$sheet")" 200
has "the style sheet is kept" "$(cat "$tmp/head")" immutable
hasnt "nothing comes from another site" "$(cat "$tmp/out")" "//"
fonts=$(grep -o 'src: url([^)]*' "$tmp/out" | cut -d'(' -f2)
is "two fonts" "$(wc -w <<<"$fonts")" 2
for font in $fonts; do is "font $font" "$(code "$U/$font") $(head -c4 "$tmp/out")" "200 wOF2"; done
code $U/live/traffic >/dev/null; hasnt "keyboard: a live frame is one stop, not a trap" "$(cat "$tmp/out")" "tabindex"
code $U/ >/dev/null; has "keyboard: a way past the menu" "$(cat "$tmp/out")" 'href="#main"'
