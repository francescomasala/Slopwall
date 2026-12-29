//! The manual of docs/manuale.md, inside the GUI: one section per page of the menu, found by its title.
use crate::{gui::{Ctx, get, table}, pages::{MENU, fwlog::enc}};
use maud::{Html, html};

const TEXT: &str = include_str!("../../docs/manuale.md");

pub fn link(title: &str) -> String {
    format!("/help/manual?p={}", enc(title))
}

/// Level, title and text of every section.
fn sections() -> impl Iterator<Item = (usize, &'static str, &'static str)> {
    TEXT[1..].split("\n#").map(|s| {
        let (title, text) = s.split_once('\n').unwrap_or((s, ""));
        (1 + title.bytes().take_while(|b| *b == b'#').count(), title.trim_start_matches('#').trim(), text)
    })
}

/// `**bold**` and `` `code` ``. The name of a page in bold is a link to it.
fn words(text: &str) -> Html {
    let plain = |t: &str| html! { @for (n, part) in t.split('`').enumerate() { @if n % 2 == 1 { code { (part) } } @else { (part) } } };
    html! { @for (n, part) in text.split("**").enumerate() {
        @if n % 2 == 0 { (plain(part)) }
        @else if let Some(i) = MENU.iter().find(|i| i.title == part) { a href=(i.path) { (part) } }
        @else { b { (plain(part)) } }
    } }
}

/// What the manual uses of Markdown: paragraphs, lists with - or 1., tables. One line per item.
fn blocks(text: &str) -> Html {
    let items = |b: &str| html! { @for l in b.lines() { li { (words(l.split_once(' ').map_or(l, |x| x.1))) } } };
    let cells = |l: &str| l.trim_matches('|').split('|').map(|c| words(c.trim())).collect::<Vec<_>>();
    html! { @for b in text.split("\n\n").map(str::trim).filter(|b| !b.is_empty()) {
        @if b.starts_with("- ") { ul { (items(b)) } }
        @else if b.starts_with("1. ") { ol { (items(b)) } }
        @else if b.starts_with('|') {
            @let head: Vec<_> = b.lines().next().unwrap_or_default().trim_matches('|').split('|').map(str::trim).collect();
            (table(&head, &b.lines().skip(2).map(cells).collect::<Vec<_>>()))
        }
        @else { p { (words(b)) } }
    } }
}

pub fn page(cx: &Ctx) -> Html {
    let wanted = get(&cx.query, "p");
    let found = sections().find(|s| s.1 == wanted);
    html! {
        @if let Some((_, title, text)) = found { section.box {
            h2 { (title) }
            (blocks(text))
            p { @if let Some(i) = MENU.iter().find(|i| i.title == title) { a.button.main href=(i.path) { "Apri la pagina" } " " } a.button href=(cx.path) { "Tutto il manuale" } }
        } }
        @else {
            @if !wanted.is_empty() { p.warn { "Nel manuale non c'è un capitolo con questo nome." } }
            @for (level, title, text) in sections() {
                @if level == 1 { section.box { h2 { (title) } (blocks(text)) } }
                @else if level == 2 { section.box {
                    h2 { (title) } (blocks(text))
                    ul { @for (_, t, _) in sections().skip_while(|s| s.1 != title).skip(1).take_while(|s| s.0 == 3) { li { a href=(link(t)) { (t) } } } }
                } }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_page_has_its_section_and_the_manual_names_only_real_pages() {
        let titles: Vec<_> = sections().filter(|s| s.0 == 3).map(|s| s.1).collect();
        for i in MENU {
            assert_eq!(titles.iter().filter(|t| **t == i.title).count(), 1, "docs/manuale.md needs one section «### {}»", i.title);
        }
        for i in MENU { let top = i.title.split(": ").next().unwrap(); assert!(sections().any(|s| s.0 == 2 && s.1 == top), "docs/manuale.md: «## {top}»"); }
        let known = |t: &&str| MENU.iter().any(|i| i.title == *t);
        assert!(titles.iter().all(|t| known(t)), "{:?}", titles.iter().find(|t| !known(t)));
        for (_, title, text) in sections() {
            assert!(!text.trim().is_empty(), "{title} is empty");
            for name in text.split("**").skip(1).step_by(2).filter(|n| MENU.iter().any(|i| n.starts_with(&format!("{}: ", i.title.split(": ").next().unwrap())))) {
                assert!(known(&name), "{title}: there is no page «{name}»");
            }
        }
    }

    #[test]
    fn the_few_forms_become_html() {
        let page = blocks("Uno `x<y` e **due**.\n\n- a\n- **Lobby: Cruscotto**\n\n1. b\n2. c\n\n| K | V |\n|---|---|\n| d | **e** |").into_string();
        for part in ["<p>Uno <code>x&lt;y</code> e <b>due</b>.</p>", "<ul><li>a</li><li><a href=\"/\">Lobby: Cruscotto</a></li></ul>", "<ol><li>b</li><li>c</li></ol>", "<th scope=\"col\">V</th>", "<td><b>e</b></td>"] {
            assert!(page.contains(part), "{part}: {page}");
        }
        assert_eq!(page.matches("<tr>").count(), 2);
    }
}
