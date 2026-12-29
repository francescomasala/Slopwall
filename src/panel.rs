//! The box, drawn: a small appliance after a night at the congress, with the live state of every port.
//! State never depends on colour: a linked port has a plug in it and says "▲", a dead one is an empty hole with a cobweb and says "▼ giù".
use maud::{html, Html};

pub struct Port {
    pub name: String,
    pub label: String,
    pub role: String,
    pub up: bool,
    pub speed: Option<u32>,
    pub busy: bool,
}

const TOP: usize = 128; // room for what people left on the box
const CELL: (usize, usize) = (92, 114);

/// Names reach this page from outside: no control characters, nothing invisible, nothing that turns the text around.
fn clean(s: &str) -> String {
    let hidden = |c: char| c.is_control() || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    s.chars().filter(|&c| !hidden(c)).take(80).collect::<String>().trim().to_string()
}

/// One line of text that stays in its place: squeezed to `width` when longer than `max` letters, cut at twice that.
fn line(class: &str, x: i32, y: i32, max: usize, width: usize, s: &str) -> Html {
    // In half letters: capitals take a bit more room, Chinese or emoji take double
    let size = |s: &str| s.chars().map(|c| if c >= '\u{1100}' { 4 } else if c.is_uppercase() { 3 } else { 2 }).sum::<usize>();
    let mut text = s.to_string();
    if size(s) > max * 4 {
        while size(&text) > max * 4 - 2 { text.pop(); }
        text.push('…');
    }
    html! { text class=(class) x=(x) y=(y) textLength=[(size(s) > max * 2).then_some(width)] lengthAdjust="spacingAndGlyphs" { (text) } }
}

fn speed(p: &Port) -> Option<String> {
    // The kernel says 0 or -1 when it does not know
    let m = p.speed.filter(|&m| p.up && m != 0 && m != u32::MAX)?;
    Some(if m < 1000 { format!("{m} Mb/s") } else { format!("{} Gb/s", f64::from(m) / 1000.0).replace('.', ",") })
}

fn port(p: &Port, i: usize, x: usize, y: usize) -> Html {
    let (name, label, role, speed) = (clean(&p.name), clean(&p.label), clean(&p.role), speed(p));
    let label = if label == name { String::new() } else { label };
    let title = format!(
        "Porta {}: {}, {}{}",
        if label.is_empty() { name.clone() } else { format!("{label} ({name})") },
        if role.is_empty() { "nessun ruolo".into() } else { format!("ruolo {role}") },
        if p.up { format!("collegata, {}", speed.as_deref().unwrap_or("velocità sconosciuta")) } else { "scollegata".into() },
        if p.up && p.busy { ", traffico in corso" } else { "" },
    );
    let cable = ["#f472b6", "#38bdf8", "#facc15", "#4ade80", "#fb923c"][i % 5];
    html! {
        svg x=(x) y=(y) width=(CELL.0) height=(CELL.1) {
            g role="img" {
                title { (title) }
                rect x="3" y="3" width="86" height="108" rx="4" fill="#e4dcf0" stroke="#1e0b3b" {}
                (line("pn-label", 8, 18, 3, 28, &label))
                (line("pn-state pn-end", 85, 17, 8, 50, &if p.up { format!("▲ {}", speed.as_deref().unwrap_or("su")) } else { "▼ giù".into() }))
                use href="#pn-hole" {}
                @if p.up {
                    path d="M46 48 Q46 66 50 84" fill="none" stroke="#1e0b3b" stroke-width="15" {}
                    path d="M46 48 Q46 66 50 84" fill="none" stroke=(cable) stroke-width="11" {}
                    rect x="28" y="30" width="36" height="28" rx="4" fill=(cable) stroke="#1e0b3b" stroke-width="2" {}
                    path d="M38 58v8h16v-8M33 36h26M33 41h26" fill="none" stroke="#1e0b3b" stroke-width="2" {}
                    circle cx="46" cy="49" r="5" fill="#1e0b3b" {}
                } @else {
                    use href="#pn-web" {}
                    @if i.is_multiple_of(3) { use class="pn-spider" href="#pn-spider" {} }
                }
                // Link light: full when linked, an empty ring when not. Traffic light: two arrows.
                circle cx="11" cy="64" r="4.5" fill=(if p.up { "#16a34a" } else { "none" }) stroke="#1e0b3b" stroke-width="1.5" {}
                @if p.up && p.busy { path.pn-busy d="M78 66V46M75 50l3-5 3 5M85 44v20M82 60l3 5 3-5" fill="none" stroke="#a80038" stroke-width="2" {} }
                path d="M8 76l3 3-3 3 3 3-3 3 3 4h70l3-4-3-3 3-3-3-3 3-3-3-3H11z" fill=(if role.is_empty() { "#c9bfdc" } else { "#ffe14d" }) stroke="#6b5500" transform=(format!("rotate({} 46 84)", [-3, 2, -1, 3][i % 4])) {}
                (line("pn-role", 46, 89, 8, 66, if role.is_empty() { "—" } else { &role }))
                (line("pn-name", 46, 105, 12, 80, &name))
            }
        }
    }
}

fn sticker(x: i32, y: i32, turn: i32, fill: &str, w: i32, lines: &[&str]) -> Html {
    let h = 13 + 15 * lines.len() as i32;
    html! {
        g transform=(format!("translate({x} {y}) rotate({turn})")) {
            rect width=(w) height=(h) rx="7" fill=(fill) stroke="#fff" stroke-width="4" {}
            rect x="-2" y="-2" width=(w + 4) height=(h + 4) rx="9" fill="none" stroke="#1e0b3b" {}
            @for (i, l) in lines.iter().enumerate() { text.pn-sticker x=(w / 2) y=(19 + 15 * i as i32) { (l) } }
        }
    }
}

fn stars(at: &[(i32, i32, f32)]) -> Html {
    html! { @for (x, y, s) in at { g transform=(format!("translate({x} {y}) scale({s})")) { path.pn-star d="M0-12Q1.5-1.5 12 0 1.5 1.5 0 12-1.5 1.5-12 0-1.5-1.5 0-12z" fill="#fff" stroke="#a21caf" stroke-width=".8" {} } } }
}

pub fn panel(model: &str, ports: &[Port], score: &str) -> Html {
    let (model, score) = (clean(model), clean(score));
    let rows = ports.len().div_ceil(4).max(1);
    let cols = ports.len().clamp(1, 4);
    let left = 470 - cols * CELL.0 / 2;
    let bank = TOP + 58;
    let end = bank + rows * CELL.1 + 22;
    let up = ports.iter().filter(|p| p.up).count();
    html! { div.pn-box {
        svg.pn viewBox=(format!("0 0 940 {}", end + 30)) role="group"
            aria-label=(format!("{}: {up} porte collegate su {}. Punteggio: {score}", if model.is_empty() { "Pannello" } else { &model }, ports.len())) {
            defs {
                linearGradient id="pn-paint" x2="1" y2="1" { stop stop-color="#c026d3" {} stop offset=".5" stop-color="#7e22ce" {} stop offset="1" stop-color="#4c1d95" {} }
                linearGradient id="pn-metal" x2="0" y2="1" { stop stop-color="#d3cddd" {} stop offset="1" stop-color="#8b849b" {} }
                linearGradient id="pn-glass" { stop stop-color="#5b2c06" {} stop offset=".35" stop-color="#d98a1f" {} stop offset="1" stop-color="#6b3508" {} }
                pattern id="pn-vent" width="15" height="15" patternUnits="userSpaceOnUse" { rect x="2" y="2" width="10" height="10" rx="1.5" fill="#1b1326" {} }
                g id="pn-hole" {
                    path d="M20 24h52v40H58v7H34v-7H20z" fill="#1b1326" stroke="#6d6480" stroke-width="3" {}
                    path d="M29 27v12M34 27v12M39 27v12M44 27v12M49 27v12M54 27v12M59 27v12M64 27v12" stroke="#e8b923" stroke-width="2" {}
                }
                g id="pn-web" fill="none" stroke="#f5f0ff" stroke-width="1" { path d="M71 25L42 58M71 25L30 40M71 25L58 63M56 27Q58 38 70 43M46 28Q51 47 69 55M36 28Q42 58 66 63" {} }
                g id="pn-spider" { path d="M38 26v22" stroke="#f5f0ff" {} path d="M30 48q8 4 16 0M30 57q8-6 16 0M31 52h14" stroke="#c4b5fd" stroke-width="1.5" fill="none" {} circle cx="38" cy="52" r="5" fill="#c4b5fd" {} path d="M35 51h2M39 51h2" stroke="#1b1326" stroke-width="1.5" {} }
            }
            g aria-hidden="true" {
                (junk())
                ellipse cx="470" cy=(end + 16) rx="452" ry="10" fill="#14052b" opacity=".35" {}
                rect x="60" y=(end - 4) width="60" height="16" rx="5" fill="#1b1326" {}
                rect x="820" y=(end - 4) width="60" height="16" rx="5" fill="#1b1326" {}
                rect x="14" y=(TOP) width="912" height=(end - TOP) rx="9" fill="url(#pn-metal)" stroke="#1e0b3b" stroke-width="3" {}
                // Purple paint, until it ran out
                path d=(format!("M16 {}q0-9 8-9H742l12 16-18 13 26 17-30 14 22 21-26 15 18 {}-24 22 10 {}H24q-8 0-8-9z", TOP + 10, end - TOP - 159, 38)) fill="url(#pn-paint)" {}
                @for (x, h) in [(44, 16), (150, 24), (236, 12), (300, 20), (566, 14), (640, 24)] { rect x=(x) y=(end - 6) width="11" height=(h) rx="5.5" fill="#5b1a9e" {} }
                path d=(format!("M30 {}q200-14 420 0M60 {}q180 10 300-2M500 {}q90-9 190 2", TOP + 12, end - 10, end - 9)) stroke="#f0abfc" stroke-width="4" stroke-linecap="round" opacity=".45" fill="none" {}
                (sides(rows, end))
            }
            // Display
            rect x="286" y=(TOP + 11) width="368" height="40" rx="5" fill="#14052b" stroke="#c084fc" stroke-width="2" {}
            g aria-hidden="true" {
                svg x="294" y=(TOP + 12) width="222" height="38" { (line("pn-tiny", 0, 13, 40, 200, "modello")) (line("pn-lcd", 0, 31, 23, 216, &model)) }
                svg x="520" y=(TOP + 12) width="128" height="38" { (line("pn-tiny pn-end", 126, 13, 40, 120, "punteggio")) (line("pn-lcd pn-score pn-end", 126, 32, 11, 122, &score)) }
            }
            rect x=(left - 5) y=(bank - 3) width=(cols * CELL.0 + 10) height=(rows * CELL.1 + 6) rx="7" fill="#facc15" stroke="#1e0b3b" stroke-width="2" {}
            @for (i, p) in ports.iter().enumerate() {
                // The ASA counts from the right, even ports below and odd ports above
                @let (col, row) = if ports.len() == 8 { (3 - i / 2, 1 - i % 2) } else { (i % 4, i / 4) };
                (port(p, i, left + col * CELL.0, bank + row * CELL.1))
            }
            g aria-hidden="true" {
                @if !ports.is_empty() { @for i in ports.len()..rows * cols {
                    g transform=(format!("translate({} {})", left + i % 4 * CELL.0, bank + i / 4 * CELL.1)) {
                        rect x="3" y="3" width="86" height="108" rx="4" fill="#aaa3b8" stroke="#1e0b3b" {}
                        path d="M46 34q-14 14-12 20 3 6 12 2 9 4 12-2 2-6-12-20zM24 34q6-4 9 3-6 7-9-3zM35 21q8 0 6 9-8 1-6-9zM57 21q-8 0-6 9 8 1 6-9zM68 34q-6-4-9 3 6 7 9-3z" fill="#55407a" {}
                        text x="46" y="82" { "riservato" } text x="46" y="97" { "al gatto" }
                    }
                } }
                @if cols < 3 {
                    (sticker(290, TOP as i32 + 88, -6, "#86efac", 76, &["POCHE", "MA BUONE"]))
                    (sticker(574, TOP as i32 + 84, 5, "#7dd3fc", 76, &["PORTA", "PAZIENZA"]))
                }
            }
            @if ports.is_empty() { text.pn-role x="470" y=(bank + 50) { "Nessuna" } text.pn-role x="470" y=(bank + 68) { "porta" } }
            g aria-hidden="true" { (stars(&[(279, TOP as i32 + 8, 1.1), (662, end as i32 - 12, 1.3), (40, TOP as i32 + 4, 1.4), (708, TOP as i32 + 30, 0.9), (922, end as i32 - 20, 1.2)])) }
        }
    } }
}

/// What is on top of the box.
fn junk() -> Html {
    html! {
        // Fairy lights
        path d="M4 14Q120 74 236 26T470 24 704 26 936 14" fill="none" stroke="#1e0b3b" stroke-width="2.5" {}
        @for (i, (x, y)) in [(60, 38), (120, 48), (180, 43), (290, 11), (350, 6), (410, 11), (520, 37), (580, 45), (740, 13), (800, 8), (870, 9)].into_iter().enumerate() {
            g transform=(format!("translate({x} {y})")) { path class=(if i % 2 == 0 { "pn-bulb" } else { "pn-bulb pn-odd" }) d="M-3 0h6v4q5 5 0 12-3 4-6 0-5-7 0-12z" fill=(["#f472b6", "#facc15", "#4ade80", "#38bdf8"][i % 4]) stroke="#1e0b3b" stroke-width="1.5" {} }
        }
        // Rubber duck, on call
        g transform="translate(296 50)" { g.pn-duck {
            path d="M4 50q-4-14 8-10 8 6 20-2-12-18 2-28 16-8 24 6 4 10-4 20 14 6 12 24-2 18-32 18T4 50z" fill="#ffe14d" stroke="#1e0b3b" stroke-width="2.5" {}
            path d="M58 20l14 3q2 6-14 7z" fill="#fb923c" stroke="#1e0b3b" stroke-width="2" {}
            path d="M32 17h28v3q-2 9-10 7-3-1-4-6-2 6-7 6-7-1-7-10z" fill="#1e0b3b" {}
            path d="M20 52q10 12 24 2" fill="none" stroke="#b8860b" stroke-width="3" stroke-linecap="round" {}
            path d="M34 10L44-18 56 8z" fill="#a21caf" stroke="#1e0b3b" stroke-width="2" {}
            circle cx="44" cy="-18" r="5" fill="#fff" stroke="#1e0b3b" stroke-width="1.5" {}
        } }
        // A sign nobody read
        path d="M392 128l10-58h132l10 58z" fill="#fffdf5" stroke="#1e0b3b" stroke-width="2.5" {}
        text.pn-sign x="468" y="96" { "NON È" }
        text.pn-sign x="468" y="117" { "UN TAVOLO" }
        // Mate
        g transform="translate(572 4)" {
            path d="M17 6h20v22q14 10 14 28v62q0 6-6 6H9q-6 0-6-6V56q0-18 14-28z" fill="url(#pn-glass)" stroke="#1e0b3b" stroke-width="2.5" {}
            path d="M14 2h26v9H14z" fill="#c084fc" stroke="#1e0b3b" stroke-width="2" {}
            rect x="3" y="62" width="48" height="42" fill="#f5d0fe" stroke="#1e0b3b" stroke-width="2" {}
            text.pn-mate x="27" y="80" { "MATE" }
            path d="M27 99q-13-3-14-13 11 0 14 13 3-13 14-13-1 10-14 13z" fill="#16a34a" {}
            path d="M11 52q1-10 8-15" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" opacity=".7" {}
        }
        // Cap and coffee cup
        path d="M640 118h22l3 10h-28z" fill="#c084fc" stroke="#1e0b3b" stroke-width="2" {}
        path d="M118 78h48l-6 50h-36z" fill="#fffdf5" stroke="#1e0b3b" stroke-width="2.5" {}
        path d="M114 72h56v9h-56z" fill="#7e22ce" stroke="#1e0b3b" stroke-width="2" {}
        text.pn-tinyink x="142" y="104" { "caffè" } text.pn-tinyink x="142" y="116" { "n. 11" }
        // Cone
        path d="M748 128l24-74h14l24 74z" fill="#fb923c" stroke="#1e0b3b" stroke-width="2.5" {}
        path d="M762 86h34l5 15h-44z" fill="#fff" {}
        path d="M736 120h86v8h-86z" fill="#ea580c" stroke="#1e0b3b" stroke-width="2" {}
    }
}

/// Everything left and right of the ports. A phone crops it away.
fn sides(rows: usize, end: usize) -> Html {
    let (t, e) = (TOP as i32, end as i32);
    html! {
        rect x="28" y=(t + 16) width="168" height=(e - t - 34) rx="4" fill="none" stroke="#2e1065" stroke-width="3" {}
        rect x="664" y=(t + 60) width="33" height=(e - t - 84) fill="url(#pn-vent)" {}
        // Console and USB
        rect x="206" y=(t + 62) width="60" height="16" rx="3" fill="#38bdf8" stroke="#1e0b3b" {}
        text.pn-tinyink x="236" y=(t + 74) { "CONSOLE" }
        svg x="190" y=(t + 62) width="92" height="76" { use href="#pn-hole" {} }
        @for y in [146, 162] { rect x="213" y=(t + y) width="46" height="12" rx="2" fill="#1b1326" stroke="#c9c2d6" stroke-width="2" {} rect x="218" y=(t + y + 3) width="36" height="3" fill="#e4dcf0" {} }
        (sticker(38, t + 34, -5, "#ffe14d", 146, &["FUNZIONA SULLA", "MIA MACCHINA", "(è questa)"]))
        (sticker(44, t + 106, 4, "#f9a8d4", 142, &["MATE-DRIVEN", "DEVELOPMENT"]))
        // Power supply
        rect x="716" y=(t + 16) width="196" height=(150.min(e - t - 32)) rx="4" fill="#aaa3b8" stroke="#1e0b3b" stroke-width="2" {}
        circle cx="776" cy=(t + 88) r="50" fill="#1b1326" stroke="#6d6480" stroke-width="4" {}
        g transform=(format!("translate(776 {})", t + 88)) {
            g.pn-fan { @for a in [0, 72, 144, 216, 288] { path d="M0 0Q-6-28 14-42 30-30 8-4z" fill="#8b849b" transform=(format!("rotate({a})")) {} } circle r="10" fill="#c084fc" {} }
            path d="M-50 0H50M0-50V50" stroke="#c9c2d6" stroke-width="2.5" {} circle r="28" fill="none" stroke="#c9c2d6" stroke-width="2.5" {}
        }
        rect x="840" y=(t + 40) width="58" height="44" rx="5" fill="#1b1326" stroke="#6d6480" stroke-width="3" {}
        path d=(format!("M869 {}C869 {} 930 {} 930 {}", t + 62, t + 130, t + 90, e + 32)) fill="none" stroke="#14052b" stroke-width="13" {}
        rect x="850" y=(t + 48) width="38" height="28" rx="4" fill="#3b3350" {}
        (sticker(806, t + 128, -4, "#fffdf5", 108, &["GARANZIA: LOL"]))
        @if rows > 1 {
            (sticker(42, t + 172, -3, "#86efac", 140, &["100% PACCHETTI", "BIOLOGICI"]))
            (sticker(48, t + 232, 3, "#7dd3fc", 134, &["SOPRAVVISSUTO", "AL 40C3"]))
            path d=(format!("M724 {}l3 4-3 4 3 4-3 4 3 4-3 5h182l3-5-3-4 3-4-3-4 3-4-3-4z", t + 192)) fill="#ffe14d" stroke="#8a6d00" transform=(format!("rotate(-2 816 {})", t + 200)) {}
            text.pn-hand x="816" y=(t + 210) { "la vernice è finita qui" }
            rect x="722" y=(t + 236) width="184" height=(e - t - 256) fill="url(#pn-vent)" {}
        }
        @if rows > 2 { rect x="38" y=(t + 292) width="148" height=(e - t - 326) fill="url(#pn-vent)" {} }
    }
}

#[test]
fn hostile() {
    let bad = "</title><script>alert(1)</script>\"'&\u{202e}\0\n";
    let port = |up| Port { name: bad.repeat(50), label: bad.into(), role: bad.into(), up, speed: Some(u32::MAX), busy: true };
    for n in [0, 1, 3, 8, 9, 16, 300] {
        let h = panel(bad, &(0..n).map(|i| port(i % 2 == 0)).collect::<Vec<_>>(), bad).into_string();
        assert!(!h.contains("<script") && !h.contains('\u{202e}') && !h.contains('\0') && !h.contains("style=") && !h.contains("429496"));
        assert_eq!(h.matches("<title>").count(), n);
    }
    let say = |up, speed| panel("", &[Port { name: "eth0".into(), label: "0".into(), role: "WAN".into(), up, speed, busy: false }], "").into_string();
    assert!(say(true, Some(2500)).contains("Porta 0 (eth0): ruolo WAN, collegata, 2,5 Gb/s</title>"));
    assert!(say(true, None).contains("collegata, velocità sconosciuta</title>"));
    assert!(panel("", &[Port { name: "eth0".into(), label: "eth0".into(), role: "".into(), up: false, speed: None, busy: false }], "").into_string().contains("Porta eth0: nessun ruolo, scollegata</title>"));
    assert!(say(false, Some(1000)).contains("ruolo WAN, scollegata</title>"));
}
