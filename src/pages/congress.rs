//! Congress mode: the GUI dresses up in the last days of December. Looks only.
use crate::{config::{Config, Congress}, gui::{Ctx, table}, memes, sys};
use maud::{Html, html};

const NAMES: [&str; 6] = ["Giorno 0, montaggio", "Giorno 1", "Giorno 2", "Giorno 3", "Giorno 4", "Giorno 5, smontaggio"];

/// Day of the congress (26 December is day 0), by the clock of the firewall.
fn day(time: u64) -> Option<usize> {
    sys::date(time).split_once("/12/")?.0.parse().ok().filter(|d| (26..=31).contains(d)).map(|d: usize| d - 26)
}

/// Days until the next day 0.
fn wait(time: u64) -> u64 {
    // From noon: a summer midnight would land on the evening before.
    let noon = time + 43200 - u64::from(sys::weekday_minute(time).1) * 60;
    (0..=366).find(|d| day(noon + d * 86400) == Some(0)).unwrap_or(0)
}

/// The day and a line for the top of the page. None: the usual look.
pub fn today(cfg: &Config) -> Option<(String, &'static str)> {
    wears(cfg.congress, sys::now())
}

fn wears(mode: Congress, now: u64) -> Option<(String, &'static str)> {
    match (mode, day(now)) {
        (Congress::Never, _) | (Congress::Auto, None) => None,
        (_, Some(n)) => {
            let lines: Vec<_> = memes::DAYS[n].iter().chain(memes::CONGRESS).copied().collect();
            Some((NAMES[n].into(), memes::pick(&lines)))
        }
        (Congress::Always, None) => {
            let n = wait(now);
            Some((if n == 1 { "Manca 1 giorno al giorno 0".into() } else { format!("Mancano {n} giorni al giorno 0") }, memes::pick(memes::OFFSEASON)))
        }
    }
}

pub fn page(cx: &Ctx) -> Html {
    let (now, on) = (sys::now(), today(&cx.e.view().running).is_some());
    html! {
        section.box {
            h2 { "Che giorno è" }
            p { "L'orologio del firewall dice " b { (sys::date(now)) } ": " @match day(now) { Some(n) => { b { (NAMES[n]) } "." }, None => { "al prossimo giorno 0 mancano " b { (wait(now)) } " giorni." } } " Il tema è " b { @if on { "acceso" } @else { "spento" } } "." }
            p.hint { "Cambiano colori, frasi e umore. Le regole del firewall no: per quello c'è il caos." }
        }
        section.box {
            h2 { "Tabella di marcia, tutta inventata" }
            (table(&["Giorno", "Cosa succede"], &NAMES.iter().zip(memes::DAYS).enumerate().map(|(n, (name, lines))| vec![
                html! { @if day(now) == Some(n) { mark { (name) } } @else { b { (name) } } },
                html! { ul.plain { @for l in lines { li { (l) "." } } } },
            ]).collect::<Vec<_>>()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_decides_the_day() {
        // Noon UTC of 25 December 2026: the same date in every European time zone.
        let noon = |d: u64| 1_798_200_000 + d * 86400;
        assert_eq!((0..8).map(|d| day(noon(d))).collect::<Vec<_>>(), [None, Some(0), Some(1), Some(2), Some(3), Some(4), Some(5), None]);
        assert_eq!((wait(noon(0)), wait(noon(1)), wait(noon(2))), (1, 0, 364));
        // A summer night, when the clock is not on the time of December: only another time zone than UTC shows it.
        let midnight = 1_782_900_000 - u64::from(sys::weekday_minute(1_782_900_000).1) * 60;
        assert_eq!(wait(midnight + 60), wait(midnight + 43200));
        let look = |mode, d| wears(mode, noon(d)).map(|w| w.0);
        assert_eq!([look(Congress::Auto, 0), look(Congress::Never, 3), look(Congress::Auto, 3).map(|d| d[..8].into())], [None, None, Some("Giorno 2".into())]);
        assert_eq!([look(Congress::Always, 0), look(Congress::Always, 7)].map(Option::unwrap), ["Manca 1 giorno al giorno 0", "Mancano 359 giorni al giorno 0"]);
    }
}
