//! Inline SVG charts. Colours and sizes sit in charts.css, because the CSP allows no style attribute and no script.
use maud::{Html, html};
use std::fmt::Write;

/// A line chart of 1 to 4 series that share one unit. `labels` name the two ends of the time axis.
/// A value that is not finite is a hole in the line. A shorter series is aligned to the right end.
pub fn chart(title: &str, unit: &str, labels: (&str, &str), series: &[(&str, &[f64])]) -> Html {
    let values = || series.iter().flat_map(|s| s.1).filter(|v| v.is_finite()).map(|v| limit(*v));
    // A percentage is read against 100, everything else against its own peak
    let top = if unit == "%" { 100.0 } else { 0.0 };
    let (low, step, steps) = scale(values().fold(0.0, f64::min), values().fold(top, f64::max));
    let y = |v: f64| 1000.0 - (limit(v) - low) / (step * steps as f64) * 1000.0;
    let longest = series.iter().map(|s| s.1.len()).max().unwrap_or(0);
    let mut summary = format!("{title} ({unit}), da {} a {}.", labels.0, labels.1);
    let legend: Vec<_> = series.iter().map(|(name, data)| (name, numbers(data, unit))).collect();
    for (name, text) in &legend {
        let _ = write!(summary, " {name}: {text}.");
    }
    html! {
        figure.chart {
            figcaption { (title) " " small { (unit) } }
            svg role="img" width="100%" height="180" {
                title { (summary) }
                @for i in 0..=steps {
                    @let at = format!("{}%", 100.0 - i as f64 * 100.0 / steps as f64);
                    line.grid x1="0" x2="100%" y1=(at) y2=(at) {}
                    text x="-8" y=(at) dy="4" text-anchor="end" { (short(low + step * i as f64)) }
                }
                // Stretched to any width, while text and line widths keep their size
                svg viewBox="0 0 1000 1000" preserveAspectRatio="none" width="100%" height="100%" overflow="visible" {
                    @for (n, (_, data)) in series.iter().enumerate() {
                        @let (line, area, dots) = paths(data, longest, y);
                        @if series.len() < 3 { path class=(format!("area s{}", n + 1)) d=(area) {} }
                        path class=(format!("line s{}", n + 1)) d=(line) vector-effect="non-scaling-stroke" {}
                        path class=(format!("line dot s{}", n + 1)) d=(dots) vector-effect="non-scaling-stroke" {}
                    }
                }
                @if values().next().is_none() { text.none x="50%" y="50%" dy="-8" text-anchor="middle" { "Ancora nessun dato" } }
                text x="0" y="100%" dy="20" { (labels.0) }
                text x="100%" y="100%" dy="20" text-anchor="end" { (labels.1) }
            }
            // The title of the drawing already reads these numbers out
            ul.legend aria-hidden="true" {
                @for (n, (name, text)) in legend.iter().enumerate() {
                    li {
                        svg width="26" height="10" { path class=(format!("line s{}", n + 1)) d="M2 5H24" {} }
                        span { bdi { (name) } " " (text) } // bdi: a name may hold characters that turn the text around
                    }
                }
            }
        }
    }
}

/// Keeps the arithmetic below far from infinity.
fn limit(v: f64) -> f64 {
    v.clamp(-1e15, 1e15)
}

/// Lowest grid line, distance between two lines, number of steps: round numbers that cover min..max.
fn scale(min: f64, max: f64) -> (f64, f64, usize) {
    let max = if max > min { max } else { min + 1.0 };
    // Not under 0.05, so that two decimals are enough for every label
    let rough = ((max - min) / 4.0).max(0.05);
    let power = 10f64.powf(rough.log10().floor());
    let step = [1.0, 2.0, 2.5, 5.0].map(|m| m * power).into_iter().find(|s| *s >= rough * 0.9999).unwrap_or(10.0 * power);
    let (low, high) = ((min / step).floor(), (max / step - 1e-9).ceil());
    (low * step, step, (high - low).max(1.0) as usize)
}

/// The line, the same line closed down to zero, and the samples without a neighbour, which a line cannot show.
fn paths(data: &[f64], longest: usize, y: impl Fn(f64) -> f64) -> (String, String, String) {
    let (mut line, mut area, mut dots) = (String::new(), String::new(), String::new());
    let x = |i: usize| 1000.0 - (data.len() - 1 - i) as f64 * 1000.0 / (longest.max(2) - 1) as f64;
    let mut start = 0;
    for run in data.split_inclusive(|v| !v.is_finite()) {
        let good = run.iter().take_while(|v| v.is_finite()).count();
        if good == 1 {
            let _ = write!(dots, "M{:.1} {:.1}h0", x(start), y(run[0]));
        } else if good > 1 {
            let points: String = (0..good).map(|i| format!("{:.1} {:.1} ", x(start + i), y(run[i]))).collect();
            let _ = write!(line, "M{points}");
            let _ = write!(area, "M{:.1} {:.1}L{points}V{:.1}Z", x(start), y(0.0), y(0.0));
        }
        start += run.len();
    }
    (line, area, dots)
}

fn numbers(data: &[f64], unit: &str) -> String {
    let Some(last) = data.iter().rfind(|v| v.is_finite()) else { return "nessun dato".into() };
    let peak = data.iter().filter(|v| v.is_finite()).fold(f64::MIN, |a, b| a.max(*b));
    let gone = if data.last().is_some_and(|v| v.is_finite()) { "ora" } else { "ultimo dato" };
    format!("{gone} {}{unit}, picco {}{unit}", spaced(*last), spaced(peak))
}

/// "12 M" + "bit/s" reads "12 Mbit/s", "12" + "%" reads "12 %". The space does not break: number and unit stay on one line.
fn spaced(v: f64) -> String {
    let text = short(v);
    if text.contains(' ') { text.replace(' ', "\u{a0}") } else { text + "\u{a0}" }
}

/// At most three digits and a prefix, with the Italian decimal comma.
fn short(v: f64) -> String {
    let (mut v, mut prefix) = (limit(v), 0);
    while v.abs() >= 999.5 && prefix < 5 {
        v /= 1000.0;
        prefix += 1;
    }
    let digits = if v.abs() < 9.995 { 2 } else if v.abs() < 99.95 { 1 } else { 0 };
    let text = format!("{v:.digits$}");
    let text = if digits > 0 { text.trim_end_matches('0').trim_end_matches('.') } else { &text };
    let text = if text == "-0" { "0" } else { text };
    format!("{}{}", text.replace('.', ","), ["", " k", " M", " G", " T", " P"][prefix])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_is_round_and_covers() {
        assert_eq!(scale(0.0, 100.0), (0.0, 25.0, 4));
        assert_eq!(scale(0.0, 0.0), (0.0, 0.25, 4));
        assert_eq!(scale(0.0, 7.3), (0.0, 2.0, 4));
        assert_eq!(scale(-12.0, 30.0), (-20.0, 20.0, 3));
        for max in [1e-300, 0.01, 0.3, 1.0, 9.99, 101.0, 12345.0, 1e9, 1e15] {
            for min in [0.0, -max, -1e15] {
                let (low, step, steps) = scale(min, max);
                assert!(low <= min && low + step * steps as f64 >= max - step * 1e-6, "{min} {max}");
                assert!((1..=6).contains(&steps), "{min} {max}: {steps} steps");
                let mut ticks: Vec<_> = (0..=steps).map(|i| short(low + step * i as f64)).collect();
                ticks.dedup();
                assert_eq!(ticks.len(), steps + 1, "same label twice: {ticks:?}");
            }
        }
    }

    #[test]
    fn numbers_read_well() {
        for (v, text) in [(0.0, "0"), (-0.001, "0"), (0.05, "0,05"), (2.5, "2,5"), (99.96, "100"), (100.0, "100"), (999.6, "1 k"), (1.5e6, "1,5 M"), (-2e9, "-2 G"), (f64::MAX, "1 P")] {
            assert_eq!(short(v), text);
        }
        assert_eq!(numbers(&[1.0, 3e6, 2e6], "bit/s"), "ora 2\u{a0}Mbit/s, picco 3\u{a0}Mbit/s");
        assert_eq!(numbers(&[1.0, f64::NAN], "%"), "ultimo dato 1\u{a0}%, picco 1\u{a0}%");
    }

    #[test]
    fn hostile_input() {
        let nan = f64::NAN;
        let sets: [&[f64]; 8] = [&[], &[nan], &[nan, nan], &[5.0], &[nan, 1.0, nan], &[f64::INFINITY, f64::NEG_INFINITY], &[f64::MAX, f64::MIN, 5e-324], &[-1.0, -5.0]];
        for a in sets {
            for b in sets {
                let page = chart("<script>\"'&", "\"><b>", ("</title>", "</svg>"), &[("<i>", a), ("x", b)]).into_string();
                assert!(!page.contains("NaN") && !page.contains("inf"), "{a:?} {b:?}: {page}");
                assert!(!page.contains("<script") && !page.contains("<i>") && !page.contains("style="));
                assert_eq!(page.matches("</svg>").count(), 4);
            }
        }
        assert!(chart("t", "u", ("a", "b"), &[]).into_string().contains("Ancora nessun dato"));
        // A hole splits the line, it is not drawn as zero
        let (line, area, dots) = paths(&[1.0, nan, 2.0, 3.0, nan], 5, |v| v);
        assert_eq!((line.as_str(), dots.as_str()), ("M500.0 2.0 750.0 3.0 ", "M0.0 1.0h0"));
        assert_eq!(area, "M500.0 0.0L500.0 2.0 750.0 3.0 V0.0Z");
    }
}
