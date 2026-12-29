use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn cron(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn cron_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn lists(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn lists_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn diag(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}
