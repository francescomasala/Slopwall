use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn backup(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn backup_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn history(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn history_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn defaults(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn defaults_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn wizard(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn wizard_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn audit(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}
