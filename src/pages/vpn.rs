use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn instances(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn generator(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn generator_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn status(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}
