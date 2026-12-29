use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn live(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn overview(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn states(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn states_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn live_rows(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn states_live(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}
