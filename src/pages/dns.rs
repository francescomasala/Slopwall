use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn report(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn general(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn general_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn blocklists(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn blocklists_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn leases(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}
