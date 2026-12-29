use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn rules(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn forwards(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn outbound(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn chaos(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn chaos_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn stats(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn ids(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn ids_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn alerts(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn hits(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}
