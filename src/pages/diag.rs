use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn arp(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn dns(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn dns_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn netstat(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn capture(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn capture_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn ping(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn ping_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn port(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn port_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn trace(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn trace_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn wol(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn wol_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}
