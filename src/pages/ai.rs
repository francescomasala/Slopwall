use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn agent(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn agent_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn mcp(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn agent_live(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}
