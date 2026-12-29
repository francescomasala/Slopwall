use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn page(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}
