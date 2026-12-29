use crate::gui::Ctx;
use maud::{Html, html};

pub fn status(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}
