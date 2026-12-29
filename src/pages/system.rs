use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn access(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn firmware(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn sysctl(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn log_general(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn log_boot(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn activity(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn services(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn services_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn ntp(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn reboot(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn reboot_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn off(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}

pub fn off_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> {
    Err("In costruzione".into())
}

pub fn services_live(_cx: &Ctx) -> Html {
    html! { section.box { p { "In costruzione" } } }
}
