use crate::gui::{Ctx, Pairs, Reply};
use maud::{Html, html};

pub fn admin(_cx: &Ctx) -> Html { html! {} }
pub fn admin_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> { Err("In costruzione".into()) }
pub fn rulesets(_cx: &Ctx) -> Html { html! {} }
pub fn rulesets_post(_cx: &Ctx, _form: &Pairs) -> Result<Reply, String> { Err("In costruzione".into()) }
pub fn sigs(_cx: &Ctx) -> Html { html! {} }
pub fn alerts(_cx: &Ctx) -> Html { html! {} }
pub fn alerts_live(_cx: &Ctx) -> Html { html! {} }
