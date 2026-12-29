//! HTTP on a Unix socket. There is no login: whoever can open the socket is an admin, so it is reached over SSH only.
use crate::{config::Draft, engine::{self, Engine}, gui};
use axum::{Form, Router, body::Bytes, extract::{Path, Request, State}, http::{HeaderValue, Method, StatusCode, Uri, header}, middleware::{self, Next}, response::{IntoResponse, Response}, routing::{get, post}};
use maud::Html;
use serde_json::{Value, json};
use std::{fs, sync::Arc};
use tokio::{net::UnixListener, task::block_in_place};

type App = State<Arc<Engine>>;

#[tokio::main]
pub async fn serve(engine: Arc<Engine>) -> std::io::Result<()> {
    let _ = fs::remove_file(engine::socket());
    let listener = UnixListener::bind(engine::socket())?;
    let app = Router::new()
        .route("/", get(|State(e): App, uri: Uri| async move { html(200, "'none'", block_in_place(|| gui::page(&e, None, None, uri.query() == Some("calm")))) }).post(form))
        .route("/style.css", get(|| async { ([(header::CONTENT_TYPE, "text/css")], include_str!("style.css")) }))
        .route("/live/{name}/{seen}/{applied}", get(live))
        .route("/api/state", get(|State(e): App| async move { reply(block_in_place(|| e.status())) }))
        .route("/api/propose", post(|State(e): App, b: Bytes| async move { act(|| e.propose(&draft(&b)?)) }))
        .route("/api/apply", post(|State(e): App, b: Bytes| async move { act(|| e.apply(&draft(&b)?)) }))
        .route("/api/confirm", post(|State(e): App| async move { act(|| e.confirm(None)) }))
        .route("/api/rollback", post(|State(e): App| async move { act(|| { e.rollback(None); Ok(()) }) }))
        .layer(middleware::from_fn(guard))
        .with_state(engine);
    axum::serve(listener, app).await
}

/// The browser reaches us at localhost:PORT through the tunnel. Any other Host means DNS rebinding from a hostile page.
/// A POST must come from our own page, or be JSON without an Origin: no form on another site can send that.
fn refused(req: &Request) -> Option<&'static str> {
    let get = |name| req.headers().get(name).map(|v| v.to_str().unwrap_or("?"));
    let host = get(header::HOST).unwrap_or_default();
    if !matches!(host.rsplit_once(':').map_or(host, |h| h.0), "localhost" | "127.0.0.1") {
        return Some("Apri la GUI da localhost");
    }
    let ours = match get(header::ORIGIN) {
        Some(origin) => origin == format!("http://{host}"),
        None => get(header::CONTENT_TYPE).is_some_and(|t| t.starts_with("application/json")),
    };
    (req.method() == Method::POST && !ours).then_some("Richiesta da un'altra pagina")
}

async fn guard(req: Request, next: Next) -> Response {
    let mut res = match refused(&req) {
        Some(why) => (StatusCode::FORBIDDEN, why).into_response(),
        None => next.run(req).await,
    };
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Not no-referrer: Chrome would then send "Origin: null" with our own forms.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    res
}

fn html(status: u16, framed_by: &str, page: Html) -> Response {
    let csp = format!("default-src 'none'; style-src 'self'; frame-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors {framed_by}");
    let headers = [(header::CONTENT_TYPE, "text/html; charset=utf-8".into()), (header::CONTENT_SECURITY_POLICY, csp)];
    (StatusCode::from_u16(status).unwrap(), headers, page.into_string()).into_response()
}

async fn form(State(e): App, Form(fields): Form<Vec<(String, String)>>) -> Response {
    match block_in_place(|| gui::submit(&e, fields)) {
        Ok(place) => (StatusCode::SEE_OTHER, [(header::LOCATION, place)]).into_response(),
        Err(page) => html(400, "'none'", page),
    }
}

async fn live(State(e): App, Path((name, seen, applied)): Path<(String, u64, u64)>) -> Response {
    match block_in_place(|| gui::live(&e, &name, seen, applied)) {
        Some(page) => html(200, "'self'", page),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn draft(body: &[u8]) -> Result<Draft, String> {
    serde_json::from_slice(body).map_err(|e| format!("Configurazione non leggibile: {e}"))
}

fn act(f: impl FnOnce() -> Result<(), String>) -> Response {
    reply(block_in_place(f).map(|()| json!({"ok": true})))
}

fn reply(r: Result<Value, String>) -> Response {
    let (status, body) = match r {
        Ok(v) => (StatusCode::OK, v),
        Err(e) => (StatusCode::BAD_REQUEST, json!({"error": e})),
    };
    (status, [(header::CONTENT_TYPE, "application/json")], body.to_string()).into_response()
}
