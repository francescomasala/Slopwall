//! HTTP on a Unix socket. There is no login: whoever can open the socket is an admin, so it is reached over SSH only.
use crate::{config::Draft, engine::{self, Engine}};
use axum::{Router, body::Bytes, extract::{Request, State}, http::{HeaderMap, HeaderValue, Method, StatusCode, header}, middleware::{self, Next}, response::{IntoResponse, Response}, routing::{get, post}};
use serde_json::{Value, json};
use std::{fs, sync::Arc};
use tokio::{net::UnixListener, task::block_in_place};

type App = State<Arc<Engine>>;

#[tokio::main]
pub async fn serve(engine: Arc<Engine>) -> std::io::Result<()> {
    let _ = fs::remove_file(engine::socket());
    let listener = UnixListener::bind(engine::socket())?;
    let app = Router::new()
        .route("/api/state", get(|State(e): App| async move { reply(block_in_place(|| e.status())) }))
        .route("/api/apply", post(|State(e): App, h: HeaderMap, b: Bytes| async move { json_post(&h, || e.apply(&draft(&b)?)) }))
        .route("/api/confirm", post(|State(e): App, h: HeaderMap| async move { json_post(&h, || e.confirm()) }))
        .route("/api/rollback", post(|State(e): App, h: HeaderMap| async move { json_post(&h, || { e.rollback(None); Ok(()) }) }))
        .layer(middleware::from_fn(guard))
        .with_state(engine);
    axum::serve(listener, app).await
}

/// The browser reaches us at localhost:PORT through the tunnel. Any other Host means DNS rebinding from a hostile page,
/// any other Origin means a hostile page is posting to us.
fn refused(req: &Request) -> Option<&'static str> {
    let get = |name| req.headers().get(name).map(|v| v.to_str().unwrap_or("?"));
    let host = get(header::HOST).unwrap_or_default();
    if !matches!(host.rsplit_once(':').map_or(host, |h| h.0), "localhost" | "127.0.0.1") {
        return Some("Apri la GUI da localhost");
    }
    // JSON clients outside a browser send no Origin. For them the content type is the check, see json_post.
    let foreign = get(header::ORIGIN).is_some_and(|o| o != format!("http://{host}"));
    (req.method() != Method::GET && foreign).then_some("Richiesta da un'altra pagina")
}

async fn guard(req: Request, next: Next) -> Response {
    let mut res = match refused(&req) {
        Some(why) => (StatusCode::FORBIDDEN, error(why)).into_response(),
        None => next.run(req).await,
    };
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    res
}

fn draft(body: &[u8]) -> Result<Draft, String> {
    serde_json::from_slice(body).map_err(|e| format!("Configurazione non leggibile: {e}"))
}

/// A JSON content type forces a CORS preflight, which we never answer: no cross-site posts.
fn json_post(h: &HeaderMap, f: impl FnOnce() -> Result<(), String>) -> Response {
    if !h.get(header::CONTENT_TYPE).is_some_and(|v| v.as_bytes().starts_with(b"application/json")) {
        return (StatusCode::UNSUPPORTED_MEDIA_TYPE, error("Serve JSON")).into_response();
    }
    reply(block_in_place(f).map(|()| json!({"ok": true})))
}

fn reply(r: Result<Value, String>) -> Response {
    match r {
        Ok(v) => ([(header::CONTENT_TYPE, "application/json")], v.to_string()).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, error(&e)).into_response(),
    }
}

fn error(text: &str) -> impl IntoResponse + use<> {
    ([(header::CONTENT_TYPE, "application/json")], json!({"error": text}).to_string())
}
