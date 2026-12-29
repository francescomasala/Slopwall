//! HTTP on a Unix socket. There is no login: whoever can open the socket is an admin, so it is reached over SSH only.
use crate::{config::{Config, read}, engine::{self, Engine, tag}, gui::{self, Ctx, Reply}, sys};
use axum::{Form, Router, body::Bytes, extract::{ConnectInfo, DefaultBodyLimit, Query, rejection::FormRejection, Request, State, connect_info::Connected}, http::{HeaderValue, Method, StatusCode, Uri, header}, middleware::{self, Next}, response::{IntoResponse, Response}, routing::{get, post}, serve::IncomingStream};
use maud::Html;
use serde_json::{Value, json};
use std::{fs, sync::Arc};
use tokio::{net::UnixListener, task::block_in_place};

type App = State<Arc<Engine>>;

/// The Unix user at the other end: with `ssh -L` it is the one who logged in.
#[derive(Clone)]
struct Who(String);

impl Connected<IncomingStream<'_, UnixListener>> for Who {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        Who(stream.io().peer_cred().map_or("sconosciuto".into(), |c| sys::user(c.uid())))
    }
}

type By = ConnectInfo<Who>;

#[tokio::main]
pub async fn serve(engine: Arc<Engine>) -> std::io::Result<()> {
    let _ = fs::remove_file(engine::socket());
    let listener = UnixListener::bind(engine::socket())?;
    let app = Router::new()
        .route("/style.css", get(|| async { asset("text/css", include_bytes!("style.css")) }))
        .route("/jersey-10.woff2", get(|| async { asset("font/woff2", include_bytes!("fonts/jersey-10-latin-400-normal.woff2")) }))
        .route("/hack.woff2", get(|| async { asset("font/woff2", include_bytes!("fonts/Hack-Regular.woff2")) }))
        .route("/api/state", get(|State(e): App| async move { reply(block_in_place(|| e.status())) }))
        .route("/api/propose", post(|State(e): App, ConnectInfo(w): By, b: Bytes| async move { act(|| e.propose(&format!("{} (MCP)", w.0), &read(&b)?)) }))
        .route("/api/apply", post(|State(e): App, ConnectInfo(w): By, b: Bytes| async move { act(|| {
            let given = Config::new(&read(&b)?)?.json;
            let seen = tag(&given);
            e.change(|draft| { *draft = given; Ok(()) })?;
            // A proposal may have come in between.
            e.apply(&w.0, "", &seen)
        }) }))
        .route("/api/confirm", post(|State(e): App, ConnectInfo(w): By| async move { act(|| e.confirm(&w.0, None)) }))
        .route("/api/rollback", post(|State(e): App, ConnectInfo(w): By| async move { act(|| { e.rollback(&w.0, None); Ok(()) }) }))
        .fallback(page)
        // The backup of a config full of addresses is longer than the usual 2 MB, more so inside a form.
        .layer(DefaultBodyLimit::max(64 << 20))
        .layer(middleware::from_fn(guard))
        .with_state(engine);
    axum::serve(listener, app.into_make_service_with_connect_info::<Who>()).await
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
    h.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    h.entry(header::CONTENT_SECURITY_POLICY).or_insert(HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Not no-referrer: Chrome would then send "Origin: null" with our own forms.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    res
}

/// Part of the binary: the browser may keep it.
fn asset(kind: &'static str, body: &'static [u8]) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, kind), (header::CACHE_CONTROL, "max-age=31536000, immutable")], body)
}

fn html(status: StatusCode, framed_by: &str, page: Html) -> Response {
    let csp = format!("default-src 'none'; style-src 'self'; font-src 'self'; frame-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors {framed_by}");
    let headers = [(header::CONTENT_TYPE, "text/html; charset=utf-8".into()), (header::CONTENT_SECURITY_POLICY, csp)];
    (status, headers, page.into_string()).into_response()
}

async fn page(State(e): App, ConnectInfo(who): By, method: Method, uri: Uri, form: Result<Form<Vec<(String, String)>>, FormRejection>) -> Response {
    let query = Query::try_from_uri(&uri).map(|Query(q)| q).unwrap_or_default();
    let cx = Ctx { e, who: who.0, path: uri.path().to_string(), query };
    let posted = match form {
        _ if method != Method::POST => None,
        Ok(Form(f)) => Some(f),
        Err(e) => return (e.status(), "Il modulo non si legge, o è troppo grande").into_response(),
    };
    match block_in_place(|| gui::answer(&cx, posted)) {
        Reply::Page(p) => html(StatusCode::OK, "'none'", p),
        Reply::Bad(p) => html(StatusCode::BAD_REQUEST, "'none'", p),
        Reply::Missing(p) => html(StatusCode::NOT_FOUND, "'none'", p),
        Reply::Frame(p) => html(StatusCode::OK, "'self'", p),
        Reply::Go(to) => (StatusCode::SEE_OTHER, [(header::LOCATION, to)]).into_response(),
        Reply::File(name, body) => ([(header::CONTENT_TYPE, "application/octet-stream".into()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))], body).into_response(),
    }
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
