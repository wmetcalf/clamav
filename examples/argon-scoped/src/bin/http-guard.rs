//! HTTP/1 inspection hop for the isolated, single-site example. No dynamic routing.
use argon_matrix::{Document, RuleSet};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::{Bytes, Incoming},
    header::*,
    service::service_fn,
    Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use std::{
    collections::{BTreeSet, HashMap},
    convert::Infallible,
    io::Read,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};

type Reply = Response<Full<Bytes>>;
const COOKIE_NAME: &str = "__Host-argon";
const TTL: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 4096;
const LIMIT: usize = 8 * 1024 * 1024;
struct Entry {
    expires: Instant,
    hits: BTreeSet<String>,
}
#[derive(Default)]
struct Sessions(HashMap<String, Entry>);
impl Sessions {
    fn lookup(&mut self, token: &str, now: Instant) -> BTreeSet<String> {
        if self.0.get(token).is_some_and(|e| e.expires <= now) {
            self.0.remove(token);
        }
        self.0
            .get(token)
            .map(|e| e.hits.clone())
            .unwrap_or_default()
    }
    fn commit(
        &mut self,
        token: &str,
        now: Instant,
        hits: BTreeSet<String>,
    ) -> Result<Option<String>, StatusCode> {
        if hits.is_empty() {
            return Ok(None);
        }
        if let Some(old) = self.0.get_mut(token).filter(|e| e.expires > now) {
            old.hits.extend(hits);
            return Ok(None);
        }
        if self.0.len() >= MAX_SESSIONS {
            self.0.retain(|_, e| e.expires > now);
            if self.0.len() >= MAX_SESSIONS {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        let mut bytes = [0; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let id = format!("{:032x}", u128::from_ne_bytes(bytes));
        self.0.insert(
            id.clone(),
            Entry {
                expires: now + TTL,
                hits,
            },
        );
        Ok(Some(id))
    }
}
struct Guard {
    request: RuleSet,
    response: RuleSet,
    sessions: Mutex<Sessions>,
}

fn response(code: StatusCode) -> Reply {
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = code;
    r
}
fn headers(doc: &mut Document, phase: &str, h: &HeaderMap) {
    for (name, value) in h.iter() {
        doc.push_bytes_buffer(
            format!("{phase}.header.{}", name.as_str()),
            value.as_bytes().to_vec(),
        );
    }
}
fn remove_hop(h: &mut HeaderMap) {
    let named: Vec<_> = h
        .get_all(CONNECTION)
        .iter()
        .filter_map(|x| x.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|s| HeaderName::from_bytes(s.trim().as_bytes()).ok())
        .collect();
    for name in named {
        h.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "upgrade",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "content-length",
        "expect",
    ] {
        h.remove(name);
    }
}
// The correlation cookie is private to this hop and never sent to the origin.
fn take_token(h: &mut HeaderMap) -> Result<String, StatusCode> {
    let mut keep = Vec::new();
    let mut token = None;
    for header in h.get_all(COOKIE) {
        for part in header
            .to_str()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .split(';')
            .map(str::trim)
        {
            if let Some((COOKIE_NAME, v)) = part.split_once('=') {
                if token.is_some() || v.len() != 32 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                token = Some(v.to_string());
            } else if !part.is_empty() {
                keep.push(part.to_string())
            }
        }
    }
    h.remove(COOKIE);
    if !keep.is_empty() {
        h.insert(
            COOKIE,
            HeaderValue::from_str(&keep.join("; ")).map_err(|_| StatusCode::BAD_REQUEST)?,
        );
    }
    Ok(token.unwrap_or_default())
}
fn evaluate(rs: &RuleSet, doc: &Document) -> Result<Vec<String>, StatusCode> {
    let (hits, d) = rs.scan_with_diagnostics(doc);
    if d.any_capped() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut ids = Vec::new();
    for hit in hits {
        if hit.rule_id.starts_with("deny.") {
            return Err(StatusCode::FORBIDDEN);
        }
        ids.push(hit.rule_id)
    }
    Ok(ids)
}
async fn read_body(body: Incoming) -> Result<Bytes, StatusCode> {
    let collected = Limited::new(body, LIMIT)
        .collect()
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    if collected.trailers().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(collected.to_bytes())
}
async fn inspect(g: &Guard, req: Request<Incoming>) -> Result<Reply, StatusCode> {
    let (mut parts, body) = req.into_parts();
    if parts.uri.authority().is_some()
        || parts.method == hyper::Method::CONNECT
        || parts.headers.contains_key(UPGRADE)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    remove_hop(&mut parts.headers);
    if parts.headers.contains_key(CONTENT_ENCODING) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let token = take_token(&mut parts.headers)?;
    let prior = g.sessions.lock().unwrap().lookup(&token, Instant::now());
    let body = read_body(body).await?;
    let mut doc = Document::default();
    for (name, value) in [
        ("request.method", parts.method.as_str()),
        ("request.path", parts.uri.path()),
        ("request.query", parts.uri.query().unwrap_or("")),
    ] {
        doc.push_bytes_buffer(name, value.as_bytes().to_vec());
    }
    headers(&mut doc, "request", &parts.headers);
    doc.push_bytes_buffer("request.body", body.to_vec());
    for id in &prior {
        doc.push_bytes_buffer("session.hit", format!("|{id}|").into_bytes());
    }
    let hits = evaluate(&g.request, &doc)?;
    drop(doc);
    parts.headers.remove(ACCEPT_ENCODING);
    parts.version = hyper::Version::HTTP_11;
    let upstream = TcpStream::connect("127.0.0.1:8183")
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let (mut tx, connection) = hyper::client::conn::http1::handshake(TokioIo::new(upstream))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    tokio::spawn(async move {
        let _ = timeout(Duration::from_secs(10), connection).await;
    });
    let res = tx
        .send_request(Request::from_parts(parts, Full::new(body)))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let (mut p, b) = res.into_parts();
    remove_hop(&mut p.headers);
    if p.headers.contains_key(CONTENT_ENCODING) {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let b = read_body(b).await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let mut doc = Document::default();
    doc.push_bytes_buffer("response.status", p.status.as_str().as_bytes().to_vec());
    headers(&mut doc, "response", &p.headers);
    doc.push_bytes_buffer("response.body", b.to_vec());
    for id in &hits {
        doc.push_bytes_buffer("request.hit", format!("|{id}|").into_bytes());
    }
    for id in &prior {
        doc.push_bytes_buffer("session.hit", format!("|{id}|").into_bytes());
    }
    let response_hits = evaluate(&g.response, &doc)?;
    if p.headers
        .get_all(SET_COOKIE)
        .iter()
        .any(|v| v.as_bytes().starts_with(b"__Host-argon="))
    {
        return Err(StatusCode::BAD_GATEWAY);
    }
    if p.status.is_success() {
        let remember = hits
            .into_iter()
            .chain(response_hits)
            .filter(|id| id.starts_with("remember."))
            .collect();
        if let Some(token) = g
            .sessions
            .lock()
            .unwrap()
            .commit(&token, Instant::now(), remember)?
        {
            p.headers.append(
                SET_COOKIE,
                HeaderValue::from_str(&format!(
                    "{COOKIE_NAME}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
                    TTL.as_secs()
                ))
                .unwrap(),
            );
        }
    }
    Ok(Response::from_parts(p, Full::new(b)))
}
#[tokio::main(worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config: serde_json::Value = serde_json::from_slice(&std::fs::read(
        std::env::args_os().nth(1).ok_or("expected rules")?,
    )?)?;
    let g = Arc::new(Guard {
        request: RuleSet::from_json(&config["request"].to_string())?,
        response: RuleSet::from_json(&config["response"].to_string())?,
        sessions: Default::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:8184").await?;
    let permits = Arc::new(Semaphore::new(16));
    loop {
        let permit = permits.clone().acquire_owned().await?;
        let (sock, _) = listener.accept().await?;
        let g = g.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req| {
                let g = g.clone();
                async move {
                    let reply = timeout(Duration::from_secs(8), inspect(&g, req))
                        .await
                        .unwrap_or(Err(StatusCode::GATEWAY_TIMEOUT))
                        .unwrap_or_else(response);
                    Ok::<_, Infallible>(reply)
                }
            });
            let _ = timeout(
                Duration::from_secs(12),
                hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(sock), svc),
            )
            .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_expiry() {
        let now = Instant::now();
        let mut s = Sessions::default();
        let issued = s
            .commit("untrusted", now, ["remember.a".to_string()].into())
            .unwrap()
            .unwrap();
        assert!(s.lookup("untrusted", now).is_empty());
        assert_eq!(s.lookup(&issued, now).len(), 1);
        assert!(s.lookup(&issued, now + TTL).is_empty());
    }
}
