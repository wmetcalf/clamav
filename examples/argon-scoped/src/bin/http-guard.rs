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
include!("../policy.rs");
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
    if std::env::args().nth(1).as_deref() == Some("--sessions") {
        return Ok(serve_sessions()?);
    }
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

// Only session state crosses this socket. The parent directory is worker-private.
fn serve_sessions() -> std::io::Result<()> {
    use std::{io::Write, os::unix::net::UnixListener};
    let mut sessions = Sessions::default();
    let listener = UnixListener::bind(SESSION_SOCKET)?;
    for conn in listener.incoming() {
        let mut sock = conn?;
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;
        sock.set_write_timeout(Some(Duration::from_millis(100)))?;
        let mut msg = Vec::new();
        if (&sock).take(65537).read_to_end(&mut msg).is_err() || msg.len() > 65536 {
            continue;
        }
        let Ok((token, updates)) = serde_json::from_slice::<SessionRequest>(&msg) else {
            continue;
        };
        let now = Instant::now();
        let reply: SessionReply = match updates {
            None => (sessions.lookup(&token, now), None),
            Some(ids) if ids.iter().all(|id| id.starts_with("remember.")) => {
                let Ok(t) = sessions.commit(&token, now, ids) else {
                    continue;
                };
                (Default::default(), t)
            }
            _ => continue,
        };
        let _ = serde_json::to_writer(&mut sock, &reply);
        let _ = sock.flush();
    }
    Ok(())
}
