//! Native server adapter. Each opaque handle is owned by one request pool.
//! See web/native/argon.h for the pointer and buffer lifetime contract.
mod strict_json;
use argon_matrix::{Document, RuleSet};
use hyper::{header::*, StatusCode};
use std::{
    collections::{BTreeSet, HashMap},
    io::Read,
    sync::OnceLock,
    time::{Duration, Instant},
};
#[allow(dead_code)]
mod policy {
    use super::*;
    include!("policy.rs");
    #[derive(Default)]
    pub struct Tx {
        h: HeaderMap,
        body: Vec<u8>,
        cookie: Vec<u8>,
        token: String,
        prior: BTreeSet<String>,
        hits: Vec<String>,
        response: bool,
    }
    type ResultCode = Result<(), StatusCode>;
    const DOWN: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
    const BAD: StatusCode = StatusCode::BAD_REQUEST;
    pub(crate) mod shared {
        include!("shared.rs");
        #[cfg(test)]
        mod tests {
            include!("shared_test.rs");
        }
    }
    struct Engine {
        rules: (RuleSet, RuleSet),
        table: Option<shared::Table>,
    }
    static ENGINE: OnceLock<Option<Engine>> = OnceLock::new();
    #[no_mangle]
    pub extern "C" fn ar_init() -> i32 {
        #[cfg(test)]
        shared::INJECT.store(true, std::sync::atomic::Ordering::SeqCst);
        run(|| {
            ENGINE
                .get_or_init(|| {
                    let bytes = std::fs::read("/opt/argon/http.json").ok()?;
                    Some(Engine {
                        rules: compile_policy(&bytes).ok()?,
                        table: shared::Table::attach(shared::PATH.as_ref(), &bytes).ok(),
                    })
                })
                .as_ref()
                .filter(|e| e.table.is_some())
                .map(|_| ())
                .ok_or(DOWN)
        })
    }
    fn engine() -> Result<&'static Engine, StatusCode> {
        ENGINE.get().and_then(Option::as_ref).ok_or(DOWN)
    }
    fn table() -> Result<&'static shared::Table, StatusCode> {
        engine()?.table.as_ref().ok_or(DOWN)
    }
    fn run(f: impl FnOnce() -> ResultCode) -> i32 {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
            .unwrap_or(Err(DOWN))
            .err()
            .map_or(0, |s| s.as_u16() as i32)
    }
    unsafe fn data<'a>(p: *const u8, n: usize) -> &'a [u8] {
        if n == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(p, n)
        }
    }
    #[no_mangle]
    pub extern "C" fn ar_new() -> *mut Tx {
        Box::into_raw(Box::default())
    }
    #[no_mangle]
    pub unsafe extern "C" fn ar_free(p: *mut Tx) {
        drop(Box::from_raw(p))
    }
    #[no_mangle]
    pub unsafe extern "C" fn ar_bytes(tx: &Tx, cookie: i32, n: &mut usize) -> *const u8 {
        let b = if cookie != 0 { &tx.cookie } else { &tx.body };
        *n = b.len();
        b.as_ptr()
    }
    #[no_mangle]
    pub unsafe extern "C" fn ar_header(
        tx: &mut Tx,
        k: *const u8,
        n: usize,
        v: *const u8,
        m: usize,
    ) -> i32 {
        run(|| {
            if tx.h.len() >= 4096 {
                return Err(BAD);
            }
            tx.h.try_append(
                HeaderName::from_bytes(data(k, n)).map_err(|_| BAD)?,
                HeaderValue::from_bytes(data(v, m)).map_err(|_| BAD)?,
            )
            .map_err(|_| BAD)?;
            Ok(())
        })
    }
    #[no_mangle]
    pub unsafe extern "C" fn ar_add(tx: &mut Tx, p: *const u8, n: usize) -> i32 {
        run(|| {
            if n > LIMIT - tx.body.len() {
                return Err(if tx.response {
                    StatusCode::BAD_GATEWAY
                } else {
                    StatusCode::PAYLOAD_TOO_LARGE
                });
            }
            tx.body.extend_from_slice(data(p, n));
            Ok(())
        })
    }
    #[no_mangle]
    pub unsafe extern "C" fn ar_request(
        tx: &mut Tx,
        m: *const u8,
        n: usize,
        u: *const u8,
        l: usize,
    ) -> i32 {
        run(|| {
            let method = data(m, n);
            if data(u, l).contains(&b'#') {
                return Err(BAD);
            }
            let uri = hyper::Uri::try_from(data(u, l)).map_err(|_| BAD)?;
            let mut h = std::mem::take(&mut tx.h);
            if uri.authority().is_some()
                || method == b"CONNECT"
                || partial(&h)
                || h.contains_key(UPGRADE)
                || h.contains_key(TRAILER)
            {
                return Err(BAD);
            }
            if h.contains_key(CONTENT_ENCODING) {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            tx.token = take_token(&mut h)?;
            if let Some(v) = h.get(COOKIE) {
                tx.cookie = v.as_bytes().to_vec()
            }
            remove_hop(&mut h)?;
            if !tx.token.is_empty() {
                tx.prior = table()?
                    .lookup(&tx.token, shared::now().map_err(|_| DOWN)?)
                    .map_err(|_| DOWN)?
            }
            let doc = request_document(method, &uri, &h, std::mem::take(&mut tx.body), &tx.prior);
            tx.hits = evaluate(&engine()?.rules.0, &doc)?;
            tx.response = true;
            Ok(())
        })
    }
    #[no_mangle]
    pub extern "C" fn ar_reset(tx: &mut Tx) {
        tx.body.clear();
        tx.cookie.clear()
    }
    #[no_mangle]
    pub extern "C" fn ar_response(tx: &mut Tx, status: i32) -> i32 {
        run(|| {
            let h = &mut tx.h;
            if status == 206
                || partial(h)
                || h.contains_key(CONTENT_ENCODING)
                || h.contains_key(TRAILER)
                || reserved_cookie(h)
            {
                return Err(StatusCode::BAD_GATEWAY);
            }
            remove_hop(h).map_err(|_| StatusCode::BAD_GATEWAY)?;
            let doc = response_document(status as u16, h, tx.body.clone(), &tx.hits, &tx.prior);
            let ids = evaluate(&engine()?.rules.1, &doc)?;
            if (200..300).contains(&status) {
                let remember: BTreeSet<_> = tx
                    .hits
                    .iter()
                    .chain(ids.iter())
                    .filter(|id| id.starts_with("remember."))
                    .cloned()
                    .collect();
                if !remember.is_empty() {
                    if let Some(t) = table()?
                        .commit(&tx.token, shared::now().map_err(|_| DOWN)?, &remember)
                        .map_err(|_| DOWN)?
                    {
                        tx.cookie=format!("{COOKIE_NAME}={t}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",TTL.as_secs()).into_bytes();
                    }
                }
            }
            Ok(())
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn segmented_binary_body_and_limits() {
            let mut tx = Tx::default();
            let payload = vec![0xff; LIMIT];
            unsafe {
                assert_eq!(ar_add(&mut tx, std::ptr::null(), 0), 0);
                assert_eq!(ar_add(&mut tx, payload.as_ptr(), LIMIT - 1), 0);
                assert_eq!(ar_add(&mut tx, b"\0".as_ptr(), 1), 0);
                assert_eq!(ar_add(&mut tx, b"x".as_ptr(), 1), 413);
                let mut n = 0;
                let p = ar_bytes(&tx, 0, &mut n);
                assert_eq!(n, LIMIT);
                assert_eq!(*p.add(n - 1), 0);
                tx.response = true;
                assert_eq!(ar_add(&mut tx, b"x".as_ptr(), 1), 502);
                ar_reset(&mut tx);
                assert!(tx.body.is_empty());
            }
        }

        #[test]
        fn policy_boundaries() {
            assert!(compile_policy(br#"{"request":[],"response":[],"response":[]}"#).is_err());
            assert!(compile_policy(br#"{"request":[],"response":[],"other":[]}"#).is_err());
            assert!(shared::names(br#"{"request":[{"id":"a|b"}],"response":[]}"#).is_err());
            let mut h = HeaderMap::new();
            h.insert(
                CONNECTION,
                HeaderValue::from_static("keep-alive, X-Inspect"),
            );
            assert_eq!(remove_hop(&mut h), Err(StatusCode::BAD_REQUEST));
            let mut tx = Tx::default();
            tx.h = h;
            assert_eq!(ar_response(&mut tx, 200), 502);
        }
        #[test]
        fn cookie_boundaries_and_origin_spoofing() {
            let mut tx = Tx::default();
            let token = "1".repeat(32);
            let cookie = format!("{COOKIE_NAME}={token}");
            for v in ["a=b", &cookie, "c=d"] {
                tx.h.append(COOKIE, HeaderValue::from_str(v).unwrap());
            }
            assert_eq!(take_token(&mut tx.h).unwrap(), token);
            assert_eq!(tx.h[COOKIE], "a=b; c=d");
            tx.h.append(SET_COOKIE, HeaderValue::from_static("ok=yes"));
            tx.h.append(SET_COOKIE, HeaderValue::from_static("__Host-argon =x"));
            assert_eq!(ar_response(&mut tx, 200), 502);
            tx.h.clear();
            tx.h.append(SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
            assert_eq!(ar_response(&mut tx, 200), 502);
        }
    }
}
