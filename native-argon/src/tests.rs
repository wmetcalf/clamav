use super::*;
use serde_json::json;
use std::time::Duration;
use std::cell::Cell;

const HTTP: &str = include_str!("../examples/http.argon");
const JOB: &str = include_str!("../examples/blastbox.argon");
const LOCAL: &str = include_str!("../examples/local.argon");

fn configured() -> Database {
    Database {
        backend: Some(Backend {
            engine: "titanarum".into(), endpoint: "http://127.0.0.1:1".into(), direct: true,
            token: CString::new("test").unwrap(), connect: 300, request: 500, poll: 20,
        }),
        ..Default::default()
    }
}

fn empty() -> View { unsafe { std::mem::zeroed() } }
fn end() -> Instant { Instant::now() + Duration::from_secs(5) }

#[test]
fn database_load_is_atomic() {
    let mut db = configured();
    assert_eq!(db.load(LOCAL).unwrap(), 1);
    assert!(db.load(LOCAL).is_err());
    assert!(db.load("not-json").is_err());
    assert!(db.load(&HTTP.replace("titanarum", "other")).is_err());
    assert_eq!(db.names.len(), 1);
    let mut result = empty();
    db.scan(b"CLAM-ARGON-LOCAL-MARKER", true, end(), &mut result, || panic!()).unwrap();
    assert_eq!(result.nhits, 1);
    assert_eq!(result.hits[0], db.names["Test:LocalMarker"].as_ptr());
}

#[test]
fn no_call_on_miss_or_returned_child() {
    let mut db = configured();
    db.load(HTTP).unwrap();
    for (payload, allowed) in [("plain", true), ("ARGON-EXTRACT-ME", false)] {
        let mut result = empty();
        db.scan(payload.as_bytes(), allowed, end(), &mut result, || panic!()).unwrap();
        assert_eq!((result.nhits, result.called), (0, 0));
    }
}

#[test]
fn combines_structured_and_byte_matches_in_one_fetch() {
    let mut db = configured();
    assert_eq!(db.load(HTTP).unwrap(), 2);
    for (brand, hits) in [("Example Bank", 2), ("Other", 1)] {
        let calls = Cell::new(0);
        let mut view = empty();
        db.scan(b"ARGON-EXTRACT-ME", true, end(), &mut view, || {
            calls.set(calls.get()+1);
            let mut out = Output::new(MAX, 8);
            out.report(json!({"document":{"brand":brand}}))?;
            out.buffer("text", b"VERIFY YOUR ACCOUNT password".to_vec())?;
            Ok(out)
        }).unwrap();
        assert_eq!((view.nhits, calls.get()), (hits, 1));
    }
}

#[test]
fn blastbox_payload_and_failed_resume() {
    let mut db = configured();
    db.load(JOB).unwrap();
    let mut view = empty();
    db.scan(b"%PDF-1.7", true, end(), &mut view, || {
        let mut out = Output::new(MAX, 8);
        out.report(json!({"metadata":{"fields":{"doc_title":"Invoice"}}}))?;
        out.buffer("text", b"password".to_vec())?;
        Ok(out)
    }).unwrap();
    assert_eq!(view.nhits, 1);
    let mut bad = empty();
    assert!(db.scan(b"%PDF-1.7", true, end(), &mut bad, || Ok(Output::new(MAX, 8))).is_err());
    assert_eq!(bad.nhits, 0);
}

#[test]
fn deadline_and_independent_raw_detection() {
    let mut db = configured();
    db.load(HTTP).unwrap();
    db.load(LOCAL).unwrap();
    let mut view = empty();
    let res = db.scan(b"ARGON-EXTRACT-ME CLAM-ARGON-LOCAL-MARKER", true, Instant::now(),
                      &mut view, || panic!());
    assert!(matches!(res, Err(Error::Timeout)));
    assert_eq!(view.nhits, 1);
}

// Test the real Rust decoder and libcurl transport without a deployed service.
fn fixture(replies: Vec<(&'static str, u16, String)>) -> (Backend, std::thread::JoinHandle<()>) {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    let mut backend = configured().backend.unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    backend.endpoint = format!("http://{}", socket.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for (prefix, status, reply) in replies {
            let (mut stream, _) = socket.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with(prefix), "{line}");
            let mut n = 0usize;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" { break; }
                if let Some(len) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    n = len.trim().parse().unwrap();
                }
            }
            reader.read_exact(&mut vec![0; n]).unwrap();
            drop(reader);
            write!(stream, "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
        }
    });
    (backend, server)
}

#[test]
fn blastbox_job_round_trip() {
    use sha2::{Digest, Sha256};
    let input = b"%PDF-1.7";
    let child = "CLAM-ARGON-LOCAL-MARKER";
    let meta = json!({
        "engine":"titanarum", "input_sha256":format!("{:x}", Sha256::digest(input)),
        "status":"ok", "warnings":[],
        "payload":{"type":"document","metadata":{"fields":{"doc_title":"Invoice"}},
                   "children":[{"_type":"extracted_text","char_count":8,"text":"password"}]},
        "artifacts":[{"kind":"embedded_file","id":"file1","bytes":child.len(),
                      "sha256":format!("{:x}",Sha256::digest(child.as_bytes()))}]
    });
    let (mut api, server) = fixture(vec![
        ("POST /v1/jobs ", 202, json!({"job_id":"j1"}).to_string()),
        ("GET /v1/jobs/j1?wait=", 200, json!({"job_id":"j1","engine":"titanarum","status":"done","net_policy":"none"}).to_string()),
        ("GET /v1/jobs/j1/metadata ", 200, meta.to_string()),
        ("GET /v1/jobs/j1/artifacts/file1 ", 200, child.to_owned()),
    ]);
    api.direct = false;
    let mut db = configured();
    db.load(JOB).unwrap();
    let mut view = empty();
    let deadline = end();
    db.scan(input, true, deadline, &mut view, || api.fetch(input, true, deadline, MAX, 8)).unwrap();
    server.join().unwrap();
    assert_eq!((view.nhits, view.nfiles), (1, 1));
    unsafe {
        assert_eq!(slice::from_raw_parts(view.files[0], view.lengths[0]), child.as_bytes());
        ca_result_free(&mut view);
        assert!(view.owner.is_null());
    }
}

#[test]
fn bad_digest_malformed_base64_and_exhausted_budget_fail() {
    use sha2::{Digest, Sha256};
    let input = b"ARGON-EXTRACT-ME";
    let hash = format!("{:x}", Sha256::digest(input));
    for (digest, text, budget) in [("wrong", "YQ==", MAX), (hash.as_str(), "!", MAX), (hash.as_str(), "YQ==", 0)] {
        let reply = json!({"schema":"clam-analysis/1","engine":"titanarum","status":"ok","input_sha256":digest,
            "detections":[],"buffers":[{"name":"text","data_b64":text}],"files":[]});
        let (api, server) = fixture(vec![("POST / ", 200, reply.to_string())]);
        assert!(api.fetch(input, false, end(), budget, 8).is_err());
        server.join().unwrap();
    }
}

#[test]
fn mail_conversion_requires_the_declared_message_and_resumes_on_json() {
    use sha2::{Digest, Sha256};
    let input = b"BBOuterMarker";
    let child = "Subject: normalized email";
    let rule = include_str!("../examples/mail.argon");
    for count in [1, 2] {
        let meta = json!({
            "engine":"email-convert", "status":"ok", "warnings":[],
            "input_sha256":format!("{:x}", Sha256::digest(input)),
            "payload":{"_type":"record","fields":{"schema_version":"mail-convert/1",
                "message_count":count,"normalizations":["csv_unwrap"]}},
            "artifacts":[{"kind":"file","id":"message-000001","path":"message-000001.eml",
                "bytes":child.len(),"sha256":format!("{:x}",Sha256::digest(child.as_bytes()))}]
        });
        let mut replies = vec![
            ("POST /v1/jobs ", 202, json!({"job_id":"j1"}).to_string()),
            ("GET /v1/jobs/j1?wait=", 200, json!({"job_id":"j1","engine":"email-convert",
                "status":"done","net_policy":"none"}).to_string()),
            ("GET /v1/jobs/j1/metadata ", 200, meta.to_string()),
        ];
        if count == 1 {
            replies.push(("GET /v1/jobs/j1/artifacts/message-000001 ", 200, child.to_owned()));
        }
        let (mut api, server) = fixture(replies);
        api.direct = false;
        api.engine = "email-convert".into();
        let mut db = Database::default();
        db.backend = Some(api);
        db.load(rule).unwrap();
        let mut view = empty();
        let deadline = end();
        let result = db.scan(input, true, deadline, &mut view, || {
            db.backend.as_ref().unwrap().fetch(input, false, deadline, MAX, 8)
        });
        server.join().unwrap();
        if count == 1 {
            result.unwrap();
            assert_eq!((view.nhits, view.nfiles), (1, 1));
            unsafe {
                assert_eq!(slice::from_raw_parts(view.files[0], view.lengths[0]), child.as_bytes());
                ca_result_free(&mut view);
            }
        } else {
            assert!(result.is_err());
            assert_eq!((view.nhits, view.nfiles), (0, 0));
        }
    }
}
