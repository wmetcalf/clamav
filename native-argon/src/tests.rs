use super::*;
use serde_json::{json, Value};
use std::time::Duration;
use std::cell::Cell;

const HTTP: &str = include_str!("../examples/http.argon");
const JOB: &str = include_str!("../examples/blastbox.argon");
const LOCAL: &str = include_str!("../examples/local.argon");

fn configured() -> Database {
    Database {
        backend: Some(Backend {
            tesseract: None, pin: None, route: false, engine: "titanarum".into(), endpoint: "http://127.0.0.1:1".into(), direct: true,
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
    db.scan(b"CLAM-ARGON-LOCAL-MARKER", true, end(), &mut result, |_| panic!()).unwrap();
    assert_eq!(result.nhits, 1);
    assert_eq!(result.hits[0], db.names["Test:LocalMarker"].as_ptr());
}

#[test]
fn no_call_on_miss_or_returned_child() {
    let mut db = configured();
    db.load(HTTP).unwrap();
    for (payload, allowed) in [("plain", true), ("ARGON-EXTRACT-ME", false)] {
        let mut result = empty();
        db.scan(payload.as_bytes(), allowed, end(), &mut result, |_| panic!()).unwrap();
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
        db.scan(b"ARGON-EXTRACT-ME", true, end(), &mut view, |_| {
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
    db.scan(b"%PDF-1.7", true, end(), &mut view, |_| {
        let mut out = Output::new(MAX, 8);
        out.report(json!({"metadata":{"fields":{"doc_title":"Invoice"}}}))?;
        out.buffer("text", b"password".to_vec())?;
        Ok(out)
    }).unwrap();
    assert_eq!(view.nhits, 1);
    let mut bad = empty();
    assert!(db.scan(b"%PDF-1.7", true, end(), &mut bad, |_| Ok(Output::new(MAX, 8))).is_err());
    assert_eq!(bad.nhits, 0);
}

#[test]
fn deadline_and_independent_raw_detection() {
    let mut db = configured();
    db.load(HTTP).unwrap();
    db.load(LOCAL).unwrap();
    let mut view = empty();
    let res = db.scan(b"ARGON-EXTRACT-ME CLAM-ARGON-LOCAL-MARKER", true, Instant::now(),
                      &mut view, |_| panic!());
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

fn signed_metadata(meta: &Value) -> (receipt::Pin, String) {
    use base64::{engine::general_purpose::URL_SAFE, Engine};
    use openssl::{ec::{EcGroup, EcKey}, hash::MessageDigest, nid::Nid, pkey::PKey, sign::Signer};
    use sha2::{Digest, Sha256};
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let pin = receipt::Pin::parse(&key.public_key_to_pem().unwrap()).unwrap();
    let id = format!("{:x}", Sha256::digest(key.public_key_to_der().unwrap()));
    let doc = json!({"v":1, "alg":"ES256", "status":"done", "key_id":&id[..16],
        "job_id":"j1", "engine":meta["engine"], "net_policy_effective":"none",
        "input_sha256":meta["input_sha256"],
        "metadata_sha256":format!("{:x}",Sha256::digest(meta.to_string()))});
    let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
    signer.update(&receipt::canonical(&doc).unwrap()).unwrap();
    let signature = URL_SAFE.encode(signer.sign_to_vec().unwrap());
    (pin, json!({"attestation":doc, "signature":signature}).to_string())
}

#[test]
fn reject_unbound_or_modified_receipts() {
    use sha2::{Digest, Sha256};
    let meta = json!({"engine":"example","input_sha256":"a".repeat(64)});
    let hash = format!("{:x}", Sha256::digest(meta.to_string()));
    let input = meta["input_sha256"].as_str().unwrap();
    let (pin, body) = signed_metadata(&meta);
    let mut envelope: Value = serde_json::from_str(&body).unwrap();
    pin.verify(&envelope, "j1", "example", input, &hash).unwrap();
    assert!(pin.verify(&envelope, "other", "example", input, &hash).is_err());
    assert!(pin.verify(&envelope, "j1", "other", input, &hash).is_err());
    assert!(pin.verify(&envelope, "j1", "example", "other", &hash).is_err());
    assert!(pin.verify(&envelope, "j1", "example", input, "other").is_err());
    assert!(signed_metadata(&meta).0.verify(&envelope, "j1", "example", input, &hash).is_err());
    envelope["attestation"]["host"] = json!("changed");
    assert!(pin.verify(&envelope, "j1", "example", input, &hash).is_err());
    assert_eq!(receipt::canonical(&json!({"z":"é😀","a":true})).unwrap(),
               br#"{"a":true,"z":"\u00e9\ud83d\ude00"}"#);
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
    let (pin, signed) = signed_metadata(&meta);
    let (mut api, server) = fixture(vec![
        ("POST /v1/jobs ", 202, json!({"job_id":"j1"}).to_string()),
        ("GET /v1/jobs/j1?wait=", 200, json!({"job_id":"j1","engine":"titanarum","status":"done","net_policy":"none"}).to_string()),
        ("GET /v1/jobs/j1/metadata ", 200, meta.to_string()),
        ("GET /v1/jobs/j1/attestation ", 200, signed),
        ("GET /v1/jobs/j1/artifacts/file1 ", 200, child.to_owned()),
    ]);
    api.pin = Some(pin);
    api.direct = false;
    let mut db = configured();
    db.load(JOB).unwrap();
    let mut view = empty();
    let deadline = end();
    db.scan(input, true, deadline, &mut view, |_| api.fetch(input, true, deadline, MAX, 8, &HashSet::new())).unwrap();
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
        assert!(api.fetch(input, false, end(), budget, 8, &HashSet::new()).is_err());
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
        let (pin, signed) = signed_metadata(&meta);
        let mut replies = vec![
            ("POST /v1/jobs ", 202, json!({"job_id":"j1"}).to_string()),
            ("GET /v1/jobs/j1?wait=", 200, json!({"job_id":"j1","engine":"email-convert",
                "status":"done","net_policy":"none"}).to_string()),
            ("GET /v1/jobs/j1/metadata ", 200, meta.to_string()),
            ("GET /v1/jobs/j1/attestation ", 200, signed),
        ];
        if count == 1 {
            replies.push(("GET /v1/jobs/j1/artifacts/message-000001 ", 200, child.to_owned()));
        }
        let (mut api, server) = fixture(replies);
        api.pin = Some(pin);
        api.direct = false;
        api.engine = "email-convert".into();
        let mut db = Database::default();
        db.backend = Some(api);
        db.load(rule).unwrap();
        let mut view = empty();
        let deadline = end();
        let result = db.scan(input, true, deadline, &mut view, |_| {
            db.backend.as_ref().unwrap().fetch(input, false, deadline, MAX, 8, &HashSet::new())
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

#[test]
fn rendered_png_limits_and_selective_analysis() {
    use image::{DynamicImage, ImageFormat};
    use std::io::Cursor;
    let mut png = Cursor::new(Vec::new());
    DynamicImage::new_rgb8(64, 64).write_to(&mut png, ImageFormat::Png).unwrap();
    let mut output = Output::new(MAX, 8);
    let wanted = HashSet::from(["render_phash"]);
    let mut budget = 4096;
    assert!(render::analyze(b"invalid", &wanted, None, &mut budget, end(), &mut output).is_err());
    let data = png.get_ref();
    assert!(matches!(render::analyze(data, &wanted, None, &mut budget, Instant::now(), &mut output), Err(Error::Timeout)));
    render::analyze(data, &wanted, None, &mut budget, end(), &mut output).unwrap();
    assert_eq!(output.buffers, vec![("render_phash".into(), b"0000000000000000".to_vec())]);
    assert_eq!(budget, 0);
    assert!(matches!(render::analyze(data, &wanted, None, &mut budget, end(), &mut output), Err(Error::Limit)));
}

#[test]
fn rendered_rules_are_opt_in_and_isolate_each_page() {
    let rule = json!([{
        "id":"Test:Split", "strings":{
            "gate":{"buffer":"payload","content":"Office"},
            "text":{"buffer":"render_ocr","content":"Orange planet"}
        },
        "enrich":{"when":"gate","input":"payload","tool":"clippyshot","as":"render_ocr","contract":"bytes"},
        "condition":"gate and text"
    }]).to_string();
    let mut db = configured();
    let api = db.backend.as_mut().unwrap();
    api.engine = "clippyshot".to_owned();
    api.tesseract = Some("/bin/false".into());
    assert!(db.load(&rule).is_err());
    db.backend.as_mut().unwrap().direct = false;
    db.load(&rule).unwrap();
    let mut view = empty();
    db.scan(b"Office", true, end(), &mut view, |wanted| {
        assert_eq!(wanted, &HashSet::from(["render_ocr"]));
        let mut out = Output::new(MAX, 8);
        out.buffer("render_ocr", b"Orange ".to_vec())?;
        out.buffer("render_ocr", b"planet".to_vec())?;
        Ok(out)
    }).unwrap();
    assert_eq!((view.called, view.nhits), (1, 0));
}

#[test]
fn reject_substituted_render_before_analysis() {
    use sha2::{Digest, Sha256};
    let input = b"Office";
    let meta = json!({
        "engine":"clippyshot", "input_sha256":format!("{:x}", Sha256::digest(input)),
        "status":"ok", "warnings":[], "payload":{"_type":"record","fields":{},
            "children":[{"_type":"page","index":1,"image":{"id":"page1"}}],
            "metadata":{"fields":{"truncated":false,"page_count_total":1,"page_count_rendered":1}}},
        "artifacts":[{"kind":"image","id":"page1","bytes":7,
                      "sha256":format!("{:x}",Sha256::digest(b"correct"))}]
    });
    let (pin, signed) = signed_metadata(&meta);
    let (mut api, server) = fixture(vec![
        ("POST /v1/jobs ", 202, json!({"job_id":"j1"}).to_string()),
        ("GET /v1/jobs/j1?wait=", 200, json!({"job_id":"j1","engine":"clippyshot","status":"done","net_policy":"none"}).to_string()),
        ("GET /v1/jobs/j1/metadata ", 200, meta.to_string()),
        ("GET /v1/jobs/j1/attestation ", 200, signed),
        ("GET /v1/jobs/j1/artifacts/page1 ", 200, "changed".into()),
    ]);
    api.engine = "clippyshot".into();
    api.pin = Some(pin);
    api.direct = false;
    assert!(api.fetch(input, false, end(), MAX, 8, &HashSet::from(["render_qr"])).is_err());
    server.join().unwrap();
}

#[test]
fn projection_limits_and_reserved_names() {
    let mut rule: Value = serde_json::from_str(JOB).unwrap();
    rule[0]["enrich"]["outputs"] = json!([{"as":"shot","path":"blob","decode":"base64"}]);
    let mut db = configured();
    db.load(&rule.to_string()).unwrap();
    for (n, spare) in [(262145, MAX), (6, 5)] {
        use base64::Engine;
        let report = json!({"blob":base64::engine::general_purpose::STANDARD.encode(vec![1u8;n])});
        let mut output = Output::new(report.to_string().len()+spare, 8);
        output.report(report).unwrap();
        assert!(db.scan(b"%PDF-test", true, end(), &mut empty(), |_| Ok(output)).is_err());
    }
    rule[0]["enrich"]["outputs"][0]["as"] = json!("render_ocr");
    assert!(configured().load(&rule.to_string()).is_err());
}

#[test]
fn reject_partial_clippyshot_even_without_warning() {
    use sha2::{Digest, Sha256};
    let input = b"Office";
    for (truncated, total) in [(true, 1), (false, 2), (false, 1)] {
        let meta = json!({
            "engine":"clippyshot", "input_sha256":format!("{:x}", Sha256::digest(input)),
            "status":"ok", "warnings":[], "payload":{"_type":"record","fields":{},
                "metadata":{"fields":{"truncated":truncated,"page_count_total":total,"page_count_rendered":1}}},
            "artifacts":[]
        });
        let (pin, signed) = signed_metadata(&meta);
        let (mut api, server) = fixture(vec![
            ("POST /v1/jobs ", 202, json!({"job_id":"j1"}).to_string()),
            ("GET /v1/jobs/j1?wait=", 200, json!({"job_id":"j1","engine":"clippyshot","status":"done","net_policy":"none"}).to_string()),
            ("GET /v1/jobs/j1/metadata ", 200, meta.to_string()),
            ("GET /v1/jobs/j1/attestation ", 200, signed),
        ]);
        api.engine = "clippyshot".into();
        api.pin = Some(pin);
        api.direct = false;
        assert!(api.fetch(input, false, end(), MAX, 8, &HashSet::new()).is_err());
        server.join().unwrap();
    }
}

#[test]
fn only_explicit_signed_blank_pages_can_omit_all_images() {
    use sha2::{Digest, Sha256};
    let input = b"Office";
    for (total, blanks, valid) in [(1, vec![1], true), (0, vec![], false), (2, vec![1,1], false)] {
        let detail = json!({"render":{"page_count_total":total,"page_count_rendered":0,
            "truncated":false,"blank_pages_skipped":total,"blank_pages":blanks}});
        let meta = json!({
            "engine":"clippyshot","input_sha256":format!("{:x}",Sha256::digest(input)),
            "status":"ok","warnings":[],"payload":{"_type":"record","fields":{},"children":[],
                "metadata":{"fields":{"truncated":false,"page_count_total":total,
                    "page_count_rendered":0,"clippyshot_metadata":detail.to_string()}}},
            "artifacts":[]
        });
        let (pin, signed) = signed_metadata(&meta);
        let (mut api, server) = fixture(vec![
            ("POST /v1/jobs ", 202, json!({"job_id":"j1"}).to_string()),
            ("GET /v1/jobs/j1?wait=", 200, json!({"job_id":"j1","engine":"clippyshot","status":"done","net_policy":"none"}).to_string()),
            ("GET /v1/jobs/j1/metadata ", 200, meta.to_string()),
            ("GET /v1/jobs/j1/attestation ", 200, signed),
        ]);
        api.engine = "clippyshot".into();
        api.pin = Some(pin);
        api.direct = false;
        let result = api.fetch(input, false, end(), MAX, 8, &HashSet::from(["render_qr"]));
        server.join().unwrap();
        assert_eq!(result.is_ok(), valid);
    }
}
