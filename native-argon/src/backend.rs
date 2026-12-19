//! Operator-owned endpoints. No URLs, commands or credentials come from rules.
use crate::{check, Error, Result, MAX};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::ffi::{c_char, c_int, c_long, CString};
use std::time::{Duration, Instant};
use std::{env, thread};

extern "C" {
    fn ca_http(op: c_int, url: *const c_char, token: *const c_char, engine: *const c_char,
               sha: *const c_char, data: *const u8, length: usize, pdf: c_int, connect_ms: c_long,
               timeout_ms: c_long, out: *mut u8, cap: usize, used: *mut usize) -> c_int;
}

pub struct Backend {
    pub tesseract: Option<std::path::PathBuf>,
    pub pin: Option<crate::receipt::Pin>,
    pub route: bool,
    pub engine: String,
    pub endpoint: String,
    pub direct: bool,
    pub token: CString,
    pub connect: u32,
    pub request: u32,
    pub poll: u32,
}

fn setting(key: &str, default: u32) -> Result<u32> {
    let n = match env::var(key) {
        Ok(s) => s.parse::<u32>().map_err(|_| Error::Invalid)?,
        Err(env::VarError::NotPresent) => default,
        _ => return Err(Error::Invalid),
    };
    check((1..=60000).contains(&n))?;
    Ok(n)
}

fn id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s != "." && s != ".." &&
        s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn sha(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn string<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or(Error::Invalid)
}

fn list<'a>(v: &'a Value, k: &str) -> Result<&'a Vec<Value>> {
    v[k].as_array().ok_or(Error::Invalid)
}

pub fn remaining(end: Instant) -> Result<u32> {
    let ms = end.saturating_duration_since(Instant::now()).as_millis();
    if ms == 0 { Err(Error::Timeout) } else { Ok(ms.min(60000) as u32) }
}

impl Backend {
    pub fn load() -> Result<Self> {
        let engine = env::var("CLAMAV_ARGON_ENGINE").map_err(|_| Error::Invalid)?;
        check(id(&engine) && !engine.eq_ignore_ascii_case("clamav"))?;
        let (direct, url, key) = match (env::var_os("CLAMAV_ARGON_HTTP_URL"), env::var_os("CLAMAV_ARGON_BLASTBOX_URL")) {
            (Some(url), None) => (true, url, "CLAMAV_ANALYSIS_API_KEY"),
            (None, Some(url)) => (false, url, "BLASTBOX_API_KEY"),
            _ => return Err(Error::Invalid),
        };
        let endpoint = url.into_string().map_err(|_| Error::Invalid)?;
        let host = endpoint.strip_prefix("https://").or_else(|| endpoint.strip_prefix("http://127.0.0.1:"))
            .ok_or(Error::Invalid)?;
        check(!host.is_empty() && !host.starts_with('/') && (direct || !host.contains('/')) &&
              endpoint.bytes().all(|b| b.is_ascii_graphic() && !b"@?#\\".contains(&b)))?;
        let secret = env::var(key).map_err(|_| Error::Invalid)?;
        check(!secret.is_empty() && secret.len() <= 4096 && secret.bytes().all(|b| b.is_ascii_graphic()))?;
        let route = env::var_os("CLAMAV_ARGON_ROUTE").is_some();
        if route {
            let name = env::var("CLAMAV_ARGON_ROUTE").map_err(|_| Error::Invalid)?;
            check(!direct && name.starts_with("Blastbox.Route.") && name.len() > 15 && id(&name))?;
        }
        let pin = if direct { None } else { Some(crate::receipt::Pin::load()?) };
        Ok(Self {
            tesseract: env::var_os("CLAMAV_ARGON_TESSERACT").map(Into::into),
            pin, route,
            engine, endpoint, direct, token: CString::new(secret).map_err(|_| Error::Invalid)?,
            connect: setting("CLAMAV_ARGON_CONNECT_MS", 750)?,
            request: setting("CLAMAV_ARGON_REQUEST_MS", 5000)?,
            poll: setting("CLAMAV_ARGON_POLL_MS", 250)?,
        })
    }

    pub fn fetch(&self, input: &[u8], pdf: bool, end: Instant, bytes: usize, files: usize, wanted: &std::collections::HashSet<&str>) -> Result<Output> {
        let digest = sha(input);
        let call = |op: i32, path: &str, cap: usize| -> Result<Vec<u8>> {
            let url = CString::new(format!("{}{}", self.endpoint, path)).map_err(|_| Error::Invalid)?;
            let engine = CString::new(self.engine.as_str()).map_err(|_| Error::Invalid)?;
            let hash = CString::new(digest.as_str()).map_err(|_| Error::Invalid)?;
            let mut buf = vec![0u8; cap];
            let mut used = 0usize;
            let ms = self.request.min(remaining(end)?);
            let rc = unsafe {
                ca_http(op, url.as_ptr(), self.token.as_ptr(), engine.as_ptr(), hash.as_ptr(),
                        input.as_ptr(), input.len(), pdf as i32, self.connect.min(ms) as c_long,
                        ms as c_long, buf.as_mut_ptr(), cap, &mut used)
            };
            if rc == 1 { return Err(Error::Timeout); }
            check(rc == 0 && used <= cap)?;
            remaining(end)?;
            buf.truncate(used);
            Ok(buf)
        };
        let json = |op, path: &str, cap| -> Result<Value> {
            serde_json::from_slice(&call(op, path, cap)?).map_err(|_| Error::Invalid)
        };
        let mut output = Output::new(bytes, files);
        if self.direct {
            let v = json(1, "", 12 << 20)?;
            check(v["schema"] == "clam-analysis/1" && v["engine"] == self.engine.as_str() &&
                  v["input_sha256"] == digest.as_str() && v["status"] == "ok")?;
            let codes = list(&v, "detections")?;
            check(codes.len() <= 32 && codes.iter().all(|c| c.as_str().is_some_and(id)))?;
            check(list(&v, "buffers")?.len() <= 256 && list(&v, "files")?.len() <= files)?;
            for buf in list(&v, "buffers")? {
                let encoded = string(buf, "data_b64")?;
                check(encoded.len() <= 349528)?;
                let data = STANDARD.decode(encoded).map_err(|_| Error::Invalid)?;
                output.buffer(string(buf, "name")?, data)?;
            }
            for file in list(&v, "files")? {
                check(matches!(string(file, "kind")?, "embedded" | "decoded"))?;
                let n = file["bytes"].as_u64().ok_or(Error::Invalid)?;
                let encoded = string(file, "data_b64")?;
                check(n > 5 && n <= output.left as u64 && encoded.len() == 4 * ((n as usize + 2) / 3))?;
                let data = STANDARD.decode(encoded).map_err(|_| Error::Invalid)?;
                output.child(file, data, &digest)?;
            }
            if let Some(report) = v.get("structured") {
                output.report(report.clone())?;
            }
            output.set_signals(&v["detections"])?;
        } else {
            let job = json(2, "/v1/jobs", 65536)?;
            let jid = string(&job, "job_id")?;
            check(id(jid))?;
            let path = format!("/v1/jobs/{jid}");
            loop {
                let wait = self.poll.min(remaining(end)? / 2).min(self.request / 2);
                let state = json(0, &format!("{path}?wait={:.3}", wait as f64 / 1000.0), 1 << 20)?;
                check(state["job_id"] == jid && state["engine"] == self.engine.as_str() &&
                      (state["net_policy"].is_null() || state["net_policy"] == "none"))?;
                match string(&state, "status")? {
                    "done" => break,
                    "queued" | "running" => thread::sleep(Duration::from_millis(10)),
                    _ => return Err(Error::Invalid),
                }
            }
            let metadata = call(0, &format!("{path}/metadata"), 2 << 20)?;
            let receipt = json(0, &format!("{path}/attestation"), 1 << 20)?;
            self.pin.as_ref().ok_or(Error::Invalid)?.verify(
                &receipt, jid, &self.engine, &digest, &sha(&metadata))?;
            let v: Value = serde_json::from_slice(&metadata).map_err(|_| Error::Invalid)?;
            check(v["engine"] == self.engine.as_str() && v["input_sha256"] == digest.as_str() && v["status"] == "ok")?;
            for w in list(&v, "warnings")? {
                let code = string(w, "code")?;
                check(!["truncat","exceeded","exhausted","error","timed_out","failed"].iter().any(|s| code.contains(*s)))?;
            }
            output.set_signals(&v["warnings"])?;
            output.walk(&v["payload"])?;
            output.report(v["payload"].clone())?;
            let mut ids = std::collections::HashSet::new();
            let artifacts = list(&v, "artifacts")?;
            let mut all_blank = false;
            if self.engine == "clippyshot" {
                let fields = &v["payload"]["metadata"]["fields"];
                let pages = fields["page_count_rendered"].as_u64().ok_or(Error::Invalid)?;
                let total = fields["page_count_total"].as_u64().ok_or(Error::Invalid)?;
                check(fields["truncated"] == false && (1..=16384).contains(&total) && pages <= total)?;
                remaining(end)?;
                // ClippyShot omits blank pages by default. The signed detailed
                // report must account for every omission, including its index.
                let mut seen = std::collections::HashSet::new();
                if pages < total {
                    let detail: Value = serde_json::from_str(string(fields, "clippyshot_metadata")?)
                        .map_err(|_| Error::Invalid)?;
                    Output::validate_tree(&detail)?;
                    remaining(end)?;
                    let render = &detail["render"];
                    let blanks = list(render, "blank_pages")?;
                    check(render["truncated"] == false &&
                          render["page_count_total"] == total && render["page_count_rendered"] == pages &&
                          render["blank_pages_skipped"] == total - pages && blanks.len() as u64 == total - pages)?;
                    for blank in blanks {
                        let index = blank.as_u64().ok_or(Error::Invalid)?;
                        check(index > 0 && index <= total && seen.insert(index))?;
                    }
                }
                let nodes = list(&v["payload"], "children")?;
                check(nodes.len() as u64 == pages && (wanted.is_empty() || pages <= 16))?;
                let mut image_ids = std::collections::HashSet::new();
                for artifact in artifacts.iter().filter(|a| a["kind"] == "image") {
                    check(image_ids.insert(string(artifact, "id")?))?;
                }
                if pages == 0 {
                    // The signed blank index set covers 1..=total.
                    check(image_ids.is_empty())?;
                    all_blank = true;
                }
                for page in nodes {
                    let index = page["index"].as_u64().ok_or(Error::Invalid)?;
                    let key = string(&page["image"], "id")?;
                    check(index > 0 && index <= total && seen.insert(index) && image_ids.remove(key))?;
                }
            }
            let mail = self.engine == "email-convert";
            if mail {
                let fields = &v["payload"]["fields"];
                check(fields["schema_version"] == "mail-convert/1"
                    && fields["message_count"].as_u64() == Some(artifacts.len() as u64)
                    && !artifacts.is_empty() && artifacts.len() <= files)?;
            }
            let mut pixels = 32_000_000;
            let mut images = 0;
            for artifact in artifacts {
                let kind = string(artifact, "kind")?;
                let rendered = kind == "image" && !wanted.is_empty();
                if rendered {
                    images += 1;
                    if images > 16 { return Err(Error::Limit); }
                } else if mail {
                    let key = string(artifact, "id")?;
                    let number = key.strip_prefix("message-").ok_or(Error::Invalid)?;
                    check(kind == "file" && number.len() == 6
                        && number.bytes().all(|b| b.is_ascii_digit())
                        && string(artifact, "path")? == format!("{key}.eml"))?;
                } else if !matches!(kind, "embedded_file" | "script") {
                    continue;
                }
                let key = string(artifact, "id")?;
                check(id(key) && ids.insert(key))?;
                let n = artifact["bytes"].as_u64().ok_or(Error::Invalid)?;
                check(n > 0 && n <= output.left as u64)?;
                if kind == "script" { check(n <= 262144)?; }
                else if !rendered { check(output.files.len() < files)?; }
                let data = call(0, &format!("{path}/artifacts/{key}"), n as usize)?;
                check(data.len() as u64 == n && sha(&data) == string(artifact, "sha256")?)?;
                if rendered {
                    output.charge(n as usize)?;
                    crate::render::analyze(&data, wanted, self.tesseract.as_deref(), &mut pixels, end, &mut output)?;
                } else if kind == "script" { output.buffer("script", data)?; }
                else { output.child(artifact, data, &digest)?; }
            }
            check(wanted.is_empty() || images > 0 || all_blank)?;
        }
        remaining(end)?;
        Ok(output)
    }
}

pub struct Output {
    pub report: Option<Value>,
    pub signals: Value,
    pub buffers: Vec<(String, Vec<u8>)>,
    pub files: Vec<Vec<u8>>,
    pub left: usize,
    max_files: usize,
}

impl Output {
    pub fn new(bytes: usize, max_files: usize) -> Self {
        Self { report: None, signals: Value::Null, buffers: vec![], files: vec![], left: bytes.min(MAX), max_files }
    }

    fn charge(&mut self, n: usize) -> Result<()> {
        self.left = self.left.checked_sub(n).ok_or(Error::Limit)?;
        Ok(())
    }

    fn validate_tree(v: &Value) -> Result<()> {
        // Bound the number and path length of nodes Argon will flatten.
        fn visit(v: &Value, left: &mut usize, depth: usize, path: usize) -> Result<()> {
            if *left == 0 || depth > 32 || path > 1024 { return Err(Error::Limit); }
            *left -= 1;
            match v {
                Value::Object(m) => for (k, x) in m { visit(x, left, depth+1, path+k.len()+1)?; },
                Value::Array(a) => for x in a { visit(x, left, depth+1, path+8)?; },
                _ => {}
            }
            Ok(())
        }
        visit(v, &mut 16384, 0, 0)
    }

    fn charge_json(&mut self, v: &Value) -> Result<()> {
        Self::validate_tree(v)?;
        let n = serde_json::to_vec(v).map_err(|_| Error::Invalid)?.len();
        if n > 2 << 20 { return Err(Error::Limit); }
        self.charge(n)
    }

    fn set_signals(&mut self, v: &Value) -> Result<()> {
        self.charge_json(v)?;
        self.signals = v.clone();
        Ok(())
    }

    pub fn report(&mut self, v: Value) -> Result<()> {
        check(v.is_object() || v.is_array())?;
        self.charge_json(&v)?;
        self.report = Some(v);
        Ok(())
    }

    pub fn buffer(&mut self, name: &str, data: Vec<u8>) -> Result<()> {
        check(id(name) && name != "payload" && name != "signals" &&
              !data.is_empty() && data.len() <= 262144 && self.buffers.len() < 256)?;
        self.charge(data.len())?;
        self.buffers.push((name.to_string(), data));
        Ok(())
    }

    fn child(&mut self, item: &Value, data: Vec<u8>, parent: &str) -> Result<()> {
        let hash = string(item, "sha256")?;
        check(self.files.len() < self.max_files && data.len() > 5 && hash != parent &&
              sha(&data) == hash && item["bytes"].as_u64() == Some(data.len() as u64))?;
        self.charge(data.len())?;
        self.files.push(data);
        Ok(())
    }

    fn walk(&mut self, node: &Value) -> Result<()> {
        let kind = node.get("type").or_else(|| node.get("_type")).and_then(Value::as_str).ok_or(Error::Invalid)?;
        if kind == "extracted_text" {
            let text = string(node, "text")?;
            check(node["char_count"].as_u64() == Some(text.chars().count() as u64))?;
            if !text.is_empty() { self.buffer("text", text.as_bytes().to_vec())?; }
        }
        let fields = &node["fields"];
        if fields["schema"] == "wtqrk.scan/1" {
            for k in ["budget_exhausted","detections_truncated","payloads_truncated"] {
                check(fields[k] == false)?;
            }
            for qr in list(fields, "payloads")? {
                self.buffer("qr", qr.as_str().ok_or(Error::Invalid)?.as_bytes().to_vec())?;
            }
        }
        if let Some(ocr) = node["metadata"]["fields"].get("redtusk:ocr") {
            let fields = &ocr["fields"];
            check(fields["text_truncated"] == false && fields["skipped"].is_null())?;
            let text = string(fields, "text")?;
            if !text.is_empty() { self.buffer("ocr", text.as_bytes().to_vec())?; }
        }
        if let Some(children) = node.get("children") {
            for child in children.as_array().ok_or(Error::Invalid)? { self.walk(child)?; }
        }
        Ok(())
    }
}
