// Offline adapter. A HAR entry is one transaction, never a session.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    v[key].as_str().ok_or("missing text field")
}

fn fields(v: &Value) -> Result<HeaderMap, &'static str> {
    let mut h = HeaderMap::new();
    for field in v["headers"].as_array().ok_or("missing headers")? {
        let k =
            HeaderName::from_bytes(text(field, "name")?.as_bytes()).map_err(|_| "invalid name")?;
        let value = HeaderValue::from_str(text(field, "value")?).map_err(|_| "invalid value")?;
        h.try_append(k, value).map_err(|_| "too many headers")?;
    }
    if partial(&h)
        || h.contains_key(CONTENT_ENCODING)
        || h.contains_key(UPGRADE)
        || h.contains_key(TRAILER)
    {
        return Err("unsupported encoding or protocol");
    }
    remove_hop(&mut h).map_err(|_| "unsupported connection options")?;
    Ok(h)
}

fn body(v: &Value, size: &Value) -> Result<Vec<u8>, &'static str> {
    let n = size.as_u64().ok_or("unknown body size")?;
    if n > LIMIT as u64 {
        return Err("body exceeds limit");
    }
    let data = match v["text"].as_str() {
        None if n == 0 && v.get("params").is_none() => Vec::new(),
        None => return Err("missing body"),
        Some(s) => match v.get("encoding") {
            None => s.as_bytes().to_vec(),
            Some(x) if x == "base64" => STANDARD.decode(s).map_err(|_| "invalid base64")?,
            _ => return Err("unsupported HAR encoding"),
        },
    };
    if data.len() as u64 != n {
        return Err("body length mismatch");
    }
    Ok(data)
}

fn entry(req: &RuleSet, res: &RuleSet, e: &Value) -> Result<Value, &'static str> {
    let r = &e["request"];
    let p = &e["response"];
    let url = text(r, "url")?;
    let uri = url.parse::<hyper::Uri>().map_err(|_| "invalid URL")?;
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.authority().is_none()
        || url.contains('#')
    {
        return Err("expected absolute HTTP URL without fragment");
    }
    let method =
        hyper::Method::from_bytes(text(r, "method")?.as_bytes()).map_err(|_| "invalid method")?;
    if method == hyper::Method::CONNECT {
        return Err("unsupported CONNECT");
    }
    let mut h = fields(r)?;
    take_token(&mut h).map_err(|_| "invalid cookie")?;
    let prior = BTreeSet::new();
    let doc = request_document(
        method.as_str().as_bytes(),
        &uri,
        &h,
        body(&r["postData"], &r["bodySize"])?,
        &prior,
    );
    let hits = match_ids(req, &doc).map_err(|_| "request scan capped")?;
    if hits.iter().any(|id| id.starts_with("deny.")) {
        return Ok(json!({"request":hits,"response":null}));
    }
    let h = fields(p)?;
    if reserved_cookie(&h) {
        return Err("reserved response cookie");
    }
    let status = p["status"]
        .as_u64()
        .filter(|n| (200..=599).contains(n))
        .ok_or("invalid status")?;
    if status == 206 {
        return Err("partial response");
    }
    let b = body(&p["content"], &p["content"]["size"])?;
    let reply = response_document(status as u16, &h, b, &hits, &prior);
    let response = match_ids(res, &reply).map_err(|_| "response scan capped")?;
    Ok(json!({"request":hits,"response":response}))
}

pub fn replay(
    req: &RuleSet,
    res: &RuleSet,
    file: std::ffi::OsString,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    std::fs::File::open(file)?
        .take((LIMIT * 4 + 1) as u64)
        .read_to_string(&mut input)?;
    if input.len() > LIMIT * 4 {
        return Err("HAR exceeds 32 MiB".into());
    }
    let har = strict_json::parse(&input)?;
    let rows = har["log"]["entries"]
        .as_array()
        .ok_or("missing log.entries")?;
    let mut incomplete = false;
    for (index, row) in rows.iter().enumerate() {
        let result = entry(req, res, row).unwrap_or_else(|error| {
            incomplete = true;
            json!({"incomplete":error})
        });
        println!(
            "{}",
            json!({"index":index,"session":"unavailable","result":result})
        );
    }
    if incomplete {
        return Err("incomplete HAR replay".into());
    }
    Ok(())
}
