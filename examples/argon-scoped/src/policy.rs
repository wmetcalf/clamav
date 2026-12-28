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
const SESSION_SOCKET: &str = "/run/argon/session.sock";
type SessionRequest = (String, Option<BTreeSet<String>>);
type SessionReply = (BTreeSet<String>, Option<String>);
