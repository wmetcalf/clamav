use argon_matrix::http_contract::*;
use argon_matrix::Document;
const TTL: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 4096;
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
fn evaluate(rs: &RuleSet, doc: &Document) -> Result<Vec<String>, StatusCode> {
    let ids = match_ids(rs, doc)?;
    if ids.iter().any(|id| id.starts_with("deny.")) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(ids)
}
