//! Native ClamAV adapter. Handles are mutated only during database loading.
//! Alert strings live in the engine. Output bytes live until ca_result_free.
mod backend;
mod receipt;
mod render;
use argon_matrix::{enrich::{project_outputs, Projected}, parse_ruleset, rule::InputSpec, Contract, Document, RuleSet};
use backend::{Backend, Output};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};
use std::{ptr, slice, str};

const MAX: usize = 8 << 20;
#[derive(Debug, Copy, Clone)]
#[repr(i32)]
enum Error { Timeout = 1, Invalid = 2, Limit = 3 }
type Result<T> = std::result::Result<T, Error>;
fn check(ok: bool) -> Result<()> { if ok { Ok(()) } else { Err(Error::Invalid) } }

#[derive(Default)]
pub struct Database {
    plain: Vec<RuleSet>,
    gated: Vec<RuleSet>,
    names: HashMap<String, CString>,
    backend: Option<Backend>,
}

impl Database {
    fn routed(&self) -> bool {
        self.backend.as_ref().is_some_and(|b| b.route)
    }

    fn can_enrich(&self, mode: i32) -> bool {
        if self.routed() { mode == 2 } else { mode == 1 && !self.gated.is_empty() }
    }

    fn load(&mut self, source: &str) -> Result<usize> {
        fn assert_shareable<T: Send + Sync>() {}
        assert_shareable::<Database>();
        let rules = parse_ruleset(source).map_err(|_| Error::Invalid)?;
        let count = rules.len();
        check(count > 0 && count + self.names.len() <= 100000)?;
        let mut names = HashMap::new();
        let mut unique: HashSet<Vec<u8>> = self.names.values().map(|s| s.as_bytes().to_vec()).collect();
        let mut plain = Vec::new();
        let mut gated = Vec::new();
        let mut backend = None;
        for rule in rules {
            let id = &rule.id;
            check(!id.is_empty() && id.len() <= 96 && !self.names.contains_key(id) &&
                  id.bytes().all(|c| c.is_ascii_alphanumeric() || b".:_-".contains(&c)))?;
            let mut terms = Vec::new();
            rule.condition.collect_state_terms(&mut terms);
            check(rule.state.is_empty() && rule.key.is_empty() && terms.is_empty())?;
            let label = format!("Argon.{}.UNOFFICIAL", id.replace(':', "."));
            check(unique.insert(label.as_bytes().to_vec()))?;
            names.insert(id.clone(), CString::new(label).map_err(|_| Error::Invalid)?);
            if let Some(en) = &rule.enrich {
                if self.backend.is_none() && backend.is_none() { backend = Some(Backend::load()?); }
                let config = self.backend.as_ref().or(backend.as_ref()).ok_or(Error::Invalid)?;
                if render::NAMES.contains(&en.as_buffer.as_str()) {
                    check(!config.direct && matches!(en.contract, Contract::Bytes)
                        && matches!(config.engine.as_str(), "email-render" | "ics-ics-baby" | "clippyshot"))?;
                    if en.as_buffer == "render_ocr" {
                        check(config.tesseract.as_ref().is_some_and(|p| p.is_absolute() && p.is_file()))?;
                    }
                }
                check(en.tool == config.engine && matches!(&en.input, InputSpec::Buffer(s) if s == "payload"))?;
                check(en.context.is_empty() && en.tools.is_empty() && en.as_buffer != "signals" &&
                      en.as_buffer != "payload" && en.outputs.len() <= 16)?;
                check(en.outputs.iter().all(|o| o.as_buffer != "payload" && o.as_buffer != "signals" &&
                    !render::NAMES.contains(&o.as_buffer.as_str())))?;
                check(self.gated.len() + gated.len() < 128)?;
                // Isolate gates: another rule's output must never satisfy a gate miss.
                gated.push(RuleSet::compile(vec![rule]).map_err(|_| Error::Invalid)?);
            } else {
                plain.push(rule);
            }
        }
        if !plain.is_empty() {
            self.plain.push(RuleSet::compile(plain).map_err(|_| Error::Invalid)?);
        }
        if let Some(b) = backend { self.backend = Some(b); }
        self.gated.extend(gated);
        self.names.extend(names);
        Ok(count)
    }

    fn scan<F>(&self, input: &[u8], allow: bool, end: Instant, result: &mut View, fetch: F) -> Result<()>
    where F: FnOnce(&HashSet<&str>) -> Result<Output> {
        let mut doc = Document::default();
        doc.push_bytes_buffer("payload", input.to_vec());
        for set in &self.plain {
            for d in set.scan_checked(&doc).map_err(|_| Error::Limit)? {
                result.add(self, &d.rule_id)?;
                result.local_hits = result.nhits;
            }
        }
        if !allow || (self.gated.is_empty() && !self.routed()) { return Ok(()); }
        let mut pending = Vec::new();
        for set in &self.gated {
            let out = set.scan_enriched_checked(&doc).map_err(|_| Error::Limit)?;
            check(out.enrich_inputs_skipped == 0 && out.enrichments.len() <= 1)?;
            if let Some(mut req) = out.enrichments.into_iter().next() {
                check(req.input_bytes().map_err(|_| Error::Invalid)?.as_ref() == input)?;
                // The layer stays in doc. Do not retain a copy per gated rule.
                req.input = argon_matrix::InputSource::Bytes(Vec::new());
                pending.push((set, req));
            }
        }
        if pending.is_empty() && !self.routed() { return Ok(()); }
        backend::remaining(end)?;
        result.called = 1;
        let wanted = pending.iter().map(|(_, req)| req.as_buffer.as_str())
            .filter(|name| render::NAMES.contains(name)).collect();
        let out = fetch(&wanted)?;
        let mut left = out.left;
        let mut buffers = out.buffers.len();
        let mut staged = Vec::new();
        for (set, req) in pending {
            backend::remaining(end)?;
            let mut resumed = doc.clone();
            resumed.push_json_buffer("signals", &out.signals);
            match req.contract {
                Contract::Bytes => {
                    // Match one value at a time. Never join unrelated pages into one hit.
                    for (name, data) in &out.buffers {
                        if name != &req.as_buffer { continue; }
                        backend::remaining(end)?;
                        let mut part = resumed.clone();
                        render::attach(&mut part, name, data)?;
                        if !set.scan_checked(&part).map_err(|_| Error::Limit)?.is_empty() {
                            staged.push(req.rule_id.clone());
                            break;
                        }
                    }
                }
                Contract::Json => {
                    let report = out.report.as_ref().ok_or(Error::Invalid)?;
                    resumed.push_json_buffer(&req.as_buffer, report);
                    // Resolve one projection at a time to bound transient decoded data.
                    for projection in &req.outputs {
                        for (name, value) in project_outputs(std::slice::from_ref(projection), report, &req.tool)
                            .map_err(|_| Error::Invalid)? {
                            buffers += 1;
                            if buffers > 256 { return Err(Error::Limit); }
                            match value {
                                Projected::Bytes(bytes) => {
                                    if bytes.len() > 262144 { return Err(Error::Limit); }
                                    left = left.checked_sub(bytes.len()).ok_or(Error::Limit)?;
                                    resumed.push_bytes_buffer(name, bytes);
                                }
                                Projected::Json(v) => {
                                    let size = serde_json::to_vec(&v).map_err(|_| Error::Invalid)?.len();
                                    left = left.checked_sub(size).ok_or(Error::Limit)?;
                                    resumed.push_json_buffer(&name, &v);
                                }
                            }
                        }
                    }
                    for (name, bytes) in &out.buffers {
                        check(name != &req.as_buffer)?;
                        if !render::NAMES.contains(&name.as_str()) {
                            resumed.push_bytes_buffer(name.clone(), bytes.clone());
                        }
                    }
                    if !set.scan_checked(&resumed).map_err(|_| Error::Limit)?.is_empty() {
                        staged.push(req.rule_id.clone());
                    }
                }
            }
        }
        backend::remaining(end)?;
        if result.nhits + staged.len() > 32 { return Err(Error::Limit); }
        for id in staged { result.add(self, &id)?; }
        result.left = left;
        result.nfiles = out.files.len();
        if !out.files.is_empty() {
            let owned = Box::new(out.files);
            for (i, bytes) in owned.iter().enumerate() {
                result.files[i] = bytes.as_ptr();
                result.lengths[i] = bytes.len();
            }
            result.owner = Box::into_raw(owned);
        }
        Ok(())
    }
}

#[repr(C)]
pub struct View {
    nhits: usize, nfiles: usize, left: usize, called: usize, local_hits: usize,
    hits: [*const c_char; 32],
    files: [*const u8; 8],
    lengths: [usize; 8],
    owner: *mut Vec<Vec<u8>>,
}

impl View {
    fn add(&mut self, db: &Database, id: &str) -> Result<()> {
        let name = db.names.get(id).ok_or(Error::Invalid)?.as_ptr();
        if !self.hits[..self.nhits].contains(&name) {
            if self.nhits == self.hits.len() { return Err(Error::Limit); }
            self.hits[self.nhits] = name;
            self.nhits += 1;
        }
        Ok(())
    }
}

fn protect(f: impl FnOnce() -> Result<()>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e as i32,
        Err(_) => Error::Invalid as i32,
    }
}

/// Skip mapping and charging an unrelated layer when only routed rules exist.
#[no_mangle]
pub unsafe extern "C" fn ca_needs_input(db: *const Database, mode: i32) -> i32 {
    let Some(db) = db.as_ref() else { return 0; };
    i32::from(!db.plain.is_empty() || db.can_enrich(mode))
}

/// Bind one operator-selected local LDB rule during database loading.
#[no_mangle]
pub unsafe extern "C" fn ca_bind_route(handle: *mut *mut Database) -> i32 {
    protect(|| {
        check(!handle.is_null())?;
        if (*handle).is_null() { *handle = Box::into_raw(Box::<Database>::default()); }
        let db = &mut **handle;
        if db.backend.is_none() { db.backend = Some(Backend::load()?); }
        check(db.backend.as_ref().is_some_and(|b| b.route && !b.direct))
    })
}

#[no_mangle]
pub unsafe extern "C" fn ca_load(handle: *mut *mut Database, data: *const u8, len: usize, count: *mut u32) -> i32 {
    protect(|| {
        check(!count.is_null() && !data.is_null() && len > 0 && len <= MAX)?;
        let source = str::from_utf8(slice::from_raw_parts(data, len)).map_err(|_| Error::Invalid)?;
        // A null handle requests a count for cl_countsigs or load progress.
        if handle.is_null() {
            let n = parse_ruleset(source).map_err(|_| Error::Invalid)?.len();
            check(n > 0 && n <= 100000)?;
            *count = n as u32;
            return Ok(());
        }
        if (*handle).is_null() { *handle = Box::into_raw(Box::<Database>::default()); }
        *count = (&mut **handle).load(source)? as u32;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn ca_scan(db: *const Database, data: *const u8, len: usize, pdf: i32,
    allow: i32, ms: u32, calls: usize, bytes: usize, files: usize, out: *mut View) -> i32 {
    protect(|| {
        check(!db.is_null() && !data.is_null() && !out.is_null() && len > 0 &&
              len <= MAX && bytes <= MAX && files <= 8)?;
        let db = &*db;
        let input = slice::from_raw_parts(data, len);
        let end = Instant::now() + Duration::from_millis(ms as u64);
        let view = &mut *out;
        view.left = bytes;
        let allowed = db.can_enrich(allow);
        db.scan(input, allowed, end, view, |wanted| {
            if calls == 0 { return Err(Error::Limit); }
            db.backend.as_ref().ok_or(Error::Invalid)?.fetch(input, pdf != 0, end, bytes, files, wanted)
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn ca_result_free(out: *mut View) {
    if !out.is_null() && !(*out).owner.is_null() {
        drop(Box::from_raw((*out).owner));
        (*out).owner = ptr::null_mut();
    }
}

#[no_mangle]
pub unsafe extern "C" fn ca_free(db: *mut Database) {
    if !db.is_null() { drop(Box::from_raw(db)); }
}

#[cfg(test)]
mod tests;
