// Linux, one private tmpfs file per site and policy generation.
// The file is created before workers start and must never be truncated in use.
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::{fs::OpenOptionsExt, io::AsRawFd},
    path::Path,
    sync::atomic::{AtomicU64 as Word, Ordering::SeqCst},
};
pub const PATH: &str = "/run/argon/sessions.v1";
const N: usize = super::MAX_SESSIONS;
const WORDS: usize = 4;
const TTL_NS: u64 = super::TTL.as_nanos() as u64;
const RETRIES: usize = 64;
#[repr(C, align(64))]
struct Slot {
    version: Word,
    expires: Word,
    hi: Word,
    lo: Word,
    bits: [Word; WORDS],
}
const SIZE: usize = N * std::mem::size_of::<Slot>();
fn unavailable() -> io::Error {
    io::Error::other("session table unavailable")
}
fn names(cfg: &[u8]) -> io::Result<Vec<String>> {
    let v: serde_json::Value = serde_json::from_slice(cfg)?;
    let mut ids = BTreeSet::new();
    for phase in ["request", "response"] {
        for rule in v[phase].as_array().ok_or_else(unavailable)? {
            let name = rule["id"].as_str().ok_or_else(unavailable)?;
            if name.starts_with("remember.") {
                ids.insert(name.to_owned());
            }
        }
    }
    if ids.len() > WORDS * 64 {
        return Err(io::Error::other("at most 256 session markers"));
    }
    Ok(ids.into_iter().collect())
}

pub fn create(path: &Path, cfg: &[u8]) -> io::Result<()> {
    names(cfg)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(&vec![0; SIZE])?;
    f.write_all(cfg)
}

pub fn now() -> io::Result<u64> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid output pointer, kernel clock shared across worker processes.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
}

pub struct Table {
    slots: &'static [Slot],
    ids: Vec<String>,
}
impl Table {
    // One mapping per worker, retained for its whole lifetime. All slot fields
    // are aligned, lock-free atomic words. The suffix fixes the bitmap schema.
    pub fn attach(path: &Path, cfg: &[u8]) -> io::Result<Self> {
        use std::io::{Seek, SeekFrom};
        let ids = names(cfg)?;
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let meta = f.metadata()?;
        use std::os::unix::fs::MetadataExt;
        if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.len() != (SIZE + cfg.len()) as u64 {
            return Err(unavailable());
        }
        f.seek(SeekFrom::Start(SIZE as u64))?;
        let mut stored = vec![0; cfg.len()];
        f.read_exact(&mut stored)?;
        if stored != cfg {
            return Err(unavailable());
        }
        // SAFETY: file size checked, page-aligned shared mapping; no unmap or resize.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                f.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let slots = unsafe { std::slice::from_raw_parts(ptr.cast::<Slot>(), N) };
        Ok(Self { slots, ids })
    }

    fn probe(&self, key: u128) -> impl Iterator<Item = &Slot> {
        let idx = key as usize % N;
        self.slots[idx..].iter().chain(&self.slots[..idx])
    }
    pub fn lookup(&self, token: &str, time: u64) -> io::Result<BTreeSet<String>> {
        let Some(key) = parse(token) else {
            return Ok(Default::default());
        };
        for slot in self.probe(key) {
            let snap = slot.snapshot()?;
            if snap.expires == 0 {
                break;
            }
            if snap.key == key && snap.expires > time {
                let mut hits = BTreeSet::new();
                for (i, mut word) in snap.bits.into_iter().enumerate() {
                    while word != 0 {
                        let idx = i * 64 + word.trailing_zeros() as usize;
                        hits.insert(self.ids.get(idx).ok_or_else(unavailable)?.clone());
                        word &= word - 1;
                    }
                }
                return Ok(hits);
            }
        }
        Ok(Default::default())
    }
    pub fn commit(
        &self,
        token: &str,
        time: u64,
        ids: &BTreeSet<String>,
    ) -> io::Result<Option<String>> {
        if ids.is_empty() {
            return Ok(None);
        }
        let mut bits = [0u64; WORDS];
        for id in ids {
            let i = self.ids.binary_search(id).map_err(|_| unavailable())?;
            bits[i / 64] |= 1u64 << (i % 64);
        }
        if let Some(key) = parse(token) {
            // A failed CAS means another writer made progress. Re-read and
            // union only the missing bits. Charge contention to one bounded
            // budget for this commit rather than failing on a short read race.
            let mut contention = None;
            'probe: for slot in self.probe(key) {
                loop {
                    if let Ok(snap) = slot.snapshot() {
                        if snap.expires == 0 {
                            break 'probe;
                        }
                        if snap.key != key || snap.expires <= time {
                            continue 'probe;
                        }
                        if slot.merge(snap, bits) {
                            return Ok(None);
                        }
                    }
                    let start = contention.get_or_insert_with(std::time::Instant::now);
                    if start.elapsed() >= std::time::Duration::from_millis(1) {
                        return Err(unavailable());
                    }
                    std::hint::spin_loop();
                }
            }
        }
        // Never accept a client-selected token for a new session.
        let mut bytes = [0; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        let key = u128::from_ne_bytes(bytes);
        for slot in self.probe(key) {
            let snap = slot.snapshot()?;
            if snap.expires <= time && slot.replace(snap.version, key, time + TTL_NS, bits) {
                return Ok(Some(format!("{key:032x}")));
            }
        }
        Err(unavailable())
    }
}
fn parse(token: &str) -> Option<u128> {
    if token.len() != 32
        || !token
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    {
        return None;
    }
    u128::from_str_radix(token, 16).ok()
}
struct Snapshot {
    version: u64,
    key: u128,
    expires: u64,
    bits: [u64; WORDS],
}
impl Slot {
    // Even versions are complete. Readers never wait on IPC or a mutex. Bound
    // retries so a preempted or dead writer cannot stall the event loop.
    fn snapshot(&self) -> io::Result<Snapshot> {
        for _ in 0..RETRIES {
            let version = self.version.load(SeqCst);
            if version & 1 == 0 {
                let snap = Snapshot {
                    version,
                    expires: self.expires.load(SeqCst),
                    key: ((self.hi.load(SeqCst) as u128) << 64) | self.lo.load(SeqCst) as u128,
                    bits: std::array::from_fn(|i| self.bits[i].load(SeqCst)),
                };
                if version == self.version.load(SeqCst) {
                    return Ok(snap);
                }
            }
            std::hint::spin_loop()
        }
        Err(unavailable())
    }
    // The token and expiry never change on a hit. Do not touch those
    // words or publish an odd version for an idempotent update.
    fn merge(&self, snap: Snapshot, add: [u64; WORDS]) -> bool {
        let missing: [u64; WORDS] = std::array::from_fn(|i| add[i] & !snap.bits[i]);
        if missing == [0; WORDS] {
            return true;
        }
        let v = snap.version;
        if self
            .version
            .compare_exchange(v, v.wrapping_add(1), SeqCst, SeqCst)
            .is_err()
        {
            return false;
        }
        for ((word, old), new) in self.bits.iter().zip(snap.bits).zip(missing) {
            if new != 0 {
                word.store(old | new, SeqCst);
            }
        }
        self.version.store(v.wrapping_add(2), SeqCst);
        true
    }
    fn replace(&self, v: u64, key: u128, expires: u64, bits: [u64; WORDS]) -> bool {
        if self
            .version
            .compare_exchange(v, v.wrapping_add(1), SeqCst, SeqCst)
            .is_err()
        {
            return false;
        }
        self.expires.store(expires, SeqCst);
        self.hi.store((key >> 64) as u64, SeqCst);
        self.lo.store(key as u64, SeqCst);
        for (word, b) in self.bits.iter().zip(bits) {
            word.store(b, SeqCst)
        }
        self.version.store(v.wrapping_add(2), SeqCst);
        true
    }
}
