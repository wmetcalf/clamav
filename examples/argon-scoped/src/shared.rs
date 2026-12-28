// Linux, one private tmpfs file per site and policy generation.
// The file is created before workers start and must never be truncated in use.
use std::{
    cell::UnsafeCell,
    collections::BTreeSet,
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::{fs::OpenOptionsExt, io::AsRawFd},
    path::Path,
    sync::atomic::{AtomicU64 as Word, Ordering::SeqCst},
};
pub const PATH: &str = "/run/argon/sessions.v2";
const N: usize = super::MAX_SESSIONS;
const WORDS: usize = 4;
const TTL_NS: u64 = super::TTL.as_nanos() as u64;
const RETRIES: usize = 64;
// Only writers take this process-shared robust mutex. A dead writer
// leaves the active image intact, even if killed during owner recovery.
#[repr(C, align(64))]
struct Slot {
    version: Word,
    lock: UnsafeCell<libc::pthread_mutex_t>,
    images: [Image; 2],
}
#[repr(C)]
struct Image {
    expires: Word,
    hi: Word,
    lo: Word,
    bits: [Word; WORDS],
}
// SAFETY: shared data is atomic. Only pthread functions access the lock
// after initialization, and the mutex lives at a stable mapped address.
unsafe impl Sync for Slot {}
struct Writer<'a>(&'a Slot);
impl Drop for Writer<'_> {
    fn drop(&mut self) {
        // SAFETY: constructed only by the thread which acquired this lock.
        unsafe {
            libc::pthread_mutex_unlock(self.0.lock.get());
        }
    }
}
fn pthread(code: i32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code))
    }
}
fn init_slots(slots: &[Slot]) -> io::Result<()> {
    // SAFETY: before any worker can attach. Each mutex is initialized in
    // place exactly once; mapping and attribute lifetimes cover all calls.
    unsafe {
        let mut attr = std::mem::MaybeUninit::uninit();
        pthread(libc::pthread_mutexattr_init(attr.as_mut_ptr()))?;
        let attr = attr.as_mut_ptr();
        let result = (|| {
            pthread(libc::pthread_mutexattr_setpshared(
                attr,
                libc::PTHREAD_PROCESS_SHARED,
            ))?;
            pthread(libc::pthread_mutexattr_setrobust(
                attr,
                libc::PTHREAD_MUTEX_ROBUST,
            ))?;
            for slot in slots {
                pthread(libc::pthread_mutex_init(slot.lock.get(), attr))?;
            }
            Ok(())
        })();
        libc::pthread_mutexattr_destroy(attr);
        result
    }
}
const SIZE: usize = N * std::mem::size_of::<Slot>();
fn unavailable() -> io::Error {
    io::Error::other("session table unavailable")
}
pub(crate) fn names(cfg: &[u8]) -> io::Result<Vec<String>> {
    let v: serde_json::Value = serde_json::from_slice(cfg)?;
    let mut ids = BTreeSet::new();
    for phase in ["request", "response"] {
        for rule in v[phase].as_array().ok_or_else(unavailable)? {
            let name = rule["id"].as_str().ok_or_else(unavailable)?;
            if name.is_empty() || name.contains('|') {
                return Err(io::Error::other("invalid HTTP marker ID"));
            }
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
        .read(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(&vec![0; SIZE])?;
    // The policy footer is written last. Incomplete initialization leaves
    // a short file which cannot pass attach's length check.
    let slots = map_slots(&f)?;
    let result = init_slots(slots);
    // SAFETY: this initializer owns the mapping and never uses it again.
    unsafe {
        libc::munmap(slots.as_ptr().cast_mut().cast(), SIZE);
    }
    result?;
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

fn map_slots(f: &std::fs::File) -> io::Result<&'static [Slot]> {
    // SAFETY: file size checked, page-aligned shared mapping; no resize.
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
    Ok(slots)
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
        let slots = map_slots(&f)?;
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
            // A busy writer or stale version requires a fresh snapshot. Re-read and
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
        self.insert(key, time, bits)
    }
    fn insert(&self, key: u128, time: u64, bits: [u64; WORDS]) -> io::Result<Option<String>> {
        for slot in self.probe(key) {
            let snap = slot.snapshot()?;
            if snap.expires <= time && slot.replace(snap.version, key, time + TTL_NS, bits) {
                return Ok(Some(format!("{key:032x}")));
            }
            // Readers stop at the first virgin slot. If its owner dies before
            // publication, no later insertion may depend on it becoming live.
            if snap.expires == 0 {
                return Err(unavailable());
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
    fn snapshot(&self) -> io::Result<Snapshot> {
        for _ in 0..RETRIES {
            let version = self.version.load(SeqCst);
            let data = &self.images[(version & 1) as usize];
            let snap = Snapshot {
                version,
                expires: data.expires.load(SeqCst),
                key: ((data.hi.load(SeqCst) as u128) << 64) | data.lo.load(SeqCst) as u128,
                bits: std::array::from_fn(|i| data.bits[i].load(SeqCst)),
            };
            if version == self.version.load(SeqCst) {
                return Ok(snap);
            }
        }
        Err(unavailable())
    }

    fn merge(&self, snap: Snapshot, add: [u64; WORDS]) -> bool {
        let merged = std::array::from_fn(|i| snap.bits[i] | add[i]);
        merged == snap.bits || self.replace(snap.version, snap.key, snap.expires, merged)
    }
    fn try_writer(&self) -> Option<Writer<'_>> {
        // SAFETY: the mutex was initialized in this shared file. On owner
        // death only the unpublished image may be incomplete. The next
        // publication overwrites that image in full before changing version.
        unsafe {
            let lock = self.lock.get();
            match libc::pthread_mutex_trylock(lock) {
                0 => Some(Writer(self)),
                libc::EOWNERDEAD => {
                    let guard = Writer(self);
                    (libc::pthread_mutex_consistent(lock) == 0).then_some(guard)
                }
                _ => None,
            }
        }
    }
    fn replace(&self, v: u64, key: u128, expires: u64, bits: [u64; WORDS]) -> bool {
        let Some(_guard) = self.try_writer() else {
            return false;
        };
        if self.version.load(SeqCst) != v {
            return false;
        }
        let next = v.wrapping_add(1);
        let target = &self.images[(next & 1) as usize];
        target.expires.store(expires, SeqCst);
        target.hi.store((key >> 64) as u64, SeqCst);
        target.lo.store(key as u64, SeqCst);
        for (i, b) in bits.into_iter().enumerate() {
            target.bits[i].store(b, SeqCst);
            #[cfg(test)]
            if i == 1 {
                crash_point("partial")
            }
        }
        self.version.store(next, SeqCst);
        #[cfg(test)]
        crash_point("published");
        true
    }
}
#[cfg(test)]
pub(super) static INJECT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
fn crash_point(point: &str) {
    // Keep file and environment queries out of ordinary contention tests.
    if !INJECT.load(SeqCst) {
        return;
    }

    // Test cdylib only. A single-use file in the disposable server's
    // private directory lets the harness interrupt a real worker.
    let armed = "/run/argon/test-kill";
    let server = std::env::current_exe()
        .ok()
        .is_some_and(|p| p.ends_with("nginx") || p.ends_with("apache2"));
    let fire = server
        && std::fs::read_to_string(armed)
            .as_deref()
            .is_ok_and(|s| s == point)
        && std::fs::remove_file(armed).is_ok();
    if fire || std::env::var("ARGON_TEST_KILL").as_deref() == Ok(point) {
        if fire {
            std::fs::write("/run/argon/victim", std::process::id().to_string()).unwrap();
        }
        unsafe {
            libc::raise(libc::SIGKILL);
        }
    }
}
