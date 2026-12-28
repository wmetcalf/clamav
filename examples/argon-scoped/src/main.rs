mod scoped;
mod strict_json;
use object::{
    read::pe::{ImageNtHeaders, PeFile, PeFile32, PeFile64},
    FileKind, LittleEndian as LE, Object, ObjectKind,
};
use scoped::{Fact, Plan, Session};
use std::{
    ffi::{c_char, c_void, CStr, CString},
    panic::{catch_unwind, AssertUnwindSafe},
};

extern "C" {
    fn make_engine(db: *const c_char, worker: i32) -> *mut c_void;
    fn scan(
        engine: *mut c_void,
        path: *const c_char,
        fd: i32,
        user: *mut c_void,
        alert: *mut i32,
    ) -> i32;
    fn cl_engine_free(engine: *mut c_void) -> i32;
}

fn extract<'a, H: ImageNtHeaders>(
    pe: PeFile<'a, H>,
    job: &mut Session<'_>,
    id: u64,
    pid: u64,
    path: &str,
) -> Result<(), ()> {
    if !path.is_ascii() || path.len() > 4096 || path.contains(':') {
        return Err(());
    }
    let path = path.replace('\\', "/").to_ascii_lowercase();
    if path
        .split('/')
        .any(|p| p.is_empty() || p.ends_with(['.', ' ']))
    {
        return Err(());
    }
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
    let machine = pe.nt_headers().file_header().machine.get(LE).to_string();
    let mut add = |kind: &str, key: &str| {
        job.observe(&Fact {
            object: id,
            container: Some(pid),
            kind: kind.into(),
            key: key.into(),
            fields: [
                ("directory".into(), dir.to_string()),
                ("machine".into(), machine.clone()),
            ]
            .into(),
        })
        .map_err(|_| ())
    };
    match pe.kind() {
        ObjectKind::Dynamic if name.ends_with(".dll") => add("pe.library", name)?,
        ObjectKind::Executable if name.ends_with(".exe") => {
            if let Some(table) = pe.import_table().map_err(|_| ())? {
                let mut desc = table.descriptors().map_err(|_| ())?;
                let mut count = 0;
                while let Some(d) = desc.next().map_err(|_| ())? {
                    count += 1;
                    if count > 1024 {
                        return Err(());
                    }
                    let raw = table.name(d.name.get(LE)).map_err(|_| ())?;
                    if !raw.is_ascii() || raw.len() > 255 {
                        return Err(());
                    }
                    let mut dll = std::str::from_utf8(raw)
                        .map_err(|_| ())?
                        .to_ascii_lowercase();
                    if dll.is_empty() {
                        return Err(());
                    }
                    if !dll.contains('.') {
                        dll.push_str(".dll");
                    }
                    if dll.ends_with(".dll") && !dll.contains(['/', '\\', ':']) {
                        add("pe.import", &dll)?
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// The C bridge calls synchronously with a live session and a bounded fmap view.
// No ClamAV pointer or sample bytes are retained by the session.
#[no_mangle]
unsafe extern "C" fn observe_pe(
    user: *mut c_void,
    id: u64,
    pid: u64,
    name: *const c_char,
    data: *const u8,
    n: usize,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let job = &mut *user.cast::<Session<'_>>();
        let path = CStr::from_ptr(name).to_str().map_err(|_| ())?;
        let b = std::slice::from_raw_parts(data, n);
        match FileKind::parse(b).map_err(|_| ())? {
            FileKind::Pe32 => extract(PeFile32::parse(b).map_err(|_| ())?, job, id, pid, path),
            FileKind::Pe64 => extract(PeFile64::parse(b).map_err(|_| ())?, job, id, pid, path),
            _ => Err(()),
        }
    }));
    i32::from(!matches!(result, Ok(Ok(()))))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(2);
    }
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() < 4 {
        return Err("usage: argon-scoped-scan DATABASE PLAN FILE...".into());
    }
    let plan = Plan::from_json(&std::fs::read_to_string(&args[2])?)?;
    let db = CString::new(args[1].as_encoded_bytes())?;
    let worker = args[3] == "--serve";
    let engine = unsafe { make_engine(db.as_ptr(), worker as i32) };
    if engine.is_null() {
        return Err("ClamAV initialization failed".into());
    }
    if worker {
        return serve(&plan, Engine(engine));
    }
    let mut exit = 0;
    for path in &args[3..] {
        let mut job = plan.session(Default::default());
        let mut alert = 0;
        let name = CString::new(path.as_encoded_bytes())?;
        let status = unsafe {
            scan(
                engine,
                name.as_ptr(),
                -1,
                (&mut job as *mut Session<'_>).cast(),
                &mut alert,
            )
        };
        let report = job.finish(status == 0);
        if alert != 0 || !report.matches.is_empty() {
            exit = exit.max(1)
        }
        if !report.complete {
            exit = 2
        }
        println!(
            "{}",
            serde_json::json!({"file":path.to_string_lossy(),"clamav_alert":alert!=0,"correlation":report})
        );
    }
    unsafe {
        cl_engine_free(engine);
    }
    std::process::exit(exit)
}

// cl_engine_compile completes before workers start. Scans share only the
// immutable engine and plan. Every descriptor owns its own callbacks/session.
struct Engine(*mut c_void);
unsafe impl Sync for Engine {}
impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            cl_engine_free(self.0);
        }
    }
}
extern "C" {
    fn worker_fd(socket_fd: i32, details: *mut i32) -> i32;
}
impl Engine {
    fn inspect(&self, plan: &Plan, conn: &std::os::unix::net::UnixStream) -> std::io::Result<()> {
        use std::{
            io::Write,
            os::fd::{AsRawFd, FromRawFd},
        };
        let mut conn = conn;
        conn.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
        conn.set_write_timeout(Some(std::time::Duration::from_secs(1)))?;
        let mut details = 0;
        let fd = unsafe { worker_fd(conn.as_raw_fd(), &mut details) };
        if fd < 0 {
            return conn.write_all(b"2");
        }
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let m = file.metadata()?;
        if !m.is_file() || m.len() > 8 * 1024 * 1024 {
            return conn.write_all(b"2");
        }
        let mut job = plan.session(Default::default());
        let mut alert = 0;
        let rc = unsafe {
            scan(
                self.0,
                std::ptr::null(),
                fd,
                (&mut job as *mut Session<'_>).cast(),
                &mut alert,
            )
        };
        let r = job.finish(rc == 0);
        let code = if !r.complete {
            b'2'
        } else if alert != 0 || !r.matches.is_empty() {
            b'1'
        } else {
            b'0'
        };
        if details != 0 {
            return conn.write_all(
                serde_json::json!({"clamav_alert":alert!=0,"correlation":r})
                    .to_string()
                    .as_bytes(),
            );
        }
        conn.write_all(&[code])
    }
}
fn serve(plan: &Plan, engine: Engine) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
    use std::os::unix::net::UnixListener;
    // One supervisor-owned, private directory per generation. Serialize
    // restarts, keeping the lock file and its descriptor alive until exit.
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open("/run/argon/scan.lock")?;
    lock.try_lock()?;
    let path = "/run/argon/scan.sock";
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err("unexpected socket path".into());
        }
        // Never unlink a listener left by a running previous version.
        match std::os::unix::net::UnixStream::connect(path) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path)?
            }
            _ => return Err("socket already in use".into()),
        }
    }
    let listener = UnixListener::bind(path)?;
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for conn in listener.incoming() {
                    let Ok(c) = conn else { break };
                    if let Err(e) = engine.inspect(plan, &c) {
                        eprintln!("worker I/O: {e}")
                    }
                }
            });
        }
    });
    Err("listener stopped".into())
}
