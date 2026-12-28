use argon_matrix::scoped::{Fact, Plan, Session};
use object::{
    read::pe::{ImageNtHeaders, PeFile, PeFile32, PeFile64},
    FileKind, LittleEndian as LE, Object, ObjectKind,
};
use std::{
    ffi::{c_char, c_void, CStr, CString},
    panic::{catch_unwind, AssertUnwindSafe},
};

extern "C" {
    fn make_engine(db: *const c_char) -> *mut c_void;
    fn scan(engine: *mut c_void, path: *const c_char, user: *mut c_void, alert: *mut i32) -> i32;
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
                    let dll = std::str::from_utf8(raw)
                        .map_err(|_| ())?
                        .to_ascii_lowercase();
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
    let engine = unsafe { make_engine(db.as_ptr()) };
    if engine.is_null() {
        return Err("ClamAV initialization failed".into());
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
