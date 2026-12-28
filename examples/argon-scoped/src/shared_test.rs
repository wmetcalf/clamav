use super::*;

fn table() -> Table {
    let ids = (0..256).map(|i| format!("remember.{i:03}")).collect();
    // A zeroed, suitably aligned allocation like the new tmpfs file.
    // Match a newly created mapping and initialize mutexes after allocation.
    let slots = (0..N)
        .map(|_| unsafe { std::mem::zeroed::<Slot>() })
        .collect::<Vec<_>>()
        .leak();
    init_slots(slots).unwrap();
    Table { slots, ids }
}

fn markers(i: usize) -> BTreeSet<String> {
    [format!("remember.{i:03}")].into()
}

#[test]
fn ttl_is_fixed_and_token_is_not_client_selected() {
    let t = table();
    let fake = "a".repeat(32);
    let id = t.commit(&fake, 1, &markers(0)).unwrap().unwrap();
    assert_ne!(id, fake);
    assert!(t.lookup(&fake, 2).unwrap().is_empty());
    assert_eq!(t.commit(&id, TTL_NS, &markers(128)).unwrap(), None);
    assert_eq!(t.lookup(&id, TTL_NS).unwrap().len(), 2);
    assert!(t.lookup(&id, TTL_NS + 1).unwrap().is_empty());
    let id2 = t.commit(&id, TTL_NS + 2, &markers(255)).unwrap().unwrap();
    assert_ne!(id2, id);
    assert_eq!(t.lookup(&id2, TTL_NS + 3).unwrap(), markers(255));
}

#[test]
fn full_and_reused_slots() {
    let t = table();
    for i in 0..N {
        let id = t.commit("", 1, &markers(i % 256)).unwrap().unwrap();
        assert_eq!(t.lookup(&id, 1).unwrap(), markers(i % 256));
    }
    assert!(t.commit("", 2, &markers(0)).is_err());
    assert!(t.commit("", TTL_NS + 1, &markers(1)).unwrap().is_some());
}

#[test]
fn collisions_wrap_and_busy_writer_does_not_block_readers() {
    let t = table();
    let k = (N - 1) as u128;
    let next = k + N as u128;
    assert!(t.slots[N - 1].replace(0, k, 10, [1, 0, 0, 0]));
    assert!(t.slots[0].replace(0, next, 30, [2, 0, 0, 0]));
    let id = format!("{next:032x}");
    assert_eq!(t.lookup(&id, 11).unwrap(), markers(1));
    assert!(t.slots[N - 1].replace(1, k + 2 * N as u128, 40, [4, 0, 0, 0]));
    assert_eq!(t.lookup(&id, 12).unwrap(), markers(1));
    let _guard = t.slots[0].try_writer().unwrap();
    assert_eq!(t.lookup(&id, 12).unwrap(), markers(1));
}

#[test]
fn config_and_concurrent_updates() {
    use std::sync::Barrier;
    let path = std::env::temp_dir().join(format!("argon-sessions-{}", std::process::id()));
    let cfg = |n| {
        serde_json::to_vec(&serde_json::json!({"request":(0..n).map(|i|serde_json::json!({"id":format!("remember.{i:03}")})).collect::<Vec<_>>(),"response":[]})).unwrap()
    };
    assert!(names(&cfg(257)).is_err());
    let c = cfg(256);
    create(&path, &c).unwrap();
    assert!(create(&path, &c).is_err());
    let mut mismatch = c.clone();
    mismatch[0] = b' ';
    assert!(Table::attach(&path, &mismatch).is_err());
    let wrong = String::from_utf8(c.clone())
        .unwrap()
        .replace("remember.255", "remember.300");
    assert!(Table::attach(&path, wrong.as_bytes()).is_err());
    let t = Table::attach(&path, &c).unwrap();
    let id = t.commit("", 1, &markers(0)).unwrap().unwrap();
    let start = Barrier::new(8);
    std::thread::scope(|scope| {
        for i in 0..8 {
            let view = Table::attach(&path, &c).unwrap();
            let id = &id;
            let start = &start;
            scope.spawn(move || {
                start.wait();
                for bit in (i..256).step_by(8) {
                    assert!(view.commit(id, 2, &markers(bit)).unwrap().is_none());
                }
            });
        }
    });
    std::fs::remove_file(path).unwrap();
    assert_eq!(t.lookup(&id, 3).unwrap().len(), 256);
}

#[test]
fn killed_writer() {
    use std::os::unix::process::ExitStatusExt;
    let cfg = br#"{"request":[{"id":"remember.000"}],"response":[]}"#;
    if let Ok(path) = std::env::var("ARGON_TEST_FILE") {
        INJECT.store(true, SeqCst);
        let t = Table::attach(Path::new(&path), cfg).unwrap();
        let slot = &t.slots[0];
        let old = slot.snapshot().unwrap();
        slot.replace(old.version, 4096, 100, [5, 6, 7, 8]);
        panic!("writer did not die")
    }
    let path = std::env::temp_dir().join(format!("argon-kill-{}", std::process::id()));
    create(&path, cfg).unwrap();
    let t = Table::attach(&path, cfg).unwrap();
    let slot = &t.slots[0];
    assert!(slot.replace(0, 8192, 50, [1, 2, 3, 4]));
    for point in ["partial", "partial", "published"] {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "policy::shared::tests::killed_writer"])
            .env("ARGON_TEST_FILE", &path)
            .env("ARGON_TEST_KILL", point)
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        let snap = slot.snapshot().unwrap();
        let expected = if point == "published" {
            (4096, 100, [5, 6, 7, 8])
        } else {
            (8192, 50, [1, 2, 3, 4])
        };
        assert_eq!((snap.key, snap.expires, snap.bits), expected);
    }
    assert!(slot.replace(2, 4096, 120, [9; 4]));
    assert_eq!(slot.snapshot().unwrap().bits, [9; 4]);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn unpublished_slot_cannot_hide_a_colliding_session() {
    let t = table();
    let guard = t.slots[0].try_writer().unwrap();
    let result = t.insert(N as u128, 1, [1, 0, 0, 0]);
    drop(guard);
    if let Ok(Some(id)) = result {
        assert_eq!(t.lookup(&id, 2).unwrap(), markers(0));
    }
    assert_eq!(t.slots[1].snapshot().unwrap().expires, 0);
}
