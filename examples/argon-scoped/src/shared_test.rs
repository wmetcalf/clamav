use super::*;

fn table() -> Table {
    let ids = (0..256).map(|i| format!("remember.{i:03}")).collect();
    let slots = (0..N)
        .map(|_| Slot {
            version: Word::new(0),
            expires: Word::new(0),
            hi: Word::new(0),
            lo: Word::new(0),
            bits: Default::default(),
        })
        .collect::<Vec<_>>()
        .leak();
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
fn collisions_wrap_and_interrupted_write_fails_closed() {
    let t = table();
    let k = (N - 1) as u128;
    let next = k + N as u128;
    assert!(t.slots[N - 1].replace(0, k, 10, [1, 0, 0, 0]));
    assert!(t.slots[0].replace(0, next, 30, [2, 0, 0, 0]));
    let id = format!("{next:032x}");
    assert_eq!(t.lookup(&id, 11).unwrap(), markers(1));
    assert!(t.slots[N - 1].replace(2, k + 2 * N as u128, 40, [4, 0, 0, 0]));
    assert_eq!(t.lookup(&id, 12).unwrap(), markers(1));
    t.slots[0].version.store(3, SeqCst);
    assert!(t.lookup(&id, 12).is_err());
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
