mod common;

use common::e3::dev;
use common::e4::{entry, Rig};
use common::p;
use meshvault_core::guard::{
    path_set_hash, triggered, BatchCounts, Guard, GuardConfig, GuardDecision, GuardError,
    HoldDirection, Proposed, ProposedKind,
};
use meshvault_core::index::{Index, IndexEntry, IndexKind};
use meshvault_core::update::FLAG_BULK_CONFIRMED;

fn populate(r: &mut Rig, dir: &str, n: usize) {
    r.index
        .write(|w| {
            if !dir.is_empty() {
                let mut e = entry(dir, b"", 1, 1);
                e.kind = IndexKind::Dir;
                e.file_hash = None;
                w.put_entry(&e, &[])?;
            }
            for i in 0..n {
                let path = if dir.is_empty() {
                    format!("f{i}.dat")
                } else {
                    format!("{dir}/f{i}.dat")
                };
                let e: IndexEntry = entry(&path, format!("c{i}").as_bytes(), 1, 1);
                w.put_entry(&e, &[])?;
            }
            Ok(())
        })
        .unwrap();
}

fn deletes(range: std::ops::Range<usize>) -> Vec<Proposed> {
    range
        .map(|i| Proposed::new(p(&format!("f{i}.dat")), ProposedKind::DeleteFile))
        .collect()
}

fn overwrites(range: std::ops::Range<usize>) -> Vec<Proposed> {
    range
        .map(|i| Proposed::new(p(&format!("f{i}.dat")), ProposedKind::Overwrite))
        .collect()
}

fn guard() -> Guard {
    Guard::new(GuardConfig::default())
}

fn held(d: GuardDecision) -> meshvault_core::guard::HoldInfo {
    match d {
        GuardDecision::Hold(h) => h,
        GuardDecision::Pass => panic!("expected a hold"),
    }
}

#[test]
fn guard_below_threshold_passes() {
    let mut r = Rig::new();
    populate(&mut r, "", 1000);
    let now = r.now();
    let d = guard()
        .assess_local(&mut r.index, &deletes(0..10), now)
        .unwrap();
    assert_eq!(d, GuardDecision::Pass);
    assert!(guard().holds(&r.index).unwrap().is_empty());
}

#[test]
fn guard_abs_threshold_triggers() {
    let mut r = Rig::new();
    populate(&mut r, "", 2000);
    let now = r.now();
    assert_eq!(
        guard()
            .assess_local(&mut r.index, &deletes(0..499), now)
            .unwrap(),
        GuardDecision::Pass
    );
    let h = held(
        guard()
            .assess_local(&mut r.index, &deletes(0..500), now)
            .unwrap(),
    );
    assert_eq!(h.counts.deletes, 500);
    assert_eq!(h.counts.baseline, 2000);
}

#[test]
fn guard_pct_threshold_triggers() {
    let mut r = Rig::new();
    populate(&mut r, "", 100);
    let now = r.now();
    assert_eq!(
        guard()
            .assess_local(&mut r.index, &deletes(0..29), now)
            .unwrap(),
        GuardDecision::Pass
    );
    held(
        guard()
            .assess_local(&mut r.index, &deletes(0..30), now)
            .unwrap(),
    );
}

#[test]
fn guard_small_baseline_uses_abs_only() {
    let mut r = Rig::new();
    populate(&mut r, "", 19);
    let now = r.now();
    assert_eq!(
        guard()
            .assess_local(&mut r.index, &deletes(0..19), now)
            .unwrap(),
        GuardDecision::Pass
    );
    let cfg = GuardConfig::default();
    assert!(!triggered(
        &BatchCounts {
            baseline: 19,
            deletes: 19,
            overwrites: 0
        },
        &cfg
    ));
    assert!(triggered(
        &BatchCounts {
            baseline: 20,
            deletes: 6,
            overwrites: 0
        },
        &cfg
    ));
    assert!(!triggered(
        &BatchCounts {
            baseline: 20,
            deletes: 5,
            overwrites: 0
        },
        &cfg
    ));
    assert!(triggered(
        &BatchCounts {
            baseline: 19,
            deletes: 500,
            overwrites: 0
        },
        &cfg
    ));
}

#[test]
fn guard_dir_delete_counts_files() {
    let mut r = Rig::new();
    populate(&mut r, "big", 600);
    populate(&mut r, "", 600);
    let now = r.now();
    let batch = vec![Proposed::new(p("big"), ProposedKind::DeleteDir)];
    let h = held(guard().assess_local(&mut r.index, &batch, now).unwrap());
    assert_eq!(h.counts.deletes, 600);
    let both = vec![
        Proposed::new(p("big"), ProposedKind::DeleteDir),
        Proposed::new(p("big/f1.dat"), ProposedKind::DeleteFile),
    ];
    let h = held(guard().assess_local(&mut r.index, &both, now).unwrap());
    assert_eq!(h.counts.deletes, 600, "no double counting");
}

#[test]
fn guard_overwrites_counted() {
    let mut r = Rig::new();
    populate(&mut r, "", 1000);
    let now = r.now();
    let h = held(
        guard()
            .assess_local(&mut r.index, &overwrites(0..500), now)
            .unwrap(),
    );
    assert_eq!((h.counts.overwrites, h.counts.deletes), (500, 0));
}

#[test]
fn guard_unknown_subtrees_not_counted() {
    let mut r = Rig::new();
    populate(&mut r, "", 100);
    let now = r.now();
    let ghosts: Vec<Proposed> = (0..800)
        .map(|i| Proposed::new(p(&format!("never-seen/{i}.dat")), ProposedKind::DeleteFile))
        .collect();
    assert_eq!(
        guard().assess_local(&mut r.index, &ghosts, now).unwrap(),
        GuardDecision::Pass
    );
}

#[test]
fn guard_local_batch_held_not_signed() {
    let mut r = Rig::new();
    populate(&mut r, "", 100);
    let before = r.index.read(|x| x.entries().unwrap());
    let now = r.now();
    let h = held(
        guard()
            .assess_local(&mut r.index, &deletes(0..40), now)
            .unwrap(),
    );
    assert_eq!(h.direction, HoldDirection::Local);
    assert_eq!(r.index.read(|x| x.entries().unwrap()), before);
    assert_eq!(
        r.index
            .read(|x| x.last_update_seq(r.signer.device()))
            .unwrap(),
        0
    );
    assert_eq!(h.sample.len(), 10);
}

#[test]
fn guard_incoming_batch_stored_not_applied() {
    let mut r = Rig::new();
    populate(&mut r, "", 100);
    let before = r.index.read(|x| x.entries().unwrap());
    let now = r.now();
    let h = held(
        guard()
            .assess_incoming(&mut r.index, dev(2), &deletes(0..40), now)
            .unwrap(),
    );
    assert_eq!(h.direction, HoldDirection::Incoming { origin: dev(2) });
    assert_eq!(r.index.read(|x| x.entries().unwrap()), before);
    assert_eq!(guard().holds(&r.index).unwrap().len(), 1);
}

#[test]
fn guard_hold_survives_restart() {
    let mut r = Rig::new();
    populate(&mut r, "", 100);
    let now = r.now();
    let h = held(
        guard()
            .assess_local(&mut r.index, &deletes(0..40), now)
            .unwrap(),
    );
    let reopened = Index::open(&r.dir.path().join("index"), common::UID).unwrap();
    let holds = guard().holds(&reopened).unwrap();
    assert_eq!(holds, vec![h]);
}

#[test]
fn guard_confirm_with_matching_hash_applies() {
    let mut r = Rig::new();
    populate(&mut r, "", 100);
    let now = r.now();
    let h = held(
        guard()
            .assess_local(&mut r.index, &deletes(0..40), now)
            .unwrap(),
    );
    let batch = guard()
        .confirm(&mut r.index, h.batch_id, h.path_set_hash)
        .unwrap();
    assert_eq!(batch.items.len(), 40);
    assert!(guard().holds(&r.index).unwrap().is_empty());
    assert!(matches!(
        guard().confirm(&mut r.index, h.batch_id, h.path_set_hash),
        Err(GuardError::UnknownBatch)
    ));
}

#[test]
fn guard_confirm_with_stale_hash_is_rejected() {
    let mut r = Rig::new();
    populate(&mut r, "", 100);
    let now = r.now();
    let first = held(
        guard()
            .assess_local(&mut r.index, &deletes(0..40), now)
            .unwrap(),
    );
    let second = held(
        guard()
            .assess_local(&mut r.index, &deletes(0..45), now)
            .unwrap(),
    );
    assert_eq!(first.batch_id, second.batch_id);
    assert_ne!(first.path_set_hash, second.path_set_hash);
    assert!(matches!(
        guard().confirm(&mut r.index, first.batch_id, first.path_set_hash),
        Err(GuardError::StaleHash)
    ));
    assert_eq!(guard().holds(&r.index).unwrap().len(), 1);
    guard()
        .confirm(&mut r.index, second.batch_id, second.path_set_hash)
        .unwrap();
}

#[test]
fn guard_reject_keeps_files() {
    let mut r = Rig::new();
    populate(&mut r, "", 100);
    let before = r.index.read(|x| x.entries().unwrap());
    let now = r.now();
    let h = held(
        guard()
            .assess_incoming(&mut r.index, dev(2), &deletes(0..40), now)
            .unwrap(),
    );
    let items = guard().reject(&mut r.index, h.batch_id).unwrap();
    assert_eq!(items.len(), 40);
    assert!(guard().holds(&r.index).unwrap().is_empty());
    assert_eq!(r.index.read(|x| x.entries().unwrap()), before);
}

#[test]
fn guard_confirmed_flag_set_on_local_updates() {
    let mut r = Rig::new();
    populate(&mut r, "", 100);
    let now = r.now();
    let h = held(
        guard()
            .assess_local(&mut r.index, &deletes(0..40), now)
            .unwrap(),
    );
    let batch = guard()
        .confirm(&mut r.index, h.batch_id, h.path_set_hash)
        .unwrap();
    assert_eq!(batch.flags & FLAG_BULK_CONFIRMED, FLAG_BULK_CONFIRMED);

    let h = held(
        guard()
            .assess_incoming(&mut r.index, dev(2), &deletes(0..40), now)
            .unwrap(),
    );
    let batch = guard()
        .confirm(&mut r.index, h.batch_id, h.path_set_hash)
        .unwrap();
    assert_eq!(batch.flags, 0, "only a local confirmation signs the flag");
}

#[test]
fn guard_receiver_behaviour_for_confirmed_batch() {
    let mut r = Rig::new();
    populate(&mut r, "", 100);
    let now = r.now();
    let batch: Vec<Proposed> = deletes(0..40)
        .into_iter()
        .map(|p| p.confirmed_by_sender(true))
        .collect();
    let h = held(
        guard()
            .assess_incoming(&mut r.index, dev(2), &batch, now)
            .unwrap(),
    );
    assert!(
        h.sender_confirmed,
        "held on receivers too, with the sender's confirmation shown"
    );
}

#[test]
fn path_set_hash_order_independent() {
    let a = [p("x/1.mov"), p("y/2.mov"), p("z.mov")];
    let b = [p("z.mov"), p("x/1.mov"), p("y/2.mov")];
    assert_eq!(path_set_hash(&a), path_set_hash(&b));
    assert_ne!(path_set_hash(&a), path_set_hash(&a[..2]));
    assert_eq!(path_set_hash(&[p("A.mov")]), path_set_hash(&[p("a.mov")]));
}
