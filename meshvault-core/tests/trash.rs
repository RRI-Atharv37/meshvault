mod common;

use common::e4::{install_req, op, Rig};
use common::p;
use meshvault_core::apply::trash_path;
use meshvault_core::hash::hash_bytes;
use meshvault_core::index::TrashRow;
use meshvault_core::time::Timestamp;
use meshvault_core::trash::{purge, purge_due, PurgeOutcome, TRASH_RETENTION};
use std::time::Duration;

const DAY: u64 = 24 * 3600;

fn with_trashed() -> (Rig, String) {
    let mut r = Rig::new();
    r.put_current("a.txt", b"old");
    r.stage_temp(op(1), b"new");
    r.apply(install_req(&r, op(1), "a.txt", Some(b"old"), b"new"))
        .unwrap();
    let name = r.trash_rows()[0].name.clone();
    (r, name)
}

fn try_purge(r: &mut Rig, name: &str) -> PurgeOutcome {
    r.with_ctx(|ctx| purge(ctx, name, op(2))).unwrap()
}

#[test]
fn purge_due_follows_the_age_rule() {
    let t = Timestamp(1_000_000_000_000);
    let d = TRASH_RETENTION.as_nanos() as i64;
    assert!(!purge_due(t, Timestamp(t.0 + d - 1)));
    assert!(purge_due(t, Timestamp(t.0 + d)));
    assert!(!purge_due(Timestamp(t.0 + 10), t));
}

#[test]
fn purge_not_before_30_days() {
    let (mut r, name) = with_trashed();
    r.advance(Duration::from_secs(30 * DAY - 1));
    assert_eq!(try_purge(&mut r, &name), PurgeOutcome::NotDue);
    assert_eq!(r.trash_files().len(), 1);
    assert_eq!(r.trash_rows().len(), 1);
}

#[test]
fn purge_at_exactly_30_days() {
    let (mut r, name) = with_trashed();
    r.advance(Duration::from_secs(30 * DAY));
    assert_eq!(try_purge(&mut r, &name), PurgeOutcome::Purged);
    assert!(r.trash_files().is_empty());
    assert!(r.trash_rows().is_empty());
    assert_eq!(r.open_ops(), 0);
}

#[test]
fn purge_never_when_deleted_at_in_future() {
    let mut r = Rig::new();
    meshvault_core::apply::ensure_meta_dirs(&r.fs).unwrap();
    let name = "future-a.txt".to_string();
    r.fs.put_file(&trash_path(&name).unwrap(), b"x");
    let row = TrashRow {
        name: name.clone(),
        orig_path: p("a.txt"),
        file_hash: hash_bytes(b"x"),
        size: 1,
        deleted_at: Timestamp(r.now().0 + 3_600_000_000_000),
        op_id: op(5),
    };
    r.index.write(|w| w.put_trash(&row)).unwrap();
    r.advance(Duration::from_secs(60 * DAY));
    r.clock.set(Timestamp(row.deleted_at.0 - 1));
    assert_eq!(try_purge(&mut r, &name), PurgeOutcome::NotDue);
    assert_eq!(r.trash_files().len(), 1);
}

#[test]
fn purge_after_clock_jump_back_does_nothing() {
    let (mut r, name) = with_trashed();
    r.advance(Duration::from_secs(31 * DAY));
    r.clock.jump_back(Duration::from_secs(5 * DAY));
    assert_eq!(try_purge(&mut r, &name), PurgeOutcome::NotDue);
    r.clock.jump_back(Duration::from_secs(40 * DAY));
    assert_eq!(try_purge(&mut r, &name), PurgeOutcome::NotDue);
    assert_eq!(r.trash_files().len(), 1);
}

#[test]
fn purge_is_journaled_and_recoverable() {
    let (probe, name) = with_trashed();
    drop(probe);
    for k in 1..=12u64 {
        let (mut r, name2) = with_trashed();
        assert_eq!(name, name2);
        r.advance(Duration::from_secs(31 * DAY));
        r.crash_in(k);
        let _ = r.with_ctx(|ctx| purge(ctx, &name, op(2)));
        r.no_faults();
        r.recover();
        assert_eq!(r.open_ops(), 0, "crash at {k}");
        let file_present = !r.trash_files().is_empty();
        assert_eq!(
            file_present,
            !r.trash_rows().is_empty(),
            "crash at {k}: row and file disagree"
        );
        if !file_present {
            assert!(r.kept_hashes().contains(&hash_bytes(b"new")));
        }
    }
}

#[test]
fn purge_rehashes_before_delete() {
    let (mut r, name) = with_trashed();
    r.advance(Duration::from_secs(31 * DAY));
    r.fs.write_file(&trash_path(&name).unwrap(), b"changed after trashing");
    assert_eq!(try_purge(&mut r, &name), PurgeOutcome::HashChanged);
    assert_eq!(
        r.fs.read_file(&trash_path(&name).unwrap()).unwrap(),
        b"changed after trashing"
    );
    assert_eq!(r.trash_rows().len(), 1);
}

#[test]
fn purge_unknown_name_is_reported() {
    let mut r = Rig::new();
    assert_eq!(
        try_purge(&mut r, "nothing-here"),
        PurgeOutcome::UnknownEntry
    );
}
