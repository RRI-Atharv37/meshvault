mod common;

use common::e4::{delete_req, install_req, is_crash, op, Rig};
use common::p;
use meshvault_core::apply::{trash_path, ApplyError, ApplyOutcome, ApplyRequest};
use meshvault_core::fs::{FaultPlan, FsError};
use meshvault_core::hash::hash_bytes;
use meshvault_core::index::IndexKind;
use meshvault_core::space::required_free;
use std::time::Duration;

fn rig_with(path: &str, old: &[u8]) -> Rig {
    let mut r = Rig::new();
    r.put_current(path, old);
    r
}

#[test]
fn apply_install_new_file() {
    let mut r = Rig::new();
    r.stage_temp(op(1), b"fresh");
    let out = r
        .apply(install_req(&r, op(1), "a.txt", None, b"fresh"))
        .unwrap();
    assert_eq!(out, ApplyOutcome::Done);
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), b"fresh");
    assert_eq!(r.index_hash("a.txt"), Some(hash_bytes(b"fresh")));
    assert!(!r.temp_exists(op(1)));
    assert!(r.trash_files().is_empty());
}

#[test]
fn apply_install_in_new_subfolder() {
    let mut r = Rig::new();
    r.stage_temp(op(1), b"deep");
    r.apply(install_req(&r, op(1), "x/y/a.txt", None, b"deep"))
        .unwrap();
    assert_eq!(r.fs.read_file(&p("x/y/a.txt")).unwrap(), b"deep");
}

#[test]
fn apply_install_over_existing_moves_old_to_trash() {
    let mut r = rig_with("a.txt", b"old");
    r.stage_temp(op(1), b"new");
    let out = r
        .apply(install_req(&r, op(1), "a.txt", Some(b"old"), b"new"))
        .unwrap();
    assert_eq!(out, ApplyOutcome::Done);
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), b"new");
    let trash = r.trash_files();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].1, hash_bytes(b"old"));
    r.assert_trash_consistent();
}

#[test]
fn apply_temp_hash_mismatch_never_touches_target() {
    let mut r = rig_with("a.txt", b"old");
    r.stage_temp(op(1), b"tampered");
    let res = r.apply(install_req(&r, op(1), "a.txt", Some(b"old"), b"new"));
    assert!(matches!(res, Err(ApplyError::HashMismatch)));
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), b"old");
    assert_eq!(r.index_hash("a.txt"), Some(hash_bytes(b"old")));
    assert!(r.trash_files().is_empty());
    assert_eq!(r.open_ops(), 0);
}

#[test]
fn apply_detects_local_change_after_move() {
    let mut r = rig_with("a.txt", b"old");
    r.fs.write_file(&p("a.txt"), b"edited by user");
    r.stage_temp(op(1), b"new");
    let out = r
        .apply(install_req(&r, op(1), "a.txt", Some(b"old"), b"new"))
        .unwrap();
    assert_eq!(out, ApplyOutcome::LocalChangeDetected);
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), b"edited by user");
    assert!(r.trash_files().is_empty());
    assert_eq!(r.index_hash("a.txt"), Some(hash_bytes(b"old")));
    assert_eq!(r.open_ops(), 0);
}

#[test]
fn apply_refuses_to_overwrite_an_unexpected_new_file() {
    let mut r = Rig::new();
    r.fs.put_file(&p("a.txt"), b"user made this");
    r.stage_temp(op(1), b"new");
    let out = r
        .apply(install_req(&r, op(1), "a.txt", None, b"new"))
        .unwrap();
    assert_eq!(out, ApplyOutcome::LocalChangeDetected);
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), b"user made this");
}

#[test]
fn apply_delete_moves_to_trash_and_tombstones() {
    let mut r = rig_with("a.txt", b"old");
    let out = r.apply(delete_req(&r, op(1), "a.txt", b"old")).unwrap();
    assert_eq!(out, ApplyOutcome::Done);
    assert!(r.fs.read_file(&p("a.txt")).is_none());
    assert_eq!(r.entry("a.txt").unwrap().kind, IndexKind::Tombstone);
    assert_eq!(r.trash_files()[0].1, hash_bytes(b"old"));
    r.assert_trash_consistent();
}

#[test]
fn apply_conflict_copy_picks_free_name() {
    let mut r = rig_with("a.txt", b"loser");
    let out = r
        .apply(ApplyRequest::conflict_copy(
            op(1),
            p("a.txt"),
            hash_bytes(b"loser"),
        ))
        .unwrap();
    assert_eq!(out, ApplyOutcome::Done);
    assert!(r.fs.read_file(&p("a.txt")).is_none());
    let copy = r
        .index
        .read(|x| x.entries().unwrap())
        .into_iter()
        .find(|e| e.path.as_str().contains("(conflict"))
        .expect("copy recorded");
    assert_eq!(r.fs.read_file(&copy.path).unwrap(), b"loser");
    assert!(copy.path.as_str().starts_with("a (conflict "));
    assert!(r.trash_files().is_empty());

    r.put_current("a.txt", b"loser two");
    r.apply(ApplyRequest::conflict_copy(
        op(2),
        p("a.txt"),
        hash_bytes(b"loser two"),
    ))
    .unwrap();
    let copies = r
        .index
        .read(|x| x.entries().unwrap())
        .into_iter()
        .filter(|e| e.path.as_str().contains("(conflict"))
        .count();
    assert_eq!(copies, 2, "the second copy got another name");
}

#[test]
fn apply_index_commit_after_file_in_place() {
    let mut baseline = rig_with("a.txt", b"old");
    baseline.stage_temp(op(1), b"new");
    let start = baseline.fs.call_count();
    baseline
        .apply(install_req(&baseline, op(1), "a.txt", Some(b"old"), b"new"))
        .unwrap();
    let total = baseline.fs.call_count() - start;
    for k in 1..=total {
        let mut r = rig_with("a.txt", b"old");
        r.stage_temp(op(1), b"new");
        r.crash_in(k);
        let res = r.apply(install_req(&r, op(1), "a.txt", Some(b"old"), b"new"));
        assert!(is_crash(&res) || res.is_ok(), "call {k}: {res:?}");
        r.no_faults();
        if r.index_hash("a.txt") == Some(hash_bytes(b"new")) {
            assert_eq!(
                r.file_hash(&p("a.txt")),
                Some(hash_bytes(b"new")),
                "call {k}: F3"
            );
        }
    }
}

#[test]
fn apply_done_after_commit() {
    let mut r = rig_with("a.txt", b"old");
    r.stage_temp(op(1), b"new");
    r.apply(install_req(&r, op(1), "a.txt", Some(b"old"), b"new"))
        .unwrap();
    let total = r.fs.call_count();
    assert_eq!(r.open_ops(), 0);
    let mut r2 = rig_with("a.txt", b"old");
    r2.stage_temp(op(1), b"new");
    r2.crash_in(total - r2.fs.call_count() - 1);
    let _ = r2.apply(install_req(&r2, op(1), "a.txt", Some(b"old"), b"new"));
    r2.no_faults();
    assert_eq!(r2.index_hash("a.txt"), Some(hash_bytes(b"new")));
    assert_eq!(
        r2.open_ops(),
        1,
        "crash on the DONE write leaves the op open"
    );
}

#[test]
fn apply_trash_row_has_persisted_deleted_at() {
    let mut r = rig_with("a.txt", b"old");
    r.advance(Duration::from_secs(5));
    r.stage_temp(op(1), b"new");
    let at = r.now();
    r.apply(install_req(&r, op(1), "a.txt", Some(b"old"), b"new"))
        .unwrap();
    let rows = r.trash_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].deleted_at, at);
    assert_eq!(rows[0].orig_path, p("a.txt"));
    assert_eq!(rows[0].size, 3);
    assert!(trash_path(&rows[0].name).is_ok());
}

#[test]
fn apply_disk_full_precheck_pauses() {
    let mut r = rig_with("a.txt", b"old");
    r.stage_temp(op(1), b"new");
    r.fs.set_free_bytes(required_free(0) - 1);
    let out = r
        .apply(install_req(&r, op(1), "a.txt", Some(b"old"), b"new"))
        .unwrap();
    assert_eq!(out, ApplyOutcome::NoSpace);
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), b"old");
    assert_eq!(r.open_ops(), 0);
}

#[test]
fn apply_enospc_mid_op_recoverable() {
    let mut baseline = rig_with("a.txt", b"old");
    baseline.stage_temp(op(1), b"new");
    let start = baseline.fs.call_count();
    baseline
        .apply(install_req(&baseline, op(1), "a.txt", Some(b"old"), b"new"))
        .unwrap();
    let total = baseline.fs.call_count() - start;
    for k in 1..=total {
        let mut r = rig_with("a.txt", b"old");
        r.stage_temp(op(1), b"new");
        let at = r.fs.call_count() + 1 + k;
        r.fs.set_fault_plan(FaultPlan {
            fail: vec![(at, FsError::NoSpace)],
            ..Default::default()
        });
        let out = r.apply(install_req(&r, op(1), "a.txt", Some(b"old"), b"new"));
        assert!(
            matches!(out, Ok(ApplyOutcome::NoSpace) | Ok(ApplyOutcome::Done)),
            "call {k}: {out:?}"
        );
        r.no_faults();
        r.recover();
        r.assert_index_matches_disk();
        r.assert_trash_consistent();
        let p_hash = r.file_hash(&p("a.txt"));
        assert!(
            p_hash == Some(hash_bytes(b"old")) || p_hash == Some(hash_bytes(b"new")),
            "call {k}: no partial file at P"
        );
        assert_eq!(r.open_ops(), 0);
    }
}
