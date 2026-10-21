mod common;

use common::e4::{delete_req, install_req, op, Rig};
use common::p;
use meshvault_core::apply::{ApplyOutcome, ApplyRequest};
use meshvault_core::hash::{hash_bytes, Hash};
use meshvault_core::trash::purge;
use std::time::Duration;

const O: &[u8] = b"old bytes";
const V: &[u8] = b"new bytes";

#[derive(Clone, Copy, Debug)]
enum Scenario {
    InstallOver,
    InstallNew,
    InstallNested,
    Delete,
    ConflictCopy,
    ConflictCopyThenInstall,
    Purge,
}

fn repeat() -> u32 {
    std::env::var("CRASH_MATRIX_REPEAT")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(1, |n: u32| n.clamp(1, 5))
}

fn setup(s: Scenario) -> Rig {
    let mut r = Rig::new();
    match s {
        Scenario::InstallOver => {
            r.put_current("a.txt", O);
            r.stage_temp(op(1), V);
        }
        Scenario::InstallNew => r.stage_temp(op(1), V),
        Scenario::InstallNested => r.stage_temp(op(1), V),
        Scenario::Delete | Scenario::ConflictCopy => r.put_current("a.txt", O),
        Scenario::ConflictCopyThenInstall => {
            r.put_current("a.txt", O);
            r.stage_temp(op(2), V);
        }
        Scenario::Purge => {
            r.put_current("a.txt", O);
            r.stage_temp(op(9), V);
            r.apply(install_req(&r, op(9), "a.txt", Some(O), V))
                .unwrap();
            r.advance(Duration::from_secs(31 * 24 * 3600));
        }
    }
    r
}

fn trash_name(r: &Rig) -> String {
    r.trash_rows()[0].name.clone()
}

fn run(s: Scenario, r: &mut Rig) {
    match s {
        Scenario::InstallOver => {
            let _ = r.apply(install_req(r, op(1), "a.txt", Some(O), V));
        }
        Scenario::InstallNew => {
            let _ = r.apply(install_req(r, op(1), "a.txt", None, V));
        }
        Scenario::InstallNested => {
            let _ = r.apply(install_req(r, op(1), "d/e/a.txt", None, V));
        }
        Scenario::Delete => {
            let _ = r.apply(delete_req(r, op(1), "a.txt", O));
        }
        Scenario::ConflictCopy => {
            let _ = r.apply(ApplyRequest::conflict_copy(
                op(1),
                p("a.txt"),
                hash_bytes(O),
            ));
        }
        Scenario::ConflictCopyThenInstall => {
            if matches!(
                r.apply(ApplyRequest::conflict_copy(
                    op(1),
                    p("a.txt"),
                    hash_bytes(O)
                )),
                Ok(ApplyOutcome::Done)
            ) {
                let _ = r.apply(install_req(r, op(2), "a.txt", None, V));
            }
        }
        Scenario::Purge => {
            let name = trash_name(r);
            let _ = r.with_ctx(|ctx| purge(ctx, &name, op(1)));
        }
    }
}

/// The version that existed before the operation must still exist somewhere, unless a purge
/// legitimately removed it.
fn assert_invariants(s: Scenario, r: &mut Rig, context: &str) {
    assert_eq!(r.open_ops(), 0, "{context}: open ops remain");
    r.assert_index_matches_disk();
    r.assert_trash_consistent();
    let rows = r.trash_rows();
    let files = r.trash_files();
    for row in &rows {
        if matches!(s, Scenario::Purge) {
            continue;
        }
        assert!(
            files
                .iter()
                .any(|(n, h)| *n == row.name && *h == row.file_hash),
            "{context}: row without file"
        );
    }
    match s {
        Scenario::Purge => {
            for row in &rows {
                assert!(
                    files.iter().any(|(n, _)| *n == row.name),
                    "{context}: purge left a row without its file"
                );
            }
        }
        Scenario::InstallNew | Scenario::InstallNested => {}
        _ => assert!(
            r.kept_hashes().contains(&hash_bytes(O)),
            "{context}: F1, the old version vanished"
        ),
    }
}

fn apply_calls(s: Scenario) -> u64 {
    let mut r = setup(s);
    let before = r.fs.call_count();
    run(s, &mut r);
    r.fs.call_count() - before
}

fn crash_matrix(s: Scenario) {
    let total = apply_calls(s);
    assert!(total > 0);
    for k in 1..=total {
        let kept = |r: &Rig| -> std::collections::BTreeSet<Hash> { r.kept_hashes() };
        let build = || {
            let mut r = setup(s);
            r.crash_in(k);
            run(s, &mut r);
            r.no_faults();
            r
        };
        let mut r = build();
        let before = kept(&r);
        r.recover();
        assert_invariants(s, &mut r, &format!("{s:?} crash at {k}"));
        let after = kept(&r);
        if !matches!(s, Scenario::Purge) {
            assert!(
                after.is_superset(&before),
                "{s:?} k={k}: recovery deleted a non-temp file"
            );
        }
        assert!(r.recover().rows.is_empty(), "{s:?} k={k}: not idempotent");

        for depth in 1..=repeat() {
            for j in 1..=40u64 {
                let mut r = build();
                let mut finished_early = false;
                for _ in 0..depth {
                    let target = r.fs.call_count() + 1 + j;
                    r.fs.set_fault_plan(meshvault_core::fs::FaultPlan {
                        crash_at_call: Some(target),
                        ..Default::default()
                    });
                    let _ = r.try_recover();
                    finished_early = r.fs.call_count() < target;
                    r.no_faults();
                    if finished_early {
                        break;
                    }
                }
                r.recover();
                assert_invariants(
                    s,
                    &mut r,
                    &format!("{s:?} crash at {k}, recovery crash at {j}, depth {depth}"),
                );
                if finished_early {
                    break;
                }
            }
        }
    }
}

#[test]
fn crash_matrix_install_over_existing() {
    crash_matrix(Scenario::InstallOver);
}

#[test]
fn crash_matrix_install_new() {
    crash_matrix(Scenario::InstallNew);
}

#[test]
fn crash_matrix_install_nested() {
    crash_matrix(Scenario::InstallNested);
}

#[test]
fn crash_matrix_delete() {
    crash_matrix(Scenario::Delete);
}

#[test]
fn crash_matrix_conflict_copy() {
    crash_matrix(Scenario::ConflictCopy);
}

#[test]
fn crash_matrix_conflict_copy_then_install() {
    crash_matrix(Scenario::ConflictCopyThenInstall);
}

#[test]
fn crash_matrix_purge() {
    crash_matrix(Scenario::Purge);
}

#[test]
fn crash_torn_journal_every_byte() {
    let s = Scenario::InstallOver;
    let total = apply_calls(s);
    let mut k = 1;
    let (journal_bytes, full) = loop {
        assert!(k <= total, "no crash point leaves an open intent");
        let mut r = setup(s);
        r.crash_in(k);
        run(s, &mut r);
        r.no_faults();
        if r.open_ops() == 1 {
            let bytes = meshvault_core::fs::Fs::meta_read(&r.fs, "journal")
                .unwrap()
                .unwrap();
            break (bytes, k);
        }
        k += 1;
    };
    for cut in 0..=journal_bytes.len() {
        let mut r = setup(s);
        r.crash_in(full);
        run(s, &mut r);
        r.no_faults();
        meshvault_core::fs::Fs::meta_write(&r.fs, "journal", &journal_bytes[..cut]).unwrap();
        r.recover();
        assert_invariants(s, &mut r, &format!("journal cut at byte {cut}"));
    }
}
