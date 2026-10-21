mod common;

use common::e4::{chunks_of, new_version, op, tombstone_version, Rig};
use common::p;
use meshvault_core::apply::{default_trash_name, trash_path};
use meshvault_core::fs::FsError;
use meshvault_core::hash::hash_bytes;
use meshvault_core::index::TrashRow;
use meshvault_core::journal::{Intent, Journal, OpKind, Record};
use meshvault_core::recover::RecoveryRow;

const O: &[u8] = b"old";
const V: &[u8] = b"new";
const X: &[u8] = b"someone else";

#[derive(Clone, Copy)]
struct State<'a> {
    kind: OpKind,
    old_in_intent: Option<&'a [u8]>,
    p: Option<&'a [u8]>,
    trash: Option<&'a [u8]>,
    temp: Option<&'a [u8]>,
    index: Option<&'a [u8]>,
    trash_row: bool,
}

fn install<'a>() -> State<'a> {
    State {
        kind: OpKind::Install,
        old_in_intent: Some(O),
        p: None,
        trash: None,
        temp: None,
        index: Some(O),
        trash_row: false,
    }
}

fn build(s: &State) -> Rig {
    let mut r = Rig::new();
    let id = op(1);
    let trash_name = default_trash_name(id, &p("a.txt"));
    if let Some(d) = s.index {
        r.put_current("a.txt", d);
        if s.p != Some(d) {
            r.fs.remove(&p("a.txt"));
        }
    }
    if let Some(d) = s.p {
        r.fs.put_file(&p("a.txt"), d);
    }
    meshvault_core::apply::ensure_meta_dirs(&r.fs).unwrap();
    if let Some(d) = s.trash {
        r.fs.put_file(&trash_path(&trash_name).unwrap(), d);
        if s.trash_row {
            let row = TrashRow {
                name: trash_name.clone(),
                orig_path: p("a.txt"),
                file_hash: hash_bytes(d),
                size: d.len() as u64,
                deleted_at: r.now(),
                op_id: id,
            };
            r.index.write(|w| w.put_trash(&row)).unwrap();
        }
    }
    if let Some(d) = s.temp {
        r.stage_temp(id, d);
    }
    let new = match s.kind {
        OpKind::Delete => tombstone_version("a.txt", r.now()),
        _ => new_version("a.txt", V),
    };
    let intent = Intent {
        op: id,
        kind: s.kind,
        path: p("a.txt"),
        old_hash: s.old_in_intent.map(hash_bytes),
        old_size: s.old_in_intent.map_or(0, |d| d.len() as u64),
        new: Some(new),
        temp: (s.kind == OpKind::Install).then(|| meshvault_core::apply::temp_path(id)),
        trash_name: Some(trash_name),
        conflict_name: None,
        trash_deleted_at: None,
        at: r.now(),
    };
    let (mut j, _) = Journal::open(r.arc_fs()).unwrap();
    j.append(Record::Intent(Box::new(intent))).unwrap();
    r
}

fn row_of(report: &meshvault_core::recover::RecoveryReport) -> RecoveryRow {
    assert_eq!(report.rows.len(), 1);
    report.rows[0].1
}

fn assert_installed(r: &Rig) {
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), V);
    assert_eq!(r.index_hash("a.txt"), Some(hash_bytes(V)));
    assert_eq!(r.open_ops(), 0);
    r.assert_trash_consistent();
}

fn assert_rolled_back(r: &Rig, expected_p: &[u8]) {
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), expected_p);
    assert_eq!(r.open_ops(), 0);
    assert!(!r.temp_exists(op(1)));
}

#[test]
fn recover_r1() {
    let mut r = build(&State {
        p: Some(V),
        trash: Some(O),
        index: Some(V),
        ..install()
    });
    assert_eq!(row_of(&r.recover()), RecoveryRow::R1);
    assert_installed(&r);
    assert_eq!(r.trash_rows().len(), 1);
}

#[test]
fn recover_r2() {
    let mut r = build(&State {
        p: Some(V),
        trash: Some(O),
        index: Some(O),
        ..install()
    });
    assert_eq!(row_of(&r.recover()), RecoveryRow::R2);
    assert_installed(&r);
    assert_eq!(r.trash_rows().len(), 1);
}

#[test]
fn recover_r3() {
    let mut r = build(&State {
        p: Some(O),
        temp: Some(V),
        ..install()
    });
    assert_eq!(row_of(&r.recover()), RecoveryRow::R3);
    assert_installed(&r);
    assert_eq!(r.trash_files()[0].1, hash_bytes(O));
}

#[test]
fn recover_r4() {
    let mut r = build(&State {
        p: Some(O),
        temp: Some(b"bad"),
        ..install()
    });
    let report = r.recover();
    assert_eq!(row_of(&report), RecoveryRow::R4);
    assert_rolled_back(&r, O);
    assert_eq!(report.requeue, vec![p("a.txt")]);
    assert_eq!(r.index_hash("a.txt"), Some(hash_bytes(O)));
}

#[test]
fn recover_r5() {
    let mut r = build(&State {
        trash: Some(O),
        temp: Some(V),
        ..install()
    });
    assert_eq!(row_of(&r.recover()), RecoveryRow::R5);
    assert_installed(&r);
}

#[test]
fn recover_r6() {
    let mut r = build(&State {
        trash: Some(O),
        ..install()
    });
    let report = r.recover();
    assert_eq!(row_of(&report), RecoveryRow::R6);
    assert_rolled_back(&r, O);
    assert!(r.trash_files().is_empty(), "moved back, not copied");
    assert_eq!(report.requeue, vec![p("a.txt")]);
}

#[test]
fn recover_r7() {
    let mut r = build(&State {
        trash: Some(X),
        temp: Some(V),
        ..install()
    });
    let report = r.recover();
    assert_eq!(row_of(&report), RecoveryRow::R7);
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), X);
    assert_eq!(report.local_changes, vec![p("a.txt")]);
    assert_eq!(r.open_ops(), 0);
    assert_eq!(r.index_hash("a.txt"), Some(hash_bytes(O)));
}

#[test]
fn recover_r8() {
    let mut r = build(&State {
        p: Some(X),
        trash: Some(O),
        temp: Some(V),
        ..install()
    });
    let report = r.recover();
    assert_eq!(row_of(&report), RecoveryRow::R8);
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), X);
    assert_eq!(r.trash_files().len(), 1, "trash is left as it was");
    assert_eq!(report.local_changes, vec![p("a.txt")]);
    assert_eq!(r.open_ops(), 0);
}

#[test]
fn recover_r9() {
    let mut r = build(&State {
        old_in_intent: None,
        temp: Some(V),
        index: None,
        ..install()
    });
    assert_eq!(row_of(&r.recover()), RecoveryRow::R9);
    assert_installed(&r);
}

#[test]
fn recover_r10() {
    let mut r = build(&State {
        old_in_intent: None,
        index: None,
        ..install()
    });
    let report = r.recover();
    assert_eq!(row_of(&report), RecoveryRow::R10);
    assert!(r.fs.read_file(&p("a.txt")).is_none());
    assert_eq!(r.open_ops(), 0);
    assert_eq!(report.requeue, vec![p("a.txt")]);
}

#[test]
fn recover_r11() {
    let mut r = build(&State {
        temp: Some(V),
        ..install()
    });
    assert_eq!(row_of(&r.recover()), RecoveryRow::R11);
    assert_installed(&r);

    let mut r = build(&State { ..install() });
    let report = r.recover();
    assert_eq!(row_of(&report), RecoveryRow::R11);
    assert!(r.fs.read_file(&p("a.txt")).is_none());
    assert_eq!(report.local_changes, vec![p("a.txt")]);
    assert_eq!(report.requeue, vec![p("a.txt")]);
    assert_eq!(r.open_ops(), 0);
}

#[test]
fn recover_r12() {
    let mut r = build(&State {
        trash: Some(O),
        trash_row: true,
        index: Some(V),
        ..install()
    });
    let report = r.recover();
    assert_eq!(row_of(&report), RecoveryRow::R12);
    assert_eq!(report.local_changes, vec![p("a.txt")]);
    assert_eq!(r.open_ops(), 0);
    assert_eq!(r.trash_files().len(), 1);
}

#[test]
fn recover_delete_op_rows() {
    let base = State {
        kind: OpKind::Delete,
        ..install()
    };

    let mut r = build(&State { p: Some(O), ..base });
    assert_eq!(row_of(&r.recover()), RecoveryRow::R3);
    assert!(r.fs.read_file(&p("a.txt")).is_none());
    assert_eq!(
        r.entry("a.txt").unwrap().kind,
        meshvault_core::index::IndexKind::Tombstone
    );
    assert_eq!(r.trash_files()[0].1, hash_bytes(O));
    r.assert_trash_consistent();

    let mut r = build(&State {
        trash: Some(O),
        ..base
    });
    assert_eq!(row_of(&r.recover()), RecoveryRow::R2);
    assert_eq!(
        r.entry("a.txt").unwrap().kind,
        meshvault_core::index::IndexKind::Tombstone
    );
    r.assert_trash_consistent();
}

#[test]
fn recover_observes_before_acting() {
    let r = build(&State {
        p: Some(O),
        temp: Some(V),
        ..install()
    });
    let mut r = r;
    let before = r.fs.call_log().len();
    r.recover();
    let log = &r.fs.call_log()[before..];
    let first_mutation = log.iter().position(|c| c.mutating()).unwrap();
    let observing = ["metadata", "open_read", "read_dir", "meta_read"];
    assert!(first_mutation >= 4, "four observations first: {log:?}");
    assert!(
        log[..first_mutation]
            .iter()
            .all(|c| observing.contains(&c.op)),
        "{log:?}"
    );

    let mut r = build(&State {
        p: Some(O),
        temp: Some(V),
        ..install()
    });
    let at = r.fs.call_count() + 1;
    r.fs.set_fault_plan(meshvault_core::fs::FaultPlan {
        fail: (at + 1..at + 5).map(|n| (n, FsError::Busy)).collect(),
        ..Default::default()
    });
    assert!(r.try_recover().is_err());
    r.no_faults();
    assert_eq!(r.fs.read_file(&p("a.txt")).unwrap(), O);
    assert!(r.trash_files().is_empty());
    assert!(r.temp_exists(op(1)));
    assert_eq!(r.open_ops(), 1);
}

#[test]
fn recover_only_deletes_aborted_temp() {
    let mut r = build(&State {
        p: Some(O),
        temp: Some(b"bad"),
        ..install()
    });
    let kept_before = r.kept_hashes();
    r.recover();
    assert!(!r.temp_exists(op(1)));
    assert_eq!(r.kept_hashes(), kept_before);

    let mut r = build(&State {
        p: Some(X),
        trash: Some(O),
        temp: Some(V),
        ..install()
    });
    let kept_before = r.kept_hashes();
    r.recover();
    assert!(r.kept_hashes().is_superset(&kept_before));
    assert!(
        r.temp_exists(op(1)),
        "temp of an op that was not aborted by R4/R6/R10 or finished is not deleted by R8"
    );
}

#[test]
fn recover_leaves_orphan_temp_without_intent() {
    let mut r = Rig::new();
    r.stage_temp(op(7), b"partial download");
    r.recover();
    assert!(r.temp_exists(op(7)));
}

#[test]
fn recover_idempotent() {
    for s in [
        State {
            p: Some(O),
            temp: Some(V),
            ..install()
        },
        State {
            trash: Some(O),
            temp: Some(V),
            ..install()
        },
        State {
            p: Some(V),
            trash: Some(O),
            ..install()
        },
        State {
            p: Some(X),
            trash: Some(O),
            ..install()
        },
    ] {
        let mut r = build(&s);
        r.recover();
        let snapshot = (
            r.fs.read_file(&p("a.txt")),
            r.trash_files(),
            r.index_hash("a.txt"),
            r.trash_rows().len(),
        );
        let second = r.recover();
        assert!(second.rows.is_empty());
        assert_eq!(
            snapshot,
            (
                r.fs.read_file(&p("a.txt")),
                r.trash_files(),
                r.index_hash("a.txt"),
                r.trash_rows().len(),
            )
        );
    }
    let _ = chunks_of(b"");
}
