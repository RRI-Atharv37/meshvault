mod common;

use common::e4::{entry, op};
use common::{p, START};
use meshvault_core::fs::{Fs, FsError, SimFs};
use meshvault_core::hash::hash_bytes;
use meshvault_core::journal::{Intent, Journal, JournalError, NewVersion, OpKind, Record};
use meshvault_core::time::FakeClock;
use std::sync::Arc;

fn sim() -> SimFs {
    SimFs::new(Arc::new(FakeClock::new(START)))
}

fn arc(fs: &SimFs) -> Arc<dyn Fs> {
    Arc::new(fs.clone())
}

fn intent(n: u8) -> Intent {
    Intent {
        op: op(n),
        kind: OpKind::Install,
        path: p(&format!("clip{n}.mov")),
        old_hash: Some(hash_bytes(b"old")),
        old_size: 3,
        new: Some(NewVersion {
            entry: entry(&format!("clip{n}.mov"), b"new", 4, 5),
            chunks: common::e4::chunks_of(b"new"),
        }),
        temp: None,
        trash_name: Some(format!("{n}-clip.mov")),
        conflict_name: None,
        trash_deleted_at: None,
        at: START,
    }
}

#[test]
fn journal_append_and_reopen() {
    let fs = sim();
    let (mut j, open) = Journal::open(arc(&fs)).unwrap();
    assert!(open.is_empty());
    j.append(Record::Intent(Box::new(intent(1)))).unwrap();
    j.append(Record::Done(op(1))).unwrap();
    j.append(Record::Intent(Box::new(intent(2)))).unwrap();
    let (_, open) = Journal::open(arc(&fs)).unwrap();
    assert_eq!(open, vec![intent(2)]);
}

#[test]
fn journal_open_returns_unfinished_intents() {
    let fs = sim();
    let (mut j, _) = Journal::open(arc(&fs)).unwrap();
    for n in 1..=4 {
        j.append(Record::Intent(Box::new(intent(n)))).unwrap();
    }
    j.append(Record::Done(op(1))).unwrap();
    j.append(Record::Abort(op(2))).unwrap();
    j.append(Record::AbortLocalChange(op(3))).unwrap();
    let (_, open) = Journal::open(arc(&fs)).unwrap();
    assert_eq!(open, vec![intent(4)]);
}

#[test]
fn journal_torn_tail_dropped() {
    let fs = sim();
    let (mut j, _) = Journal::open(arc(&fs)).unwrap();
    j.append(Record::Intent(Box::new(intent(1)))).unwrap();
    let before = fs.meta_read("journal").unwrap().unwrap().len();
    j.append(Record::Intent(Box::new(intent(2)))).unwrap();
    let full = fs.meta_read("journal").unwrap().unwrap();
    for cut in before..full.len() {
        fs.meta_write("journal", &full[..cut]).unwrap();
        let (j, open) = Journal::open(arc(&fs)).unwrap();
        assert_eq!(open, vec![intent(1)], "cut at {cut}");
        assert_eq!(j.dropped_torn_tail(), cut > before, "cut at {cut}");
    }
}

#[test]
fn journal_bad_crc_middle_is_corrupt() {
    let fs = sim();
    let (mut j, _) = Journal::open(arc(&fs)).unwrap();
    j.append(Record::Intent(Box::new(intent(1)))).unwrap();
    j.append(Record::Intent(Box::new(intent(2)))).unwrap();
    let mut bytes = fs.meta_read("journal").unwrap().unwrap();
    bytes[8] ^= 0xff;
    fs.meta_write("journal", &bytes).unwrap();
    assert!(matches!(
        Journal::open(arc(&fs)),
        Err(JournalError::CorruptMiddle { .. })
    ));
}

#[test]
fn journal_record_flushed_before_return() {
    let fs = sim();
    let (mut j, _) = Journal::open(arc(&fs)).unwrap();
    j.append(Record::Intent(Box::new(intent(1)))).unwrap();
    fs.crash();
    let (_, open) = Journal::open(arc(&fs)).unwrap();
    assert_eq!(open, vec![intent(1)]);
}

#[test]
fn journal_failed_append_leaves_journal_unchanged() {
    let fs = sim();
    let (mut j, _) = Journal::open(arc(&fs)).unwrap();
    j.append(Record::Intent(Box::new(intent(1)))).unwrap();
    let at = fs.call_count() + 1;
    fs.set_fault_plan(meshvault_core::fs::FaultPlan {
        fail: vec![(at, FsError::NoSpace)],
        ..Default::default()
    });
    assert!(j.append(Record::Intent(Box::new(intent(2)))).is_err());
    j.append(Record::Done(op(1))).unwrap();
    let (_, open) = Journal::open(arc(&fs)).unwrap();
    assert!(open.is_empty());
}

#[test]
fn journal_compact_only_when_no_open_ops() {
    let fs = sim();
    let (mut j, _) = Journal::open(arc(&fs)).unwrap();
    j.append(Record::Intent(Box::new(intent(1)))).unwrap();
    assert!(matches!(j.compact(), Err(JournalError::OpsOpen)));
    j.append(Record::Done(op(1))).unwrap();
    let big = fs.meta_read("journal").unwrap().unwrap().len();
    j.compact().unwrap();
    let small = fs.meta_read("journal").unwrap().unwrap().len();
    assert!(small < big);
    let (_, open) = Journal::open(arc(&fs)).unwrap();
    assert!(open.is_empty());
}

#[test]
fn journal_compact_is_crash_safe() {
    for crash in 1..=3u64 {
        let fs = sim();
        let (mut j, _) = Journal::open(arc(&fs)).unwrap();
        j.append(Record::Intent(Box::new(intent(1)))).unwrap();
        j.append(Record::Done(op(1))).unwrap();
        fs.set_fault_plan(meshvault_core::fs::FaultPlan {
            crash_at_call: Some(fs.call_count() + crash),
            ..Default::default()
        });
        let _ = j.compact();
        fs.set_fault_plan(Default::default());
        let (_, open) = Journal::open(arc(&fs)).unwrap();
        assert!(open.is_empty(), "crash at {crash}");
    }
}
