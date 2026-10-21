mod common;

use common::e3::{dev, vv};
use common::p;
use meshvault_core::conflict::{conflict_copy_name, resolve, Resolution, Side, VersionMeta};
use meshvault_core::hash::{DeviceId, Hash};
use meshvault_core::index::IndexKind;
use meshvault_core::path::{PathKey, RelPath};
use meshvault_core::time::Timestamp;
use proptest::prelude::*;

fn meta(
    kind: IndexKind,
    content: u8,
    entries: &[(DeviceId, u64)],
    lamport: u64,
    origin: DeviceId,
) -> VersionMeta {
    VersionMeta {
        kind,
        file_hash: if kind == IndexKind::File {
            Hash([content; 32])
        } else {
            Hash::ZERO
        },
        vector: vv(entries),
        lamport,
        origin,
    }
}

fn file(content: u8, entries: &[(DeviceId, u64)], lamport: u64, origin: DeviceId) -> VersionMeta {
    meta(IndexKind::File, content, entries, lamport, origin)
}

fn tomb(entries: &[(DeviceId, u64)], lamport: u64, origin: DeviceId) -> VersionMeta {
    meta(IndexKind::Tombstone, 0, entries, lamport, origin)
}

fn dir(entries: &[(DeviceId, u64)], lamport: u64, origin: DeviceId) -> VersionMeta {
    meta(IndexKind::Dir, 0, entries, lamport, origin)
}

#[test]
fn resolve_no_local_applies_remote() {
    let r = file(1, &[(dev(2), 1)], 1, dev(2));
    assert_eq!(resolve(None, &r, dev(1)), Resolution::ApplyRemote);
}

#[test]
fn resolve_remote_dominates_apply() {
    let l = file(1, &[(dev(1), 1)], 1, dev(1));
    let r = file(2, &[(dev(1), 1), (dev(2), 1)], 2, dev(2));
    assert_eq!(resolve(Some(&l), &r, dev(1)), Resolution::ApplyRemote);
}

#[test]
fn resolve_local_dominates_ignore() {
    let l = file(2, &[(dev(1), 1), (dev(2), 1)], 2, dev(2));
    let r = file(1, &[(dev(1), 1)], 1, dev(1));
    assert_eq!(resolve(Some(&l), &r, dev(1)), Resolution::IgnoreRemote);
}

#[test]
fn resolve_equal_ignore() {
    let l = file(1, &[(dev(1), 1)], 1, dev(1));
    assert_eq!(
        resolve(Some(&l), &l.clone(), dev(2)),
        Resolution::IgnoreRemote
    );
}

#[test]
fn resolve_concurrent_edit_winner_by_lamport_then_device() {
    let l = file(1, &[(dev(1), 1)], 5, dev(1));
    let r = file(2, &[(dev(2), 1)], 6, dev(2));
    assert!(matches!(
        resolve(Some(&l), &r, dev(3)),
        Resolution::Conflict {
            winner: Side::Remote,
            ..
        }
    ));
    let r_low = file(2, &[(dev(2), 1)], 4, dev(2));
    assert!(matches!(
        resolve(Some(&l), &r_low, dev(3)),
        Resolution::Conflict {
            winner: Side::Local,
            ..
        }
    ));

    let (lo, hi) = if dev(1) < dev(2) {
        (dev(1), dev(2))
    } else {
        (dev(2), dev(1))
    };
    let l = file(1, &[(lo, 1)], 5, lo);
    let r = file(2, &[(hi, 1)], 5, hi);
    assert!(matches!(
        resolve(Some(&l), &r, dev(3)),
        Resolution::Conflict {
            winner: Side::Remote,
            ..
        }
    ));
    assert!(matches!(
        resolve(Some(&r), &l, dev(3)),
        Resolution::Conflict {
            winner: Side::Local,
            ..
        }
    ));
}

#[test]
fn resolve_only_loser_origin_makes_copy() {
    let l = file(1, &[(dev(1), 1)], 5, dev(1));
    let r = file(2, &[(dev(2), 1)], 6, dev(2));
    assert_eq!(
        resolve(Some(&l), &r, dev(1)),
        Resolution::Conflict {
            winner: Side::Remote,
            this_device_makes_copy: true
        }
    );
    assert_eq!(
        resolve(Some(&l), &r, dev(3)),
        Resolution::Conflict {
            winner: Side::Remote,
            this_device_makes_copy: false
        }
    );
    assert_eq!(
        resolve(Some(&l), &r, dev(2)),
        Resolution::Conflict {
            winner: Side::Remote,
            this_device_makes_copy: false
        }
    );

    let r_low = file(2, &[(dev(2), 1)], 4, dev(2));
    assert_eq!(
        resolve(Some(&l), &r_low, dev(2)),
        Resolution::Conflict {
            winner: Side::Local,
            this_device_makes_copy: true
        }
    );
    assert_eq!(
        resolve(Some(&l), &r_low, dev(1)),
        Resolution::Conflict {
            winner: Side::Local,
            this_device_makes_copy: false
        }
    );
}

#[test]
fn resolve_edit_beats_delete_both_orders() {
    let edit = file(1, &[(dev(1), 2)], 3, dev(1));
    let del = tomb(&[(dev(2), 1)], 9, dev(2));
    assert_eq!(
        resolve(Some(&del), &edit, dev(2)),
        Resolution::EditBeatsDelete { keep: Side::Remote }
    );
    assert_eq!(
        resolve(Some(&edit), &del, dev(1)),
        Resolution::EditBeatsDelete { keep: Side::Local }
    );
}

#[test]
fn resolve_delete_delete_merges() {
    let a = tomb(&[(dev(1), 2)], 3, dev(1));
    let b = tomb(&[(dev(2), 1)], 4, dev(2));
    assert_eq!(resolve(Some(&a), &b, dev(1)), Resolution::MergeTombstones);
    assert_eq!(resolve(Some(&b), &a, dev(1)), Resolution::MergeTombstones);
}

#[test]
fn resolve_concurrent_create_like_edit() {
    let l = file(1, &[(dev(1), 1)], 1, dev(1));
    let r = file(2, &[(dev(2), 1)], 1, dev(2));
    assert!(matches!(
        resolve(Some(&l), &r, dev(3)),
        Resolution::Conflict { .. }
    ));
}

#[test]
fn resolve_concurrent_identical_content_makes_no_copy() {
    let l = file(7, &[(dev(1), 1)], 1, dev(1));
    let r = file(7, &[(dev(2), 1)], 1, dev(2));
    let first = resolve(Some(&l), &r, dev(1));
    let swapped = resolve(Some(&r), &l, dev(1));
    let (Resolution::SameContent { winner: w1 }, Resolution::SameContent { winner: w2 }) =
        (first, swapped)
    else {
        panic!("identical concurrent content must not conflict");
    };
    assert_ne!(w1, w2);
}

#[test]
fn resolve_concurrent_dirs_merge() {
    let l = dir(&[(dev(1), 1)], 1, dev(1));
    let r = dir(&[(dev(2), 1)], 1, dev(2));
    assert_eq!(resolve(Some(&l), &r, dev(1)), Resolution::MergeDirs);
}

#[test]
fn resolve_dir_beats_file() {
    let d = dir(&[(dev(1), 1)], 1, dev(1));
    let f = file(1, &[(dev(2), 1)], 9, dev(2));
    assert_eq!(
        resolve(Some(&d), &f, dev(3)),
        Resolution::DirBeatsFile {
            file_side: Side::Remote,
            this_device_makes_copy: false
        }
    );
    assert_eq!(
        resolve(Some(&f), &d, dev(2)),
        Resolution::DirBeatsFile {
            file_side: Side::Local,
            this_device_makes_copy: true
        }
    );
}

#[test]
fn resolve_dir_replacing_file_in_causal_order_just_applies() {
    let f = file(1, &[(dev(1), 1)], 1, dev(1));
    let d = dir(&[(dev(1), 1), (dev(2), 1)], 2, dev(2));
    assert_eq!(resolve(Some(&f), &d, dev(1)), Resolution::ApplyRemote);
}

#[test]
fn resolve_case_collision_like_edit() {
    assert_eq!(p("Clip.MOV").key(), p("clip.mov").key());
    let l = file(1, &[(dev(1), 1)], 2, dev(1));
    let r = file(2, &[(dev(2), 1)], 3, dev(2));
    assert!(matches!(
        resolve(Some(&l), &r, dev(3)),
        Resolution::Conflict { .. }
    ));
}

#[test]
fn resolve_stale_peer_after_long_offline() {
    let current = file(3, &[(dev(1), 5), (dev(2), 2)], 9, dev(1));
    let stale_old = file(1, &[(dev(1), 1)], 1, dev(1));
    assert_eq!(
        resolve(Some(&current), &stale_old, dev(3)),
        Resolution::IgnoreRemote
    );
    let stale_edit = file(2, &[(dev(1), 1), (dev(3), 4)], 2, dev(3));
    assert!(matches!(
        resolve(Some(&current), &stale_edit, dev(1)),
        Resolution::Conflict {
            winner: Side::Local,
            ..
        }
    ));
    let stale_delete = tomb(&[(dev(1), 1), (dev(3), 4)], 2, dev(3));
    assert_eq!(
        resolve(Some(&current), &stale_delete, dev(1)),
        Resolution::EditBeatsDelete { keep: Side::Local }
    );
}

fn device_1a2b() -> DeviceId {
    let mut d = [0u8; 32];
    d[..4].copy_from_slice(&[0x1a, 0x2b, 0x3c, 0x4d]);
    DeviceId(d)
}

const AT: Timestamp = Timestamp(1_792_504_920_000_000_000);

fn never(_: &PathKey) -> bool {
    false
}

#[test]
fn conflict_name_format() {
    let name = conflict_copy_name(&p("clip.mov"), device_1a2b(), AT, &never);
    assert_eq!(
        name.as_str(),
        "clip (conflict 1a2b3c4d 2026-10-20 140200).mov"
    );
    let nested = conflict_copy_name(&p("a/b/clip.final.mov"), device_1a2b(), AT, &never);
    assert_eq!(
        nested.as_str(),
        "a/b/clip.final (conflict 1a2b3c4d 2026-10-20 140200).mov"
    );
}

#[test]
fn conflict_name_no_extension() {
    let name = conflict_copy_name(&p("notes"), device_1a2b(), AT, &never);
    assert_eq!(name.as_str(), "notes (conflict 1a2b3c4d 2026-10-20 140200)");
    let dot = conflict_copy_name(&p(".gitignore"), device_1a2b(), AT, &never);
    assert_eq!(
        dot.as_str(),
        ".gitignore (conflict 1a2b3c4d 2026-10-20 140200)"
    );
}

#[test]
fn conflict_name_taken_appends_number() {
    let first = conflict_copy_name(&p("clip.mov"), device_1a2b(), AT, &never);
    let taken_first = first.key();
    let second = conflict_copy_name(&p("clip.mov"), device_1a2b(), AT, &|k| *k == taken_first);
    assert_eq!(
        second.as_str(),
        "clip (conflict 1a2b3c4d 2026-10-20 140200) 2.mov"
    );
    let taken_second = second.key();
    let third = conflict_copy_name(&p("clip.mov"), device_1a2b(), AT, &|k| {
        *k == taken_first || *k == taken_second
    });
    assert_eq!(
        third.as_str(),
        "clip (conflict 1a2b3c4d 2026-10-20 140200) 3.mov"
    );
}

#[test]
fn conflict_name_taken_is_case_insensitive() {
    let upper = p("CLIP (CONFLICT 1A2B3C4D 2026-10-20 140200).MOV").key();
    let name = conflict_copy_name(&p("clip.mov"), device_1a2b(), AT, &|k| *k == upper);
    assert!(name.as_str().ends_with(" 2.mov"), "{name}");
}

#[test]
fn conflict_name_long_component_is_truncated_not_rejected() {
    let long = format!("{}.mov", "a".repeat(250));
    let name = conflict_copy_name(&p(&long), device_1a2b(), AT, &never);
    assert!(name.as_str().len() <= 255);
    assert!(name.as_str().ends_with(").mov"));
    assert_eq!(RelPath::parse(name.as_str()).unwrap(), name);
}

fn arb_component() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 _.\\-\u{e9}\u{4e2d}]{1,40}"
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn conflict_name_is_valid_relpath(
        comps in proptest::collection::vec(arb_component(), 1..4),
        device in any::<[u8; 32]>(),
        at in any::<i64>(),
        taken_count in 0usize..3,
    ) {
        let Ok(path) = RelPath::parse(&comps.join("/")) else { return Ok(()); };
        let device = DeviceId(device);
        let at = Timestamp(at);
        let mut taken: Vec<PathKey> = Vec::new();
        for _ in 0..taken_count {
            let t = taken.clone();
            let next = conflict_copy_name(&path, device, at, &move |k| t.contains(k));
            taken.push(next.key());
        }
        let t = taken.clone();
        let name = conflict_copy_name(&path, device, at, &move |k| t.contains(k));
        prop_assert_eq!(RelPath::parse(name.as_str()).unwrap(), name.clone());
        prop_assert!(!taken.contains(&name.key()));
        prop_assert_eq!(name.parent(), path.parent());
    }
}
