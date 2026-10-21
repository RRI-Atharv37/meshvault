mod common;

use common::e3::{dev, vv};
use meshvault_core::conflict::{lost_conflict, settle, VersionMeta};
use meshvault_core::hash::{DeviceId, Hash};
use meshvault_core::index::IndexKind;

fn v(
    kind: IndexKind,
    content: u8,
    entries: &[(DeviceId, u64)],
    lamport: u64,
    o: DeviceId,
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
        origin: o,
    }
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 1 {
        return vec![vec![0]];
    }
    let mut out = Vec::new();
    for rest in permutations(n - 1) {
        for at in 0..=rest.len() {
            let mut p = rest.clone();
            p.insert(at, n - 1);
            out.push(p);
        }
    }
    out
}

fn settled(all: &[VersionMeta]) -> VersionMeta {
    all[settle(all).unwrap()].clone()
}

#[test]
fn settle_is_independent_of_arrival_order() {
    let (a, b) = (dev(1), dev(2));
    let create_a = v(IndexKind::File, 1, &[(a, 1)], 1, a);
    let delete_a = v(IndexKind::Tombstone, 0, &[(a, 2)], 2, a);
    let create_b = v(IndexKind::File, 2, &[(b, 1)], 1, b);
    let all = [create_a, delete_a, create_b];
    let expected = settled(&all);
    for perm in permutations(3) {
        let shuffled: Vec<VersionMeta> = perm.iter().map(|i| all[*i].clone()).collect();
        assert_eq!(settled(&shuffled), expected);
    }
}

#[test]
fn settle_edit_beats_concurrent_delete() {
    let (a, b) = (dev(1), dev(2));
    let base = v(IndexKind::File, 1, &[(a, 1)], 1, a);
    let edit = v(IndexKind::File, 2, &[(a, 1), (b, 1)], 2, b);
    let delete = v(IndexKind::Tombstone, 0, &[(a, 2)], 2, a);
    let all = [base, edit.clone(), delete];
    assert_eq!(settled(&all), edit);
}

#[test]
fn settle_dominating_delete_wins() {
    let a = dev(1);
    let base = v(IndexKind::File, 1, &[(a, 1)], 1, a);
    let delete = v(IndexKind::Tombstone, 0, &[(a, 2)], 2, a);
    assert_eq!(settled(&[base, delete.clone()]), delete);
}

#[test]
fn settle_concurrent_edits_higher_lamport_then_device_wins() {
    let (a, b) = (dev(1), dev(2));
    let ea = v(IndexKind::File, 1, &[(a, 1)], 3, a);
    let eb = v(IndexKind::File, 2, &[(b, 1)], 3, b);
    let all = [ea.clone(), eb.clone()];
    let winner = if (3, b) > (3, a) {
        eb.clone()
    } else {
        ea.clone()
    };
    assert_eq!(settled(&all), winner);
    let loser = if winner == eb { &ea } else { &eb };
    assert!(lost_conflict(loser, &all));
    assert!(!lost_conflict(&winner, &all));
}

#[test]
fn settle_directory_beats_concurrent_file() {
    let (a, b) = (dev(1), dev(2));
    let file = v(IndexKind::File, 1, &[(a, 1)], 9, a);
    let dir = v(IndexKind::Dir, 0, &[(b, 1)], 1, b);
    let all = [file.clone(), dir.clone()];
    assert_eq!(settled(&all), dir);
    assert!(lost_conflict(&file, &all));
}

#[test]
fn settle_empty_has_no_state() {
    assert_eq!(settle(&[]), None);
}
