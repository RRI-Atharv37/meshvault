mod common;

use common::e3::{dev, vv};
use meshvault_core::hash::DeviceId;
use meshvault_core::version::{Causality, VersionVector};
use proptest::prelude::*;

#[test]
fn vector_compare_equal() {
    let a = vv(&[(dev(1), 2), (dev(2), 5)]);
    let b = vv(&[(dev(2), 5), (dev(1), 2)]);
    assert_eq!(a.compare(&b), Causality::Equal);
    assert_eq!(
        VersionVector::default().compare(&VersionVector::default()),
        Causality::Equal
    );
}

#[test]
fn vector_compare_dominates() {
    let a = vv(&[(dev(1), 3), (dev(2), 5)]);
    let b = vv(&[(dev(1), 2), (dev(2), 5)]);
    assert_eq!(a.compare(&b), Causality::Dominates);
    let c = vv(&[(dev(1), 3)]);
    assert_eq!(a.compare(&c), Causality::Dominates);
    assert_eq!(a.compare(&VersionVector::default()), Causality::Dominates);
}

#[test]
fn vector_dominated_by() {
    let a = vv(&[(dev(1), 2)]);
    let b = vv(&[(dev(1), 2), (dev(2), 1)]);
    assert_eq!(a.compare(&b), Causality::DominatedBy);
    assert_eq!(VersionVector::default().compare(&a), Causality::DominatedBy);
}

#[test]
fn vector_concurrent() {
    let a = vv(&[(dev(1), 3), (dev(2), 1)]);
    let b = vv(&[(dev(1), 2), (dev(2), 4)]);
    assert_eq!(a.compare(&b), Causality::Concurrent);
    let c = vv(&[(dev(1), 1)]);
    let d = vv(&[(dev(2), 1)]);
    assert_eq!(c.compare(&d), Causality::Concurrent);
}

#[test]
fn vector_join_is_max() {
    let a = vv(&[(dev(1), 3), (dev(2), 1)]);
    let b = vv(&[(dev(1), 2), (dev(2), 4), (dev(3), 1)]);
    let j = a.join(&b);
    assert_eq!(j, vv(&[(dev(1), 3), (dev(2), 4), (dev(3), 1)]));
    assert_eq!(j.get(dev(4)), 0);
}

#[test]
fn vector_with_sets_one_entry() {
    let a = vv(&[(dev(1), 3)]);
    let b = a.with(dev(2), 7);
    assert_eq!(b.get(dev(1)), 3);
    assert_eq!(b.get(dev(2)), 7);
    assert_eq!(a.get(dev(2)), 0);
}

#[test]
fn vector_encoding_round_trips_and_is_sorted() {
    let a = vv(&[(dev(2), 9), (dev(1), 3)]);
    let bytes = a.encode();
    assert_eq!(VersionVector::decode(&bytes).unwrap(), a);
    assert_eq!(bytes.len(), 2 + 2 * 40);
    assert_eq!(VersionVector::default().encode(), vec![0, 0]);
}

#[test]
fn vector_decode_rejects_trailing_and_unsorted() {
    let mut bytes = vv(&[(dev(1), 1)]).encode();
    bytes.push(0);
    assert!(VersionVector::decode(&bytes).is_err());

    let (lo, hi) = {
        let (a, b) = (dev(1), dev(2));
        if a < b {
            (a, b)
        } else {
            (b, a)
        }
    };
    let mut wrong = vec![2, 0];
    for d in [hi, lo] {
        wrong.extend_from_slice(&d.0);
        wrong.extend_from_slice(&1u64.to_le_bytes());
    }
    assert!(VersionVector::decode(&wrong).is_err());
}

fn arb_device() -> impl Strategy<Value = DeviceId> {
    (0u8..5).prop_map(|n| DeviceId([n; 32]))
}

fn arb_vector() -> impl Strategy<Value = VersionVector> {
    proptest::collection::vec((arb_device(), 0u64..6), 0..5).prop_map(VersionVector::from_entries)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn vector_compare_antisymmetric(a in arb_vector(), b in arb_vector()) {
        let flipped = match a.compare(&b) {
            Causality::Equal => Causality::Equal,
            Causality::Dominates => Causality::DominatedBy,
            Causality::DominatedBy => Causality::Dominates,
            Causality::Concurrent => Causality::Concurrent,
        };
        prop_assert_eq!(b.compare(&a), flipped);
    }

    #[test]
    fn vector_join_commutative_associative_idempotent(
        a in arb_vector(), b in arb_vector(), c in arb_vector()
    ) {
        prop_assert_eq!(a.join(&b), b.join(&a));
        prop_assert_eq!(a.join(&b).join(&c), a.join(&b.join(&c)));
        prop_assert_eq!(a.join(&a), a.clone());
    }

    #[test]
    fn vector_join_dominates_both(a in arb_vector(), b in arb_vector()) {
        let j = a.join(&b);
        prop_assert!(matches!(j.compare(&a), Causality::Equal | Causality::Dominates));
        prop_assert!(matches!(j.compare(&b), Causality::Equal | Causality::Dominates));
    }

    #[test]
    fn vector_encoding_round_trip(a in arb_vector()) {
        prop_assert_eq!(VersionVector::decode(&a.encode()).unwrap(), a);
    }
}
