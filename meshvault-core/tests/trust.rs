mod common;

use common::e3::{cert, dev, key, roster, signed, vv, TEAM};
use common::{p, UID};
use meshvault_core::hash::{DeviceId, FolderUid, TeamId};
use meshvault_core::index::{IndexEntry, IndexKind};
use meshvault_core::time::Timestamp;
use meshvault_core::trust::{
    decode_roster, encode_roster, sign_handover, sign_roster, Access, DeviceCert, Grant,
    Revocation, Role, Roster, RosterError, RosterOffer, RosterStore, SignedRoster,
    MAX_ROSTER_BYTES, MAX_ROSTER_DEVICES, ROSTER_TAG,
};
use meshvault_core::update::{KeySigner, Signer};
use proptest::prelude::*;

fn golden_roster() -> Roster {
    let folder = FolderUid([0x11; 16]);
    Roster {
        team: TeamId([2; 16]),
        version: 3,
        admin: DeviceId([0x0a; 32]),
        certs: vec![
            DeviceCert {
                device: DeviceId([0x0a; 32]),
                name: "admin-pc".into(),
                role: Role::Admin,
                issued_in: 1,
            },
            DeviceCert {
                device: DeviceId([0x0b; 32]),
                name: "editor-1".into(),
                role: Role::Member,
                issued_in: 2,
            },
        ],
        grants: vec![Grant {
            folder,
            devices: vec![DeviceId([0x0a; 32]), DeviceId([0x0b; 32])],
        }],
        revocations: vec![Revocation {
            device: DeviceId([0x0c; 32]),
            cutoffs: vec![(folder, 9)],
            in_version: 3,
        }],
        handover: None,
    }
}

fn store_with(admin: &KeySigner, members: &[&KeySigner]) -> RosterStore {
    RosterStore::bootstrap(admin.device(), signed(&roster(1, admin, members), admin)).unwrap()
}

#[test]
fn roster_golden_v1() {
    let golden = include_bytes!("vectors/roster_v1_basic.bin");
    assert!(golden.starts_with(ROSTER_TAG));
    assert_eq!(encode_roster(&golden_roster()), golden.to_vec());
    assert_eq!(decode_roster(golden).unwrap(), golden_roster());
}

#[test]
fn roster_encoding_sorts_into_canonical_order() {
    let mut shuffled = golden_roster();
    shuffled.certs.reverse();
    shuffled.grants[0].devices.reverse();
    assert_eq!(
        encode_roster(&shuffled),
        include_bytes!("vectors/roster_v1_basic.bin").to_vec()
    );
}

#[test]
fn roster_decode_rejects_malformed() {
    let golden = include_bytes!("vectors/roster_v1_basic.bin").to_vec();

    let mut trailing = golden.clone();
    trailing.push(0);
    assert!(decode_roster(&trailing).is_err());

    assert!(decode_roster(&golden[..golden.len() - 1]).is_err());

    let mut wrong_tag = golden.clone();
    wrong_tag[..20].copy_from_slice(b"MESHVAULT/UPDATE/v1\0");
    assert!(decode_roster(&wrong_tag).is_err());

    let mut version = golden.clone();
    version[20] = 2;
    assert!(decode_roster(&version).is_err());

    let mut handover_flag = golden.clone();
    let last = handover_flag.len() - 1;
    handover_flag[last] = 2;
    assert!(decode_roster(&handover_flag).is_err());

    let mut swapped = golden.clone();
    let first_cert_at = 20 + 2 + 16 + 8 + 32 + 2;
    let cert_len = |name: usize| 32 + 1 + 8 + 2 + name;
    let (a_len, b_len) = (cert_len(8), cert_len(8));
    let a = golden[first_cert_at..first_cert_at + a_len].to_vec();
    let b = golden[first_cert_at + a_len..first_cert_at + a_len + b_len].to_vec();
    swapped[first_cert_at..first_cert_at + a_len].copy_from_slice(&b);
    swapped[first_cert_at + a_len..first_cert_at + a_len + b_len].copy_from_slice(&a);
    assert!(decode_roster(&swapped).is_err());

    let mut duplicate = golden.clone();
    duplicate[first_cert_at + a_len..first_cert_at + a_len + 32]
        .copy_from_slice(&golden[first_cert_at..first_cert_at + 32]);
    assert!(decode_roster(&duplicate).is_err());
}

#[test]
fn roster_decode_rejects_bad_names_and_future_versions() {
    let mut long_name = golden_roster();
    long_name.certs[0].name = "x".repeat(65);
    assert!(decode_roster(&encode_roster(&long_name)).is_err());

    let mut control = golden_roster();
    control.certs[0].name = "a\nb".into();
    assert!(decode_roster(&encode_roster(&control)).is_err());

    let mut issued_later = golden_roster();
    issued_later.certs[1].issued_in = 99;
    assert!(decode_roster(&encode_roster(&issued_later)).is_err());

    let mut revoked_later = golden_roster();
    revoked_later.revocations[0].in_version = 99;
    assert!(decode_roster(&encode_roster(&revoked_later)).is_err());
}

#[test]
fn roster_requires_admin_signature() {
    let admin = key(100);
    let member = key(1);
    let mut store = store_with(&admin, &[&member]);
    let v2 = roster(2, &admin, &[&member]);

    let by_member = signed(&v2, &member);
    assert_eq!(store.offer(by_member), RosterOffer::BadSignature);

    let mut flipped = signed(&v2, &admin);
    flipped.signature[3] ^= 1;
    assert_eq!(store.offer(flipped), RosterOffer::BadSignature);

    let mut edited = signed(&v2, &admin);
    let last = edited.bytes.len() - 1;
    edited.bytes[last] ^= 1;
    assert!(!matches!(store.offer(edited), RosterOffer::Newer));

    assert_eq!(store.current().version, 1);
}

#[test]
fn roster_newer_replaces() {
    let admin = key(100);
    let member = key(1);
    let mut store = store_with(&admin, &[&member]);
    let v2 = roster(2, &admin, &[&member, &key(2)]);
    assert_eq!(store.offer(signed(&v2, &admin)), RosterOffer::Newer);
    assert_eq!(store.current(), &v2);
    assert_eq!(store.signed(), &signed(&v2, &admin));
}

#[test]
fn roster_older_ignored() {
    let admin = key(100);
    let member = key(1);
    let mut store = store_with(&admin, &[&member]);
    let v2 = roster(2, &admin, &[&member]);
    store.offer(signed(&v2, &admin));
    let v1 = roster(1, &admin, &[&member, &key(2)]);
    assert_eq!(store.offer(signed(&v1, &admin)), RosterOffer::Older);
    assert_eq!(store.current().version, 2);
}

#[test]
fn roster_same_version_same_bytes_ok() {
    let admin = key(100);
    let member = key(1);
    let mut store = store_with(&admin, &[&member]);
    let again = signed(&roster(1, &admin, &[&member]), &admin);
    assert_eq!(store.offer(again), RosterOffer::Same);
    assert!(store.equivocations().is_empty());
}

#[test]
fn roster_same_version_other_bytes_equivocation() {
    let admin = key(100);
    let member = key(1);
    let mut store = store_with(&admin, &[&member]);
    let other = signed(&roster(1, &admin, &[&member, &key(2)]), &admin);
    assert_eq!(store.offer(other.clone()), RosterOffer::Equivocation);
    assert_eq!(store.equivocations(), &[other]);
    assert_eq!(store.current(), &roster(1, &admin, &[&member]));

    let unsigned_noise = signed(&roster(1, &admin, &[&key(3)]), &key(3));
    assert_eq!(store.offer(unsigned_noise), RosterOffer::BadSignature);
    assert_eq!(store.equivocations().len(), 1);
}

#[test]
fn roster_wrong_team_rejected() {
    let admin = key(100);
    let mut store = store_with(&admin, &[]);
    let mut foreign = roster(2, &admin, &[]);
    foreign.team = TeamId([9; 16]);
    assert_eq!(
        store.offer(signed(&foreign, &admin)),
        RosterOffer::WrongTeam
    );
    assert_eq!(store.current().version, 1);
}

#[test]
fn roster_bootstrap_rejects_bad_first_roster() {
    let admin = key(100);
    let first = signed(&roster(1, &admin, &[]), &key(5));
    assert!(RosterStore::bootstrap(admin.device(), first).is_err());
    let mut wrong_admin = roster(1, &key(5), &[]);
    wrong_admin.team = TEAM;
    assert!(RosterStore::bootstrap(admin.device(), signed(&wrong_admin, &key(5))).is_err());
}

fn many_devices(n: usize) -> Roster {
    let admin = key(100);
    let mut r = roster(2, &admin, &[]);
    for i in 0..n {
        let mut id = [0u8; 32];
        id[0] = (i % 251) as u8;
        id[1] = (i / 251) as u8 + 1;
        r.certs.push(DeviceCert {
            device: DeviceId(id),
            name: format!("d{i}"),
            role: Role::Member,
            issued_in: 1,
        });
    }
    r.certs.truncate(n);
    r
}

fn hand_signed(r: &Roster, by: &KeySigner) -> SignedRoster {
    let bytes = encode_roster(r);
    let signature = by.sign(&bytes);
    SignedRoster { bytes, signature }
}

#[test]
fn roster_limits_enforced() {
    let admin = key(100);

    let at_limit = many_devices(MAX_ROSTER_DEVICES);
    assert!(sign_roster(&at_limit, &admin).is_ok());

    let too_many = many_devices(MAX_ROSTER_DEVICES + 1);
    assert_eq!(
        sign_roster(&too_many, &admin).unwrap_err(),
        RosterError::TooManyDevices
    );
    let mut store = store_with(&admin, &[]);
    assert_eq!(
        store.offer(hand_signed(&too_many, &admin)),
        RosterOffer::Malformed(RosterError::TooManyDevices)
    );

    let mut huge = roster(2, &admin, &[]);
    let devices: Vec<DeviceId> = (0..64u8).map(|i| DeviceId([i; 32])).collect();
    huge.grants = (0..200u8)
        .map(|hi| Grant {
            folder: FolderUid([hi; 16]),
            devices: devices.clone(),
        })
        .collect();
    assert!(encode_roster(&huge).len() > MAX_ROSTER_BYTES);
    assert_eq!(
        sign_roster(&huge, &admin).unwrap_err(),
        RosterError::TooLarge
    );
    assert_eq!(
        store.offer(hand_signed(&huge, &admin)),
        RosterOffer::Malformed(RosterError::TooLarge)
    );
    assert_eq!(store.current().version, 1);
}

#[test]
fn roster_connect_access_unknown_revoked_allowed() {
    let admin = key(100);
    let member = key(1);
    let revoked = key(2);
    let mut r = roster(2, &admin, &[&member, &revoked]);
    r.revocations.push(Revocation {
        device: revoked.device(),
        cutoffs: vec![(UID, 4)],
        in_version: 2,
    });
    assert_eq!(r.connect_access(member.device()), Access::Allowed);
    assert_eq!(r.connect_access(admin.device()), Access::Allowed);
    assert_eq!(r.connect_access(revoked.device()), Access::Revoked);
    assert_eq!(r.connect_access(dev(77)), Access::UnknownDevice);
}

#[test]
fn roster_folder_access_needs_grant() {
    let admin = key(100);
    let granted = key(1);
    let ungranted = key(2);
    let mut r = roster(1, &admin, &[&granted]);
    r.certs.push(cert(&ungranted, Role::Member, 1));
    assert_eq!(r.folder_access(granted.device(), UID), Access::Allowed);
    assert_eq!(r.folder_access(ungranted.device(), UID), Access::NoGrant);
    assert_eq!(
        r.folder_access(granted.device(), FolderUid([0x55; 16])),
        Access::NoGrant
    );
    assert_eq!(r.folder_access(dev(77), UID), Access::UnknownDevice);
    r.revocations.push(Revocation {
        device: granted.device(),
        cutoffs: vec![(UID, 3)],
        in_version: 1,
    });
    assert_eq!(r.folder_access(granted.device(), UID), Access::Revoked);
}

#[test]
fn roster_cutoff_rule() {
    let admin = key(100);
    let member = key(1);
    let other_folder = FolderUid([0x55; 16]);
    let mut r = roster(2, &admin, &[&member]);
    r.revocations.push(Revocation {
        device: member.device(),
        cutoffs: vec![(UID, 5)],
        in_version: 2,
    });
    let d = member.device();
    assert_eq!(r.update_allowed(d, UID, 1), Access::Allowed);
    assert_eq!(r.update_allowed(d, UID, 5), Access::Allowed);
    assert_eq!(r.update_allowed(d, UID, 6), Access::Revoked);
    assert_eq!(r.update_allowed(d, other_folder, 1), Access::Revoked);

    let healthy = roster(2, &admin, &[&member]);
    assert_eq!(healthy.update_allowed(d, UID, 1_000_000), Access::Allowed);
    assert_eq!(
        healthy.update_allowed(dev(77), UID, 1),
        Access::UnknownDevice
    );
    assert_eq!(healthy.update_allowed(d, other_folder, 1), Access::NoGrant);
}

#[test]
fn roster_device_rotation() {
    let admin = key(100);
    let old = key(1);
    let new = key(11);
    let mut store = store_with(&admin, &[&old]);

    let mut v2 = roster(2, &admin, &[&new]);
    v2.revocations.push(Revocation {
        device: old.device(),
        cutoffs: vec![(UID, 7)],
        in_version: 2,
    });
    assert_eq!(store.offer(signed(&v2, &admin)), RosterOffer::Newer);

    let r = store.current();
    assert_eq!(r.connect_access(old.device()), Access::Revoked);
    assert_eq!(r.connect_access(new.device()), Access::Allowed);
    assert_eq!(r.folder_access(new.device(), UID), Access::Allowed);
    assert_eq!(r.update_allowed(old.device(), UID, 7), Access::Allowed);
    assert_eq!(r.update_allowed(old.device(), UID, 8), Access::Revoked);
    assert_eq!(r.update_allowed(new.device(), UID, 1), Access::Allowed);
}

fn handover_roster(version: u64, new: &KeySigner, signer: &KeySigner) -> SignedRoster {
    let mut r = roster(version, new, &[]);
    r.handover = Some(sign_handover(TEAM, new.device(), version, signer));
    signed(&r, new)
}

#[test]
fn roster_admin_handover_chain() {
    let a = key(100);
    let b = key(101);
    let mut store = store_with(&a, &[]);

    assert_eq!(store.offer(handover_roster(2, &b, &a)), RosterOffer::Newer);
    assert_eq!(store.current().admin, b.device());

    let v3 = roster(3, &b, &[&key(1)]);
    assert_eq!(store.offer(signed(&v3, &b)), RosterOffer::Newer);

    let v4_by_old_admin = roster(4, &a, &[]);
    assert_eq!(
        store.offer(signed(&v4_by_old_admin, &a)),
        RosterOffer::BadSignature
    );
    assert_eq!(store.current().version, 3);
    assert_eq!(store.current().admin, b.device());
}

#[test]
fn roster_handover_from_unknown_admin_rejected() {
    let a = key(100);
    let b = key(101);
    let stranger = key(102);
    let mut store = store_with(&a, &[]);

    assert_eq!(
        store.offer(handover_roster(2, &b, &stranger)),
        RosterOffer::BadHandover
    );
    assert_eq!(store.current().admin, a.device());

    let wrong_version = handover_roster(3, &b, &a);
    let mut tampered = decode_roster(&wrong_version.bytes).unwrap();
    tampered.version = 2;
    assert!(matches!(
        store.offer(signed(&tampered, &b)),
        RosterOffer::BadHandover | RosterOffer::Malformed(_)
    ));

    let unrelated = signed(&roster(2, &b, &[]), &b);
    assert_eq!(store.offer(unrelated), RosterOffer::BadSignature);
}

fn entry(path: &str, kind: IndexKind, vector: &[(DeviceId, u64)]) -> IndexEntry {
    IndexEntry {
        path: p(path),
        kind,
        size: 0,
        mtime: Timestamp(0),
        file_hash: None,
        chunk_list_hash: None,
        vector: vv(vector).encode(),
        lamport: 1,
        origin: dev(1),
        origin_seq: 1,
        deleted_at: None,
        suspect: false,
        file_id: None,
    }
}

#[test]
fn roster_suspect_versions_listed() {
    let admin = key(100);
    let bad = key(1);
    let good = key(2);
    let mut r = roster(2, &admin, &[&bad, &good]);
    r.revocations.push(Revocation {
        device: bad.device(),
        cutoffs: vec![(UID, 3)],
        in_version: 2,
    });
    let entries = vec![
        entry("above.txt", IndexKind::File, &[(bad.device(), 5)]),
        entry("at-cutoff.txt", IndexKind::File, &[(bad.device(), 3)]),
        entry("other.txt", IndexKind::File, &[(good.device(), 9)]),
        entry(
            "mixed.txt",
            IndexKind::File,
            &[(bad.device(), 2), (good.device(), 4)],
        ),
        entry(
            "built-on-bad.txt",
            IndexKind::File,
            &[(bad.device(), 4), (good.device(), 5)],
        ),
        entry("gone.txt", IndexKind::Tombstone, &[(bad.device(), 7)]),
    ];
    let suspects = r.suspect_paths(UID, &entries);
    assert_eq!(
        suspects,
        vec![p("above.txt"), p("built-on-bad.txt"), p("gone.txt")]
    );

    let none = roster(2, &admin, &[&bad]);
    assert!(none.suspect_paths(UID, &entries).is_empty());
}

#[test]
fn roster_suspect_treats_undecodable_vector_as_suspect() {
    let admin = key(100);
    let bad = key(1);
    let mut r = roster(2, &admin, &[&bad]);
    r.revocations.push(Revocation {
        device: bad.device(),
        cutoffs: vec![(UID, 3)],
        in_version: 2,
    });
    let mut broken = entry("broken.txt", IndexKind::File, &[]);
    broken.vector = vec![0xff, 0xff, 1];
    assert_eq!(r.suspect_paths(UID, &[broken]), vec![p("broken.txt")]);
}

#[test]
fn signer_debug_prints_no_secret() {
    assert_eq!(format!("{:?}", key(3)), "KeySigner(..)");
}

fn arb_roster() -> impl Strategy<Value = Roster> {
    let device = (0u8..8).prop_map(|n| DeviceId([n; 32]));
    let cert = (device.clone(), "[a-z]{0,10}", any::<bool>(), 1u64..4).prop_map(
        |(device, name, admin, issued_in)| DeviceCert {
            device,
            name,
            role: if admin { Role::Admin } else { Role::Member },
            issued_in,
        },
    );
    let grant = (
        (0u8..4).prop_map(|n| FolderUid([n; 16])),
        proptest::collection::vec(device.clone(), 0..4),
    )
        .prop_map(|(folder, devices)| Grant { folder, devices });
    let revocation = (
        device.clone(),
        proptest::collection::vec(((0u8..4).prop_map(|n| FolderUid([n; 16])), 0u64..20), 0..3),
        1u64..4,
    )
        .prop_map(|(device, cutoffs, in_version)| Revocation {
            device,
            cutoffs,
            in_version,
        });
    (
        proptest::collection::vec(cert, 0..5),
        proptest::collection::vec(grant, 0..3),
        proptest::collection::vec(revocation, 0..3),
        device,
        4u64..9,
    )
        .prop_map(|(certs, grants, revocations, admin, version)| Roster {
            team: TEAM,
            version,
            admin,
            certs,
            grants,
            revocations,
            handover: None,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn roster_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = decode_roster(&bytes);
    }

    #[test]
    fn roster_canonical_encoding_round_trips(r in arb_roster()) {
        let bytes = encode_roster(&r);
        if let Ok(decoded) = decode_roster(&bytes) {
            prop_assert_eq!(encode_roster(&decoded), bytes);
        }
    }

    #[test]
    fn roster_mutated_bytes_never_decode_to_different_canonical_form(
        r in arb_roster(), at in any::<usize>(), flip in 1u8..=255
    ) {
        let mut bytes = encode_roster(&r);
        let i = at % bytes.len();
        bytes[i] ^= flip;
        if let Ok(decoded) = decode_roster(&bytes) {
            prop_assert_eq!(encode_roster(&decoded), bytes);
        }
    }
}
