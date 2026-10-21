mod common;

use common::e3::{
    env, key, other_folder, payload, payload_hash, roster, sign, vv, Env, Origin, TEAM,
};
use common::{p, UID};
use meshvault_core::chunk::ChunkRef;
use meshvault_core::hash::{hash_bytes, Hash, TeamId};
use meshvault_core::index::{meta_keys, IndexEntry, IndexError, IndexKind};
use meshvault_core::time::Timestamp;
use meshvault_core::trust::{Revocation, Roster};
use meshvault_core::update::{
    decode, Accept, BufferLimits, LocalDraft, SecurityAlert, SignedUpdate, UpdateLog, UpdateOp,
    UpdateReject, BUFFER_MAX_BYTES_PER_ORIGIN, BUFFER_MAX_UPDATES_PER_ORIGIN,
};
use meshvault_core::version::VersionVector;

struct Fixture {
    env: Env,
    roster: Roster,
    a: Origin,
    b: Origin,
}

fn fixture() -> Fixture {
    let admin = key(100);
    let local = key(9);
    let a = Origin::new(1);
    let b = Origin::new(2);
    Fixture {
        env: env(&local),
        roster: roster(1, &admin, &[&a.signer, &b.signer, &local]),
        a,
        b,
    }
}

impl Fixture {
    fn offer(&mut self, s: SignedUpdate) -> Accept {
        let roster = self.roster.clone();
        self.env.log.offer(&mut self.env.index, s, &roster).unwrap()
    }

    fn stored(&self, origin: meshvault_core::hash::DeviceId, seq: u64) -> Option<SignedUpdate> {
        self.env.log.stored(&self.env.index, origin, seq).unwrap()
    }
}

fn rejected(a: Accept) -> UpdateReject {
    match a {
        Accept::Rejected(r) => r,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

#[test]
fn log_accepts_valid_in_order() {
    let mut f = fixture();
    let u1 = f.a.next("x.txt", &[]);
    let u2 = f.a.next("x.txt", &[]);
    let Accept::Stored(v1) = f.offer(u1.clone()) else {
        panic!("first update must be stored");
    };
    assert_eq!(v1.payload.sequence, 1);
    assert_eq!(v1.signed, u1);
    assert_eq!(v1.payload_hash, hash_bytes(&u1.payload));
    assert!(matches!(f.offer(u2.clone()), Accept::Stored(_)));
    assert_eq!(f.stored(f.a.device(), 2), Some(u2));
    assert!(f.env.log.ready().is_empty());
}

#[test]
fn log_rejects_bad_signature() {
    let mut f = fixture();
    let mut u = f.a.next("x.txt", &[]);
    u.signature[10] ^= 1;
    assert_eq!(rejected(f.offer(u)), UpdateReject::BadSignature);
    assert_eq!(f.stored(f.a.device(), 1), None);
}

#[test]
fn log_rejects_signature_by_other_device() {
    let mut f = fixture();
    let p1 = f.a.next_payload("x.txt", &[]);
    let forged = sign(&p1, &f.b.signer);
    assert_eq!(rejected(f.offer(forged)), UpdateReject::BadSignature);
}

#[test]
fn log_rejects_garbage_payload() {
    let mut f = fixture();
    let garbage = SignedUpdate {
        payload: vec![1, 2, 3],
        signature: [0; 64],
    };
    assert!(matches!(
        rejected(f.offer(garbage)),
        UpdateReject::NonCanonical | UpdateReject::BadSignature
    ));
}

#[test]
fn log_rejects_wrong_team() {
    let mut f = fixture();
    let mut p1 = f.a.next_payload("x.txt", &[]);
    p1.team = TeamId([9; 16]);
    let u = sign(&p1, &f.a.signer);
    assert_eq!(rejected(f.offer(u)), UpdateReject::WrongTeam);
}

#[test]
fn log_rejects_wrong_folder() {
    let mut f = fixture();
    let mut p1 = f.a.next_payload("x.txt", &[]);
    p1.folder = other_folder();
    let u = sign(&p1, &f.a.signer);
    assert_eq!(rejected(f.offer(u)), UpdateReject::WrongFolder);
}

#[test]
fn log_rejects_unknown_protocol_version_and_op() {
    let mut f = fixture();
    let u = f.a.next("x.txt", &[]);
    let mut bad_version = u.clone();
    bad_version.payload[20] = 2;
    assert!(matches!(
        rejected(f.offer(bad_version)),
        UpdateReject::UnknownVersion | UpdateReject::BadSignature
    ));
    let mut p1 = f.a.next_payload("y.txt", &[]);
    p1.sequence = 1;
    let mut bytes = sign(&p1, &f.a.signer);
    bytes.payload[126] = 77;
    assert!(matches!(
        rejected(f.offer(bytes)),
        UpdateReject::UnknownOp | UpdateReject::BadSignature
    ));
}

#[test]
fn log_rejects_not_in_roster() {
    let mut f = fixture();
    let mut stranger = Origin::new(50);
    let u = stranger.next("x.txt", &[]);
    assert_eq!(rejected(f.offer(u)), UpdateReject::NotInRoster);
}

#[test]
fn log_rejects_no_grant() {
    let mut f = fixture();
    let a = f.a.device();
    f.roster.grants[0].devices.retain(|d| *d != a);
    let u = f.a.next("x.txt", &[]);
    assert_eq!(rejected(f.offer(u)), UpdateReject::NoGrant);
}

#[test]
fn log_rejects_own_entry_mismatch() {
    let mut f = fixture();
    let a = f.a.device();
    let wrong = payload(a, 1, Hash::ZERO, "x.txt", vv(&[(a, 5)]));
    let u = sign(&wrong, &f.a.signer);
    assert_eq!(rejected(f.offer(u)), UpdateReject::OwnEntryMismatch);

    let missing = payload(a, 1, Hash::ZERO, "x.txt", VersionVector::default());
    let u = sign(&missing, &f.a.signer);
    assert_eq!(rejected(f.offer(u)), UpdateReject::OwnEntryMismatch);
}

#[test]
fn log_rejects_forged_vector_entry() {
    let mut f = fixture();
    let u_b = f.b.next("y.txt", &[]);
    assert!(matches!(f.offer(u_b), Accept::Stored(_)));
    let b = f.b.device();
    let forged = f.a.next("x.txt", &[(b, 1)]);
    assert_eq!(
        rejected(f.offer(forged)),
        UpdateReject::ForgedVectorEntry { device: b }
    );
    assert_eq!(f.stored(f.a.device(), 1), None);
}

#[test]
fn log_accepts_vector_entry_for_same_path() {
    let mut f = fixture();
    let u_b = f.b.next("x.txt", &[]);
    assert!(matches!(f.offer(u_b), Accept::Stored(_)));
    let b = f.b.device();
    let honest = f.a.next("X.TXT", &[(b, 1)]);
    assert!(matches!(f.offer(honest), Accept::Stored(_)));
}

#[test]
fn log_buffers_until_causal_dep_arrives() {
    let mut f = fixture();
    let a_dev = f.a.device();
    let u_a = {
        let mut other = Origin::new(1);
        other.next("x.txt", &[])
    };
    let u_b = f.b.next("x.txt", &[(a_dev, 1)]);
    assert_eq!(f.offer(u_b.clone()), Accept::Buffered);
    assert_eq!(f.env.log.buffered(f.b.device()), 1);
    assert_eq!(f.stored(f.b.device(), 1), None);

    assert!(matches!(f.offer(u_a), Accept::Stored(_)));
    let released = f.env.log.ready();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].signed, u_b);
    assert_eq!(f.env.log.buffered(f.b.device()), 0);
    assert!(f.stored(f.b.device(), 1).is_some());
    assert!(f.env.log.ready().is_empty());
}

#[test]
fn log_buffers_out_of_order_then_releases() {
    let mut f = fixture();
    let u1 = f.a.next("x.txt", &[]);
    let u2 = f.a.next("x.txt", &[]);
    let u3 = f.a.next("x.txt", &[]);
    assert_eq!(f.offer(u3.clone()), Accept::Buffered);
    assert_eq!(f.offer(u2.clone()), Accept::Buffered);
    assert_eq!(f.env.log.buffered(f.a.device()), 2);
    assert!(matches!(f.offer(u1), Accept::Stored(_)));
    let released = f.env.log.ready();
    let seqs: Vec<u64> = released.iter().map(|v| v.payload.sequence).collect();
    assert_eq!(seqs, vec![2, 3]);
    assert_eq!(f.stored(f.a.device(), 3), Some(u3));
}

#[test]
fn log_rejects_bad_prev_hash() {
    let mut f = fixture();
    let u1 = f.a.next("x.txt", &[]);
    assert!(matches!(f.offer(u1), Accept::Stored(_)));
    let a = f.a.device();
    let bad = payload(a, 2, Hash([9; 32]), "x.txt", vv(&[(a, 2)]));
    assert_eq!(
        rejected(f.offer(sign(&bad, &f.a.signer))),
        UpdateReject::BadPrevHash
    );
    let first_with_prev = payload(
        f.b.device(),
        1,
        Hash([1; 32]),
        "x.txt",
        vv(&[(f.b.device(), 1)]),
    );
    assert_eq!(
        rejected(f.offer(sign(&first_with_prev, &f.b.signer))),
        UpdateReject::BadPrevHash
    );
}

#[test]
fn log_duplicate_is_noop() {
    let mut f = fixture();
    let u1 = f.a.next("x.txt", &[]);
    assert!(matches!(f.offer(u1.clone()), Accept::Stored(_)));
    assert_eq!(f.offer(u1.clone()), Accept::Duplicate);
    assert_eq!(f.offer(u1), Accept::Duplicate);
    assert!(f.env.log.ready().is_empty());
    assert!(f.env.log.alerts().is_empty());
    assert!(!f.env.log.is_blocked(f.a.device()));
}

fn equivocating_pair(f: &Fixture) -> (SignedUpdate, SignedUpdate) {
    let a = f.a.device();
    let first = payload(a, 1, Hash::ZERO, "x.txt", vv(&[(a, 1)]));
    let second = payload(a, 1, Hash::ZERO, "y.txt", vv(&[(a, 1)]));
    (sign(&first, &f.a.signer), sign(&second, &f.a.signer))
}

#[test]
fn log_equivocation_rejected_alerted_and_both_kept() {
    let mut f = fixture();
    let (first, second) = equivocating_pair(&f);
    assert!(matches!(f.offer(first.clone()), Accept::Stored(_)));
    assert_eq!(
        rejected(f.offer(second.clone())),
        UpdateReject::Equivocation
    );

    assert_eq!(f.stored(f.a.device(), 1), Some(first.clone()));
    assert_eq!(
        f.env.log.alerts(),
        vec![SecurityAlert::Equivocation {
            origin: f.a.device(),
            seq: 1
        }]
    );
    assert!(f.env.log.alerts().is_empty());

    let proofs = f.env.log.equivocations(&f.env.index).unwrap();
    assert_eq!(proofs.len(), 1);
    assert_eq!(proofs[0].origin, f.a.device());
    assert_eq!(proofs[0].seq, 1);
    assert_eq!(proofs[0].first, first);
    assert_eq!(proofs[0].second, second);
    assert_eq!(proofs[0].seen_at, f.env.clock_now());
}

#[test]
fn log_equivocation_in_buffer_is_detected() {
    let mut f = fixture();
    let a = f.a.device();
    let one = payload(a, 2, Hash([5; 32]), "x.txt", vv(&[(a, 2)]));
    let two = payload(a, 2, Hash([5; 32]), "y.txt", vv(&[(a, 2)]));
    assert_eq!(f.offer(sign(&one, &f.a.signer)), Accept::Buffered);
    assert_eq!(
        rejected(f.offer(sign(&two, &f.a.signer))),
        UpdateReject::Equivocation
    );
    assert!(f.env.log.is_blocked(a));
    assert_eq!(f.env.log.buffered(a), 0);
}

#[test]
fn log_equivocation_blocks_origin() {
    let mut f = fixture();
    let (first, second) = equivocating_pair(&f);
    f.offer(first.clone());
    f.offer(second);
    assert!(f.env.log.is_blocked(f.a.device()));

    let a = f.a.device();
    let follow = payload(
        a,
        2,
        payload_hash(&decode(&first.payload).unwrap()),
        "z.txt",
        vv(&[(a, 2)]),
    );
    assert_eq!(
        rejected(f.offer(sign(&follow, &f.a.signer))),
        UpdateReject::OriginBlocked
    );

    let reopened = UpdateLog::new(&f.env.index, f.env.clock.clone()).unwrap();
    assert!(reopened.is_blocked(a));
    assert!(!reopened.is_blocked(f.b.device()));
}

#[test]
fn log_buffer_overflow_drops_buffered_not_stored() {
    let mut f = fixture();
    f.env.log = UpdateLog::with_limits(
        &f.env.index,
        f.env.clock.clone(),
        BufferLimits {
            max_updates: 3,
            max_bytes: 1 << 20,
        },
    )
    .unwrap();
    let updates: Vec<SignedUpdate> = (0..6).map(|_| f.a.next("x.txt", &[])).collect();
    assert!(matches!(f.offer(updates[0].clone()), Accept::Stored(_)));
    for u in &updates[2..5] {
        assert_eq!(f.offer(u.clone()), Accept::Buffered);
    }
    assert_eq!(f.env.log.buffered(f.a.device()), 3);
    assert_eq!(f.offer(updates[5].clone()), Accept::BufferFull);
    assert_eq!(f.env.log.buffered(f.a.device()), 0);
    assert!(f.stored(f.a.device(), 1).is_some());
    assert_eq!(f.stored(f.a.device(), 3), None);

    assert!(matches!(f.offer(updates[1].clone()), Accept::Stored(_)));
    assert!(f.env.log.ready().is_empty());
    assert!(!f.env.log.is_blocked(f.a.device()));
}

#[test]
fn log_buffer_byte_limit_drops_buffered() {
    let mut f = fixture();
    f.env.log = UpdateLog::with_limits(
        &f.env.index,
        f.env.clock.clone(),
        BufferLimits {
            max_updates: 100,
            max_bytes: 500,
        },
    )
    .unwrap();
    let updates: Vec<SignedUpdate> = (0..4).map(|_| f.a.next("x.txt", &[])).collect();
    assert_eq!(f.offer(updates[1].clone()), Accept::Buffered);
    assert_eq!(f.offer(updates[2].clone()), Accept::BufferFull);
    assert_eq!(f.env.log.buffered(f.a.device()), 0);
}

#[test]
fn log_default_limits_match_spec() {
    assert_eq!(BUFFER_MAX_UPDATES_PER_ORIGIN, 4096);
    assert_eq!(BUFFER_MAX_BYTES_PER_ORIGIN, 16 * 1024 * 1024);
    assert_eq!(
        BufferLimits::default(),
        BufferLimits {
            max_updates: BUFFER_MAX_UPDATES_PER_ORIGIN,
            max_bytes: BUFFER_MAX_BYTES_PER_ORIGIN
        }
    );
}

fn revoked(f: &mut Fixture, cutoff: u64) {
    f.roster.version = 2;
    f.roster.revocations.push(Revocation {
        device: f.a.device(),
        cutoffs: vec![(UID, cutoff)],
        in_version: 2,
    });
}

#[test]
fn log_revoked_below_cutoff_accepted() {
    let mut f = fixture();
    revoked(&mut f, 2);
    let u1 = f.a.next("x.txt", &[]);
    let u2 = f.a.next("x.txt", &[]);
    assert!(matches!(f.offer(u1), Accept::Stored(_)));
    assert!(matches!(f.offer(u2), Accept::Stored(_)));
}

#[test]
fn log_revoked_above_cutoff_rejected() {
    let mut f = fixture();
    revoked(&mut f, 2);
    let updates: Vec<SignedUpdate> = (0..3).map(|_| f.a.next("x.txt", &[])).collect();
    assert!(matches!(f.offer(updates[0].clone()), Accept::Stored(_)));
    assert!(matches!(f.offer(updates[1].clone()), Accept::Stored(_)));
    assert_eq!(
        rejected(f.offer(updates[2].clone())),
        UpdateReject::RevokedPastCutoff
    );
    assert_eq!(f.stored(f.a.device(), 3), None);
}

#[test]
fn log_revoked_above_cutoff_rejected_even_when_buffered_first() {
    let mut f = fixture();
    revoked(&mut f, 1);
    let updates: Vec<SignedUpdate> = (0..3).map(|_| f.a.next("x.txt", &[])).collect();
    assert_eq!(
        rejected(f.offer(updates[2].clone())),
        UpdateReject::RevokedPastCutoff
    );
}

fn draft(op: UpdateOp, path: &str) -> LocalDraft {
    let tombstone = matches!(op, UpdateOp::Delete | UpdateOp::DeleteDir);
    LocalDraft {
        op,
        path: p(path),
        kind: if tombstone {
            IndexKind::Tombstone
        } else {
            IndexKind::File
        },
        size: if tombstone { 0 } else { 5 },
        mtime: Timestamp(1_700_000_000_000_000_000),
        file_hash: (!tombstone).then(|| hash_bytes(b"content")),
        chunks: if tombstone {
            Vec::new()
        } else {
            vec![ChunkRef {
                offset: 0,
                len: 5,
                hash: hash_bytes(b"content"),
            }]
        },
        file_id: Some(77),
        flags: 0,
    }
}

fn local_seq(f: &Fixture) -> Option<Vec<u8>> {
    f.env.index.read(|r| r.meta(meta_keys::LOCAL_SEQ).unwrap())
}

#[test]
fn log_local_update_created_in_same_tx() {
    let mut f = fixture();
    let local = key(9);
    let s1 = f
        .env
        .log
        .create_local(
            &mut f.env.index,
            &local,
            draft(UpdateOp::CreateFile, "x.txt"),
        )
        .unwrap();
    let payload1 = decode(&s1.payload).unwrap();
    assert_eq!(payload1.origin, local.device());
    assert_eq!(payload1.sequence, 1);
    assert_eq!(payload1.prev_hash, Hash::ZERO);
    assert_eq!(payload1.vector, vv(&[(local.device(), 1)]));
    assert_eq!(payload1.lamport, 1);
    assert_eq!(payload1.team, TEAM);
    assert_eq!(payload1.folder, UID);

    assert_eq!(local_seq(&f), Some(1u64.to_le_bytes().to_vec()));
    assert_eq!(f.stored(local.device(), 1), Some(s1.clone()));
    let entry = f
        .env
        .index
        .read(|r| r.entry(&p("x.txt").key()).unwrap())
        .unwrap();
    assert_eq!(entry.origin, local.device());
    assert_eq!(entry.origin_seq, 1);
    assert_eq!(entry.lamport, 1);
    assert_eq!(
        VersionVector::decode(&entry.vector).unwrap(),
        payload1.vector
    );
    assert_eq!(entry.file_hash, Some(hash_bytes(b"content")));
    assert_eq!(entry.file_id, Some(77));
    let chunks = f.env.index.read(|r| r.chunks(&p("x.txt").key()).unwrap());
    assert_eq!(chunks.len(), 1);

    let s2 = f
        .env
        .log
        .create_local(
            &mut f.env.index,
            &local,
            draft(UpdateOp::ModifyFile, "x.txt"),
        )
        .unwrap();
    let payload2 = decode(&s2.payload).unwrap();
    assert_eq!(payload2.sequence, 2);
    assert_eq!(payload2.prev_hash, payload_hash(&payload1));
    assert_eq!(payload2.vector, vv(&[(local.device(), 2)]));
    assert_eq!(payload2.lamport, 2);
}

#[test]
fn log_local_update_extends_the_replaced_vector() {
    let mut f = fixture();
    let local = key(9);
    let b = f.b.device();
    let existing = IndexEntry {
        path: p("x.txt"),
        kind: IndexKind::File,
        size: 1,
        mtime: Timestamp(1),
        file_hash: Some(hash_bytes(b"old")),
        chunk_list_hash: Some(hash_bytes(b"old-chunks")),
        vector: vv(&[(b, 3)]).encode(),
        lamport: 6,
        origin: b,
        origin_seq: 3,
        deleted_at: None,
        suspect: false,
        file_id: None,
    };
    f.env
        .index
        .write(|tx| tx.put_entry(&existing, &[]))
        .unwrap();
    let s = f
        .env
        .log
        .create_local(
            &mut f.env.index,
            &local,
            draft(UpdateOp::ModifyFile, "X.txt"),
        )
        .unwrap();
    let pl = decode(&s.payload).unwrap();
    assert_eq!(pl.vector, vv(&[(b, 3), (local.device(), 1)]));
    assert_eq!(pl.lamport, 7);
}

#[test]
fn log_local_delete_records_tombstone() {
    let mut f = fixture();
    let local = key(9);
    f.env
        .log
        .create_local(
            &mut f.env.index,
            &local,
            draft(UpdateOp::CreateFile, "x.txt"),
        )
        .unwrap();
    f.env.clock.advance(std::time::Duration::from_secs(5));
    f.env
        .log
        .create_local(&mut f.env.index, &local, draft(UpdateOp::Delete, "x.txt"))
        .unwrap();
    let entry = f
        .env
        .index
        .read(|r| r.entry(&p("x.txt").key()).unwrap())
        .unwrap();
    assert_eq!(entry.kind, IndexKind::Tombstone);
    assert_eq!(entry.deleted_at, Some(f.env.clock_now()));
    assert_eq!(entry.origin_seq, 2);
}

#[test]
fn log_local_update_rolls_back_with_its_transaction() {
    let mut f = fixture();
    let local = key(9);
    let Env { index, log, .. } = &mut f.env;
    let result: Result<(), IndexError> = index.write(|tx| {
        log.create_local_in(tx, &local, draft(UpdateOp::CreateFile, "x.txt"))?;
        Err(IndexError::Sqlite("boom".into()))
    });
    assert!(result.is_err());
    assert_eq!(local_seq(&f), None);
    assert_eq!(f.stored(local.device(), 1), None);
    assert!(f
        .env
        .index
        .read(|r| r.entry(&p("x.txt").key()).unwrap())
        .is_none());

    let again = f
        .env
        .log
        .create_local(
            &mut f.env.index,
            &local,
            draft(UpdateOp::CreateFile, "x.txt"),
        )
        .unwrap();
    assert_eq!(decode(&again.payload).unwrap().sequence, 1);
}

#[test]
fn log_local_updates_are_accepted_by_a_peer() {
    let mut f = fixture();
    let local = key(9);
    let s = f
        .env
        .log
        .create_local(
            &mut f.env.index,
            &local,
            draft(UpdateOp::CreateFile, "x.txt"),
        )
        .unwrap();
    let mut peer = env(&key(2));
    let roster = f.roster.clone();
    let got = peer.log.offer(&mut peer.index, s, &roster).unwrap();
    assert!(matches!(got, Accept::Stored(_)));
}
