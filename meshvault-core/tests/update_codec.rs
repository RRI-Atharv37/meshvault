mod common;

use common::e3::{key, vv};
use common::p;
use meshvault_core::hash::{DeviceId, FolderUid, Hash, TeamId};
use meshvault_core::index::IndexKind;
use meshvault_core::path::PathError;
use meshvault_core::update::{
    decode, encode, sign_update, verify_signature, DecodeError, UpdateOp, UpdatePayload,
    FLAG_BULK_CONFIRMED, PROTOCOL_VERSION, UPDATE_TAG,
};
use meshvault_core::version::VersionVector;
use proptest::prelude::*;

const VERSION_AT: usize = 20;
const OP_AT: usize = 126;
const PATH_AT: usize = 129;

fn basic() -> UpdatePayload {
    UpdatePayload {
        protocol_version: PROTOCOL_VERSION,
        team: TeamId([2; 16]),
        folder: FolderUid([0x11; 16]),
        origin: DeviceId([0x0a; 32]),
        sequence: 3,
        prev_hash: Hash([0x0b; 32]),
        op: UpdateOp::ModifyFile,
        path: p("docs/a.txt"),
        kind: IndexKind::File,
        size: 1234,
        mtime_ns: 1_700_000_000_000_000_000,
        file_hash: Hash([0x0c; 32]),
        chunk_list_hash: Hash([0x0d; 32]),
        lamport: 7,
        vector: vv(&[(DeviceId([0x0a; 32]), 3), (DeviceId([0x0e; 32]), 2)]),
        flags: 0,
    }
}

fn delete_bulk() -> UpdatePayload {
    UpdatePayload {
        sequence: 4,
        prev_hash: Hash([0x0f; 32]),
        op: UpdateOp::Delete,
        kind: IndexKind::Tombstone,
        size: 0,
        mtime_ns: 1_700_000_001_000_000_000,
        file_hash: Hash::ZERO,
        chunk_list_hash: Hash::ZERO,
        lamport: 8,
        vector: vv(&[(DeviceId([0x0a; 32]), 4), (DeviceId([0x0e; 32]), 2)]),
        flags: FLAG_BULK_CONFIRMED,
        ..basic()
    }
}

#[test]
fn codec_golden_v1() {
    let golden = include_bytes!("vectors/update_v1_basic.bin");
    assert_eq!(encode(&basic()), golden.to_vec());
    assert_eq!(decode(golden).unwrap(), basic());
}

#[test]
fn codec_golden_v1_delete_bulk() {
    let golden = include_bytes!("vectors/update_v1_delete_bulk.bin");
    assert_eq!(encode(&delete_bulk()), golden.to_vec());
    assert_eq!(decode(golden).unwrap(), delete_bulk());
}

#[test]
fn codec_starts_with_domain_tag() {
    assert_eq!(UPDATE_TAG, b"MESHVAULT/UPDATE/v1\0");
    assert!(encode(&basic()).starts_with(UPDATE_TAG));
}

#[test]
fn codec_rejects_trailing_bytes() {
    let mut bytes = encode(&basic());
    bytes.push(0);
    assert_eq!(decode(&bytes), Err(DecodeError::TrailingBytes));
}

#[test]
fn codec_rejects_truncated() {
    let bytes = encode(&basic());
    for cut in [0, 5, 20, 50, bytes.len() - 1] {
        assert!(decode(&bytes[..cut]).is_err(), "cut at {cut}");
    }
}

#[test]
fn codec_rejects_unsorted_vector() {
    let mut bytes = encode(&basic());
    let flags_at = bytes.len() - 1;
    let entries_at = flags_at - 80;
    let (first, second) = (
        bytes[entries_at..entries_at + 40].to_vec(),
        bytes[entries_at + 40..flags_at].to_vec(),
    );
    bytes[entries_at..entries_at + 40].copy_from_slice(&second);
    bytes[entries_at + 40..flags_at].copy_from_slice(&first);
    assert_eq!(decode(&bytes), Err(DecodeError::VectorUnsorted));
}

#[test]
fn codec_rejects_duplicate_vector_entry() {
    let mut bytes = encode(&basic());
    let flags_at = bytes.len() - 1;
    let entries_at = flags_at - 80;
    let first = bytes[entries_at..entries_at + 32].to_vec();
    bytes[entries_at + 40..entries_at + 72].copy_from_slice(&first);
    assert_eq!(decode(&bytes), Err(DecodeError::VectorDuplicate));
}

#[test]
fn codec_rejects_zero_sequence_in_vector() {
    let mut bytes = encode(&basic());
    let flags_at = bytes.len() - 1;
    bytes[flags_at - 8..flags_at].copy_from_slice(&0u64.to_le_bytes());
    assert!(decode(&bytes).is_err());
}

#[test]
fn codec_rejects_unknown_version() {
    let mut bytes = encode(&basic());
    bytes[VERSION_AT..VERSION_AT + 2].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(decode(&bytes), Err(DecodeError::UnknownVersion(2)));
}

#[test]
fn codec_rejects_unknown_op() {
    let mut bytes = encode(&basic());
    bytes[OP_AT] = 99;
    assert_eq!(decode(&bytes), Err(DecodeError::UnknownOp(99)));
    bytes[OP_AT] = 0;
    assert_eq!(decode(&bytes), Err(DecodeError::UnknownOp(0)));
}

#[test]
fn codec_rejects_unknown_kind() {
    let mut bytes = encode(&basic());
    bytes[PATH_AT + 10] = 9;
    assert_eq!(decode(&bytes), Err(DecodeError::UnknownKind(9)));
}

#[test]
fn codec_rejects_reserved_flags() {
    let mut bytes = encode(&basic());
    let last = bytes.len() - 1;
    bytes[last] = 0b10;
    assert_eq!(decode(&bytes), Err(DecodeError::ReservedFlags));
    bytes[last] = 0b11;
    assert_eq!(decode(&bytes), Err(DecodeError::ReservedFlags));
}

fn with_raw_path(raw: &str) -> Vec<u8> {
    let mut one_char = basic();
    one_char.path = p("x");
    let bytes = encode(&one_char);
    let mut out = bytes[..PATH_AT - 2].to_vec();
    out.extend_from_slice(&(raw.len() as u16).to_le_bytes());
    out.extend_from_slice(raw.as_bytes());
    out.extend_from_slice(&bytes[PATH_AT + 1..]);
    out
}

#[test]
fn codec_raw_path_splice_accepts_valid_path() {
    assert!(decode(&with_raw_path("docs/a.txt")).is_ok());
}

#[test]
fn codec_rejects_bad_path() {
    assert_eq!(
        decode(&with_raw_path("docs/..")),
        Err(DecodeError::BadPath(PathError::DotDot))
    );
    for bad in ["/abs", "a\\b", ".meshvault/index", "C:x", "a//b"] {
        assert!(
            matches!(decode(&with_raw_path(bad)), Err(DecodeError::BadPath(_))),
            "{bad}"
        );
    }
}

#[test]
fn codec_rejects_non_nfc_path() {
    assert!(decode(&with_raw_path("cafe\u{301}.txt")).is_err());
}

#[test]
fn codec_rejects_wrong_tag() {
    let mut bytes = encode(&basic());
    bytes[3] ^= 0x20;
    assert_eq!(decode(&bytes), Err(DecodeError::BadTag));
    let mut roster_tag = encode(&basic());
    roster_tag[..20].copy_from_slice(b"MESHVAULT/ROSTER/v1\0");
    assert_eq!(decode(&roster_tag), Err(DecodeError::BadTag));
}

#[test]
fn codec_rejects_inconsistent_op_and_kind() {
    let mut delete_with_hash = delete_bulk();
    delete_with_hash.file_hash = Hash([1; 32]);
    assert_eq!(
        decode(&encode(&delete_with_hash)),
        Err(DecodeError::Inconsistent)
    );

    let mut file_as_dir = basic();
    file_as_dir.kind = IndexKind::Dir;
    assert_eq!(
        decode(&encode(&file_as_dir)),
        Err(DecodeError::Inconsistent)
    );

    let mut dir_with_size = basic();
    dir_with_size.op = UpdateOp::CreateDir;
    dir_with_size.kind = IndexKind::Dir;
    assert_eq!(
        decode(&encode(&dir_with_size)),
        Err(DecodeError::Inconsistent)
    );
}

#[test]
fn signature_verifies_only_for_origin() {
    let signer = key(1);
    let mut payload = basic();
    payload.origin = signer.device();
    payload.vector = vv(&[(signer.device(), 3)]);
    let signed = sign_update(&payload, &signer);
    assert_eq!(verify_signature(&signed).unwrap(), payload);

    let mut forged = signed.clone();
    forged.signature[0] ^= 1;
    assert!(verify_signature(&forged).is_err());

    let other = sign_update(&payload, &key(2));
    assert!(verify_signature(&other).is_err());

    let mut tampered = signed;
    let last = tampered.payload.len() - 2;
    tampered.payload[last] ^= 1;
    assert!(verify_signature(&tampered).is_err());
}

#[test]
fn signer_debug_never_prints_key() {
    let signer = key(7);
    let shown = format!("{signer:?}");
    assert!(!shown.contains("07070707"), "{shown}");
    assert_eq!(shown, "KeySigner(..)");
}

fn arb_device() -> impl Strategy<Value = DeviceId> {
    any::<[u8; 32]>().prop_map(DeviceId)
}

fn arb_vector() -> impl Strategy<Value = VersionVector> {
    proptest::collection::vec((arb_device(), 1u64..u64::MAX), 0..6)
        .prop_map(VersionVector::from_entries)
}

fn arb_payload() -> impl Strategy<Value = UpdatePayload> {
    let ids = (
        any::<[u8; 16]>(),
        any::<[u8; 16]>(),
        arb_device(),
        any::<u64>(),
    );
    let hashes = (any::<[u8; 32]>(), any::<[u8; 32]>(), any::<[u8; 32]>());
    let body = (
        0usize..6,
        proptest::collection::vec("[a-zA-Z0-9 _\\-\u{e9}\u{4e2d}]{1,20}", 1..4),
        any::<u64>(),
        any::<i64>(),
        any::<u64>(),
        arb_vector(),
        any::<bool>(),
    );
    (ids, hashes, body).prop_filter_map(
        "valid path",
        |(
            (team, folder, origin, seq),
            (prev, fh, ch),
            (op_i, comps, size, mtime, lamport, vector, bulk),
        )| {
            let path = meshvault_core::path::RelPath::parse(&comps.join("/")).ok()?;
            let (op, kind) = match op_i {
                0 => (UpdateOp::CreateFile, IndexKind::File),
                1 => (UpdateOp::ModifyFile, IndexKind::File),
                2 => (UpdateOp::Delete, IndexKind::Tombstone),
                3 => (UpdateOp::CreateDir, IndexKind::Dir),
                4 => (UpdateOp::DeleteDir, IndexKind::Tombstone),
                _ => (UpdateOp::ConflictCopy, IndexKind::File),
            };
            let has_content = kind == IndexKind::File;
            Some(UpdatePayload {
                protocol_version: PROTOCOL_VERSION,
                team: TeamId(team),
                folder: FolderUid(folder),
                origin,
                sequence: seq,
                prev_hash: Hash(prev),
                op,
                path,
                kind,
                size: if has_content { size } else { 0 },
                mtime_ns: mtime,
                file_hash: if has_content { Hash(fh) } else { Hash::ZERO },
                chunk_list_hash: if has_content { Hash(ch) } else { Hash::ZERO },
                lamport,
                vector,
                flags: u8::from(bulk),
            })
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn codec_round_trip(payload in arb_payload()) {
        let bytes = encode(&payload);
        prop_assert_eq!(decode(&bytes), Ok(payload));
    }

    #[test]
    fn codec_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ = decode(&bytes);
    }

    #[test]
    fn codec_decode_never_panics_on_mutated_valid(
        payload in arb_payload(), at in any::<usize>(), flip in 1u8..=255
    ) {
        let mut bytes = encode(&payload);
        let i = at % bytes.len();
        bytes[i] ^= flip;
        if let Ok(decoded) = decode(&bytes) {
            prop_assert_eq!(encode(&decoded), bytes);
        }
    }
}
