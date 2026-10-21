//! Signed index updates: the canonical payload, signing and verification, and the per-folder log
//! that orders them and catches forgery and equivocation.

use crate::hash::{hash_bytes, DeviceId, FolderUid, Hash, TeamId};
use crate::index::IndexKind;
use crate::path::{PathError, RelPath};
use crate::version::VersionVector;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use std::fmt;

pub(crate) mod codec;
mod log;

pub use codec::{decode, encode, DecodeError};
pub use log::{
    Accept, BufferLimits, EquivocationProof, LocalDraft, SecurityAlert, UpdateLog,
    BUFFER_MAX_BYTES_PER_ORIGIN, BUFFER_MAX_UPDATES_PER_ORIGIN,
};

/// Domain-separation tag at the start of every signed payload.
pub const UPDATE_TAG: &[u8] = b"MESHVAULT/UPDATE/v1\0";
/// The only protocol version this build speaks.
pub const PROTOCOL_VERSION: u16 = 1;
/// Payload flag: the sender confirmed a bulk change.
pub const FLAG_BULK_CONFIRMED: u8 = 0b0000_0001;

/// What an update does to its path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateOp {
    /// A new file.
    CreateFile = 1,
    /// New content for an existing file.
    ModifyFile = 2,
    /// A file was deleted.
    Delete = 3,
    /// A new directory.
    CreateDir = 4,
    /// A directory was deleted.
    DeleteDir = 5,
    /// A losing version renamed to a conflict copy.
    ConflictCopy = 6,
}

/// The fields a device signs for one change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatePayload {
    /// [`PROTOCOL_VERSION`].
    pub protocol_version: u16,
    /// The team the update belongs to.
    pub team: TeamId,
    /// The folder the update belongs to.
    pub folder: FolderUid,
    /// The signing device.
    pub origin: DeviceId,
    /// This device's update number, starting at 1.
    pub sequence: u64,
    /// BLAKE3 of the origin's previous payload; zero for sequence 1.
    pub prev_hash: Hash,
    /// What happened.
    pub op: UpdateOp,
    /// The path it happened to.
    pub path: RelPath,
    /// What the path is afterwards.
    pub kind: IndexKind,
    /// Size in bytes; 0 unless a file.
    pub size: u64,
    /// Last write time in nanoseconds since the Unix epoch.
    pub mtime_ns: i64,
    /// Content hash; zero unless a file.
    pub file_hash: Hash,
    /// Hash over the chunk list; zero unless a file.
    pub chunk_list_hash: Hash,
    /// Lamport counter.
    pub lamport: u64,
    /// What the new version has seen.
    pub vector: VersionVector,
    /// Flag bits; only [`FLAG_BULK_CONFIRMED`] is defined.
    pub flags: u8,
}

/// A payload with its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedUpdate {
    /// The canonical payload bytes, exactly as signed.
    pub payload: Vec<u8>,
    /// Ed25519 signature over `payload`.
    pub signature: [u8; 64],
}

/// Something that holds a device key and signs with it.
pub trait Signer: Send + Sync {
    /// The public key of the signing device.
    fn device(&self) -> DeviceId;
    /// Signs `msg` with Ed25519.
    fn sign(&self, msg: &[u8]) -> [u8; 64];
}

/// A [`Signer`] over an in-memory Ed25519 key. Its `Debug` output never shows the key.
pub struct KeySigner(SigningKey);

impl KeySigner {
    /// Builds the key from a 32-byte secret seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        KeySigner(SigningKey::from_bytes(&seed))
    }

    /// The public key of this signer.
    pub fn device(&self) -> DeviceId {
        DeviceId(self.0.verifying_key().to_bytes())
    }
}

impl Signer for KeySigner {
    fn device(&self) -> DeviceId {
        KeySigner::device(self)
    }

    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}

impl fmt::Debug for KeySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeySigner(..)")
    }
}

/// Encodes and signs a payload.
pub fn sign_update(p: &UpdatePayload, signer: &dyn Signer) -> SignedUpdate {
    let payload = encode(p);
    let signature = signer.sign(&payload);
    SignedUpdate { payload, signature }
}

/// Checks `signature` over `bytes` against `signer`, strictly.
pub(crate) fn verify_bytes(signer: DeviceId, bytes: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&signer.0) else {
        return false;
    };
    key.verify_strict(bytes, &Signature::from_bytes(signature))
        .is_ok()
}

/// Why an update was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UpdateReject {
    /// The signature does not verify for the claimed origin.
    #[error("bad signature")]
    BadSignature,
    /// The payload is not in canonical form.
    #[error("payload is not canonical")]
    NonCanonical,
    /// A protocol version this build does not speak.
    #[error("unknown protocol version")]
    UnknownVersion,
    /// An operation this build does not know.
    #[error("unknown operation")]
    UnknownOp,
    /// The update is for another team.
    #[error("wrong team")]
    WrongTeam,
    /// The update is for another folder.
    #[error("wrong folder")]
    WrongFolder,
    /// The origin is not in the roster.
    #[error("origin is not in the roster")]
    NotInRoster,
    /// The origin has no grant for this folder.
    #[error("origin has no grant for the folder")]
    NoGrant,
    /// The origin is revoked and this update is past its cutoff.
    #[error("origin is revoked and the update is past its cutoff")]
    RevokedPastCutoff,
    /// The vector's entry for the origin is not the update's sequence.
    #[error("vector entry for the origin does not match the sequence")]
    OwnEntryMismatch,
    /// A vector entry names an update for another path.
    #[error("vector entry for {device} points at an update for another path")]
    ForgedVectorEntry {
        /// The device whose entry is forged.
        device: DeviceId,
    },
    /// `prev_hash` does not match the origin's previous payload.
    #[error("previous hash does not match")]
    BadPrevHash,
    /// The origin signed two different payloads for one sequence.
    #[error("origin signed conflicting updates")]
    Equivocation,
    /// The origin was caught equivocating and is blocked.
    #[error("origin is blocked after conflicting updates")]
    OriginBlocked,
    /// The path failed validation.
    #[error("bad path: {0}")]
    BadPath(PathError),
    /// Flag bits that must be zero are set.
    #[error("reserved flags set")]
    FlagsReserved,
}

/// An update whose signature and contents have been checked and which is now stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedUpdate {
    /// The decoded payload.
    pub payload: UpdatePayload,
    /// The payload with its signature.
    pub signed: SignedUpdate,
    /// BLAKE3 of the payload bytes.
    pub payload_hash: Hash,
}

impl From<DecodeError> for UpdateReject {
    fn from(e: DecodeError) -> UpdateReject {
        match e {
            DecodeError::UnknownVersion(_) => UpdateReject::UnknownVersion,
            DecodeError::UnknownOp(_) => UpdateReject::UnknownOp,
            DecodeError::ReservedFlags => UpdateReject::FlagsReserved,
            DecodeError::BadPath(p) => UpdateReject::BadPath(p),
            _ => UpdateReject::NonCanonical,
        }
    }
}

/// Decodes the payload and checks the origin's signature over it.
pub fn verify_signature(signed: &SignedUpdate) -> Result<UpdatePayload, UpdateReject> {
    let payload = decode(&signed.payload)?;
    if !verify_bytes(payload.origin, &signed.payload, &signed.signature) {
        return Err(UpdateReject::BadSignature);
    }
    Ok(payload)
}

pub(crate) fn payload_hash(bytes: &[u8]) -> Hash {
    hash_bytes(bytes)
}
