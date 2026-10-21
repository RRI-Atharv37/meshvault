//! The canonical binary encoding of signed update payloads.

use super::{UpdateOp, UpdatePayload, FLAG_BULK_CONFIRMED, PROTOCOL_VERSION, UPDATE_TAG};
use crate::hash::{DeviceId, FolderUid, Hash, TeamId};
use crate::index::IndexKind;
use crate::path::{PathError, RelPath};
use crate::version::VersionVector;

/// Why bytes are not a canonical encoding.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The input ended early.
    #[error("input is truncated")]
    Truncated,
    /// Bytes remain after the encoding.
    #[error("trailing bytes")]
    TrailingBytes,
    /// The domain-separation tag is wrong.
    #[error("wrong domain tag")]
    BadTag,
    /// A protocol version this build does not speak.
    #[error("unknown protocol version {0}")]
    UnknownVersion(u16),
    /// An operation code this build does not know.
    #[error("unknown operation {0}")]
    UnknownOp(u8),
    /// An entry kind this build does not know.
    #[error("unknown entry kind {0}")]
    UnknownKind(u8),
    /// Flag bits that must be zero are set.
    #[error("reserved flag bits set")]
    ReservedFlags,
    /// The path failed validation.
    #[error("bad path: {0}")]
    BadPath(PathError),
    /// Vector entries are not in ascending device order.
    #[error("vector entries are not sorted")]
    VectorUnsorted,
    /// The same device appears twice in a vector.
    #[error("vector has a duplicate device")]
    VectorDuplicate,
    /// A vector with more entries than allowed.
    #[error("vector is too long")]
    VectorTooLong,
    /// The operation, kind, size and hashes do not fit together.
    #[error("operation and fields are inconsistent")]
    Inconsistent,
    /// Re-encoding the parsed value does not give the input back.
    #[error("not the canonical encoding")]
    NonCanonical,
    /// A list that must be strictly ascending is not.
    #[error("entries are not sorted")]
    Unsorted,
    /// A list that must not repeat an entry does.
    #[error("duplicate entry")]
    Duplicate,
    /// A device name that is too long or has control characters.
    #[error("bad device name")]
    BadName,
}

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        let slice = self.buf.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64, DecodeError> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn finish(&self) -> Result<(), DecodeError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}

fn op_code(op: UpdateOp) -> u8 {
    match op {
        UpdateOp::CreateFile => 1,
        UpdateOp::ModifyFile => 2,
        UpdateOp::Delete => 3,
        UpdateOp::CreateDir => 4,
        UpdateOp::DeleteDir => 5,
        UpdateOp::ConflictCopy => 6,
    }
}

fn op_from(code: u8) -> Result<UpdateOp, DecodeError> {
    Ok(match code {
        1 => UpdateOp::CreateFile,
        2 => UpdateOp::ModifyFile,
        3 => UpdateOp::Delete,
        4 => UpdateOp::CreateDir,
        5 => UpdateOp::DeleteDir,
        6 => UpdateOp::ConflictCopy,
        other => return Err(DecodeError::UnknownOp(other)),
    })
}

fn kind_code(kind: IndexKind) -> u8 {
    match kind {
        IndexKind::File => 0,
        IndexKind::Dir => 1,
        IndexKind::Tombstone => 2,
    }
}

fn kind_from(code: u8) -> Result<IndexKind, DecodeError> {
    Ok(match code {
        0 => IndexKind::File,
        1 => IndexKind::Dir,
        2 => IndexKind::Tombstone,
        other => return Err(DecodeError::UnknownKind(other)),
    })
}

fn expected_kind(op: UpdateOp) -> IndexKind {
    match op {
        UpdateOp::CreateFile | UpdateOp::ModifyFile | UpdateOp::ConflictCopy => IndexKind::File,
        UpdateOp::CreateDir => IndexKind::Dir,
        UpdateOp::Delete | UpdateOp::DeleteDir => IndexKind::Tombstone,
    }
}

/// Encodes a payload: the exact bytes a device signs.
pub fn encode(p: &UpdatePayload) -> Vec<u8> {
    let path = p.path.as_str().as_bytes();
    let mut out = Vec::with_capacity(UPDATE_TAG.len() + 260 + path.len() + p.vector.len() * 40);
    out.extend_from_slice(UPDATE_TAG);
    out.extend_from_slice(&p.protocol_version.to_le_bytes());
    out.extend_from_slice(&p.team.0);
    out.extend_from_slice(&p.folder.0);
    out.extend_from_slice(&p.origin.0);
    out.extend_from_slice(&p.sequence.to_le_bytes());
    out.extend_from_slice(&p.prev_hash.0);
    out.push(op_code(p.op));
    out.extend_from_slice(&u16::try_from(path.len()).unwrap_or(u16::MAX).to_le_bytes());
    out.extend_from_slice(path);
    out.push(kind_code(p.kind));
    out.extend_from_slice(&p.size.to_le_bytes());
    out.extend_from_slice(&p.mtime_ns.to_le_bytes());
    out.extend_from_slice(&p.file_hash.0);
    out.extend_from_slice(&p.chunk_list_hash.0);
    out.extend_from_slice(&p.lamport.to_le_bytes());
    p.vector.encode_into(&mut out);
    out.push(p.flags);
    out
}

/// Parses a payload, rejecting anything that does not re-encode to the same bytes.
pub fn decode(bytes: &[u8]) -> Result<UpdatePayload, DecodeError> {
    let mut r = Reader::new(bytes);
    if r.take(UPDATE_TAG.len())? != UPDATE_TAG {
        return Err(DecodeError::BadTag);
    }
    let protocol_version = r.u16()?;
    if protocol_version != PROTOCOL_VERSION {
        return Err(DecodeError::UnknownVersion(protocol_version));
    }
    let team = TeamId(r.array()?);
    let folder = FolderUid(r.array()?);
    let origin = DeviceId(r.array()?);
    let sequence = r.u64()?;
    let prev_hash = Hash(r.array()?);
    let op = op_from(r.u8()?)?;
    let path_len = usize::from(r.u16()?);
    let path_bytes = r.take(path_len)?;
    let path_str = std::str::from_utf8(path_bytes).map_err(|_| DecodeError::NonCanonical)?;
    let path = RelPath::parse(path_str).map_err(DecodeError::BadPath)?;
    let kind = kind_from(r.u8()?)?;
    let size = r.u64()?;
    let mtime_ns = r.i64()?;
    let file_hash = Hash(r.array()?);
    let chunk_list_hash = Hash(r.array()?);
    let lamport = r.u64()?;
    let vector = VersionVector::decode_from(&mut r)?;
    let flags = r.u8()?;
    r.finish()?;
    if flags & !FLAG_BULK_CONFIRMED != 0 {
        return Err(DecodeError::ReservedFlags);
    }
    if kind != expected_kind(op) {
        return Err(DecodeError::Inconsistent);
    }
    if kind != IndexKind::File
        && (size != 0 || file_hash != Hash::ZERO || chunk_list_hash != Hash::ZERO)
    {
        return Err(DecodeError::Inconsistent);
    }
    let payload = UpdatePayload {
        protocol_version,
        team,
        folder,
        origin,
        sequence,
        prev_hash,
        op,
        path,
        kind,
        size,
        mtime_ns,
        file_hash,
        chunk_list_hash,
        lamport,
        vector,
        flags,
    };
    if encode(&payload) != bytes {
        return Err(DecodeError::NonCanonical);
    }
    Ok(payload)
}
