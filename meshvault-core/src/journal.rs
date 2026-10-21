//! The write-ahead journal: every change to disk is announced here, durably, before it starts.

use crate::apply::{temp_path, trash_path};
use crate::chunk::ChunkRef;
use crate::fs::{Fs, FsError};
use crate::hash::{DeviceId, Hash};
use crate::index::{IndexEntry, IndexKind};
use crate::path::RelPath;
use crate::time::Timestamp;
use std::fmt::Write as _;
use std::sync::Arc;

/// Name of the journal inside the metadata directory.
pub const JOURNAL_FILE: &str = "journal";

const HEADER: usize = 5;
const CRC: usize = 4;
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
const MAX_CHUNKS: usize = 1 << 20;

/// Identifies one operation; names its temp file and trash entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OpId(pub [u8; 16]);

impl OpId {
    /// Lowercase hex, 32 characters.
    pub fn to_hex(&self) -> String {
        self.0.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }
}

/// What an operation does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpKind {
    /// Put a received version in place.
    Install,
    /// Apply a received deletion.
    Delete,
    /// Rename a losing version to a conflict copy.
    ConflictCopy,
    /// Delete an expired trash file.
    Purge,
}

/// The index row and chunks an operation commits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewVersion {
    /// The row to store; a tombstone for a deletion.
    pub entry: IndexEntry,
    /// The file's chunks, in order.
    pub chunks: Vec<ChunkRef>,
}

/// Everything recovery needs to finish or undo an operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    /// The operation.
    pub op: OpId,
    /// What it does.
    pub kind: OpKind,
    /// The path it changes (the trash file's original path for a purge).
    pub path: RelPath,
    /// Hash of the bytes expected at the path (or in the trash for a purge); `None` = absent.
    pub old_hash: Option<Hash>,
    /// Size of those bytes.
    pub old_size: u64,
    /// What the index will say afterwards.
    pub new: Option<NewVersion>,
    /// The temp file holding the new bytes, for an install.
    pub temp: Option<RelPath>,
    /// Name of the trash file the old bytes move to (or are purged from).
    pub trash_name: Option<String>,
    /// The name a conflict copy takes.
    pub conflict_name: Option<RelPath>,
    /// When the purged file was trashed.
    pub trash_deleted_at: Option<Timestamp>,
    /// When the operation started; becomes the trash row's `deleted_at`.
    pub at: Timestamp,
}

/// One journal entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// An operation is about to start.
    Intent(Box<Intent>),
    /// The operation finished.
    Done(OpId),
    /// The operation was undone or never needed.
    Abort(OpId),
    /// The operation was undone because the local file had changed.
    AbortLocalChange(OpId),
}

/// Why the journal could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum JournalError {
    /// A record before the tail is damaged; the folder stops.
    #[error("journal is corrupt at byte {offset}")]
    CorruptMiddle {
        /// Where the damaged record starts.
        offset: u64,
    },
    /// Compaction was asked while an operation is still open.
    #[error("operations are still open")]
    OpsOpen,
    /// The filesystem failed.
    #[error("journal i/o: {0}")]
    Io(#[from] FsError),
}

/// The journal of one folder.
pub struct Journal {
    fs: Arc<dyn Fs>,
    data: Vec<u8>,
    open: Vec<Intent>,
    torn_tail: bool,
}

struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
    }
    fn opt<T>(&mut self, v: &Option<T>, f: impl FnOnce(&mut Writer, &T)) {
        match v {
            Some(v) => {
                self.u8(1);
                f(self, v);
            }
            None => self.u8(0),
        }
    }
}

struct Reader<'a>(&'a [u8]);

type Res<T> = Result<T, &'static str>;

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if self.0.len() < n {
            return Err("truncated");
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Res<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| "u32")?,
        ))
    }
    fn u64(&mut self) -> Res<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| "u64")?,
        ))
    }
    fn i64(&mut self) -> Res<i64> {
        Ok(i64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| "i64")?,
        ))
    }
    fn array<const N: usize>(&mut self) -> Res<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| "array")
    }
    fn bytes(&mut self) -> Res<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn string(&mut self) -> Res<String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| "utf8")
    }
    fn rel(&mut self) -> Res<RelPath> {
        RelPath::parse(&self.string()?).map_err(|_| "bad path")
    }
    fn opt<T>(&mut self, f: impl FnOnce(&mut Reader<'a>) -> Res<T>) -> Res<Option<T>> {
        match self.u8()? {
            0 => Ok(None),
            1 => f(self).map(Some),
            _ => Err("bad option flag"),
        }
    }
    fn done(&self) -> Res<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("trailing bytes")
        }
    }
}

fn kind_byte(k: IndexKind) -> u8 {
    match k {
        IndexKind::File => 0,
        IndexKind::Dir => 1,
        IndexKind::Tombstone => 2,
    }
}

fn kind_from(b: u8) -> Res<IndexKind> {
    match b {
        0 => Ok(IndexKind::File),
        1 => Ok(IndexKind::Dir),
        2 => Ok(IndexKind::Tombstone),
        _ => Err("bad entry kind"),
    }
}

fn write_entry(w: &mut Writer, e: &IndexEntry) {
    w.bytes(e.path.as_str().as_bytes());
    w.u8(kind_byte(e.kind));
    w.u64(e.size);
    w.i64(e.mtime.0);
    w.opt(&e.file_hash, |w, h| w.0.extend_from_slice(&h.0));
    w.opt(&e.chunk_list_hash, |w, h| w.0.extend_from_slice(&h.0));
    w.bytes(&e.vector);
    w.u64(e.lamport);
    w.0.extend_from_slice(&e.origin.0);
    w.u64(e.origin_seq);
    w.opt(&e.deleted_at, |w, t| w.i64(t.0));
    w.u8(u8::from(e.suspect));
    w.opt(&e.file_id, |w, id| w.0.extend_from_slice(&id.to_le_bytes()));
}

fn read_entry(r: &mut Reader<'_>) -> Res<IndexEntry> {
    Ok(IndexEntry {
        path: r.rel()?,
        kind: kind_from(r.u8()?)?,
        size: r.u64()?,
        mtime: Timestamp(r.i64()?),
        file_hash: r.opt(|r| Ok(Hash(r.array()?)))?,
        chunk_list_hash: r.opt(|r| Ok(Hash(r.array()?)))?,
        vector: r.bytes()?.to_vec(),
        lamport: r.u64()?,
        origin: DeviceId(r.array()?),
        origin_seq: r.u64()?,
        deleted_at: r.opt(|r| Ok(Timestamp(r.i64()?)))?,
        suspect: r.u8()? != 0,
        file_id: r.opt(|r| Ok(u128::from_le_bytes(r.array()?)))?,
    })
}

fn kind_op(k: OpKind) -> u8 {
    match k {
        OpKind::Install => 0,
        OpKind::Delete => 1,
        OpKind::ConflictCopy => 2,
        OpKind::Purge => 3,
    }
}

fn op_from(b: u8) -> Res<OpKind> {
    match b {
        0 => Ok(OpKind::Install),
        1 => Ok(OpKind::Delete),
        2 => Ok(OpKind::ConflictCopy),
        3 => Ok(OpKind::Purge),
        _ => Err("bad op kind"),
    }
}

fn write_intent(w: &mut Writer, i: &Intent) {
    w.0.extend_from_slice(&i.op.0);
    w.u8(kind_op(i.kind));
    w.bytes(i.path.as_str().as_bytes());
    w.opt(&i.old_hash, |w, h| w.0.extend_from_slice(&h.0));
    w.u64(i.old_size);
    w.opt(&i.new, |w, n| {
        write_entry(w, &n.entry);
        w.u32(n.chunks.len() as u32);
        for c in &n.chunks {
            w.u64(c.offset);
            w.u32(c.len);
            w.0.extend_from_slice(&c.hash.0);
        }
    });
    w.u8(u8::from(i.temp.is_some()));
    w.opt(&i.trash_name, |w, n| w.bytes(n.as_bytes()));
    w.opt(&i.conflict_name, |w, n| w.bytes(n.as_str().as_bytes()));
    w.opt(&i.trash_deleted_at, |w, t| w.i64(t.0));
    w.i64(i.at.0);
}

fn read_intent(r: &mut Reader<'_>) -> Res<Intent> {
    let op = OpId(r.array()?);
    let kind = op_from(r.u8()?)?;
    let path = r.rel()?;
    let old_hash = r.opt(|r| Ok(Hash(r.array()?)))?;
    let old_size = r.u64()?;
    let new = r.opt(|r| {
        let entry = read_entry(r)?;
        let n = r.u32()? as usize;
        if n > MAX_CHUNKS {
            return Err("too many chunks");
        }
        let mut chunks = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            chunks.push(ChunkRef {
                offset: r.u64()?,
                len: r.u32()?,
                hash: Hash(r.array()?),
            });
        }
        Ok(NewVersion { entry, chunks })
    })?;
    let temp = match r.u8()? {
        0 => None,
        1 => Some(temp_path(op)),
        _ => return Err("bad temp flag"),
    };
    let trash_name = r.opt(|r| {
        let name = r.string()?;
        trash_path(&name).map_err(|_| "bad trash name")?;
        Ok(name)
    })?;
    let conflict_name = r.opt(|r| r.rel())?;
    let trash_deleted_at = r.opt(|r| Ok(Timestamp(r.i64()?)))?;
    let at = Timestamp(r.i64()?);
    Ok(Intent {
        op,
        kind,
        path,
        old_hash,
        old_size,
        new,
        temp,
        trash_name,
        conflict_name,
        trash_deleted_at,
        at,
    })
}

fn encode_record(rec: &Record) -> Vec<u8> {
    let mut w = Writer(Vec::new());
    let ty = match rec {
        Record::Intent(i) => {
            write_intent(&mut w, i);
            1u8
        }
        Record::Done(op) => {
            w.0.extend_from_slice(&op.0);
            2
        }
        Record::Abort(op) => {
            w.0.extend_from_slice(&op.0);
            3
        }
        Record::AbortLocalChange(op) => {
            w.0.extend_from_slice(&op.0);
            4
        }
    };
    let payload = w.0;
    let mut out = Vec::with_capacity(HEADER + payload.len() + CRC);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.push(ty);
    out.extend_from_slice(&payload);
    let crc = crc32c::crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn decode_payload(ty: u8, payload: &[u8]) -> Res<Record> {
    let mut r = Reader(payload);
    let rec = match ty {
        1 => Record::Intent(Box::new(read_intent(&mut r)?)),
        2 => Record::Done(OpId(r.array()?)),
        3 => Record::Abort(OpId(r.array()?)),
        4 => Record::AbortLocalChange(OpId(r.array()?)),
        _ => return Err("unknown record type"),
    };
    r.done()?;
    Ok(rec)
}

fn track(open: &mut Vec<Intent>, rec: Record) {
    match rec {
        Record::Intent(i) => open.push(*i),
        Record::Done(op) | Record::Abort(op) | Record::AbortLocalChange(op) => {
            open.retain(|i| i.op != op);
        }
    }
}

impl Journal {
    /// Reads the journal and returns it with the operations that have an intent and no end.
    /// A torn last record was never acted on, so it is dropped.
    pub fn open(fs: Arc<dyn Fs>) -> Result<(Journal, Vec<Intent>), JournalError> {
        let bytes = fs.meta_read(JOURNAL_FILE)?.unwrap_or_default();
        let mut open = Vec::new();
        let mut pos = 0usize;
        let mut torn_tail = false;
        while pos < bytes.len() {
            let rest = &bytes[pos..];
            if rest.len() < HEADER + CRC {
                torn_tail = true;
                break;
            }
            let len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            if len > MAX_PAYLOAD {
                return Err(JournalError::CorruptMiddle { offset: pos as u64 });
            }
            let total = HEADER + len + CRC;
            if rest.len() < total {
                torn_tail = true;
                break;
            }
            let stored = u32::from_le_bytes([
                rest[total - 4],
                rest[total - 3],
                rest[total - 2],
                rest[total - 1],
            ]);
            if crc32c::crc32c(&rest[..total - CRC]) != stored {
                if rest.len() == total {
                    torn_tail = true;
                    break;
                }
                return Err(JournalError::CorruptMiddle { offset: pos as u64 });
            }
            let rec = decode_payload(rest[4], &rest[HEADER..HEADER + len])
                .map_err(|_| JournalError::CorruptMiddle { offset: pos as u64 })?;
            track(&mut open, rec);
            pos += total;
        }
        let journal = Journal {
            fs,
            data: bytes[..pos].to_vec(),
            open: open.clone(),
            torn_tail,
        };
        Ok((journal, open))
    }

    /// Appends a record; it exists only once this returns `Ok`.
    pub fn append(&mut self, rec: Record) -> Result<(), JournalError> {
        let mut next = Vec::with_capacity(self.data.len() + 256);
        next.extend_from_slice(&self.data);
        next.extend_from_slice(&encode_record(&rec));
        self.fs.meta_write(JOURNAL_FILE, &next)?;
        self.data = next;
        self.torn_tail = false;
        track(&mut self.open, rec);
        Ok(())
    }

    /// Operations with an intent and no end.
    pub fn open_ops(&self) -> &[Intent] {
        &self.open
    }

    /// Whether `open` dropped a torn last record.
    pub fn dropped_torn_tail(&self) -> bool {
        self.torn_tail
    }

    /// Replaces the journal with an empty one, atomically. Refused while an operation is open.
    pub fn compact(&mut self) -> Result<(), JournalError> {
        if !self.open.is_empty() {
            return Err(JournalError::OpsOpen);
        }
        self.fs.meta_write(JOURNAL_FILE, &[])?;
        self.data.clear();
        Ok(())
    }
}
