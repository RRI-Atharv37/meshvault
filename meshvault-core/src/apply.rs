//! Putting a received version on disk, step by step, so that a crash at any point is recoverable.
//!
//! The order is fixed: intent, old bytes to trash, check them, new bytes in place, index commit,
//! done. The index never says a version is there before the file is.

use crate::chunk::{chunk_stream, ChunkRef};
use crate::conflict::conflict_copy_name;
use crate::fs::{EntryKind, Fs, FsError};
use crate::hash::{Hash, HashWriter};
use crate::index::{Index, IndexError, IndexKind, TrashRow};
use crate::journal::{Intent, Journal, JournalError, NewVersion, OpId, OpKind, Record};
use crate::path::{PathError, RelPath};
use crate::space::margin;
use crate::time::Clock;
use crate::update::{LocalDraft, Signer, UpdateLog, UpdateOp};
use std::io::Read;
use std::sync::Arc;

/// The metadata directory.
pub fn meta_root() -> RelPath {
    RelPath::in_meta_dir(&[]).expect("constant metadata paths are valid")
}

/// Where partially fetched files wait to be installed.
pub fn temp_dir() -> RelPath {
    RelPath::in_meta_dir(&["tmp"]).expect("constant metadata paths are valid")
}

/// Where replaced and deleted files wait for the 30 days to pass.
pub fn trash_dir() -> RelPath {
    RelPath::in_meta_dir(&["trash"]).expect("constant metadata paths are valid")
}

/// The temp file of an operation.
pub fn temp_path(op: OpId) -> RelPath {
    RelPath::in_meta_dir(&["tmp", &op.to_hex()]).expect("constant metadata paths are valid")
}

/// A file in the trash directory; rejects anything but one plain name.
pub fn trash_path(name: &str) -> Result<RelPath, PathError> {
    if name.contains('/') {
        return Err(PathError::ForbiddenChar('/'));
    }
    RelPath::in_meta_dir(&["trash", name])
}

/// The trash name an operation gives the old bytes of `path`.
pub fn default_trash_name(op: OpId, path: &RelPath) -> String {
    let file = path.components().last().unwrap_or("file");
    format!("{}-{file}", op.to_hex())
}

/// Creates the metadata, temp and trash directories if they are missing.
pub fn ensure_meta_dirs(fs: &dyn Fs) -> Result<(), FsError> {
    for dir in [meta_root(), temp_dir(), trash_dir()] {
        match fs.create_dir(&dir) {
            Ok(()) | Err(FsError::AlreadyExists) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn ensure_parents(fs: &dyn Fs, path: &RelPath) -> Result<(), FsError> {
    let mut chain = Vec::new();
    let mut cur = path.parent();
    while let Some(dir) = cur {
        cur = dir.parent();
        chain.push(dir);
    }
    for dir in chain.into_iter().rev() {
        match fs.create_dir(&dir) {
            Ok(()) | Err(FsError::AlreadyExists) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// What a path holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content {
    /// Nothing.
    Missing,
    /// A regular file with this hash.
    File(Hash),
    /// A directory or link.
    NotFile,
}

/// Hashes whatever is at `path` without following links.
pub fn content_of(fs: &dyn Fs, path: &RelPath) -> Result<Content, FsError> {
    match fs.metadata(path)? {
        None => Ok(Content::Missing),
        Some(m) if m.kind != EntryKind::File => Ok(Content::NotFile),
        Some(_) => {
            let mut file = match fs.open_read(path) {
                Ok(f) => f,
                Err(FsError::NotFound) => return Ok(Content::Missing),
                Err(e) => return Err(e),
            };
            let mut hasher = HashWriter::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf).map_err(FsError::from)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(Content::File(hasher.finish()))
        }
    }
}

/// Why an operation failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    /// The filesystem failed (including a simulated crash).
    #[error("filesystem: {0}")]
    Fs(#[from] FsError),
    /// The index failed.
    #[error("index: {0}")]
    Index(#[from] IndexError),
    /// The journal failed.
    #[error("journal: {0}")]
    Journal(#[from] JournalError),
    /// The fetched file does not hash to the version's hash; it was discarded.
    #[error("fetched file does not match its hash")]
    HashMismatch,
    /// The request is inconsistent.
    #[error("invalid request: {0}")]
    Invalid(&'static str),
}

impl ApplyError {
    fn is_no_space(&self) -> bool {
        matches!(
            self,
            ApplyError::Fs(FsError::NoSpace)
                | ApplyError::Journal(JournalError::Io(FsError::NoSpace))
        )
    }
}

/// How an operation ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Finished.
    Done,
    /// The local file differs from what the index says; nothing was changed and the change must
    /// be recorded as a local edit.
    LocalChangeDetected,
    /// Not enough free space, or the volume filled up; the folder pauses and the journal stays
    /// recoverable.
    NoSpace,
}

/// A change to put on disk.
#[derive(Clone, Debug)]
pub struct ApplyRequest {
    pub(crate) op: OpId,
    pub(crate) kind: OpKind,
    pub(crate) path: RelPath,
    pub(crate) old_hash: Option<Hash>,
    pub(crate) new: Option<NewVersion>,
}

impl ApplyRequest {
    /// Installs a fetched version. The caller has put its bytes in [`temp_path`] and flushed
    /// them. `old` is the hash of the bytes now at the path, `None` if there are none.
    pub fn install(op: OpId, path: RelPath, old: Option<Hash>, new: NewVersion) -> ApplyRequest {
        ApplyRequest {
            op,
            kind: OpKind::Install,
            path,
            old_hash: old,
            new: Some(new),
        }
    }

    /// Applies a deletion; `tombstone` is the row to commit.
    pub fn delete(op: OpId, path: RelPath, old: Hash, tombstone: NewVersion) -> ApplyRequest {
        ApplyRequest {
            op,
            kind: OpKind::Delete,
            path,
            old_hash: Some(old),
            new: Some(tombstone),
        }
    }

    /// Renames the bytes at `path` (whose hash is `hash`) to a conflict copy and signs the copy.
    pub fn conflict_copy(op: OpId, path: RelPath, hash: Hash) -> ApplyRequest {
        ApplyRequest {
            op,
            kind: OpKind::ConflictCopy,
            path,
            old_hash: Some(hash),
            new: None,
        }
    }
}

/// Everything an operation needs.
pub struct ApplyCtx<'a> {
    pub(crate) fs: Arc<dyn Fs>,
    pub(crate) index: &'a mut Index,
    pub(crate) journal: Journal,
    pub(crate) clock: &'a dyn Clock,
    pub(crate) signer: &'a dyn Signer,
    pub(crate) log: &'a mut UpdateLog,
}

impl<'a> ApplyCtx<'a> {
    /// Bundles the folder's filesystem, index, journal, clock, signer and update log.
    pub fn new(
        fs: Arc<dyn Fs>,
        index: &'a mut Index,
        journal: Journal,
        clock: &'a dyn Clock,
        signer: &'a dyn Signer,
        log: &'a mut UpdateLog,
    ) -> ApplyCtx<'a> {
        ApplyCtx {
            fs,
            index,
            journal,
            clock,
            signer,
            log,
        }
    }

    pub(crate) fn fs(&self) -> &dyn Fs {
        &*self.fs
    }
}

pub(crate) fn new_hash(intent: &Intent) -> Option<Hash> {
    match intent.kind {
        OpKind::Install => intent.new.as_ref().and_then(|n| n.entry.file_hash),
        _ => None,
    }
}

pub(crate) fn trash_row_for(intent: &Intent, hash: Hash, size: u64) -> Option<TrashRow> {
    Some(TrashRow {
        name: intent.trash_name.clone()?,
        orig_path: intent.path.clone(),
        file_hash: hash,
        size,
        deleted_at: intent.at,
        op_id: intent.op,
    })
}

/// Runs one operation to the end.
pub fn apply(req: ApplyRequest, ctx: &mut ApplyCtx<'_>) -> Result<ApplyOutcome, ApplyError> {
    let result = match req.kind {
        OpKind::Install | OpKind::Delete => install_or_delete(req, ctx),
        OpKind::ConflictCopy => conflict_copy(req, ctx),
        OpKind::Purge => Err(ApplyError::Invalid("purge goes through trash::purge")),
    };
    match result {
        Err(e) if e.is_no_space() => Ok(ApplyOutcome::NoSpace),
        other => other,
    }
}

fn validate(req: &ApplyRequest) -> Result<(), ApplyError> {
    let bad = |m| Err(ApplyError::Invalid(m));
    let Some(new) = &req.new else {
        return bad("missing new version");
    };
    if new.entry.path != req.path {
        return bad("entry path differs from the request path");
    }
    match req.kind {
        OpKind::Install => {
            if new.entry.kind != IndexKind::File || new.entry.file_hash.is_none() {
                return bad("install needs a file version");
            }
        }
        OpKind::Delete => {
            if new.entry.kind != IndexKind::Tombstone || req.old_hash.is_none() {
                return bad("delete needs a tombstone and the old hash");
            }
        }
        _ => return bad("not an install or delete"),
    }
    Ok(())
}

fn install_or_delete(
    req: ApplyRequest,
    ctx: &mut ApplyCtx<'_>,
) -> Result<ApplyOutcome, ApplyError> {
    validate(&req)?;
    let new = req
        .new
        .clone()
        .ok_or(ApplyError::Invalid("missing new version"))?;
    if req.kind == OpKind::Install {
        let size = new.entry.size;
        if ctx.fs().volume()?.free_bytes < margin(size) {
            return Ok(ApplyOutcome::NoSpace);
        }
        a0_verify_temp(ctx, req.op, new.entry.file_hash)?;
    }
    let Some(old_size) = a1_check_target(ctx, &req)? else {
        return Ok(ApplyOutcome::LocalChangeDetected);
    };
    ensure_meta_dirs(ctx.fs())?;
    let intent = Intent {
        op: req.op,
        kind: req.kind,
        path: req.path.clone(),
        old_hash: req.old_hash,
        old_size,
        new: Some(new),
        temp: (req.kind == OpKind::Install).then(|| temp_path(req.op)),
        trash_name: req.old_hash.map(|_| default_trash_name(req.op, &req.path)),
        conflict_name: None,
        trash_deleted_at: None,
        at: ctx.clock.now(),
    };
    ctx.journal
        .append(Record::Intent(Box::new(intent.clone())))?;
    if !resume_from_a2(ctx, &intent)? {
        return Ok(ApplyOutcome::LocalChangeDetected);
    }
    Ok(ApplyOutcome::Done)
}

/// Steps A2 to A6. `false` means the old bytes had changed and were put back.
pub(crate) fn resume_from_a2(ctx: &mut ApplyCtx<'_>, intent: &Intent) -> Result<bool, ApplyError> {
    a2_move_old_to_trash(ctx, intent)?;
    if !a3_verify_trash(ctx, intent)? {
        ctx.journal.append(Record::AbortLocalChange(intent.op))?;
        return Ok(false);
    }
    resume_from_a4(ctx, intent)?;
    Ok(true)
}

/// Steps A4 to A6, with the trash row taken from the old bytes the intent recorded.
pub(crate) fn resume_from_a4(ctx: &mut ApplyCtx<'_>, intent: &Intent) -> Result<(), ApplyError> {
    a4_install(ctx, intent)?;
    let row = intent
        .old_hash
        .and_then(|h| trash_row_for(intent, h, intent.old_size));
    a5_commit(ctx, intent, row)?;
    a6_done(ctx, intent)
}

pub(crate) fn a0_verify_temp(
    ctx: &mut ApplyCtx<'_>,
    op: OpId,
    expected: Option<Hash>,
) -> Result<(), ApplyError> {
    let temp = temp_path(op);
    match content_of(ctx.fs(), &temp)? {
        Content::File(h) if Some(h) == expected => Ok(()),
        Content::Missing => Err(ApplyError::Fs(FsError::NotFound)),
        _ => {
            match ctx.fs().remove_file(&temp) {
                Ok(()) | Err(FsError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
            Err(ApplyError::HashMismatch)
        }
    }
}

/// Looks at the target before any intent is written. `None` means the local state is not what
/// the index says.
fn a1_check_target(ctx: &mut ApplyCtx<'_>, req: &ApplyRequest) -> Result<Option<u64>, ApplyError> {
    let meta = ctx.fs().metadata(&req.path)?;
    match (req.old_hash, meta) {
        (Some(_), Some(m)) if m.kind == EntryKind::File => Ok(Some(m.size)),
        (None, None) => Ok(Some(0)),
        _ => Ok(None),
    }
}

pub(crate) fn a2_move_old_to_trash(
    ctx: &mut ApplyCtx<'_>,
    intent: &Intent,
) -> Result<(), ApplyError> {
    let Some(name) = &intent.trash_name else {
        return Ok(());
    };
    ensure_meta_dirs(ctx.fs())?;
    ctx.fs().move_durable(
        &intent.path,
        &trash_path(name).map_err(|_| ApplyError::Invalid("trash name"))?,
        false,
    )?;
    Ok(())
}

/// `false` if the trashed bytes are not the expected ones; they are moved back.
pub(crate) fn a3_verify_trash(ctx: &mut ApplyCtx<'_>, intent: &Intent) -> Result<bool, ApplyError> {
    let (Some(name), Some(old)) = (&intent.trash_name, intent.old_hash) else {
        return Ok(true);
    };
    let trash = trash_path(name).map_err(|_| ApplyError::Invalid("trash name"))?;
    if content_of(ctx.fs(), &trash)? == Content::File(old) {
        return Ok(true);
    }
    ctx.fs().move_durable(&trash, &intent.path, false)?;
    Ok(false)
}

pub(crate) fn a4_install(ctx: &mut ApplyCtx<'_>, intent: &Intent) -> Result<(), ApplyError> {
    let Some(temp) = &intent.temp else {
        return Ok(());
    };
    ensure_parents(ctx.fs(), &intent.path)?;
    ctx.fs().move_durable(temp, &intent.path, false)?;
    Ok(())
}

pub(crate) fn a5_commit(
    ctx: &mut ApplyCtx<'_>,
    intent: &Intent,
    trash_row: Option<TrashRow>,
) -> Result<(), ApplyError> {
    let new = intent
        .new
        .as_ref()
        .ok_or(ApplyError::Invalid("intent without a new version"))?;
    ctx.index.write(|w| {
        w.put_entry(&new.entry, &new.chunks)?;
        if let Some(row) = &trash_row {
            w.put_trash(row)?;
        }
        Ok(())
    })?;
    Ok(())
}

pub(crate) fn a6_done(ctx: &mut ApplyCtx<'_>, intent: &Intent) -> Result<(), ApplyError> {
    ctx.journal.append(Record::Done(intent.op))?;
    Ok(())
}

fn conflict_copy(req: ApplyRequest, ctx: &mut ApplyCtx<'_>) -> Result<ApplyOutcome, ApplyError> {
    let hash = req
        .old_hash
        .ok_or(ApplyError::Invalid("conflict copy needs the hash"))?;
    let Some(meta) = ctx.fs().metadata(&req.path)? else {
        return Ok(ApplyOutcome::LocalChangeDetected);
    };
    if meta.kind != EntryKind::File || content_of(ctx.fs(), &req.path)? != Content::File(hash) {
        return Ok(ApplyOutcome::LocalChangeDetected);
    }
    let chunks = chunks_for(ctx, &req.path, hash)?;
    let name = free_conflict_name(ctx, &req.path)?;
    let entry = crate::index::IndexEntry {
        path: name.clone(),
        kind: IndexKind::File,
        size: meta.size,
        mtime: meta.mtime,
        file_hash: Some(hash),
        chunk_list_hash: Some(crate::chunk::chunk_list_hash(&chunks)),
        vector: Vec::new(),
        lamport: 0,
        origin: ctx.signer.device(),
        origin_seq: 0,
        deleted_at: None,
        suspect: false,
        file_id: None,
    };
    ensure_meta_dirs(ctx.fs())?;
    let intent = Intent {
        op: req.op,
        kind: OpKind::ConflictCopy,
        path: req.path.clone(),
        old_hash: Some(hash),
        old_size: meta.size,
        new: Some(NewVersion { entry, chunks }),
        temp: None,
        trash_name: None,
        conflict_name: Some(name.clone()),
        trash_deleted_at: None,
        at: ctx.clock.now(),
    };
    ctx.journal
        .append(Record::Intent(Box::new(intent.clone())))?;
    ctx.fs().move_durable(&intent.path, &name, false)?;
    if content_of(ctx.fs(), &name)? != Content::File(hash) {
        ctx.fs().move_durable(&name, &intent.path, false)?;
        ctx.journal.append(Record::AbortLocalChange(intent.op))?;
        return Ok(ApplyOutcome::LocalChangeDetected);
    }
    c4_commit(ctx, &intent)?;
    ctx.journal.append(Record::Done(intent.op))?;
    Ok(ApplyOutcome::Done)
}

fn chunks_for(
    ctx: &mut ApplyCtx<'_>,
    path: &RelPath,
    hash: Hash,
) -> Result<Vec<ChunkRef>, ApplyError> {
    let key = path.key();
    let (entry, chunks) = ctx
        .index
        .read(|r| Ok::<_, IndexError>((r.entry(&key)?, r.chunks(&key)?)))?;
    if entry.is_some_and(|e| e.file_hash == Some(hash)) && !chunks.is_empty() {
        return Ok(chunks);
    }
    let file = ctx.fs().open_read(path)?;
    let mut out = Vec::new();
    for item in chunk_stream(file) {
        let (chunk, _) = item.map_err(FsError::from)?;
        out.push(chunk);
    }
    Ok(out)
}

fn free_conflict_name(ctx: &mut ApplyCtx<'_>, path: &RelPath) -> Result<RelPath, ApplyError> {
    let siblings: Vec<_> = ctx
        .fs()
        .read_dir(path.parent().as_ref())?
        .into_iter()
        .filter_map(|e| RelPath::parse(&e.name).ok().map(|p| p.key()))
        .collect();
    let index: &Index = ctx.index;
    Ok(conflict_copy_name(
        path,
        ctx.signer.device(),
        ctx.clock.now(),
        &|key| {
            siblings.contains(key)
                || index
                    .read(|r| r.entry(key))
                    .map(|e| e.is_some())
                    .unwrap_or(true)
        },
    ))
}

/// Signs the copy as a new local file and drops the stale row of the original path.
pub(crate) fn c4_commit(ctx: &mut ApplyCtx<'_>, intent: &Intent) -> Result<(), ApplyError> {
    let (Some(name), Some(new), Some(hash)) = (&intent.conflict_name, &intent.new, intent.old_hash)
    else {
        return Err(ApplyError::Invalid("conflict copy intent is incomplete"));
    };
    let draft = LocalDraft {
        op: UpdateOp::ConflictCopy,
        path: name.clone(),
        kind: IndexKind::File,
        size: new.entry.size,
        mtime: new.entry.mtime,
        file_hash: Some(hash),
        chunks: new.chunks.clone(),
        file_id: None,
        flags: 0,
    };
    let signer = ctx.signer;
    let log = &mut *ctx.log;
    let path_key = intent.path.key();
    ctx.index.write(|w| {
        if w.read().entry(&name.key())?.is_none() {
            log.create_local_in(w, signer, draft)?;
        }
        if let Some(stale) = w.read().entry(&path_key)? {
            if stale.file_hash == Some(hash) {
                w.remove_entry(&path_key)?;
            }
        }
        Ok(())
    })?;
    Ok(())
}
