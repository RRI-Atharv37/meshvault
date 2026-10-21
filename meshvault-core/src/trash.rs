//! The 30-day trash: nothing replaced or deleted is destroyed before its time is up.

use crate::apply::{content_of, trash_path, ApplyCtx, ApplyError, Content};
use crate::journal::{Intent, OpId, OpKind, Record};
use crate::time::Timestamp;
use std::time::Duration;

/// How long replaced and deleted files stay recoverable.
pub const TRASH_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);

/// Whether a file trashed at `deleted_at` may be purged at `now`. A clock that moved backwards
/// purges nothing.
pub fn purge_due(deleted_at: Timestamp, now: Timestamp) -> bool {
    let retention = i64::try_from(TRASH_RETENTION.as_nanos()).unwrap_or(i64::MAX);
    deleted_at <= now && now.0.saturating_sub(deleted_at.0) >= retention
}

/// How a purge ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurgeOutcome {
    /// The file and its row are gone.
    Purged,
    /// The file is not old enough, or its date is in the future.
    NotDue,
    /// The file no longer hashes to what was trashed; it was left alone.
    HashChanged,
    /// No such trash row.
    UnknownEntry,
}

/// Purges one trash file as a journaled operation: age check, re-hash, delete, row removal.
pub fn purge(ctx: &mut ApplyCtx<'_>, name: &str, op: OpId) -> Result<PurgeOutcome, ApplyError> {
    let Some(row) = ctx.index.read(|r| r.trash_row(name))? else {
        return Ok(PurgeOutcome::UnknownEntry);
    };
    let now = ctx.clock.now();
    if !purge_due(row.deleted_at, now) {
        return Ok(PurgeOutcome::NotDue);
    }
    let path = trash_path(name).map_err(|_| ApplyError::Invalid("trash name"))?;
    let intent = Intent {
        op,
        kind: OpKind::Purge,
        path: row.orig_path.clone(),
        old_hash: Some(row.file_hash),
        old_size: row.size,
        new: None,
        temp: None,
        trash_name: Some(name.to_string()),
        conflict_name: None,
        trash_deleted_at: Some(row.deleted_at),
        at: now,
    };
    ctx.journal.append(Record::Intent(Box::new(intent)))?;
    if !purge_due(row.deleted_at, ctx.clock.now()) {
        ctx.journal.append(Record::Abort(op))?;
        return Ok(PurgeOutcome::NotDue);
    }
    match content_of(ctx.fs(), &path)? {
        Content::Missing => {}
        Content::File(h) if h == row.file_hash => ctx.fs().remove_file(&path)?,
        _ => {
            ctx.journal.append(Record::Abort(op))?;
            return Ok(PurgeOutcome::HashChanged);
        }
    }
    ctx.index.write(|w| w.remove_trash(name))?;
    ctx.journal.append(Record::Done(op))?;
    Ok(PurgeOutcome::Purged)
}
