//! Finishing or undoing operations a crash interrupted.
//!
//! Recovery first looks at the path, the trash entry, the temp file and the index row, and only
//! then acts. It never deletes anything but a temp file whose operation it has just aborted.

use crate::apply::{
    a2_move_old_to_trash, a3_verify_trash, a5_commit, a6_done, c4_commit, content_of, new_hash,
    resume_from_a4, temp_path, trash_path, trash_row_for, ApplyCtx, ApplyError, Content,
};
use crate::fs::{FsError, Meta};
use crate::hash::Hash;
use crate::index::{IndexError, IndexKind};
use crate::journal::{Intent, JournalError, OpId, OpKind, Record};
use crate::path::RelPath;

/// Why recovery could not finish.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecoverError {
    /// An operation step failed.
    #[error("{0}")]
    Apply(#[from] ApplyError),
}

impl From<FsError> for RecoverError {
    fn from(e: FsError) -> Self {
        RecoverError::Apply(e.into())
    }
}

impl From<IndexError> for RecoverError {
    fn from(e: IndexError) -> Self {
        RecoverError::Apply(e.into())
    }
}

impl From<JournalError> for RecoverError {
    fn from(e: JournalError) -> Self {
        RecoverError::Apply(e.into())
    }
}

/// Which table row (or special case) decided an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryRow {
    /// New file in place and index agrees: close the operation.
    R1,
    /// New file in place, index behind: commit the index.
    R2,
    /// Nothing moved yet: resume at the move to trash.
    R3,
    /// Nothing moved and no usable temp file: abort.
    R4,
    /// Old bytes in trash, temp file ready: resume at the install.
    R5,
    /// Old bytes in trash, no usable temp file: put them back, abort.
    R6,
    /// Something else is in the trash: put it back, abort.
    R7,
    /// Unexpected bytes at the path: leave everything, abort.
    R8,
    /// Create, temp file ready: resume at the install.
    R9,
    /// Create, no usable temp file: abort.
    R10,
    /// The user deleted the path during the operation.
    R11,
    /// The path changed after the commit: close, record a local change.
    R12,
    /// A conflict copy was finished.
    ConflictCopyDone,
    /// A conflict copy had not started or could not be trusted: aborted.
    ConflictCopyAborted,
    /// A purge was finished.
    PurgeDone,
    /// A purge was aborted; the file is still in the trash.
    PurgeAborted,
}

/// What recovery did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Each recovered operation and the row that decided it.
    pub rows: Vec<(OpId, RecoveryRow)>,
    /// Paths whose bytes differ from the index; the caller records them as local changes.
    pub local_changes: Vec<RelPath>,
    /// Paths whose fetch must be queued again.
    pub requeue: Vec<RelPath>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IndexState {
    Absent,
    File(Hash),
    Tombstone,
    Dir,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TempState {
    Missing,
    Valid,
    Bad,
}

struct Observation {
    p: Content,
    trash: Content,
    trash_size: u64,
    temp: TempState,
    index: IndexState,
}

fn size_of(meta: Option<Meta>) -> u64 {
    meta.map_or(0, |m| m.size)
}

fn observe(ctx: &mut ApplyCtx<'_>, intent: &Intent) -> Result<Observation, RecoverError> {
    let p = content_of(ctx.fs(), &intent.path)?;
    let (trash, trash_size) = match &intent.trash_name {
        Some(name) => {
            let path = trash_path(name).map_err(|_| ApplyError::Invalid("trash name"))?;
            let content = content_of(ctx.fs(), &path)?;
            let size = if matches!(content, Content::Missing) {
                0
            } else {
                size_of(ctx.fs().metadata(&path)?)
            };
            (content, size)
        }
        None => (Content::Missing, 0),
    };
    let temp = if intent.kind == OpKind::Install {
        match content_of(ctx.fs(), &temp_path(intent.op))? {
            Content::Missing => TempState::Missing,
            Content::File(h) if Some(h) == new_hash(intent) => TempState::Valid,
            _ => TempState::Bad,
        }
    } else {
        TempState::Valid
    };
    let key = intent.path.key();
    let index = match ctx.index.read(|r| r.entry(&key))? {
        None => IndexState::Absent,
        Some(e) => match e.kind {
            IndexKind::File => IndexState::File(e.file_hash.unwrap_or(Hash::ZERO)),
            IndexKind::Tombstone => IndexState::Tombstone,
            IndexKind::Dir => IndexState::Dir,
        },
    };
    Ok(Observation {
        p,
        trash,
        trash_size,
        temp,
        index,
    })
}

/// Recovers every operation that has an intent and no end, in journal order.
pub fn recover(ctx: &mut ApplyCtx<'_>) -> Result<RecoveryReport, RecoverError> {
    let mut report = RecoveryReport::default();
    for intent in ctx.journal.open_ops().to_vec() {
        let row = match intent.kind {
            OpKind::Install | OpKind::Delete => recover_install(ctx, &intent, &mut report)?,
            OpKind::ConflictCopy => recover_conflict_copy(ctx, &intent, &mut report)?,
            OpKind::Purge => recover_purge(ctx, &intent)?,
        };
        report.rows.push((intent.op, row));
    }
    Ok(report)
}

fn abort_with_temp_removed(
    ctx: &mut ApplyCtx<'_>,
    intent: &Intent,
    temp: TempState,
) -> Result<(), RecoverError> {
    ctx.journal.append(Record::Abort(intent.op))?;
    if temp != TempState::Missing {
        match ctx.fs().remove_file(&temp_path(intent.op)) {
            Ok(()) | Err(FsError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn restore_from_trash(ctx: &mut ApplyCtx<'_>, intent: &Intent) -> Result<(), RecoverError> {
    let name = intent
        .trash_name
        .as_ref()
        .ok_or(ApplyError::Invalid("intent without a trash name"))?;
    let trash = trash_path(name).map_err(|_| ApplyError::Invalid("trash name"))?;
    ctx.fs().move_durable(&trash, &intent.path, false)?;
    Ok(())
}

fn recover_install(
    ctx: &mut ApplyCtx<'_>,
    intent: &Intent,
    report: &mut RecoveryReport,
) -> Result<RecoveryRow, RecoverError> {
    let obs = observe(ctx, intent)?;
    let old = intent.old_hash;
    let new = new_hash(intent);
    let delete = intent.kind == OpKind::Delete;

    let p_new = if delete {
        obs.p == Content::Missing
    } else {
        Some(obs.p) == new.map(Content::File)
    };
    let p_old = old.is_some() && Some(obs.p) == old.map(Content::File);
    let p_missing = obs.p == Content::Missing;
    let trash_missing = obs.trash == Content::Missing;
    let trash_old = old.is_some() && Some(obs.trash) == old.map(Content::File);
    let trash_other = !trash_missing && !trash_old;
    let temp_ok = obs.temp == TempState::Valid;
    let index_new = if delete {
        obs.index == IndexState::Tombstone
    } else {
        Some(obs.index) == new.map(IndexState::File)
    };
    let index_old = match old {
        Some(h) => obs.index == IndexState::File(h),
        None => matches!(obs.index, IndexState::Absent | IndexState::Tombstone),
    };
    let trash_row = |hash: Hash| trash_row_for(intent, hash, obs.trash_size);
    let observed_trash_row = match obs.trash {
        Content::File(h) => trash_row(h),
        _ => None,
    };

    if p_new && index_new {
        if let Some(row) = observed_trash_row {
            let present = ctx.index.read(|r| r.trash_row(&row.name))?.is_some();
            if !present {
                ctx.index.write(|w| w.put_trash(&row))?;
            }
        }
        a6_done(ctx, intent)?;
        return Ok(RecoveryRow::R1);
    }
    if p_new && !(delete && trash_other) {
        a5_commit(ctx, intent, observed_trash_row)?;
        a6_done(ctx, intent)?;
        return Ok(RecoveryRow::R2);
    }
    if p_old && trash_missing && index_old {
        if temp_ok {
            if !resume_a2(ctx, intent)? {
                report.local_changes.push(intent.path.clone());
            }
            return Ok(RecoveryRow::R3);
        }
        abort_with_temp_removed(ctx, intent, obs.temp)?;
        report.requeue.push(intent.path.clone());
        return Ok(RecoveryRow::R4);
    }
    if p_missing && trash_old && index_old {
        if temp_ok {
            resume_from_a4(ctx, intent)?;
            return Ok(RecoveryRow::R5);
        }
        restore_from_trash(ctx, intent)?;
        abort_with_temp_removed(ctx, intent, obs.temp)?;
        report.requeue.push(intent.path.clone());
        return Ok(RecoveryRow::R6);
    }
    if p_missing && trash_other && index_old {
        restore_from_trash(ctx, intent)?;
        ctx.journal.append(Record::AbortLocalChange(intent.op))?;
        report.local_changes.push(intent.path.clone());
        return Ok(RecoveryRow::R7);
    }
    if !p_missing && !p_new && !p_old {
        ctx.journal.append(Record::Abort(intent.op))?;
        report.local_changes.push(intent.path.clone());
        return Ok(RecoveryRow::R8);
    }
    if p_missing && trash_missing && old.is_none() {
        if temp_ok {
            resume_from_a4(ctx, intent)?;
            return Ok(RecoveryRow::R9);
        }
        ctx.journal.append(Record::Abort(intent.op))?;
        report.requeue.push(intent.path.clone());
        return Ok(RecoveryRow::R10);
    }
    if p_missing && trash_missing && index_old {
        report.local_changes.push(intent.path.clone());
        if temp_ok {
            resume_from_a4(ctx, intent)?;
        } else {
            report.requeue.push(intent.path.clone());
            abort_with_temp_removed(ctx, intent, obs.temp)?;
        }
        return Ok(RecoveryRow::R11);
    }
    if index_new {
        report.local_changes.push(intent.path.clone());
        a6_done(ctx, intent)?;
        return Ok(RecoveryRow::R12);
    }
    ctx.journal.append(Record::Abort(intent.op))?;
    report.local_changes.push(intent.path.clone());
    Ok(RecoveryRow::R8)
}

fn resume_a2(ctx: &mut ApplyCtx<'_>, intent: &Intent) -> Result<bool, RecoverError> {
    a2_move_old_to_trash(ctx, intent)?;
    if !a3_verify_trash(ctx, intent)? {
        ctx.journal.append(Record::AbortLocalChange(intent.op))?;
        return Ok(false);
    }
    resume_from_a4(ctx, intent)?;
    Ok(true)
}

fn recover_conflict_copy(
    ctx: &mut ApplyCtx<'_>,
    intent: &Intent,
    report: &mut RecoveryReport,
) -> Result<RecoveryRow, RecoverError> {
    let name = intent
        .conflict_name
        .clone()
        .ok_or(ApplyError::Invalid("conflict copy without a name"))?;
    let at_copy = content_of(ctx.fs(), &name)?;
    match (at_copy, intent.old_hash) {
        (Content::File(h), Some(old)) if h == old => {
            c4_commit(ctx, intent)?;
            ctx.journal.append(Record::Done(intent.op))?;
            Ok(RecoveryRow::ConflictCopyDone)
        }
        (Content::Missing, _) => {
            ctx.journal.append(Record::Abort(intent.op))?;
            Ok(RecoveryRow::ConflictCopyAborted)
        }
        _ => {
            report.local_changes.push(name);
            ctx.journal.append(Record::Abort(intent.op))?;
            Ok(RecoveryRow::ConflictCopyAborted)
        }
    }
}

fn recover_purge(ctx: &mut ApplyCtx<'_>, intent: &Intent) -> Result<RecoveryRow, RecoverError> {
    let name = intent
        .trash_name
        .clone()
        .ok_or(ApplyError::Invalid("purge without a trash name"))?;
    let trash = trash_path(&name).map_err(|_| ApplyError::Invalid("trash name"))?;
    if content_of(ctx.fs(), &trash)? == Content::Missing {
        ctx.index.write(|w| w.remove_trash(&name))?;
        ctx.journal.append(Record::Done(intent.op))?;
        Ok(RecoveryRow::PurgeDone)
    } else {
        ctx.journal.append(Record::Abort(intent.op))?;
        Ok(RecoveryRow::PurgeAborted)
    }
}
