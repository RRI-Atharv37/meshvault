//! The mass-change guard: a batch that deletes or overwrites too much is held until a person
//! confirms exactly that set of files.

use crate::hash::{hash_bytes, DeviceId, Hash};
use crate::index::{HoldRow, Index, IndexError, IndexKind};
use crate::path::{PathKey, RelPath};
use crate::time::Timestamp;
use crate::update::FLAG_BULK_CONFIRMED;
use std::collections::BTreeMap;
use std::time::Duration;

const SAMPLE: usize = 10;

/// When a batch is too big.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardConfig {
    /// Files deleted or overwritten that trigger on their own.
    pub t_abs: u64,
    /// Percent of the live files that trigger, once the folder has `min_baseline` files.
    pub t_pct: u8,
    /// Smallest folder the percentage rule applies to.
    pub min_baseline: u64,
    /// How long changes from one origin are grouped into one batch; the caller does the grouping.
    pub window: Duration,
}

impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig {
            t_abs: 500,
            t_pct: 30,
            min_baseline: 20,
            window: Duration::from_secs(600),
        }
    }
}

/// What a batch would do, counted in files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchCounts {
    /// Live files in the committed index when the batch started.
    pub baseline: u64,
    /// Files the batch would delete.
    pub deletes: u64,
    /// Existing files the batch would overwrite.
    pub overwrites: u64,
}

/// Whether the counts reach a threshold.
pub fn triggered(c: &BatchCounts, cfg: &GuardConfig) -> bool {
    let over_abs = c.deletes >= cfg.t_abs || c.overwrites >= cfg.t_abs;
    let over_pct = c.baseline >= cfg.min_baseline
        && (u128::from(c.deletes) * 100 >= u128::from(cfg.t_pct) * u128::from(c.baseline)
            || u128::from(c.overwrites) * 100 >= u128::from(cfg.t_pct) * u128::from(c.baseline));
    over_abs || over_pct
}

/// BLAKE3 over the sorted, de-duplicated path keys, one per line: what the person confirms.
pub fn path_set_hash(paths: &[RelPath]) -> Hash {
    let mut keys: Vec<String> = paths.iter().map(|p| p.key().as_str().to_string()).collect();
    keys.sort();
    keys.dedup();
    hash_bytes(keys.join("\n").as_bytes())
}

/// What one change in a batch does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposedKind {
    /// Delete one file.
    DeleteFile,
    /// Delete a directory and every file under it.
    DeleteDir,
    /// Replace an existing file's content.
    Overwrite,
}

/// One change in a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposed {
    /// The path changed.
    pub path: RelPath,
    /// What happens to it.
    pub kind: ProposedKind,
    /// Whether the sender signed it as part of a confirmed bulk change.
    pub bulk_confirmed: bool,
}

impl Proposed {
    /// A change not confirmed by a sender.
    pub fn new(path: RelPath, kind: ProposedKind) -> Proposed {
        Proposed {
            path,
            kind,
            bulk_confirmed: false,
        }
    }

    /// Marks the change as signed with the bulk-confirmed flag.
    pub fn confirmed_by_sender(mut self, yes: bool) -> Proposed {
        self.bulk_confirmed = yes;
        self
    }
}

/// Where a batch came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldDirection {
    /// This device's own scan or watcher.
    Local,
    /// Verified updates from another device.
    Incoming {
        /// The sending device.
        origin: DeviceId,
    },
}

/// A held batch, as shown to the person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldInfo {
    /// Stable per direction and origin, so a newer scan replaces the held set.
    pub batch_id: [u8; 16],
    /// Where it came from.
    pub direction: HoldDirection,
    /// What it would do.
    pub counts: BatchCounts,
    /// Hash of the file set; passed back to confirm exactly this set.
    pub path_set_hash: Hash,
    /// Whether every update in an incoming batch carries the sender's bulk-confirmed flag.
    pub sender_confirmed: bool,
    /// The first few affected files.
    pub sample: Vec<RelPath>,
    /// When the hold was created.
    pub created_at: Timestamp,
}

/// The guard's verdict on a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardDecision {
    /// Go ahead.
    Pass,
    /// Held; nothing is committed, signed, sent or applied.
    Hold(HoldInfo),
}

/// A held batch the person has confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedBatch {
    /// The held changes.
    pub items: Vec<Proposed>,
    /// Flags for the signed updates: [`FLAG_BULK_CONFIRMED`] for a local batch.
    pub flags: u8,
    /// Where the batch came from.
    pub direction: HoldDirection,
}

/// Why a guard call failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GuardError {
    /// No held batch has that id.
    #[error("no such held batch")]
    UnknownBatch,
    /// The held set changed since the person saw it; ask again.
    #[error("the held set changed")]
    StaleHash,
    /// A stored hold could not be read.
    #[error("held batch is damaged")]
    Damaged,
    /// The index failed.
    #[error("index: {0}")]
    Index(#[from] IndexError),
}

/// The mass-change guard of one folder.
pub struct Guard {
    cfg: GuardConfig,
}

fn batch_id(direction: HoldDirection) -> [u8; 16] {
    let mut input = b"MESHVAULT/GUARD/v1\0".to_vec();
    match direction {
        HoldDirection::Local => input.push(0),
        HoldDirection::Incoming { origin } => {
            input.push(1);
            input.extend_from_slice(&origin.0);
        }
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash_bytes(&input).0[..16]);
    id
}

fn kind_byte(k: ProposedKind) -> u8 {
    match k {
        ProposedKind::DeleteFile => 0,
        ProposedKind::DeleteDir => 1,
        ProposedKind::Overwrite => 2,
    }
}

fn encode_items(items: &[Proposed], affected: &[RelPath]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for i in items {
        out.push(kind_byte(i.kind));
        out.push(u8::from(i.bulk_confirmed));
        out.extend_from_slice(&(i.path.as_str().len() as u32).to_le_bytes());
        out.extend_from_slice(i.path.as_str().as_bytes());
    }
    out.extend_from_slice(&(affected.len() as u32).to_le_bytes());
    for p in affected {
        out.extend_from_slice(&(p.as_str().len() as u32).to_le_bytes());
        out.extend_from_slice(p.as_str().as_bytes());
    }
    out
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], GuardError> {
        if self.0.len() < n {
            return Err(GuardError::Damaged);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<usize, GuardError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    }
    fn path(&mut self) -> Result<RelPath, GuardError> {
        let n = self.u32()?;
        let s = std::str::from_utf8(self.take(n)?).map_err(|_| GuardError::Damaged)?;
        RelPath::parse(s).map_err(|_| GuardError::Damaged)
    }
}

fn decode_items(blob: &[u8]) -> Result<(Vec<Proposed>, Vec<RelPath>), GuardError> {
    let mut c = Cursor(blob);
    let n = c.u32()?;
    let mut items = Vec::new();
    for _ in 0..n {
        let head = c.take(2)?;
        let kind = match head[0] {
            0 => ProposedKind::DeleteFile,
            1 => ProposedKind::DeleteDir,
            2 => ProposedKind::Overwrite,
            _ => return Err(GuardError::Damaged),
        };
        items.push(Proposed {
            path: c.path()?,
            kind,
            bulk_confirmed: head[1] != 0,
        });
    }
    let m = c.u32()?;
    let mut affected = Vec::new();
    for _ in 0..m {
        affected.push(c.path()?);
    }
    Ok((items, affected))
}

fn info_from(row: &HoldRow) -> Result<HoldInfo, GuardError> {
    let (items, mut affected) = decode_items(&row.items)?;
    affected.sort_by_key(RelPath::key);
    let direction = match (row.direction, row.origin) {
        (0, _) => HoldDirection::Local,
        (1, Some(origin)) => HoldDirection::Incoming { origin },
        _ => return Err(GuardError::Damaged),
    };
    Ok(HoldInfo {
        batch_id: row.batch_id,
        direction,
        counts: BatchCounts {
            baseline: 0,
            deletes: row.deletes,
            overwrites: row.overwrites,
        },
        path_set_hash: row.path_set_hash,
        sender_confirmed: !items.is_empty() && items.iter().all(|i| i.bulk_confirmed),
        sample: affected.into_iter().take(SAMPLE).collect(),
        created_at: row.created_at,
    })
}

impl Guard {
    /// A guard with the given thresholds.
    pub fn new(cfg: GuardConfig) -> Guard {
        Guard { cfg }
    }

    /// Judges this device's own batch. A held batch replaces the earlier one.
    pub fn assess_local(
        &self,
        index: &mut Index,
        batch: &[Proposed],
        now: Timestamp,
    ) -> Result<GuardDecision, GuardError> {
        self.assess(index, HoldDirection::Local, batch, now)
    }

    /// Judges verified updates from `origin`. The updates stay stored; the caller does not apply
    /// them while this returns a hold.
    pub fn assess_incoming(
        &self,
        index: &mut Index,
        origin: DeviceId,
        batch: &[Proposed],
        now: Timestamp,
    ) -> Result<GuardDecision, GuardError> {
        self.assess(index, HoldDirection::Incoming { origin }, batch, now)
    }

    fn assess(
        &self,
        index: &mut Index,
        direction: HoldDirection,
        batch: &[Proposed],
        now: Timestamp,
    ) -> Result<GuardDecision, GuardError> {
        let (baseline, deletes, overwrites) = index.read(|r| {
            let mut deletes: BTreeMap<PathKey, RelPath> = BTreeMap::new();
            let mut overwrites: BTreeMap<PathKey, RelPath> = BTreeMap::new();
            for item in batch {
                let key = item.path.key();
                match item.kind {
                    ProposedKind::DeleteFile | ProposedKind::Overwrite => {
                        if let Some(e) = r.entry(&key)? {
                            if e.kind == IndexKind::File {
                                let target = if item.kind == ProposedKind::Overwrite {
                                    &mut overwrites
                                } else {
                                    &mut deletes
                                };
                                target.insert(key, e.path);
                            }
                        }
                    }
                    ProposedKind::DeleteDir => {
                        for path in r.live_files_under(&key)? {
                            deletes.insert(path.key(), path);
                        }
                    }
                }
            }
            Ok::<_, IndexError>((r.live_file_count()?, deletes, overwrites))
        })?;
        let counts = BatchCounts {
            baseline,
            deletes: deletes.len() as u64,
            overwrites: overwrites.len() as u64,
        };
        let id = batch_id(direction);
        if !triggered(&counts, &self.cfg) {
            index.write(|w| w.remove_hold(&id))?;
            return Ok(GuardDecision::Pass);
        }
        let affected: Vec<RelPath> = deletes
            .into_values()
            .chain(overwrites.into_values())
            .collect();
        let row = HoldRow {
            batch_id: id,
            direction: match direction {
                HoldDirection::Local => 0,
                HoldDirection::Incoming { .. } => 1,
            },
            origin: match direction {
                HoldDirection::Local => None,
                HoldDirection::Incoming { origin } => Some(origin),
            },
            path_set_hash: path_set_hash(&affected),
            deletes: counts.deletes,
            overwrites: counts.overwrites,
            created_at: now,
            items: encode_items(batch, &affected),
        };
        index.write(|w| w.put_hold(&row))?;
        let mut info = info_from(&row)?;
        info.counts = counts;
        Ok(GuardDecision::Hold(info))
    }

    /// Every held batch.
    pub fn holds(&self, index: &Index) -> Result<Vec<HoldInfo>, GuardError> {
        let rows = index.read(|r| r.holds())?;
        let live = index.read(|r| r.live_file_count())?;
        rows.iter()
            .map(|row| {
                let mut info = info_from(row)?;
                info.counts.baseline = live;
                Ok(info)
            })
            .collect()
    }

    /// Releases a held batch if `set_hash` is the hash of the set that is held right now.
    pub fn confirm(
        &self,
        index: &mut Index,
        batch_id: [u8; 16],
        set_hash: Hash,
    ) -> Result<ConfirmedBatch, GuardError> {
        let row = self.find(index, batch_id)?;
        if row.path_set_hash != set_hash {
            return Err(GuardError::StaleHash);
        }
        let info = info_from(&row)?;
        let (items, _) = decode_items(&row.items)?;
        index.write(|w| w.remove_hold(&batch_id))?;
        Ok(ConfirmedBatch {
            items,
            flags: match info.direction {
                HoldDirection::Local => FLAG_BULK_CONFIRMED,
                HoldDirection::Incoming { .. } => 0,
            },
            direction: info.direction,
        })
    }

    /// Drops a held batch without applying it. Files and stored updates stay as they are.
    pub fn reject(
        &self,
        index: &mut Index,
        batch_id: [u8; 16],
    ) -> Result<Vec<Proposed>, GuardError> {
        let row = self.find(index, batch_id)?;
        let (items, _) = decode_items(&row.items)?;
        index.write(|w| w.remove_hold(&batch_id))?;
        Ok(items)
    }

    fn find(&self, index: &Index, batch_id: [u8; 16]) -> Result<HoldRow, GuardError> {
        index
            .read(|r| r.holds())?
            .into_iter()
            .find(|h| h.batch_id == batch_id)
            .ok_or(GuardError::UnknownBatch)
    }
}
