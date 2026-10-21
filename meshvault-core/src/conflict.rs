//! Deciding what an incoming version means next to the local one, and naming conflict copies.

use crate::hash::{DeviceId, Hash};
use crate::index::{IndexEntry, IndexKind};
use crate::path::{PathKey, RelPath};
use crate::time::Timestamp;
use crate::update::codec::DecodeError;
use crate::update::UpdatePayload;
use crate::version::{Causality, VersionVector};

/// The part of a version the conflict rules look at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionMeta {
    /// File, directory or tombstone.
    pub kind: IndexKind,
    /// Content hash; zero for anything but files.
    pub file_hash: Hash,
    /// What this version has seen.
    pub vector: VersionVector,
    /// Lamport counter.
    pub lamport: u64,
    /// The device that signed this version.
    pub origin: DeviceId,
}

impl VersionMeta {
    /// Reads the version an index row records.
    pub fn from_entry(entry: &IndexEntry) -> Result<Self, DecodeError> {
        Ok(VersionMeta {
            kind: entry.kind,
            file_hash: entry.file_hash.unwrap_or(Hash::ZERO),
            vector: VersionVector::decode(&entry.vector)?,
            lamport: entry.lamport,
            origin: entry.origin,
        })
    }

    /// Reads the version a verified update carries.
    pub fn from_payload(p: &UpdatePayload) -> Self {
        VersionMeta {
            kind: p.kind,
            file_hash: p.file_hash,
            vector: p.vector.clone(),
            lamport: p.lamport,
            origin: p.origin,
        }
    }
}

/// Which of the two compared versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The version already in the index.
    Local,
    /// The incoming version.
    Remote,
}

/// What to do with an incoming version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// The incoming version is newer: take it, and the local bytes go to the trash.
    ApplyRemote,
    /// Stale or already known.
    IgnoreRemote,
    /// Both deleted the path.
    MergeTombstones,
    /// Both created the directory.
    MergeDirs,
    /// Concurrent versions with identical content: no copy is made.
    SameContent {
        /// The version that keeps its metadata.
        winner: Side,
    },
    /// A concurrent edit and delete: the edit stays or comes back.
    EditBeatsDelete {
        /// The side that holds the edit.
        keep: Side,
    },
    /// Concurrent edits: the winner keeps the name.
    Conflict {
        /// Higher Lamport counter, then higher device id.
        winner: Side,
        /// True only on the device that signed the losing version.
        this_device_makes_copy: bool,
    },
    /// A directory and a file at one path: the directory keeps the name.
    DirBeatsFile {
        /// The side holding the file.
        file_side: Side,
        /// True only on the device that signed the file version.
        this_device_makes_copy: bool,
    },
}

/// Compares the local version (if any) with a verified incoming one.
pub fn resolve(
    local: Option<&VersionMeta>,
    remote: &VersionMeta,
    this_device: DeviceId,
) -> Resolution {
    let Some(local) = local else {
        return Resolution::ApplyRemote;
    };
    match remote.vector.compare(&local.vector) {
        Causality::Dominates => Resolution::ApplyRemote,
        Causality::DominatedBy | Causality::Equal => Resolution::IgnoreRemote,
        Causality::Concurrent => resolve_concurrent(local, remote, this_device),
    }
}

fn resolve_concurrent(
    local: &VersionMeta,
    remote: &VersionMeta,
    this_device: DeviceId,
) -> Resolution {
    use IndexKind::{Dir, File, Tombstone};
    let winner = if (remote.lamport, remote.origin) > (local.lamport, local.origin) {
        Side::Remote
    } else {
        Side::Local
    };
    match (local.kind, remote.kind) {
        (Tombstone, Tombstone) => Resolution::MergeTombstones,
        (Tombstone, _) => Resolution::EditBeatsDelete { keep: Side::Remote },
        (_, Tombstone) => Resolution::EditBeatsDelete { keep: Side::Local },
        (Dir, Dir) => Resolution::MergeDirs,
        (Dir, File) => Resolution::DirBeatsFile {
            file_side: Side::Remote,
            this_device_makes_copy: this_device == remote.origin,
        },
        (File, Dir) => Resolution::DirBeatsFile {
            file_side: Side::Local,
            this_device_makes_copy: this_device == local.origin,
        },
        (File, File) if local.file_hash == remote.file_hash => Resolution::SameContent { winner },
        (File, File) => {
            let loser_origin = match winner {
                Side::Local => remote.origin,
                Side::Remote => local.origin,
            };
            Resolution::Conflict {
                winner,
                this_device_makes_copy: this_device == loser_origin,
            }
        }
    }
}

fn rank(v: &VersionMeta) -> (u64, DeviceId) {
    (v.lamport, v.origin)
}

fn dominated(v: &VersionMeta, all: &[VersionMeta]) -> bool {
    all.iter()
        .any(|o| o.vector.compare(&v.vector) == Causality::Dominates)
}

/// Whether a file lost a conflict: a concurrent file with a higher rank exists, or a concurrent
/// directory that is not dominated.
pub fn lost_conflict(version: &VersionMeta, updates: &[VersionMeta]) -> bool {
    version.kind == IndexKind::File
        && updates.iter().any(|o| {
            o.vector.compare(&version.vector) == Causality::Concurrent
                && match o.kind {
                    IndexKind::File => rank(o) > rank(version),
                    IndexKind::Dir => !dominated(o, updates),
                    IndexKind::Tombstone => false,
                }
        })
}

/// The state of a path as a pure function of every verified update stored for it: the index of
/// the winning update, or `None` if there are none. Arrival order never matters.
pub fn settle(updates: &[VersionMeta]) -> Option<usize> {
    let best = |keep: &dyn Fn(&VersionMeta) -> bool| {
        updates
            .iter()
            .enumerate()
            .filter(|(_, u)| keep(u))
            .max_by_key(|(_, u)| rank(u))
            .map(|(i, _)| i)
    };
    best(&|u| u.kind == IndexKind::Dir && !dominated(u, updates))
        .or_else(|| {
            best(&|u| {
                u.kind == IndexKind::File && !dominated(u, updates) && !lost_conflict(u, updates)
            })
        })
        .or_else(|| best(&|u| u.kind == IndexKind::Tombstone && !dominated(u, updates)))
        .or_else(|| best(&|u| !dominated(u, updates)))
}

const MAX_COMPONENT: usize = 255;
const MAX_EXTENSION: usize = 64;
const MAX_ATTEMPTS: u32 = 10_000;

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn stamp(at: Timestamp) -> String {
    let secs = at.0.div_euclid(1_000_000_000);
    let (year, month, day) = civil_from_days(secs.div_euclid(86_400));
    let tod = secs.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}{:02}{:02}",
        tod / 3_600,
        tod % 3_600 / 60,
        tod % 60
    )
}

fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    }
}

/// Names the copy a losing version is renamed to, next to the original:
/// `name (conflict <8 hex> <yyyy-mm-dd hhmmss>).ext`, with ` 2`, ` 3` ... after the bracket if
/// `taken` says the name exists.
pub fn conflict_copy_name(
    path: &RelPath,
    device: DeviceId,
    at: Timestamp,
    taken: &dyn Fn(&PathKey) -> bool,
) -> RelPath {
    let (prefix, name) = match path.as_str().rsplit_once('/') {
        Some((dir, name)) => (format!("{dir}/"), name),
        None => (String::new(), path.as_str()),
    };
    let (stem, ext) = split_extension(name);
    let ext = if ext.len() > MAX_EXTENSION { "" } else { ext };
    let bracket = format!(" (conflict {device} {})", stamp(at));
    for attempt in 1..=MAX_ATTEMPTS {
        let counter = if attempt == 1 {
            String::new()
        } else {
            format!(" {attempt}")
        };
        let fixed = bracket.len() + counter.len() + ext.len();
        let room = MAX_COMPONENT
            .saturating_sub(fixed)
            .min(crate::path::MAX_REL_PATH_BYTES.saturating_sub(prefix.len() + fixed));
        let mut cut = stem.len().min(room);
        while !stem.is_char_boundary(cut) {
            cut -= 1;
        }
        let candidate = format!("{prefix}{}{bracket}{counter}{ext}", &stem[..cut]);
        let Ok(candidate) = RelPath::parse(&candidate) else {
            continue;
        };
        if !taken(&candidate.key()) {
            return candidate;
        }
    }
    let stem = format!("conflict {device} {}", stamp(at));
    RelPath::parse(&stem).unwrap_or_else(|_| path.clone())
}
