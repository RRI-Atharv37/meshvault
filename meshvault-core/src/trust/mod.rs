//! Who is on the team: the admin-signed roster, what each device may do, and revocation.

use crate::hash::{DeviceId, FolderUid, TeamId};
use crate::index::IndexEntry;
use crate::path::RelPath;
use crate::update::codec::DecodeError;
use crate::update::Signer;
use crate::version::VersionVector;

mod codec;
mod store;

pub use codec::{decode_roster, encode_roster};
pub use store::{RosterOffer, RosterStore};

/// Domain-separation tag at the start of every signed roster.
pub const ROSTER_TAG: &[u8] = b"MESHVAULT/ROSTER/v1\0";
/// Domain-separation tag of an admin handover statement.
pub const HANDOVER_TAG: &[u8] = b"MESHVAULT/HANDOVER/v1\0";
/// Most devices a roster may list.
pub const MAX_ROSTER_DEVICES: usize = 64;
/// Largest encoded roster accepted.
pub const MAX_ROSTER_BYTES: usize = 256 * 1024;
/// Longest device name in bytes.
pub const MAX_DEVICE_NAME_BYTES: usize = 64;

/// What a device may do for the team.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Holds the admin key.
    Admin,
    /// An ordinary editor.
    Member,
}

/// The admin's statement that a device belongs to the team.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCert {
    /// The device key.
    pub device: DeviceId,
    /// A human-readable name, at most [`MAX_DEVICE_NAME_BYTES`] bytes.
    pub name: String,
    /// The device's role.
    pub role: Role,
    /// The roster version that first listed it.
    pub issued_in: u64,
}

/// Which devices may use a folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// The folder.
    pub folder: FolderUid,
    /// The devices allowed to sync it.
    pub devices: Vec<DeviceId>,
}

/// A device the admin has cut off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    /// The revoked key.
    pub device: DeviceId,
    /// Per folder, the last sequence still accepted from the device.
    pub cutoffs: Vec<(FolderUid, u64)>,
    /// The roster version that revoked it.
    pub in_version: u64,
}

/// The old admin's signed statement passing the team to a new admin key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminHandover {
    /// The key taking over.
    pub new_admin: DeviceId,
    /// The roster version in which the handover takes effect.
    pub in_version: u64,
    /// The old admin's signature over [`handover_message`].
    pub old_admin_sig: [u8; 64],
}

/// The signed document that is the team's allowlist and authorisation table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    /// The team.
    pub team: TeamId,
    /// Strictly increasing version.
    pub version: u64,
    /// The key that signs this roster.
    pub admin: DeviceId,
    /// Every device with a certificate.
    pub certs: Vec<DeviceCert>,
    /// Folder access.
    pub grants: Vec<Grant>,
    /// Revoked devices.
    pub revocations: Vec<Revocation>,
    /// Set when this roster moves the team to a new admin key.
    pub handover: Option<AdminHandover>,
}

/// A canonically encoded roster with the admin's signature over those bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRoster {
    /// The canonical roster bytes.
    pub bytes: Vec<u8>,
    /// Ed25519 signature over `bytes`.
    pub signature: [u8; 64],
}

/// Why a roster was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RosterError {
    /// More than [`MAX_ROSTER_DEVICES`] devices.
    #[error("too many devices")]
    TooManyDevices,
    /// More than [`MAX_ROSTER_BYTES`] bytes.
    #[error("roster is too large")]
    TooLarge,
    /// Not a canonical roster encoding.
    #[error("malformed roster: {0}")]
    Malformed(DecodeError),
    /// The signature does not verify.
    #[error("bad signature")]
    BadSignature,
}

/// What a roster says about a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Permitted.
    Allowed,
    /// No certificate.
    UnknownDevice,
    /// Revoked (for updates: past its cutoff).
    Revoked,
    /// Certified but not granted this folder.
    NoGrant,
}

impl Roster {
    fn revocation(&self, device: DeviceId) -> Option<&Revocation> {
        self.revocations.iter().find(|r| r.device == device)
    }

    fn cutoff(&self, device: DeviceId, folder: FolderUid) -> Option<u64> {
        let revocation = self.revocation(device)?;
        Some(
            revocation
                .cutoffs
                .iter()
                .find(|(f, _)| *f == folder)
                .map_or(0, |(_, seq)| *seq),
        )
    }

    /// May `device` open a connection at all?
    pub fn connect_access(&self, device: DeviceId) -> Access {
        if self.revocation(device).is_some() {
            Access::Revoked
        } else if self.certs.iter().any(|c| c.device == device) {
            Access::Allowed
        } else {
            Access::UnknownDevice
        }
    }

    /// May `device` sync `folder`?
    pub fn folder_access(&self, device: DeviceId, folder: FolderUid) -> Access {
        match self.connect_access(device) {
            Access::Allowed => {}
            other => return other,
        }
        let granted = self
            .grants
            .iter()
            .any(|g| g.folder == folder && g.devices.contains(&device));
        if granted {
            Access::Allowed
        } else {
            Access::NoGrant
        }
    }

    /// May an update with sequence `seq` from `device` for `folder` be accepted? A revoked device's
    /// updates up to its cutoff for the folder still are.
    pub fn update_allowed(&self, device: DeviceId, folder: FolderUid, seq: u64) -> Access {
        match self.cutoff(device, folder) {
            Some(cutoff) if seq <= cutoff => Access::Allowed,
            Some(_) => Access::Revoked,
            None => self.folder_access(device, folder),
        }
    }

    /// Paths whose current version contains an update from a revoked device past its cutoff.
    /// A vector that cannot be read counts as suspect.
    pub fn suspect_paths(&self, folder: FolderUid, entries: &[IndexEntry]) -> Vec<RelPath> {
        entries
            .iter()
            .filter(|entry| match VersionVector::decode(&entry.vector) {
                Err(_) => true,
                Ok(vector) => vector.iter().any(|(device, seq)| {
                    self.cutoff(device, folder)
                        .is_some_and(|cutoff| seq > cutoff)
                }),
            })
            .map(|entry| entry.path.clone())
            .collect()
    }
}

/// The bytes the old admin signs to hand the team to `new_admin` in roster `in_version`.
pub fn handover_message(team: TeamId, new_admin: DeviceId, in_version: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(HANDOVER_TAG.len() + 16 + 32 + 8);
    out.extend_from_slice(HANDOVER_TAG);
    out.extend_from_slice(&team.0);
    out.extend_from_slice(&new_admin.0);
    out.extend_from_slice(&in_version.to_le_bytes());
    out
}

/// Signs a handover with the old admin's key.
pub fn sign_handover(
    team: TeamId,
    new_admin: DeviceId,
    in_version: u64,
    old_admin: &dyn Signer,
) -> AdminHandover {
    AdminHandover {
        new_admin,
        in_version,
        old_admin_sig: old_admin.sign(&handover_message(team, new_admin, in_version)),
    }
}

/// Encodes and signs a roster, refusing one that breaks the size limits.
pub fn sign_roster(roster: &Roster, admin: &dyn Signer) -> Result<SignedRoster, RosterError> {
    if roster.certs.len() > MAX_ROSTER_DEVICES {
        return Err(RosterError::TooManyDevices);
    }
    let bytes = encode_roster(roster);
    if bytes.len() > MAX_ROSTER_BYTES {
        return Err(RosterError::TooLarge);
    }
    let signature = admin.sign(&bytes);
    Ok(SignedRoster { bytes, signature })
}
