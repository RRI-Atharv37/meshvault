//! The canonical binary encoding of a roster.

use super::{
    AdminHandover, DeviceCert, Grant, Revocation, Role, Roster, RosterError, MAX_DEVICE_NAME_BYTES,
    MAX_ROSTER_BYTES, MAX_ROSTER_DEVICES, ROSTER_TAG,
};
use crate::hash::{DeviceId, FolderUid, TeamId};
use crate::update::codec::{DecodeError, Reader};
use crate::update::PROTOCOL_VERSION;

fn count(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap_or(u16::MAX).to_le_bytes()
}

/// Encodes a roster with every list sorted, which is the only form the decoder accepts.
pub fn encode_roster(r: &Roster) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(ROSTER_TAG);
    out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    out.extend_from_slice(&r.team.0);
    out.extend_from_slice(&r.version.to_le_bytes());
    out.extend_from_slice(&r.admin.0);

    let mut certs: Vec<&DeviceCert> = r.certs.iter().collect();
    certs.sort_by_key(|c| c.device);
    out.extend_from_slice(&count(certs.len()));
    for c in certs {
        out.extend_from_slice(&c.device.0);
        out.push(match c.role {
            Role::Member => 0,
            Role::Admin => 1,
        });
        out.extend_from_slice(&c.issued_in.to_le_bytes());
        out.extend_from_slice(&count(c.name.len()));
        out.extend_from_slice(c.name.as_bytes());
    }

    let mut grants: Vec<&Grant> = r.grants.iter().collect();
    grants.sort_by_key(|g| g.folder);
    out.extend_from_slice(&count(grants.len()));
    for g in grants {
        out.extend_from_slice(&g.folder.0);
        let mut devices = g.devices.clone();
        devices.sort();
        out.extend_from_slice(&count(devices.len()));
        for d in devices {
            out.extend_from_slice(&d.0);
        }
    }

    let mut revocations: Vec<&Revocation> = r.revocations.iter().collect();
    revocations.sort_by_key(|v| v.device);
    out.extend_from_slice(&count(revocations.len()));
    for v in revocations {
        out.extend_from_slice(&v.device.0);
        out.extend_from_slice(&v.in_version.to_le_bytes());
        let mut cutoffs = v.cutoffs.clone();
        cutoffs.sort();
        out.extend_from_slice(&count(cutoffs.len()));
        for (folder, seq) in cutoffs {
            out.extend_from_slice(&folder.0);
            out.extend_from_slice(&seq.to_le_bytes());
        }
    }

    match &r.handover {
        None => out.push(0),
        Some(h) => {
            out.push(1);
            out.extend_from_slice(&h.new_admin.0);
            out.extend_from_slice(&h.in_version.to_le_bytes());
            out.extend_from_slice(&h.old_admin_sig);
        }
    }
    out
}

fn strictly_ascending<T: Ord>(previous: &mut Option<T>, next: T) -> Result<(), DecodeError> {
    match previous {
        Some(p) if *p == next => return Err(DecodeError::Duplicate),
        Some(p) if *p > next => return Err(DecodeError::Unsorted),
        _ => {}
    }
    *previous = Some(next);
    Ok(())
}

/// Parses a roster, refusing oversized, unsorted, duplicated or otherwise non-canonical input.
pub fn decode_roster(bytes: &[u8]) -> Result<Roster, RosterError> {
    if bytes.len() > MAX_ROSTER_BYTES {
        return Err(RosterError::TooLarge);
    }
    decode_inner(bytes).map_err(|e| match e {
        Inner::TooManyDevices => RosterError::TooManyDevices,
        Inner::Bad(e) => RosterError::Malformed(e),
    })
}

enum Inner {
    TooManyDevices,
    Bad(DecodeError),
}

impl From<DecodeError> for Inner {
    fn from(e: DecodeError) -> Inner {
        Inner::Bad(e)
    }
}

fn decode_inner(bytes: &[u8]) -> Result<Roster, Inner> {
    let mut r = Reader::new(bytes);
    if r.take(ROSTER_TAG.len())? != ROSTER_TAG {
        return Err(DecodeError::BadTag.into());
    }
    let protocol = r.u16()?;
    if protocol != PROTOCOL_VERSION {
        return Err(DecodeError::UnknownVersion(protocol).into());
    }
    let team = TeamId(r.array()?);
    let version = r.u64()?;
    let admin = DeviceId(r.array()?);

    let cert_count = usize::from(r.u16()?);
    if cert_count > MAX_ROSTER_DEVICES {
        return Err(Inner::TooManyDevices);
    }
    let mut certs = Vec::with_capacity(cert_count);
    let mut previous = None;
    for _ in 0..cert_count {
        let device = DeviceId(r.array()?);
        strictly_ascending(&mut previous, device)?;
        let role = match r.u8()? {
            0 => Role::Member,
            1 => Role::Admin,
            other => return Err(DecodeError::UnknownKind(other).into()),
        };
        let issued_in = r.u64()?;
        if issued_in > version {
            return Err(DecodeError::Inconsistent.into());
        }
        let name_len = usize::from(r.u16()?);
        if name_len > MAX_DEVICE_NAME_BYTES {
            return Err(DecodeError::BadName.into());
        }
        let name = std::str::from_utf8(r.take(name_len)?)
            .map_err(|_| DecodeError::BadName)?
            .to_string();
        if name.chars().any(char::is_control) {
            return Err(DecodeError::BadName.into());
        }
        certs.push(DeviceCert {
            device,
            name,
            role,
            issued_in,
        });
    }

    let grant_count = usize::from(r.u16()?);
    let mut grants = Vec::new();
    let mut previous = None;
    for _ in 0..grant_count {
        let folder = FolderUid(r.array()?);
        strictly_ascending(&mut previous, folder)?;
        let n = usize::from(r.u16()?);
        let mut devices = Vec::new();
        let mut last = None;
        for _ in 0..n {
            let d = DeviceId(r.array()?);
            strictly_ascending(&mut last, d)?;
            devices.push(d);
        }
        grants.push(Grant { folder, devices });
    }

    let revocation_count = usize::from(r.u16()?);
    let mut revocations = Vec::new();
    let mut previous = None;
    for _ in 0..revocation_count {
        let device = DeviceId(r.array()?);
        strictly_ascending(&mut previous, device)?;
        let in_version = r.u64()?;
        if in_version > version {
            return Err(DecodeError::Inconsistent.into());
        }
        let n = usize::from(r.u16()?);
        let mut cutoffs = Vec::new();
        let mut last = None;
        for _ in 0..n {
            let folder = FolderUid(r.array()?);
            strictly_ascending(&mut last, folder)?;
            cutoffs.push((folder, r.u64()?));
        }
        revocations.push(Revocation {
            device,
            cutoffs,
            in_version,
        });
    }

    let handover = match r.u8()? {
        0 => None,
        1 => Some(AdminHandover {
            new_admin: DeviceId(r.array()?),
            in_version: r.u64()?,
            old_admin_sig: r.array()?,
        }),
        _ => return Err(DecodeError::Inconsistent.into()),
    };
    r.finish()?;
    if handover.as_ref().is_some_and(|h| h.in_version != version) {
        return Err(DecodeError::Inconsistent.into());
    }
    let roster = Roster {
        team,
        version,
        admin,
        certs,
        grants,
        revocations,
        handover,
    };
    if encode_roster(&roster) != bytes {
        return Err(DecodeError::NonCanonical.into());
    }
    Ok(roster)
}
