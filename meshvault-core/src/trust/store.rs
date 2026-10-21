//! The roster a device currently trusts, and the rules for replacing it.

use super::{decode_roster, handover_message, Roster, RosterError, SignedRoster, MAX_ROSTER_BYTES};
use crate::hash::DeviceId;
use crate::update::verify_bytes;

/// What happened to an offered roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RosterOffer {
    /// Higher version, validly signed: now in force.
    Newer,
    /// Lower version: ignored, so there is no rollback.
    Older,
    /// The roster already in force.
    Same,
    /// Same version, different bytes, both validly signed: kept as proof, nothing replaced.
    Equivocation,
    /// Not signed by the trusted admin.
    BadSignature,
    /// For another team.
    WrongTeam,
    /// A handover not signed by the trusted admin, or inconsistent.
    BadHandover,
    /// Not a canonical roster or over the limits.
    Malformed(RosterError),
}

/// The trusted roster plus any conflicting copies seen.
pub struct RosterStore {
    current: Roster,
    signed: SignedRoster,
    equivocations: Vec<SignedRoster>,
}

fn authentic(roster: &Roster, signed: &SignedRoster) -> bool {
    verify_bytes(roster.admin, &signed.bytes, &signed.signature)
}

impl RosterStore {
    /// Starts from a first roster that must be signed by `admin`, whose key came from the invite.
    pub fn bootstrap(admin: DeviceId, first: SignedRoster) -> Result<RosterStore, RosterError> {
        if first.bytes.len() > MAX_ROSTER_BYTES {
            return Err(RosterError::TooLarge);
        }
        let roster = decode_roster(&first.bytes)?;
        if roster.admin != admin || !authentic(&roster, &first) {
            return Err(RosterError::BadSignature);
        }
        Ok(RosterStore {
            current: roster,
            signed: first,
            equivocations: Vec::new(),
        })
    }

    /// The roster in force.
    pub fn current(&self) -> &Roster {
        &self.current
    }

    /// The roster in force with its signature.
    pub fn signed(&self) -> &SignedRoster {
        &self.signed
    }

    /// Conflicting same-version rosters seen so far.
    pub fn equivocations(&self) -> &[SignedRoster] {
        &self.equivocations
    }

    /// Considers a roster received from a peer.
    pub fn offer(&mut self, offered: SignedRoster) -> RosterOffer {
        if offered.bytes.len() > MAX_ROSTER_BYTES {
            return RosterOffer::Malformed(RosterError::TooLarge);
        }
        let roster = match decode_roster(&offered.bytes) {
            Ok(r) => r,
            Err(e) => return RosterOffer::Malformed(e),
        };
        if roster.team != self.current.team {
            return RosterOffer::WrongTeam;
        }
        if let Some(verdict) = self.authenticate(&roster, &offered) {
            return verdict;
        }
        match roster.version.cmp(&self.current.version) {
            std::cmp::Ordering::Greater => {
                self.current = roster;
                self.signed = offered;
                RosterOffer::Newer
            }
            std::cmp::Ordering::Less => RosterOffer::Older,
            std::cmp::Ordering::Equal if offered.bytes == self.signed.bytes => RosterOffer::Same,
            std::cmp::Ordering::Equal => {
                if !self.equivocations.iter().any(|e| e.bytes == offered.bytes) {
                    self.equivocations.push(offered);
                }
                RosterOffer::Equivocation
            }
        }
    }

    fn authenticate(&self, roster: &Roster, offered: &SignedRoster) -> Option<RosterOffer> {
        if roster.admin == self.current.admin {
            return (!authentic(roster, offered)).then_some(RosterOffer::BadSignature);
        }
        let Some(handover) = &roster.handover else {
            return Some(RosterOffer::BadSignature);
        };
        let message = handover_message(roster.team, handover.new_admin, handover.in_version);
        let consistent =
            handover.new_admin == roster.admin && handover.in_version == roster.version;
        if !consistent || !verify_bytes(self.current.admin, &message, &handover.old_admin_sig) {
            return Some(RosterOffer::BadHandover);
        }
        (!authentic(roster, offered)).then_some(RosterOffer::BadSignature)
    }
}
