//! The per-folder log of signed updates: ordering, causal delivery and equivocation handling.

use super::{
    decode, payload_hash, sign_update, verify_signature, SignedUpdate, Signer, UpdateOp,
    UpdatePayload, UpdateReject, VerifiedUpdate, PROTOCOL_VERSION,
};
use crate::chunk::{chunk_list_hash, ChunkRef};
use crate::hash::{DeviceId, FolderUid, Hash, TeamId};
use crate::index::{
    meta_keys, Index, IndexEntry, IndexError, IndexKind, ReadTx, StoredEquivocation, StoredUpdate,
    WriteTx,
};
use crate::path::RelPath;
use crate::time::{Clock, Timestamp};
use crate::trust::{Access, Roster};
use crate::version::{VersionVector, MAX_VECTOR_ENTRIES};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Most out-of-order updates held per origin.
pub const BUFFER_MAX_UPDATES_PER_ORIGIN: usize = 4096;
/// Most bytes of out-of-order updates held per origin.
pub const BUFFER_MAX_BYTES_PER_ORIGIN: usize = 16 * 1024 * 1024;

/// How much a log buffers per origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferLimits {
    /// Updates per origin.
    pub max_updates: usize,
    /// Payload and signature bytes per origin.
    pub max_bytes: usize,
}

impl Default for BufferLimits {
    fn default() -> Self {
        BufferLimits {
            max_updates: BUFFER_MAX_UPDATES_PER_ORIGIN,
            max_bytes: BUFFER_MAX_BYTES_PER_ORIGIN,
        }
    }
}

/// The result of offering an update to the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Accept {
    /// Verified and stored.
    Stored(Box<VerifiedUpdate>),
    /// Already stored, identical.
    Duplicate,
    /// Held until an earlier sequence or a causal dependency arrives.
    Buffered,
    /// The origin's buffer was full; it and this update were dropped and must be fetched again.
    BufferFull,
    /// Refused, and never forwarded.
    Rejected(UpdateReject),
}

/// Something the user must be told about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecurityAlert {
    /// A device signed two different updates for one sequence.
    Equivocation {
        /// The device.
        origin: DeviceId,
        /// The contested sequence.
        seq: u64,
    },
}

/// The two conflicting signed updates, kept as proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationProof {
    /// The device that signed both.
    pub origin: DeviceId,
    /// The contested sequence.
    pub seq: u64,
    /// The update seen first.
    pub first: SignedUpdate,
    /// The update seen second.
    pub second: SignedUpdate,
    /// When the conflict was seen.
    pub seen_at: Timestamp,
}

/// A local change to sign and record.
#[derive(Clone, Debug)]
pub struct LocalDraft {
    /// What happened.
    pub op: UpdateOp,
    /// The path it happened to.
    pub path: RelPath,
    /// What the path is afterwards.
    pub kind: IndexKind,
    /// Size in bytes.
    pub size: u64,
    /// Last write time.
    pub mtime: Timestamp,
    /// Content hash, for files.
    pub file_hash: Option<Hash>,
    /// The file's chunks, in order.
    pub chunks: Vec<ChunkRef>,
    /// Volume file ID, if known.
    pub file_id: Option<u128>,
    /// Payload flags.
    pub flags: u8,
}

struct Buffered {
    signed: SignedUpdate,
    payload: UpdatePayload,
}

impl Buffered {
    fn size(&self) -> usize {
        self.signed.payload.len() + self.signed.signature.len()
    }
}

enum Eval {
    Ready,
    Wait,
    Reject(UpdateReject),
}

/// Orders, verifies and stores the signed updates of one folder.
pub struct UpdateLog {
    team: TeamId,
    folder: FolderUid,
    clock: Arc<dyn Clock>,
    limits: BufferLimits,
    buffers: BTreeMap<DeviceId, BTreeMap<u64, Buffered>>,
    blocked: BTreeSet<DeviceId>,
    alerts: Vec<SecurityAlert>,
    released: Vec<VerifiedUpdate>,
}

fn meta_array<const N: usize>(index: &Index, key: &str) -> Result<[u8; N], IndexError> {
    let value = index
        .read(|r| r.meta(key))?
        .ok_or_else(|| IndexError::Corrupt(format!("missing {key}")))?;
    <[u8; N]>::try_from(value).map_err(|_| IndexError::Corrupt(format!("bad {key}")))
}

fn corrupt(what: &str) -> IndexError {
    IndexError::Corrupt(what.to_string())
}

impl UpdateLog {
    /// Opens the log of `index`, restoring which origins are blocked.
    pub fn new(index: &Index, clock: Arc<dyn Clock>) -> Result<Self, IndexError> {
        Self::with_limits(index, clock, BufferLimits::default())
    }

    /// Like [`new`](Self::new) with explicit buffer limits.
    pub fn with_limits(
        index: &Index,
        clock: Arc<dyn Clock>,
        limits: BufferLimits,
    ) -> Result<Self, IndexError> {
        let team = TeamId(meta_array(index, meta_keys::TEAM_ID)?);
        let folder = FolderUid(meta_array(index, meta_keys::FOLDER_UID)?);
        let blocked = index
            .read(|r| r.equivocations())?
            .into_iter()
            .map(|e| e.origin)
            .collect();
        Ok(UpdateLog {
            team,
            folder,
            clock,
            limits,
            buffers: BTreeMap::new(),
            blocked,
            alerts: Vec::new(),
            released: Vec::new(),
        })
    }

    /// Verifies `signed` against `roster` and the stored history, then stores, buffers or refuses it.
    pub fn offer(
        &mut self,
        index: &mut Index,
        signed: SignedUpdate,
        roster: &Roster,
    ) -> Result<Accept, IndexError> {
        let payload = match verify_signature(&signed) {
            Ok(p) => p,
            Err(reject) => return Ok(Accept::Rejected(reject)),
        };
        if let Some(reject) = self.screen(&payload, roster) {
            return Ok(Accept::Rejected(reject));
        }
        let hash = payload_hash(&signed.payload);
        let origin = payload.origin;

        let stored = index.read(|r| r.update(origin, payload.sequence))?;
        if let Some(stored) = stored {
            if stored.payload_hash == hash {
                return Ok(Accept::Duplicate);
            }
            if self.blocked.contains(&origin) {
                return Ok(Accept::Rejected(UpdateReject::OriginBlocked));
            }
            let first = SignedUpdate {
                payload: stored.payload,
                signature: stored.signature,
            };
            self.record_equivocation(index, first, signed, payload.sequence)?;
            return Ok(Accept::Rejected(UpdateReject::Equivocation));
        }
        let buffered_twin = self
            .buffers
            .get(&origin)
            .and_then(|b| b.get(&payload.sequence))
            .map(|b| b.signed.clone());
        if let Some(twin) = buffered_twin {
            if twin == signed {
                return Ok(Accept::Buffered);
            }
            if self.blocked.contains(&origin) {
                return Ok(Accept::Rejected(UpdateReject::OriginBlocked));
            }
            self.record_equivocation(index, twin, signed, payload.sequence)?;
            return Ok(Accept::Rejected(UpdateReject::Equivocation));
        }
        if self.blocked.contains(&origin) {
            return Ok(Accept::Rejected(UpdateReject::OriginBlocked));
        }

        match index.read(|r| self.evaluate(r, &payload))? {
            Eval::Reject(reject) => Ok(Accept::Rejected(reject)),
            Eval::Wait => Ok(self.buffer(signed, payload)),
            Eval::Ready => {
                let verified = self.store(index, signed, payload, hash)?;
                self.drain(index, roster)?;
                Ok(Accept::Stored(Box::new(verified)))
            }
        }
    }

    /// Takes the updates released from the buffer since the last call, in storage order.
    pub fn ready(&mut self) -> Vec<VerifiedUpdate> {
        std::mem::take(&mut self.released)
    }

    /// Takes the alerts raised since the last call.
    pub fn alerts(&mut self) -> Vec<SecurityAlert> {
        std::mem::take(&mut self.alerts)
    }

    /// Whether updates from `origin` are refused after an equivocation.
    pub fn is_blocked(&self, origin: DeviceId) -> bool {
        self.blocked.contains(&origin)
    }

    /// How many updates from `origin` wait in the buffer.
    pub fn buffered(&self, origin: DeviceId) -> usize {
        self.buffers.get(&origin).map_or(0, BTreeMap::len)
    }

    /// The stored update for `(origin, seq)`.
    pub fn stored(
        &self,
        index: &Index,
        origin: DeviceId,
        seq: u64,
    ) -> Result<Option<SignedUpdate>, IndexError> {
        Ok(index
            .read(|r| r.update(origin, seq))?
            .map(|u| SignedUpdate {
                payload: u.payload,
                signature: u.signature,
            }))
    }

    /// Every recorded pair of conflicting updates.
    pub fn equivocations(&self, index: &Index) -> Result<Vec<EquivocationProof>, IndexError> {
        Ok(index
            .read(|r| r.equivocations())?
            .into_iter()
            .map(|e| EquivocationProof {
                origin: e.origin,
                seq: e.seq,
                first: SignedUpdate {
                    payload: e.payload_a,
                    signature: e.sig_a,
                },
                second: SignedUpdate {
                    payload: e.payload_b,
                    signature: e.sig_b,
                },
                seen_at: e.seen_at,
            })
            .collect())
    }

    /// Re-checks buffered updates against a new roster and releases the ones that now qualify.
    pub fn reevaluate(&mut self, index: &mut Index, roster: &Roster) -> Result<(), IndexError> {
        self.drain(index, roster)
    }

    /// Signs and records a local change in its own transaction.
    pub fn create_local(
        &mut self,
        index: &mut Index,
        signer: &dyn Signer,
        draft: LocalDraft,
    ) -> Result<SignedUpdate, IndexError> {
        index.write(|tx| self.create_local_in(tx, signer, draft))
    }

    /// Signs and records a local change inside the caller's transaction: the sequence number, the
    /// update row and the entry row commit together or not at all.
    pub fn create_local_in(
        &mut self,
        tx: &mut WriteTx<'_>,
        signer: &dyn Signer,
        draft: LocalDraft,
    ) -> Result<SignedUpdate, IndexError> {
        let device = signer.device();
        let (seq, prev_hash, previous) = {
            let r = tx.read();
            let local = r
                .meta(meta_keys::LOCAL_DEVICE)?
                .ok_or_else(|| corrupt("missing local device"))?;
            if local != device.0 {
                return Err(IndexError::Invalid("signer is not this folder's device"));
            }
            let last = match r.meta(meta_keys::LOCAL_SEQ)? {
                None => 0,
                Some(v) => u64::from_le_bytes(
                    <[u8; 8]>::try_from(v).map_err(|_| corrupt("bad local sequence"))?,
                ),
            };
            let seq = last
                .checked_add(1)
                .ok_or(IndexError::Invalid("sequence exhausted"))?;
            let prev_hash = if last == 0 {
                Hash::ZERO
            } else {
                r.update(device, last)?
                    .ok_or_else(|| corrupt("missing previous local update"))?
                    .payload_hash
            };
            (seq, prev_hash, r.entry(&draft.path.key())?)
        };
        let (base, lamport) = match &previous {
            Some(entry) => (
                VersionVector::decode(&entry.vector).map_err(|_| corrupt("bad stored vector"))?,
                entry
                    .lamport
                    .checked_add(1)
                    .ok_or(IndexError::Invalid("lamport exhausted"))?,
            ),
            None => (VersionVector::new(), 1),
        };
        let vector = base.with(device, seq);
        if vector.len() > MAX_VECTOR_ENTRIES {
            return Err(IndexError::Invalid("version vector too long"));
        }
        let is_file = draft.kind == IndexKind::File;
        let payload = UpdatePayload {
            protocol_version: PROTOCOL_VERSION,
            team: self.team,
            folder: self.folder,
            origin: device,
            sequence: seq,
            prev_hash,
            op: draft.op,
            path: draft.path.clone(),
            kind: draft.kind,
            size: draft.size,
            mtime_ns: draft.mtime.0,
            file_hash: draft.file_hash.unwrap_or(Hash::ZERO),
            chunk_list_hash: if is_file {
                chunk_list_hash(&draft.chunks)
            } else {
                Hash::ZERO
            },
            lamport,
            vector: vector.clone(),
            flags: draft.flags,
        };
        let signed = sign_update(&payload, signer);
        if decode(&signed.payload).as_ref() != Ok(&payload) {
            return Err(IndexError::Invalid("update is not representable"));
        }
        tx.put_update(
            device,
            seq,
            &StoredUpdate {
                payload: signed.payload.clone(),
                signature: signed.signature,
                payload_hash: payload_hash(&signed.payload),
                path_key: draft.path.key(),
            },
        )?;
        tx.put_entry(
            &IndexEntry {
                path: draft.path,
                kind: draft.kind,
                size: draft.size,
                mtime: draft.mtime,
                file_hash: draft.file_hash,
                chunk_list_hash: is_file.then_some(payload.chunk_list_hash),
                vector: vector.encode(),
                lamport,
                origin: device,
                origin_seq: seq,
                deleted_at: (draft.kind == IndexKind::Tombstone).then(|| self.clock.now()),
                suspect: false,
                file_id: draft.file_id,
            },
            &draft.chunks,
        )?;
        tx.set_meta(meta_keys::LOCAL_SEQ, &seq.to_le_bytes())?;
        Ok(signed)
    }

    fn screen(&self, p: &UpdatePayload, roster: &Roster) -> Option<UpdateReject> {
        if p.team != self.team {
            return Some(UpdateReject::WrongTeam);
        }
        if p.folder != self.folder {
            return Some(UpdateReject::WrongFolder);
        }
        match roster.update_allowed(p.origin, p.folder, p.sequence) {
            Access::Allowed => {}
            Access::UnknownDevice => return Some(UpdateReject::NotInRoster),
            Access::NoGrant => return Some(UpdateReject::NoGrant),
            Access::Revoked => return Some(UpdateReject::RevokedPastCutoff),
        }
        if p.vector.get(p.origin) != p.sequence {
            return Some(UpdateReject::OwnEntryMismatch);
        }
        None
    }

    fn evaluate(&self, r: &ReadTx<'_>, p: &UpdatePayload) -> Result<Eval, IndexError> {
        let last = r.last_update_seq(p.origin)?;
        if p.sequence != last.saturating_add(1) {
            return Ok(Eval::Wait);
        }
        let expected_prev = if last == 0 {
            Hash::ZERO
        } else {
            r.update(p.origin, last)?
                .ok_or_else(|| corrupt("gap in stored updates"))?
                .payload_hash
        };
        if p.prev_hash != expected_prev {
            return Ok(Eval::Reject(UpdateReject::BadPrevHash));
        }
        let key = p.path.key();
        let mut waiting = false;
        for (device, seq) in p.vector.iter().filter(|(d, _)| *d != p.origin) {
            match r.update(device, seq)? {
                None => waiting = true,
                Some(dep) if dep.path_key != key => {
                    return Ok(Eval::Reject(UpdateReject::ForgedVectorEntry { device }));
                }
                Some(_) => {}
            }
        }
        Ok(if waiting { Eval::Wait } else { Eval::Ready })
    }

    fn store(
        &mut self,
        index: &mut Index,
        signed: SignedUpdate,
        payload: UpdatePayload,
        hash: Hash,
    ) -> Result<VerifiedUpdate, IndexError> {
        index.write(|tx| {
            tx.put_update(
                payload.origin,
                payload.sequence,
                &StoredUpdate {
                    payload: signed.payload.clone(),
                    signature: signed.signature,
                    payload_hash: hash,
                    path_key: payload.path.key(),
                },
            )
        })?;
        Ok(VerifiedUpdate {
            payload,
            signed,
            payload_hash: hash,
        })
    }

    fn buffer(&mut self, signed: SignedUpdate, payload: UpdatePayload) -> Accept {
        let origin = payload.origin;
        let entry = Buffered { signed, payload };
        let slot = self.buffers.entry(origin).or_default();
        let bytes: usize = slot.values().map(Buffered::size).sum::<usize>() + entry.size();
        if slot.len() + 1 > self.limits.max_updates || bytes > self.limits.max_bytes {
            self.buffers.remove(&origin);
            return Accept::BufferFull;
        }
        slot.insert(entry.payload.sequence, entry);
        Accept::Buffered
    }

    fn record_equivocation(
        &mut self,
        index: &mut Index,
        first: SignedUpdate,
        second: SignedUpdate,
        seq: u64,
    ) -> Result<(), IndexError> {
        let origin = decode(&first.payload)
            .map_err(|_| corrupt("stored update does not decode"))?
            .origin;
        let proof = StoredEquivocation {
            origin,
            seq,
            payload_a: first.payload,
            sig_a: first.signature,
            payload_b: second.payload,
            sig_b: second.signature,
            seen_at: self.clock.now(),
        };
        index.write(|tx| tx.put_equivocation(&proof))?;
        self.blocked.insert(origin);
        self.buffers.remove(&origin);
        self.alerts
            .push(SecurityAlert::Equivocation { origin, seq });
        Ok(())
    }

    fn drain(&mut self, index: &mut Index, roster: &Roster) -> Result<(), IndexError> {
        loop {
            let mut progressed = false;
            let origins: Vec<DeviceId> = self.buffers.keys().copied().collect();
            for origin in origins {
                loop {
                    let last = index.read(|r| r.last_update_seq(origin))?;
                    let Some(next) = self
                        .buffers
                        .get(&origin)
                        .and_then(|b| b.get(&last.saturating_add(1)))
                    else {
                        break;
                    };
                    let (signed, payload) = (next.signed.clone(), next.payload.clone());
                    if self.blocked.contains(&origin) {
                        break;
                    }
                    let verdict = match self.screen(&payload, roster) {
                        Some(reject) => Eval::Reject(reject),
                        None => index.read(|r| self.evaluate(r, &payload))?,
                    };
                    match verdict {
                        Eval::Wait => break,
                        Eval::Reject(_) => {
                            if let Some(b) = self.buffers.get_mut(&origin) {
                                b.remove(&payload.sequence);
                            }
                        }
                        Eval::Ready => {
                            if let Some(b) = self.buffers.get_mut(&origin) {
                                b.remove(&payload.sequence);
                            }
                            let hash = payload_hash(&signed.payload);
                            let verified = self.store(index, signed, payload, hash)?;
                            self.released.push(verified);
                            progressed = true;
                        }
                    }
                }
                if self.buffers.get(&origin).is_some_and(BTreeMap::is_empty) {
                    self.buffers.remove(&origin);
                }
            }
            if !progressed {
                return Ok(());
            }
        }
    }
}
