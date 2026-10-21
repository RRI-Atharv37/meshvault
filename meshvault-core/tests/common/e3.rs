use super::{p, UID};
use meshvault_core::hash::{hash_bytes, DeviceId, FolderUid, Hash, TeamId};
use meshvault_core::index::{Index, IndexKind};
use meshvault_core::time::{FakeClock, Timestamp};
use meshvault_core::trust::{sign_roster, DeviceCert, Grant, Role, Roster, SignedRoster};
use meshvault_core::update::{
    encode, sign_update, KeySigner, SignedUpdate, Signer, UpdateLog, UpdateOp, UpdatePayload,
    PROTOCOL_VERSION,
};
use meshvault_core::version::VersionVector;
use std::sync::Arc;

pub const TEAM: TeamId = TeamId([2; 16]);

pub fn key(n: u8) -> KeySigner {
    KeySigner::from_seed([n; 32])
}

pub fn dev(n: u8) -> DeviceId {
    key(n).device()
}

pub fn vv(entries: &[(DeviceId, u64)]) -> VersionVector {
    VersionVector::from_entries(entries.iter().copied())
}

pub fn cert(s: &KeySigner, role: Role, issued_in: u64) -> DeviceCert {
    DeviceCert {
        device: s.device(),
        name: format!("dev-{}", s.device()),
        role,
        issued_in,
    }
}

pub fn roster(version: u64, admin: &KeySigner, members: &[&KeySigner]) -> Roster {
    let mut certs = vec![cert(admin, Role::Admin, 1)];
    certs.extend(members.iter().map(|m| cert(m, Role::Member, 1)));
    certs.sort_by_key(|c| c.device);
    let mut devices: Vec<DeviceId> = certs.iter().map(|c| c.device).collect();
    devices.sort();
    Roster {
        team: TEAM,
        version,
        admin: admin.device(),
        certs,
        grants: vec![Grant {
            folder: UID,
            devices,
        }],
        revocations: Vec::new(),
        handover: None,
    }
}

pub fn signed(r: &Roster, by: &KeySigner) -> SignedRoster {
    sign_roster(r, by).unwrap()
}

pub fn payload(
    origin: DeviceId,
    seq: u64,
    prev: Hash,
    path: &str,
    vector: VersionVector,
) -> UpdatePayload {
    UpdatePayload {
        protocol_version: PROTOCOL_VERSION,
        team: TEAM,
        folder: UID,
        origin,
        sequence: seq,
        prev_hash: prev,
        op: UpdateOp::ModifyFile,
        path: p(path),
        kind: IndexKind::File,
        size: 10,
        mtime_ns: 1_700_000_000_000_000_000,
        file_hash: hash_bytes(format!("{path}{seq}").as_bytes()),
        chunk_list_hash: hash_bytes(b"chunks"),
        lamport: seq,
        vector,
        flags: 0,
    }
}

pub fn sign(p: &UpdatePayload, by: &dyn Signer) -> SignedUpdate {
    sign_update(p, by)
}

pub fn payload_hash(p: &UpdatePayload) -> Hash {
    hash_bytes(&encode(p))
}

pub struct Origin {
    pub signer: KeySigner,
    pub seq: u64,
    pub prev: Hash,
}

impl Origin {
    pub fn new(n: u8) -> Origin {
        Origin {
            signer: key(n),
            seq: 0,
            prev: Hash::ZERO,
        }
    }

    pub fn device(&self) -> DeviceId {
        self.signer.device()
    }

    pub fn next_payload(&self, path: &str, deps: &[(DeviceId, u64)]) -> UpdatePayload {
        let seq = self.seq + 1;
        let mut entries = deps.to_vec();
        entries.push((self.device(), seq));
        payload(self.device(), seq, self.prev, path, vv(&entries))
    }

    pub fn advance(&mut self, p: &UpdatePayload) -> SignedUpdate {
        let s = sign(p, &self.signer);
        self.seq = p.sequence;
        self.prev = payload_hash(p);
        s
    }

    pub fn next(&mut self, path: &str, deps: &[(DeviceId, u64)]) -> SignedUpdate {
        let p = self.next_payload(path, deps);
        self.advance(&p)
    }
}

pub struct Env {
    pub dir: tempfile::TempDir,
    pub index: Index,
    pub log: UpdateLog,
    pub clock: Arc<FakeClock>,
}

impl Env {
    pub fn clock_now(&self) -> Timestamp {
        meshvault_core::time::Clock::now(self.clock.as_ref())
    }
}

pub const START: Timestamp = Timestamp(1_800_000_000_000_000_000);

pub fn env(local: &KeySigner) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let index = Index::create(&dir.path().join("index"), UID, TEAM, local.device()).unwrap();
    let clock = Arc::new(FakeClock::new(START));
    let log = UpdateLog::new(&index, clock.clone()).unwrap();
    Env {
        dir,
        index,
        log,
        clock,
    }
}

pub fn other_folder() -> FolderUid {
    FolderUid([0x77; 16])
}
