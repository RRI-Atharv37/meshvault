use super::e3::{dev, key, TEAM};
use super::{p, START, UID};
use meshvault_core::apply::{
    ensure_meta_dirs, temp_path, trash_dir, trash_path, ApplyCtx, ApplyError, ApplyOutcome,
    ApplyRequest,
};
use meshvault_core::chunk::ChunkRef;
use meshvault_core::fs::{Fs, FsError, SimFs};
use meshvault_core::hash::{hash_bytes, Hash};
use meshvault_core::index::{Index, IndexEntry, IndexKind};
use meshvault_core::journal::{Journal, NewVersion, OpId};
use meshvault_core::path::RelPath;
use meshvault_core::recover::{recover, RecoveryReport};
use meshvault_core::time::{Clock, FakeClock, Timestamp};
use meshvault_core::update::{KeySigner, UpdateLog};
use meshvault_core::version::VersionVector;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

pub fn op(n: u8) -> OpId {
    OpId([n; 16])
}

pub struct Rig {
    pub clock: Arc<FakeClock>,
    pub fs: SimFs,
    pub index: Index,
    pub signer: KeySigner,
    pub log: UpdateLog,
    pub dir: tempfile::TempDir,
}

impl Rig {
    pub fn new() -> Rig {
        let clock = Arc::new(FakeClock::new(START));
        let fs = SimFs::new(clock.clone());
        let signer = key(1);
        let dir = tempfile::tempdir().unwrap();
        let index = Index::create(&dir.path().join("index"), UID, TEAM, signer.device()).unwrap();
        let log = UpdateLog::new(&index, clock.clone()).unwrap();
        Rig {
            clock,
            fs,
            index,
            signer,
            log,
            dir,
        }
    }

    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    pub fn advance(&self, d: Duration) {
        self.clock.advance(d);
    }

    pub fn arc_fs(&self) -> Arc<dyn Fs> {
        Arc::new(self.fs.clone())
    }

    pub fn stage_temp(&self, id: OpId, data: &[u8]) {
        ensure_meta_dirs(&self.fs).unwrap();
        let mut w = self.fs.create_new(&temp_path(id)).unwrap();
        std::io::Write::write_all(&mut w, data).unwrap();
        w.flush_durable().unwrap();
    }

    pub fn put_current(&mut self, path: &str, data: &[u8]) {
        self.fs.put_file(&p(path), data);
        let e = entry(path, data, 1, 3);
        self.index
            .write(|w| w.put_entry(&e, &chunks_of(data)))
            .unwrap();
    }

    pub fn with_ctx<T>(&mut self, f: impl FnOnce(&mut ApplyCtx<'_>) -> T) -> T {
        let (journal, _) = Journal::open(self.arc_fs()).unwrap();
        let fs = self.arc_fs();
        let mut ctx = ApplyCtx::new(
            fs,
            &mut self.index,
            journal,
            self.clock.as_ref(),
            &self.signer,
            &mut self.log,
        );
        f(&mut ctx)
    }

    fn with_ctx_checked<T>(
        &mut self,
        f: impl FnOnce(&mut ApplyCtx<'_>) -> T,
    ) -> Result<T, meshvault_core::journal::JournalError> {
        let (journal, _) = Journal::open(self.arc_fs())?;
        let fs = self.arc_fs();
        let mut ctx = ApplyCtx::new(
            fs,
            &mut self.index,
            journal,
            self.clock.as_ref(),
            &self.signer,
            &mut self.log,
        );
        Ok(f(&mut ctx))
    }

    pub fn apply(&mut self, req: ApplyRequest) -> Result<ApplyOutcome, ApplyError> {
        self.with_ctx_checked(|ctx| meshvault_core::apply::apply(req, ctx))?
    }

    pub fn recover(&mut self) -> RecoveryReport {
        self.with_ctx(recover).unwrap()
    }

    pub fn try_recover(&mut self) -> Result<RecoveryReport, meshvault_core::recover::RecoverError> {
        self.with_ctx_checked(recover)
            .map_err(|e| meshvault_core::recover::RecoverError::Apply(e.into()))?
    }

    pub fn crash_in(&self, calls_from_now: u64) {
        let at = self.fs.call_count() + 1 + calls_from_now;
        self.fs.set_fault_plan(meshvault_core::fs::FaultPlan {
            crash_at_call: Some(at),
            ..Default::default()
        });
    }

    pub fn no_faults(&self) {
        self.fs.set_fault_plan(Default::default());
    }

    pub fn entry(&self, path: &str) -> Option<IndexEntry> {
        let key = p(path).key();
        self.index.read(|r| r.entry(&key).unwrap())
    }

    pub fn index_hash(&self, path: &str) -> Option<Hash> {
        self.entry(path)
            .filter(|e| e.kind == IndexKind::File)
            .and_then(|e| e.file_hash)
    }

    pub fn trash_rows(&self) -> Vec<meshvault_core::index::TrashRow> {
        self.index.read(|r| r.trash_rows().unwrap())
    }

    pub fn open_ops(&self) -> usize {
        Journal::open(self.arc_fs()).unwrap().1.len()
    }

    pub fn file_hash(&self, path: &RelPath) -> Option<Hash> {
        self.fs.read_file(path).map(|d| hash_bytes(&d))
    }

    pub fn trash_files(&self) -> Vec<(String, Hash)> {
        let Ok(list) = self.fs.read_dir(Some(&trash_dir())) else {
            return Vec::new();
        };
        let mut out: Vec<(String, Hash)> = list
            .into_iter()
            .filter_map(|e| {
                let h = self.file_hash(&trash_path(&e.name).unwrap())?;
                Some((e.name, h))
            })
            .collect();
        out.sort();
        out
    }

    pub fn temp_exists(&self, id: OpId) -> bool {
        self.fs.read_file(&temp_path(id)).is_some()
    }

    /// Every regular file's content hash outside the temp directory, with where it lives.
    pub fn kept_hashes(&self) -> BTreeSet<Hash> {
        let mut out = BTreeSet::new();
        let mut stack: Vec<Option<RelPath>> = vec![None];
        while let Some(dir) = stack.pop() {
            let Ok(list) = self.fs.read_dir(dir.as_ref()) else {
                continue;
            };
            for e in list {
                let path = match &dir {
                    None => RelPath::parse(&e.name),
                    Some(d) => d.join(&e.name),
                };
                let path = match path {
                    Ok(path) => path,
                    Err(_) => {
                        if e.name == ".meshvault" {
                            stack.push(Some(meshvault_core::apply::meta_root()));
                        }
                        continue;
                    }
                };
                if path == meshvault_core::apply::temp_dir() {
                    continue;
                }
                match e.kind {
                    meshvault_core::fs::EntryKind::Dir => stack.push(Some(path)),
                    meshvault_core::fs::EntryKind::File => {
                        if let Some(h) = self.file_hash(&path) {
                            out.insert(h);
                        }
                    }
                    _ => {}
                }
            }
        }
        out
    }

    /// F3: whatever the index says a file is, the file is there with those bytes.
    pub fn assert_index_matches_disk(&self) {
        let entries = self.index.read(|r| r.entries().unwrap());
        for e in entries {
            match e.kind {
                IndexKind::File => assert_eq!(
                    self.file_hash(&e.path),
                    e.file_hash,
                    "F3: index says {} is {:?}",
                    e.path,
                    e.file_hash
                ),
                IndexKind::Tombstone => assert!(
                    self.fs.read_file(&e.path).is_none(),
                    "tombstone but {} exists",
                    e.path
                ),
                IndexKind::Dir => {}
            }
        }
    }

    /// Every trashed file has a row with its real hash.
    pub fn assert_trash_consistent(&self) {
        let rows = self.trash_rows();
        for (name, hash) in self.trash_files() {
            assert!(
                rows.iter().any(|r| r.name == name && r.file_hash == hash),
                "trash file {name} has no matching row"
            );
        }
    }
}

pub fn chunks_of(data: &[u8]) -> Vec<ChunkRef> {
    vec![ChunkRef {
        offset: 0,
        len: data.len() as u32,
        hash: hash_bytes(data),
    }]
}

pub fn entry(path: &str, data: &[u8], seq: u64, lamport: u64) -> IndexEntry {
    IndexEntry {
        path: p(path),
        kind: IndexKind::File,
        size: data.len() as u64,
        mtime: START,
        file_hash: Some(hash_bytes(data)),
        chunk_list_hash: Some(hash_bytes(b"chunks")),
        vector: VersionVector::new().with(dev(2), seq).encode(),
        lamport,
        origin: dev(2),
        origin_seq: seq,
        deleted_at: None,
        suspect: false,
        file_id: None,
    }
}

pub fn new_version(path: &str, data: &[u8]) -> NewVersion {
    NewVersion {
        entry: entry(path, data, 9, 10),
        chunks: chunks_of(data),
    }
}

pub fn tombstone_version(path: &str, at: Timestamp) -> NewVersion {
    NewVersion {
        entry: IndexEntry {
            path: p(path),
            kind: IndexKind::Tombstone,
            size: 0,
            mtime: at,
            file_hash: None,
            chunk_list_hash: None,
            vector: VersionVector::new().with(dev(2), 9).encode(),
            lamport: 10,
            origin: dev(2),
            origin_seq: 9,
            deleted_at: Some(at),
            suspect: false,
            file_id: None,
        },
        chunks: Vec::new(),
    }
}

pub fn install_req(
    rig: &Rig,
    id: OpId,
    path: &str,
    old: Option<&[u8]>,
    new: &[u8],
) -> ApplyRequest {
    let _ = rig;
    ApplyRequest::install(id, p(path), old.map(hash_bytes), new_version(path, new))
}

pub fn delete_req(rig: &Rig, id: OpId, path: &str, old: &[u8]) -> ApplyRequest {
    ApplyRequest::delete(
        id,
        p(path),
        hash_bytes(old),
        tombstone_version(path, rig.now()),
    )
}

pub fn is_crash(r: &Result<ApplyOutcome, ApplyError>) -> bool {
    matches!(
        r,
        Err(ApplyError::Fs(FsError::Crashed))
            | Err(ApplyError::Journal(
                meshvault_core::journal::JournalError::Io(FsError::Crashed)
            ))
    )
}
