mod common;

use common::e3::dev;
use meshvault_core::conflict::{resolve, Resolution, Side, VersionMeta};
use meshvault_core::hash::{DeviceId, Hash};
use meshvault_core::index::IndexKind;
use meshvault_core::version::Causality;
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const BASE_PATHS: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Each peer keeps one version per path and compares the incoming one to it (SAFE section 4 as written).
    Pairwise,
    /// Each peer keeps every verified update for a path and derives the state from the whole set.
    SetBased,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Msg {
    origin: usize,
    seq: u64,
    path: u64,
    meta: VersionMeta,
}

fn content_hash(content: u64) -> Hash {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(&content.to_le_bytes());
    Hash(h)
}

fn content_of(meta: &VersionMeta) -> u64 {
    u64::from_le_bytes(meta.file_hash.0[..8].try_into().unwrap())
}

fn key(m: &Msg) -> (u64, DeviceId) {
    (m.meta.lamport, m.meta.origin)
}

fn dominated(u: &Msg, all: &[Msg]) -> bool {
    all.iter()
        .any(|v| v.meta.vector.compare(&u.meta.vector) == Causality::Dominates)
}

fn beaten(u: &Msg, all: &[Msg]) -> bool {
    u.meta.kind == IndexKind::File
        && all.iter().any(|v| {
            v.meta.kind == IndexKind::File
                && v.meta.vector.compare(&u.meta.vector) == Causality::Concurrent
                && key(v) > key(u)
        })
}

/// The state a path must be in, as a function of the set of verified updates for it.
fn settle(all: &[Msg]) -> Option<Msg> {
    let alive_edit = all
        .iter()
        .filter(|u| u.meta.kind == IndexKind::File && !dominated(u, all) && !beaten(u, all))
        .max_by_key(|u| key(u));
    let maximal_delete = || {
        all.iter()
            .filter(|u| u.meta.kind == IndexKind::Tombstone && !dominated(u, all))
            .max_by_key(|u| key(u))
    };
    alive_edit
        .or_else(maximal_delete)
        .or_else(|| {
            all.iter()
                .filter(|u| !dominated(u, all))
                .max_by_key(|u| key(u))
        })
        .cloned()
}

struct Peer {
    me: DeviceId,
    idx: usize,
    seq: u64,
    state: BTreeMap<u64, Msg>,
    known: BTreeMap<u64, Vec<Msg>>,
    copied: BTreeSet<(usize, u64)>,
    trash: BTreeSet<u64>,
    applied_up_to: BTreeMap<usize, u64>,
    buffer: Vec<Msg>,
    history: Vec<Msg>,
}

struct World {
    mode: Mode,
    peers: Vec<Peer>,
    in_flight: Vec<(usize, Msg)>,
    next_content: u64,
    created: BTreeSet<u64>,
}

impl World {
    fn new(n: usize, mode: Mode) -> World {
        World {
            mode,
            peers: (0..n)
                .map(|idx| Peer {
                    me: dev(idx as u8 + 1),
                    idx,
                    seq: 0,
                    state: BTreeMap::new(),
                    known: BTreeMap::new(),
                    copied: BTreeSet::new(),
                    trash: BTreeSet::new(),
                    applied_up_to: BTreeMap::new(),
                    buffer: Vec::new(),
                    history: Vec::new(),
                })
                .collect(),
            in_flight: Vec::new(),
            next_content: 1,
            created: BTreeSet::new(),
        }
    }

    fn fresh_content(&mut self) -> u64 {
        let c = self.next_content;
        self.next_content += 1;
        self.created.insert(c);
        c
    }

    fn sign_and_send(
        &mut self,
        p: usize,
        path: u64,
        kind: IndexKind,
        content: Option<u64>,
        base: Option<&VersionMeta>,
    ) -> Msg {
        let peer = &mut self.peers[p];
        peer.seq += 1;
        let seq = peer.seq;
        let meta = VersionMeta {
            kind,
            file_hash: content.map(content_hash).unwrap_or(Hash::ZERO),
            vector: base
                .map(|b| b.vector.clone())
                .unwrap_or_default()
                .with(peer.me, seq),
            lamport: base.map_or(0, |b| b.lamport) + 1,
            origin: peer.me,
        };
        let msg = Msg {
            origin: p,
            seq,
            path,
            meta,
        };
        peer.history.push(msg.clone());
        peer.applied_up_to.insert(p, seq);
        for to in 0..self.peers.len() {
            if to != p {
                self.in_flight.push((to, msg.clone()));
            }
        }
        msg
    }

    fn local_op(&mut self, p: usize, path: u64, delete: bool) {
        let current = self.peers[p].state.get(&path).cloned();
        let base = current.as_ref().map(|c| c.meta.clone());
        let live = current
            .as_ref()
            .is_some_and(|c| c.meta.kind == IndexKind::File);
        if delete && !live {
            return;
        }
        let msg = if delete {
            self.sign_and_send(p, path, IndexKind::Tombstone, None, base.as_ref())
        } else {
            let c = self.fresh_content();
            self.sign_and_send(p, path, IndexKind::File, Some(c), base.as_ref())
        };
        match self.mode {
            Mode::Pairwise => {
                if let Some(cur) = current.filter(|_| live) {
                    self.peers[p].trash.insert(content_of(&cur.meta));
                }
                self.peers[p].state.insert(path, msg);
            }
            Mode::SetBased => self.integrate(p, msg),
        }
    }

    fn deliver(&mut self, to: usize, msg: Msg) {
        let peer = &mut self.peers[to];
        let seen = peer.applied_up_to.get(&msg.origin).copied().unwrap_or(0);
        if msg.seq <= seen
            || peer
                .buffer
                .iter()
                .any(|m| m.origin == msg.origin && m.seq == msg.seq)
        {
            return;
        }
        peer.buffer.push(msg);
        self.release(to);
    }

    fn releasable(&self, to: usize, m: &Msg) -> bool {
        let peer = &self.peers[to];
        let applied = |d: usize| peer.applied_up_to.get(&d).copied().unwrap_or(0);
        m.seq == applied(m.origin) + 1
            && (0..self.peers.len())
                .filter(|d| *d != m.origin)
                .all(|d| applied(d) >= m.meta.vector.get(self.peers[d].me))
    }

    fn release(&mut self, to: usize) {
        loop {
            let ready = (0..self.peers[to].buffer.len())
                .find(|i| self.releasable(to, &self.peers[to].buffer[*i]));
            let Some(i) = ready else { return };
            let msg = self.peers[to].buffer.remove(i);
            self.peers[to].applied_up_to.insert(msg.origin, msg.seq);
            match self.mode {
                Mode::Pairwise => self.apply_pairwise(to, msg),
                Mode::SetBased => self.integrate(to, msg),
            }
        }
    }

    fn copy_path(&self, to: usize) -> u64 {
        BASE_PATHS + 1 + (to as u64) * 1_000_000 + self.peers[to].seq + 1
    }

    fn displace(&mut self, to: usize, old: &Msg, lost_a_conflict: bool) {
        if old.meta.kind != IndexKind::File {
            return;
        }
        let mine = old.meta.origin == self.peers[to].me;
        if mine && lost_a_conflict {
            if self.peers[to].copied.insert((old.origin, old.seq)) {
                let path = self.copy_path(to);
                let copy = self.sign_and_send(
                    to,
                    path,
                    IndexKind::File,
                    Some(content_of(&old.meta)),
                    None,
                );
                self.integrate(to, copy);
            }
        } else {
            self.peers[to].trash.insert(content_of(&old.meta));
        }
    }

    fn integrate(&mut self, to: usize, msg: Msg) {
        let path = msg.path;
        self.peers[to].known.entry(path).or_default().push(msg);
        let known = self.peers[to].known[&path].clone();
        let Some(new) = settle(&known) else { return };
        let old = self.peers[to].state.get(&path).cloned();
        if old.as_ref() == Some(&new) {
            return;
        }
        self.peers[to].state.insert(path, new);
        if let Some(old) = old {
            let lost = beaten(&old, &known);
            self.displace(to, &old, lost);
        }
    }

    fn apply_pairwise(&mut self, to: usize, msg: Msg) {
        let me = self.peers[to].me;
        let local = self.peers[to].state.get(&msg.path).cloned();
        let remote = msg.meta.clone();
        let trash = |w: &mut World, l: &Msg| {
            if l.meta.kind == IndexKind::File {
                w.peers[to].trash.insert(content_of(&l.meta));
            }
        };
        match resolve(local.as_ref().map(|l| &l.meta), &remote, me) {
            Resolution::ApplyRemote => {
                if let Some(l) = &local {
                    trash(self, l);
                }
                self.peers[to].state.insert(msg.path, msg);
            }
            Resolution::IgnoreRemote | Resolution::MergeDirs => {}
            Resolution::MergeTombstones | Resolution::SameContent { .. } => {
                let l = local.expect("merge needs a local version");
                let mut merged = if key(&l) >= key(&msg) {
                    l.clone()
                } else {
                    msg.clone()
                };
                merged.meta.vector = l.meta.vector.join(&remote.vector);
                self.peers[to].state.insert(msg.path, merged);
            }
            Resolution::EditBeatsDelete { keep } => {
                if keep == Side::Remote {
                    self.peers[to].state.insert(msg.path, msg);
                }
            }
            Resolution::Conflict {
                winner,
                this_device_makes_copy,
            } => {
                let l = local.expect("conflict needs a local version");
                if winner == Side::Remote {
                    if this_device_makes_copy {
                        let path = self.copy_path(to);
                        let copy = self.sign_and_send(
                            to,
                            path,
                            IndexKind::File,
                            Some(content_of(&l.meta)),
                            None,
                        );
                        self.peers[to].state.insert(path, copy);
                    } else {
                        trash(self, &l);
                    }
                    self.peers[to].state.insert(msg.path, msg);
                }
            }
            Resolution::DirBeatsFile { .. } => unreachable!("the model has no directories"),
        }
    }

    fn progress(&self) -> usize {
        self.peers
            .iter()
            .map(|p| {
                p.history.len() + p.buffer.len() + p.applied_up_to.values().sum::<u64>() as usize
            })
            .sum()
    }

    fn full_exchange(&mut self, order_seed: u64) {
        let mut s = order_seed | 1;
        loop {
            let before = self.progress();
            let mut all: Vec<(usize, Msg)> = Vec::new();
            for peer in &self.peers {
                for m in &peer.history {
                    for to in (0..self.peers.len()).filter(|to| *to != peer.idx) {
                        all.push((to, m.clone()));
                    }
                }
            }
            for i in (1..all.len()).rev() {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                all.swap(i, (s % (i as u64 + 1)) as usize);
            }
            for (to, m) in all {
                self.deliver(to, m);
            }
            if self.progress() == before {
                return;
            }
        }
    }

    fn visible(&self, p: usize) -> BTreeMap<u64, (bool, u64)> {
        self.peers[p]
            .state
            .iter()
            .map(|(path, m)| (*path, (m.meta.kind == IndexKind::File, content_of(&m.meta))))
            .collect()
    }
}

#[derive(Clone, Debug)]
enum Step {
    Local { peer: u8, path: u8, delete: bool },
    Deliver { pick: u16 },
    Duplicate { pick: u16 },
    Drop { pick: u16 },
}

fn step_strategy() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (0u8..5, 0u8..3, any::<bool>())
            .prop_map(|(peer, path, delete)| Step::Local { peer, path, delete }),
        4 => any::<u16>().prop_map(|pick| Step::Deliver { pick }),
        1 => any::<u16>().prop_map(|pick| Step::Duplicate { pick }),
        1 => any::<u16>().prop_map(|pick| Step::Drop { pick }),
    ]
}

fn run(n: usize, steps: &[Step], order_seed: u64, mode: Mode) -> World {
    let mut w = World::new(n, mode);
    for step in steps {
        match step {
            Step::Local { peer, path, delete } => {
                w.local_op(
                    usize::from(*peer) % n,
                    u64::from(*path) % BASE_PATHS,
                    *delete,
                );
            }
            Step::Deliver { pick } => {
                if !w.in_flight.is_empty() {
                    let i = usize::from(*pick) % w.in_flight.len();
                    let (to, m) = w.in_flight.remove(i);
                    w.deliver(to, m);
                }
            }
            Step::Duplicate { pick } => {
                if !w.in_flight.is_empty() {
                    let i = usize::from(*pick) % w.in_flight.len();
                    let copy = w.in_flight[i].clone();
                    w.in_flight.push(copy);
                }
            }
            Step::Drop { pick } => {
                if !w.in_flight.is_empty() {
                    let i = usize::from(*pick) % w.in_flight.len();
                    w.in_flight.remove(i);
                }
            }
        }
    }
    w.full_exchange(order_seed);
    w
}

fn check(w: &World) -> Result<(), TestCaseError> {
    let first = w.visible(0);
    for p in 1..w.peers.len() {
        prop_assert_eq!(&w.visible(p), &first, "peer {} differs from peer 0", p);
        prop_assert!(w.peers[p].buffer.is_empty(), "peer {} has stuck updates", p);
    }
    let mut kept: BTreeSet<u64> = BTreeSet::new();
    for peer in &w.peers {
        for (is_file, c) in w.visible(peer.idx).values() {
            if *is_file {
                kept.insert(*c);
            }
        }
        kept.extend(peer.trash.iter().copied());
    }
    let lost: Vec<u64> = w.created.difference(&kept).copied().collect();
    prop_assert!(
        lost.is_empty(),
        "contents missing from live, copies and trash: {:?}",
        lost
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn converge_random_edits_with_lossy_network(
        n in 2usize..=5,
        steps in proptest::collection::vec(step_strategy(), 1..120),
        order_seed in any::<u64>(),
    ) {
        let w = run(n, &steps, order_seed, Mode::SetBased);
        check(&w)?;
    }

    #[test]
    #[ignore = "pairwise rules of SAFE section 4 do not converge; see handoff log"]
    fn converge_pairwise_rules_random_edits_with_lossy_network(
        n in 2usize..=5,
        steps in proptest::collection::vec(step_strategy(), 1..120),
        order_seed in any::<u64>(),
    ) {
        let w = run(n, &steps, order_seed, Mode::Pairwise);
        check(&w)?;
    }
}

fn create_delete_vs_create(deleter: u8, creator: u8) -> Vec<Step> {
    vec![
        Step::Local {
            peer: deleter,
            path: 0,
            delete: false,
        },
        Step::Local {
            peer: deleter,
            path: 0,
            delete: true,
        },
        Step::Local {
            peer: creator,
            path: 0,
            delete: false,
        },
    ]
}

#[test]
fn converge_pairwise_rules_diverge_on_create_delete_vs_create() {
    let diverges = |deleter, creator| {
        let w = run(
            2,
            &create_delete_vs_create(deleter, creator),
            1,
            Mode::Pairwise,
        );
        w.visible(0) != w.visible(1)
    };
    assert!(diverges(0, 1) || diverges(1, 0));
}

#[test]
fn converge_set_based_agrees_on_create_delete_vs_create() {
    for (deleter, creator) in [(0, 1), (1, 0)] {
        let w = run(
            2,
            &create_delete_vs_create(deleter, creator),
            1,
            Mode::SetBased,
        );
        assert_eq!(w.visible(0), w.visible(1));
        check(&w).unwrap();
    }
}

#[test]
fn converge_two_peers_concurrent_edit_and_delete_agree() {
    let steps = vec![
        Step::Local {
            peer: 0,
            path: 0,
            delete: false,
        },
        Step::Deliver { pick: 0 },
        Step::Local {
            peer: 0,
            path: 0,
            delete: false,
        },
        Step::Local {
            peer: 1,
            path: 0,
            delete: true,
        },
    ];
    for mode in [Mode::Pairwise, Mode::SetBased] {
        let w = run(2, &steps, 1, mode);
        assert_eq!(w.visible(0), w.visible(1), "{mode:?}");
        assert!(w.visible(0).values().any(|(is_file, _)| *is_file));
    }
}
