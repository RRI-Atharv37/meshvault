//! Version vectors: which updates a version of a path has seen.

use crate::hash::DeviceId;
use crate::update::codec::{DecodeError, Reader};
use std::collections::BTreeMap;

/// Most entries a vector may carry on the wire.
pub const MAX_VECTOR_ENTRIES: usize = 1024;

/// How two versions relate in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Causality {
    /// Both have seen the same updates.
    Equal,
    /// `self` has seen everything `other` has, and more.
    Dominates,
    /// `other` has seen everything `self` has, and more.
    DominatedBy,
    /// Each has seen something the other has not.
    Concurrent,
}

/// A map from device to the sequence of that device's latest update this version contains.
///
/// A missing device counts as 0; sequences start at 1, so 0 entries are never stored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VersionVector(BTreeMap<DeviceId, u64>);

impl VersionVector {
    /// An empty vector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a vector; a repeated device keeps its highest sequence, and 0 entries are dropped.
    pub fn from_entries(entries: impl IntoIterator<Item = (DeviceId, u64)>) -> Self {
        let mut map = BTreeMap::new();
        for (device, seq) in entries {
            if seq > 0 {
                let slot = map.entry(device).or_insert(0);
                *slot = (*slot).max(seq);
            }
        }
        VersionVector(map)
    }

    /// The sequence recorded for `device`, or 0.
    pub fn get(&self, device: DeviceId) -> u64 {
        self.0.get(&device).copied().unwrap_or(0)
    }

    /// A copy with `device` set to `seq`.
    pub fn with(&self, device: DeviceId, seq: u64) -> Self {
        let mut map = self.0.clone();
        if seq > 0 {
            map.insert(device, seq);
        } else {
            map.remove(&device);
        }
        VersionVector(map)
    }

    /// The entries in device order.
    pub fn iter(&self) -> impl Iterator<Item = (DeviceId, u64)> + '_ {
        self.0.iter().map(|(d, s)| (*d, *s))
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no entries.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Relates `self` to `other`.
    pub fn compare(&self, other: &Self) -> Causality {
        let (mut ahead, mut behind) = (false, false);
        for (device, seq) in &self.0 {
            match seq.cmp(&other.get(*device)) {
                std::cmp::Ordering::Greater => ahead = true,
                std::cmp::Ordering::Less => behind = true,
                std::cmp::Ordering::Equal => {}
            }
        }
        if other.0.keys().any(|d| !self.0.contains_key(d)) {
            behind = true;
        }
        match (ahead, behind) {
            (false, false) => Causality::Equal,
            (true, false) => Causality::Dominates,
            (false, true) => Causality::DominatedBy,
            (true, true) => Causality::Concurrent,
        }
    }

    /// The entry-wise maximum.
    pub fn join(&self, other: &Self) -> Self {
        let mut map = self.0.clone();
        for (device, seq) in &other.0 {
            let slot = map.entry(*device).or_insert(0);
            *slot = (*slot).max(*seq);
        }
        VersionVector(map)
    }

    /// Canonical bytes: `u16` count, then `(device, u64)` entries sorted by device, little endian.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.0.len() * 40);
        self.encode_into(&mut out);
        out
    }

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        let count = self.0.len().min(MAX_VECTOR_ENTRIES);
        out.extend_from_slice(&u16::try_from(count).unwrap_or(u16::MAX).to_le_bytes());
        for (device, seq) in self.0.iter().take(count) {
            out.extend_from_slice(&device.0);
            out.extend_from_slice(&seq.to_le_bytes());
        }
    }

    /// Parses [`encode`](Self::encode) output; anything non-canonical is an error.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let v = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(v)
    }

    pub(crate) fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let count = usize::from(r.u16()?);
        if count > MAX_VECTOR_ENTRIES {
            return Err(DecodeError::VectorTooLong);
        }
        let mut map = BTreeMap::new();
        let mut previous: Option<DeviceId> = None;
        for _ in 0..count {
            let device = DeviceId(r.array()?);
            let seq = r.u64()?;
            if seq == 0 {
                return Err(DecodeError::NonCanonical);
            }
            match previous {
                Some(p) if p == device => return Err(DecodeError::VectorDuplicate),
                Some(p) if p > device => return Err(DecodeError::VectorUnsorted),
                _ => {}
            }
            previous = Some(device);
            map.insert(device, seq);
        }
        Ok(VersionVector(map))
    }
}
