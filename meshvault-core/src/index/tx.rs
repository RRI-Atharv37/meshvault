//! Read and write transactions on the index.

use super::{
    HoldRow, IndexEntry, IndexError, IndexKind, StoredEquivocation, StoredUpdate, TrashRow,
};
use crate::chunk::ChunkRef;
use crate::hash::{DeviceId, Hash};
use crate::journal::OpId;
use crate::path::{PathKey, RelPath};
use crate::time::Timestamp;
use rusqlite::{params, OptionalExtension, Row};

/// A read-only view of the index.
pub struct ReadTx<'a> {
    pub(super) conn: &'a rusqlite::Connection,
}

const ENTRY_COLUMNS: &str = "path, kind, size, mtime_ns, file_hash, chunk_list_hash, vector, \
     lamport, origin, origin_seq, deleted_at, suspect, file_id";

fn corrupt(what: &str) -> IndexError {
    IndexError::Corrupt(what.to_string())
}

fn to_i64(v: u64, what: &str) -> Result<i64, IndexError> {
    i64::try_from(v).map_err(|_| IndexError::Sqlite(format!("{what} out of range")))
}

fn to_u64(v: i64, what: &str) -> Result<u64, IndexError> {
    u64::try_from(v).map_err(|_| corrupt(what))
}

fn hash_from(blob: Vec<u8>) -> Result<Hash, IndexError> {
    <[u8; 32]>::try_from(blob)
        .map(Hash)
        .map_err(|_| corrupt("bad hash length"))
}

fn decode_entry(row: &Row<'_>) -> Result<IndexEntry, IndexError> {
    let path: String = row.get(0)?;
    let kind = match row.get::<_, i64>(1)? {
        0 => IndexKind::File,
        1 => IndexKind::Dir,
        2 => IndexKind::Tombstone,
        _ => return Err(corrupt("unknown entry kind")),
    };
    let optional_hash = |idx: usize| -> Result<Option<Hash>, IndexError> {
        row.get::<_, Option<Vec<u8>>>(idx)?
            .map(hash_from)
            .transpose()
    };
    let origin: Vec<u8> = row.get(8)?;
    let file_id = row
        .get::<_, Option<Vec<u8>>>(12)?
        .map(|b| <[u8; 16]>::try_from(b).map(u128::from_le_bytes))
        .transpose()
        .map_err(|_| corrupt("bad file id length"))?;
    Ok(IndexEntry {
        path: RelPath::parse(&path).map_err(|_| corrupt("invalid path in index"))?,
        kind,
        size: to_u64(row.get::<_, Option<i64>>(2)?.unwrap_or(0), "negative size")?,
        mtime: Timestamp(row.get::<_, Option<i64>>(3)?.unwrap_or(0)),
        file_hash: optional_hash(4)?,
        chunk_list_hash: optional_hash(5)?,
        vector: row.get(6)?,
        lamport: to_u64(row.get(7)?, "negative lamport")?,
        origin: DeviceId(<[u8; 32]>::try_from(origin).map_err(|_| corrupt("bad device id"))?),
        origin_seq: to_u64(row.get(9)?, "negative sequence")?,
        deleted_at: row.get::<_, Option<i64>>(10)?.map(Timestamp),
        suspect: row.get::<_, i64>(11)? != 0,
        file_id,
    })
}

fn decode_trash(row: &Row<'_>) -> Result<TrashRow, IndexError> {
    let op: Vec<u8> = row.get(5)?;
    Ok(TrashRow {
        name: row.get(0)?,
        orig_path: RelPath::parse(&row.get::<_, String>(1)?)
            .map_err(|_| corrupt("invalid path in trash row"))?,
        file_hash: hash_from(row.get(2)?)?,
        size: to_u64(row.get(3)?, "negative size")?,
        deleted_at: Timestamp(row.get(4)?),
        op_id: OpId(<[u8; 16]>::try_from(op).map_err(|_| corrupt("bad op id"))?),
    })
}

fn decode_hold(row: &Row<'_>) -> Result<HoldRow, IndexError> {
    let id: Vec<u8> = row.get(0)?;
    let origin = row
        .get::<_, Option<Vec<u8>>>(2)?
        .map(|b| <[u8; 32]>::try_from(b).map(DeviceId))
        .transpose()
        .map_err(|_| corrupt("bad device id"))?;
    Ok(HoldRow {
        batch_id: <[u8; 16]>::try_from(id).map_err(|_| corrupt("bad batch id"))?,
        direction: u8::try_from(row.get::<_, i64>(1)?).map_err(|_| corrupt("bad direction"))?,
        origin,
        path_set_hash: hash_from(row.get(3)?)?,
        deletes: to_u64(row.get(4)?, "negative count")?,
        overwrites: to_u64(row.get(5)?, "negative count")?,
        created_at: Timestamp(row.get(6)?),
        items: row.get(7)?,
    })
}

impl ReadTx<'_> {
    /// A `meta` value.
    pub fn meta(&self, key: &str) -> Result<Option<Vec<u8>>, IndexError> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// One path's row.
    pub fn entry(&self, key: &PathKey) -> Result<Option<IndexEntry>, IndexError> {
        let sql = format!("SELECT {ENTRY_COLUMNS} FROM entries WHERE key = ?1");
        self.conn
            .query_row(&sql, [key.as_str()], |r| Ok(decode_entry(r)))
            .optional()?
            .transpose()
    }

    /// One path's chunks in order.
    pub fn chunks(&self, key: &PathKey) -> Result<Vec<ChunkRef>, IndexError> {
        let mut stmt = self
            .conn
            .prepare("SELECT offset, len, hash FROM chunks WHERE key = ?1 ORDER BY idx")?;
        let rows = stmt.query_map([key.as_str()], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (offset, len, hash) = row?;
            Ok(ChunkRef {
                offset: to_u64(offset, "negative chunk offset")?,
                len: u32::try_from(len).map_err(|_| corrupt("bad chunk length"))?,
                hash: hash_from(hash)?,
            })
        })
        .collect()
    }

    /// Every row, ordered by key.
    pub fn entries(&self) -> Result<Vec<IndexEntry>, IndexError> {
        let sql = format!("SELECT {ENTRY_COLUMNS} FROM entries ORDER BY key");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| Ok(decode_entry(r)))?;
        rows.map(|row| row?).collect()
    }

    /// The signed update stored for `(origin, seq)`.
    pub fn update(&self, origin: DeviceId, seq: u64) -> Result<Option<StoredUpdate>, IndexError> {
        self.conn
            .query_row(
                "SELECT payload, signature, payload_hash, path_key FROM updates                  WHERE origin = ?1 AND seq = ?2",
                params![origin.0.to_vec(), to_i64(seq, "sequence")?],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?
            .map(|(payload, signature, payload_hash, path_key)| {
                Ok(StoredUpdate {
                    payload,
                    signature: <[u8; 64]>::try_from(signature)
                        .map_err(|_| corrupt("bad signature length"))?,
                    payload_hash: hash_from(payload_hash)?,
                    path_key: PathKey::from_stored(path_key),
                })
            })
            .transpose()
    }

    /// Every stored update for one path, oldest first.
    pub fn updates_for_path(
        &self,
        key: &PathKey,
    ) -> Result<Vec<(DeviceId, u64, Vec<u8>)>, IndexError> {
        let mut stmt = self.conn.prepare(
            "SELECT origin, seq, payload FROM updates WHERE path_key = ?1 ORDER BY rowid",
        )?;
        let rows = stmt.query_map([key.as_str()], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (origin, seq, payload) = row?;
            Ok((
                DeviceId(<[u8; 32]>::try_from(origin).map_err(|_| corrupt("bad device id"))?),
                to_u64(seq, "negative sequence")?,
                payload,
            ))
        })
        .collect()
    }

    /// How many live files (not directories, not tombstones) the index records.
    pub fn live_file_count(&self) -> Result<u64, IndexError> {
        let n: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM entries WHERE kind = 0", [], |r| {
                    r.get(0)
                })?;
        to_u64(n, "negative count")
    }

    /// The live files at or under `key`.
    pub fn live_files_under(&self, key: &PathKey) -> Result<Vec<RelPath>, IndexError> {
        let prefix = format!("{}/", key.as_str());
        let mut stmt = self.conn.prepare(
            "SELECT path FROM entries WHERE kind = 0 AND (key = ?1 OR substr(key, 1, ?2) = ?3)",
        )?;
        let rows = stmt.query_map(
            params![key.as_str(), prefix.chars().count() as i64, prefix],
            |r| r.get::<_, String>(0),
        )?;
        rows.map(|p| RelPath::parse(&p?).map_err(|_| corrupt("invalid path in index")))
            .collect()
    }

    /// One trash row.
    pub fn trash_row(&self, name: &str) -> Result<Option<TrashRow>, IndexError> {
        self.conn
            .query_row(
                "SELECT name, orig_path, file_hash, size, deleted_at, op_id FROM trash WHERE name = ?1",
                [name],
                |r| Ok(decode_trash(r)),
            )
            .optional()?
            .transpose()
    }

    /// Every trash row, ordered by name.
    pub fn trash_rows(&self) -> Result<Vec<TrashRow>, IndexError> {
        let mut stmt = self.conn.prepare(
            "SELECT name, orig_path, file_hash, size, deleted_at, op_id FROM trash ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| Ok(decode_trash(r)))?;
        rows.map(|row| row?).collect()
    }

    /// Every held batch, ordered by id.
    pub fn holds(&self) -> Result<Vec<HoldRow>, IndexError> {
        let mut stmt = self.conn.prepare(
            "SELECT batch_id, direction, origin, path_set_hash, deletes, overwrites, created_at, items \
             FROM holds ORDER BY batch_id",
        )?;
        let rows = stmt.query_map([], |r| Ok(decode_hold(r)))?;
        rows.map(|row| row?).collect()
    }

    /// The highest stored sequence for `origin`, or 0.
    pub fn last_update_seq(&self, origin: DeviceId) -> Result<u64, IndexError> {
        let last: Option<i64> = self.conn.query_row(
            "SELECT MAX(seq) FROM updates WHERE origin = ?1",
            [origin.0.to_vec()],
            |r| r.get(0),
        )?;
        to_u64(last.unwrap_or(0), "negative sequence")
    }

    /// Every recorded equivocation, oldest first.
    pub fn equivocations(&self) -> Result<Vec<StoredEquivocation>, IndexError> {
        let mut stmt = self.conn.prepare(
            "SELECT origin, seq, payload_a, sig_a, payload_b, sig_b, seen_at FROM equivocations              ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?;
        rows.map(|row| {
            let (origin, seq, payload_a, sig_a, payload_b, sig_b, seen_at) = row?;
            let sig =
                |b: Vec<u8>| <[u8; 64]>::try_from(b).map_err(|_| corrupt("bad signature length"));
            Ok(StoredEquivocation {
                origin: DeviceId(
                    <[u8; 32]>::try_from(origin).map_err(|_| corrupt("bad device id"))?,
                ),
                seq: to_u64(seq, "negative sequence")?,
                payload_a,
                sig_a: sig(sig_a)?,
                payload_b,
                sig_b: sig(sig_b)?,
                seen_at: Timestamp(seen_at),
            })
        })
        .collect()
    }
}

/// A read-write view inside one transaction.
pub struct WriteTx<'a> {
    pub(super) tx: &'a rusqlite::Transaction<'a>,
}

impl WriteTx<'_> {
    /// The read operations, on this transaction's state.
    pub fn read(&self) -> ReadTx<'_> {
        ReadTx { conn: self.tx }
    }

    /// Inserts or replaces a row together with its chunks.
    pub fn put_entry(&mut self, entry: &IndexEntry, chunks: &[ChunkRef]) -> Result<(), IndexError> {
        let key = entry.path.key();
        let kind = match entry.kind {
            IndexKind::File => 0,
            IndexKind::Dir => 1,
            IndexKind::Tombstone => 2,
        };
        self.tx
            .execute("DELETE FROM chunks WHERE key = ?1", [key.as_str()])?;
        self.tx.execute(
            "INSERT OR REPLACE INTO entries (key, path, kind, size, mtime_ns, file_hash, \
             chunk_list_hash, vector, lamport, origin, origin_seq, deleted_at, suspect, file_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                key.as_str(),
                entry.path.as_str(),
                kind,
                to_i64(entry.size, "size")?,
                entry.mtime.0,
                entry.file_hash.map(|h| h.0.to_vec()),
                entry.chunk_list_hash.map(|h| h.0.to_vec()),
                entry.vector,
                to_i64(entry.lamport, "lamport")?,
                entry.origin.0.to_vec(),
                to_i64(entry.origin_seq, "sequence")?,
                entry.deleted_at.map(|t| t.0),
                i64::from(entry.suspect),
                entry.file_id.map(|id| id.to_le_bytes().to_vec()),
            ],
        )?;
        let mut insert = self.tx.prepare(
            "INSERT INTO chunks (key, idx, offset, len, hash) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for (idx, chunk) in chunks.iter().enumerate() {
            insert.execute(params![
                key.as_str(),
                idx as i64,
                to_i64(chunk.offset, "chunk offset")?,
                i64::from(chunk.len),
                chunk.hash.0.to_vec(),
            ])?;
        }
        Ok(())
    }

    /// Removes a row; its chunks go with it.
    pub fn remove_entry(&mut self, key: &PathKey) -> Result<(), IndexError> {
        self.tx
            .execute("DELETE FROM entries WHERE key = ?1", [key.as_str()])?;
        Ok(())
    }

    /// Sets a `meta` value.
    pub fn set_meta(&mut self, key: &str, value: &[u8]) -> Result<(), IndexError> {
        self.tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    /// Inserts or replaces a trash row.
    pub fn put_trash(&mut self, row: &TrashRow) -> Result<(), IndexError> {
        self.tx.execute(
            "INSERT OR REPLACE INTO trash (name, orig_path, file_hash, size, deleted_at, op_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.name,
                row.orig_path.as_str(),
                row.file_hash.0.to_vec(),
                to_i64(row.size, "size")?,
                row.deleted_at.0,
                row.op_id.0.to_vec(),
            ],
        )?;
        Ok(())
    }

    /// Removes a trash row.
    pub fn remove_trash(&mut self, name: &str) -> Result<(), IndexError> {
        self.tx
            .execute("DELETE FROM trash WHERE name = ?1", [name])?;
        Ok(())
    }

    /// Inserts or replaces a held batch.
    pub fn put_hold(&mut self, hold: &HoldRow) -> Result<(), IndexError> {
        self.tx.execute(
            "INSERT OR REPLACE INTO holds (batch_id, direction, origin, path_set_hash, deletes, \
             overwrites, created_at, items) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                hold.batch_id.to_vec(),
                i64::from(hold.direction),
                hold.origin.map(|o| o.0.to_vec()),
                hold.path_set_hash.0.to_vec(),
                to_i64(hold.deletes, "count")?,
                to_i64(hold.overwrites, "count")?,
                hold.created_at.0,
                hold.items,
            ],
        )?;
        Ok(())
    }

    /// Removes a held batch.
    pub fn remove_hold(&mut self, batch_id: &[u8; 16]) -> Result<(), IndexError> {
        self.tx
            .execute("DELETE FROM holds WHERE batch_id = ?1", [batch_id.to_vec()])?;
        Ok(())
    }

    /// Records a verified update.
    pub fn put_update(
        &mut self,
        origin: DeviceId,
        seq: u64,
        update: &StoredUpdate,
    ) -> Result<(), IndexError> {
        self.tx.execute(
            "INSERT INTO updates (origin, seq, payload, signature, payload_hash, path_key)              VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                origin.0.to_vec(),
                to_i64(seq, "sequence")?,
                update.payload,
                update.signature.to_vec(),
                update.payload_hash.0.to_vec(),
                update.path_key.as_str(),
            ],
        )?;
        Ok(())
    }

    /// Keeps the proof that a device signed two payloads for one sequence.
    pub fn put_equivocation(&mut self, proof: &StoredEquivocation) -> Result<(), IndexError> {
        self.tx.execute(
            "INSERT INTO equivocations (origin, seq, payload_a, sig_a, payload_b, sig_b, seen_at)              VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                proof.origin.0.to_vec(),
                to_i64(proof.seq, "sequence")?,
                proof.payload_a,
                proof.sig_a.to_vec(),
                proof.payload_b,
                proof.sig_b.to_vec(),
                proof.seen_at.0,
            ],
        )?;
        Ok(())
    }
}
