# Changelog

All notable changes to the open MeshVault engine crates. Tags are `oss-vX.Y.Z`.

## Unreleased

### Added

- `meshvault-core`: `VersionVector` with `compare` and `join`, and `resolve`, the pairwise conflict rules
  (newer wins, edit beats delete, the directory keeps the name, concurrent edits are decided by Lamport
  counter then device, and only the device that signed the losing version makes the conflict copy).
  `conflict_copy_name` builds `name (conflict <device> <date time>).ext`.
- `meshvault-core`: signed index updates with a hand-written canonical codec (decode re-encodes and compares),
  Ed25519 `verify_strict`, and `UpdateLog`, which checks signature, team, folder, roster grant and revocation
  cutoff, the device's own vector entry, the hash chain and every other vector entry before storing an update.
  Out-of-order and causally early updates wait in a bounded buffer. Two different payloads for one sequence
  are both kept as proof, raise an alert and block the device. Local updates are created in the same
  transaction as the index change.
- `meshvault-core`: `Roster`, an admin-signed canonical document of device certificates, folder grants and
  revocations, and `RosterStore`, which follows version rules (no rollback, same version with other bytes is an
  alert) and admin handover chains. A revoked device's updates up to its cutoff stay valid, later ones are
  refused, and `suspect_paths` lists versions that contain updates past a cutoff.
- `meshvault-core`: `settle` and `lost_conflict`, which derive a path's state from the whole set of verified
  updates for it, so every peer reaches the same state whatever the arrival order. `resolve` stays as the
  pairwise helper.
- `meshvault-core`: the write-ahead `Journal` (CRC32C records, durable on append, a torn last record is
  dropped, damage before the tail stops the folder) and `apply`, which installs, deletes and makes
  conflict copies in fixed, individually durable steps: intent, old bytes to trash, check, new bytes in
  place, index commit, done. The index never records a version before its file is in place.
- `meshvault-core`: `recover`, which first observes the path, trash entry, temp file and index row, then
  finishes or undoes every unfinished operation. It is idempotent and deletes nothing but the temp file of
  an operation it has just aborted. A crash matrix test crashes at every filesystem call of every operation,
  then again during recovery, and checks that no version is lost and the index never runs ahead of the disk.
- `meshvault-core`: the 30-day trash (`purge_due`, `purge`: age check, re-hash, journaled delete; a clock
  that moved backwards purges nothing), the mass-change `Guard` (hold, confirm by path-set hash, reject;
  holds survive restarts) and `required_free`.
- `meshvault-core`: `SimFs` records every counted call (`call_log`).
- Golden byte files for the update and roster encodings. Any change to them needs a protocol version bump.

## oss-v0.2.0

### Added

- `meshvault-core`: BLAKE3 `Hash`, FastCDC chunking with 256 KiB / 1 MiB / 4 MiB bounds, `chunk_list_hash`,
  and the `Clock` trait with `SystemClock` and `FakeClock`.
- `meshvault-core`: `RelPath`, the single path normaliser (NFC, case-insensitive `PathKey`, reserved names,
  drive and UNC prefixes, `..`, control characters, length and depth limits).
- `meshvault-core`: the `Fs` trait with `SimFs` (durable and volatile state, crash and fault injection) and
  `WindowsFs` (local NTFS only; refuses other volumes, never follows links, durable moves).
- `meshvault-core`: the per-folder SQLite `Index` (WAL, full sync, integrity check on open, folder and schema checks).
- `meshvault-core`: `Scanner` and `check_folder`. A deletion is reported only under a directory that was
  listed without error; permission, lock and read errors keep the old version. Files still being written are
  deferred, and moves and case-only renames are detected.
- `meshvault-core`: `IgnoreSet`, and a watcher layer (`Watch`, `ReconcileTimer`, `NotifyWatchSource`) where any
  overflow or error triggers a full scan.

## oss-v0.1.1

### Added

- `meshvault-engine-test`: `Fixtures` and the `fixtures:` form of the macro, so a real backend can describe
  its peer ID shape, folder location and settle time.

### Changed

- Contract: a real backend may report `UpToDate` by itself after a scan. The tests wait for the engine to
  go quiet and ignore `UpToDate` when comparing the states the caller asked for.
- Docs and README describe the engine's direction and roadmap.

## oss-v0.1.0

First release: the engine contract and the tools to test it.

### Added

- `meshvault-engine`: the `Engine` trait with peers, folders, status, events and errors, and the rules
  every implementation follows (idempotent calls, local state only, no backend detail across the trait,
  confined paths, ordered events for every subscriber).
- `meshvault-engine-test`: `FakeEngine`, an in-memory engine with hooks to simulate peers connecting.
- `meshvault-engine-test`: 22 contract tests and the `engine_contract_tests!` macro that runs them against
  any `Engine`.
- GPL-3.0 licence, README, CONTRIBUTING (CLA required) and `workspace.Cargo.toml`.
