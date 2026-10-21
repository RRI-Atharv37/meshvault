//! Building blocks of the MeshVault sync engine: hashing, chunking, time, paths, the filesystem
//! abstraction, the index, the scanner, version vectors and conflict rules, signed updates and the team roster.

#![deny(missing_docs)]

pub mod apply;
pub mod chunk;
pub mod conflict;
pub mod fs;
pub mod guard;
pub mod hash;
pub mod ignore;
pub mod index;
pub mod journal;
pub mod path;
pub mod recover;
pub mod scan;
pub mod space;
pub mod time;
pub mod trash;
pub mod trust;
pub mod update;
pub mod version;
pub mod watch;
