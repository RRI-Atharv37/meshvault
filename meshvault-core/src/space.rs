//! The free space needed before a file is fetched and installed.

const GIB: u64 = 1 << 30;

/// The free space needed to install a file of `file_size` bytes: the file plus the larger of 1 GiB
/// and 5 % of it.
pub fn required_free(file_size: u64) -> u64 {
    file_size.saturating_add(margin(file_size))
}

pub(crate) fn margin(file_size: u64) -> u64 {
    GIB.max(file_size / 20)
}
