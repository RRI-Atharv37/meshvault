use meshvault_core::space::required_free;

const GIB: u64 = 1 << 30;

#[test]
fn required_free_small_file_uses_1gib() {
    assert_eq!(required_free(0), GIB);
    assert_eq!(required_free(100 * 1024 * 1024), 100 * 1024 * 1024 + GIB);
    assert_eq!(required_free(20 * GIB), 20 * GIB + GIB);
}

#[test]
fn required_free_large_file_uses_5pct() {
    assert_eq!(required_free(40 * GIB), 40 * GIB + 2 * GIB);
    assert_eq!(required_free(u64::MAX), u64::MAX);
}
