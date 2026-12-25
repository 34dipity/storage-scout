pub(crate) const COUNTS_WRITES: bool = false;

#[expect(
    clippy::unnecessary_wraps,
    reason = "reading a count can fail on the platform that keeps one"
)]
pub(crate) const fn count(_path: &std::path::Path) -> std::io::Result<Option<u32>> {
    Ok(None)
}
