#![expect(unsafe_code, reason = "the count of writes is a file attribute")]

use std::io;
use std::os::unix::ffi::OsStrExt;

pub(crate) const COUNTS_WRITES: bool = true;

pub(crate) fn count(path: &std::path::Path) -> io::Result<Option<u32>> {
    let path = crate::platform::imp::c_path(path.as_os_str().as_bytes())?;
    let mut list = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: libc::ATTR_CMN_GEN_COUNT,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut buffer = [0u32; 2];
    // SAFETY: `path` is NUL-terminated; `list` and `buffer` are live, writable, and sized exactly.
    let result = unsafe {
        libc::getattrlist(
            path.as_ptr(),
            (&raw mut list).cast(),
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer),
            libc::FSOPT_ATTR_CMN_EXTENDED | libc::FSOPT_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    match buffer {
        [_, 0] => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "a file has no count of writes while a shared mapping can change it",
        )),
        [_, count] => Ok(Some(count)),
    }
}
