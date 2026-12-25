#[cfg(target_os = "macos")]
#[expect(unsafe_code, reason = "the count of writes is a file attribute")]
mod native {
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use crate::platform::imp;

    pub(crate) fn count(path: &Path) -> io::Result<Option<u32>> {
        let path = imp::c_path(path.as_os_str().as_bytes())?;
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
        let [_length, count] = buffer;
        Ok(Some(count))
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use std::io;
    use std::path::Path;

    #[expect(
        clippy::unnecessary_wraps,
        reason = "reading a count can fail on the platform that keeps one"
    )]
    pub(crate) const fn count(_path: &Path) -> io::Result<Option<u32>> {
        Ok(None)
    }
}

pub(crate) use native::count;
