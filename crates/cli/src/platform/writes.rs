#[cfg(target_os = "macos")]
#[expect(unsafe_code, reason = "the count of writes is a file attribute")]
mod native {
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use crate::platform::imp;

    pub(crate) const COUNTS_WRITES: bool = true;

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
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "a file has no valid count of writes while a process maps it for writing",
            ));
        }
        Ok(Some(count))
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use std::io;
    use std::path::Path;

    pub(crate) const COUNTS_WRITES: bool = false;

    #[expect(
        clippy::unnecessary_wraps,
        reason = "reading a count can fail on the platform that keeps one"
    )]
    pub(crate) const fn count(_path: &Path) -> io::Result<Option<u32>> {
        Ok(None)
    }
}

pub(crate) use native::{COUNTS_WRITES, count};

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::Path;

    use super::count;

    #[cfg(target_os = "macos")]
    #[expect(unsafe_code, reason = "a shared mapping is a system call")]
    fn while_mapped<T>(path: &Path, look: impl FnOnce() -> T) -> T {
        use std::os::fd::AsRawFd;

        let file = std::fs::File::options()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        // SAFETY: the call creates a new mapping of one byte and takes no pointer of this process.
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                1,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        let seen = look();
        // SAFETY: the mapping above is live, and nothing uses it after this call.
        assert_eq!(unsafe { libc::munmap(mapping, 1) }, 0);
        seen
    }

    #[cfg(not(target_os = "macos"))]
    fn while_mapped<T>(_path: &Path, look: impl FnOnce() -> T) -> T {
        look()
    }

    #[test]
    fn a_file_that_is_mapped_for_writing_has_no_count_until_it_has_a_new_one() {
        let temp = testkit::tempdir("writes-mapped");
        let path = temp.path().join("file");
        testkit::write_bytes(&path, b"one");
        let before = count(&path).unwrap();
        if before.is_none() {
            testkit::decline("a count of writes");
            return;
        }
        let mapped = while_mapped(&path, || count(&path));
        assert_eq!(
            mapped.map_err(|error| error.kind()),
            Err(io::ErrorKind::WouldBlock)
        );
        assert_ne!(count(&path).unwrap(), before);
    }

    #[test]
    fn a_checkout_with_a_mapped_file_has_no_release() {
        let temp = testkit::tempdir("writes-release");
        let root = temp.path().join("work");
        let path = root.join("lib.rs");
        testkit::make_dir(&root.join(".git"));
        testkit::write_bytes(&path, b"one");
        if count(&path).unwrap().is_none() {
            testkit::decline("a count of writes");
            return;
        }
        let state = temp.path().join("state");
        let refused = while_mapped(&path, || crate::release::release(&root, &state).map(drop));
        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(io::ErrorKind::WouldBlock)
        );
    }
}
