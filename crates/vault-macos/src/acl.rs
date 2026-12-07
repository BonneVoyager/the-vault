//! Removing inherited ACL entries from plaintext files we write (security scan
//! 2026-12-05 findings 40 and 81).
//!
//! A file created in a folder whose ACL has `file_inherit` entries gets those
//! entries, and mode 0600 does not override an ACL allow. Inheritance is applied
//! when the file is created, not when it is renamed, so callers strip the temp
//! file through its descriptor before writing plaintext into it and then rename.
//!
//! Accepted limit: a process of another account that the inherited entry lets
//! open the file between its creation and the strip keeps a readable descriptor
//! (removing the entry does not revoke it). Callers must therefore call
//! [`strip_acl`] right after creating the file and BEFORE writing any plaintext,
//! and treat an error as "do not write".

/// Removes every extended ACL entry from the open `file`, so only its mode bits
/// govern access. A file without an ACL, or on a filesystem that reports no ACL
/// support when the ACL is read (`ENOTSUP`/`EOPNOTSUPP`), is left alone and
/// returns `Ok`. Mode bits are not changed. Fails closed: errors if the ACL
/// cannot be read, if clearing entries fails for any reason, or if entries remain.
/// Off macOS this does nothing.
pub fn strip_acl(file: &std::fs::File) -> std::io::Result<()> {
    imp::strip_acl(file)
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::{c_int, c_void};
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    type AclT = *mut c_void;
    type AclEntryT = *mut c_void;

    // <sys/acl.h>: acl_type_t::ACL_TYPE_EXTENDED, acl_entry_id_t::ACL_FIRST_ENTRY.
    const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
    const ACL_FIRST_ENTRY: c_int = 0;

    // libSystem; the libc crate does not bind the POSIX.1e ACL calls on Apple.
    // SAFETY: the signatures match <sys/acl.h> in the macOS SDK (acl_t and
    // acl_entry_t are opaque pointers, acl_type_t and acl_entry_id_t are C ints).
    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, ty: c_int) -> AclT;
        fn acl_set_fd_np(fd: c_int, acl: AclT, ty: c_int) -> c_int;
        fn acl_init(count: c_int) -> AclT;
        fn acl_get_entry(acl: AclT, entry_id: c_int, entry: *mut AclEntryT) -> c_int;
        fn acl_free(obj: *mut c_void) -> c_int;
    }

    /// Owns an `acl_t` and frees it on drop.
    struct Acl(AclT);

    impl Drop for Acl {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a non-null acl_t returned by acl_get_fd_np or
            // acl_init and owned by this value; it is freed exactly once here.
            unsafe { acl_free(self.0) };
        }
    }

    fn unsupported(e: &io::Error) -> bool {
        matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::EOPNOTSUPP))
    }

    /// The file's extended ACL if it has at least one entry.
    fn entries(fd: c_int) -> io::Result<Option<Acl>> {
        // SAFETY: `fd` is an open descriptor borrowed from a live `File`; the
        // call returns a fresh acl_t (owned by the caller) or null with errno.
        let raw = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
        if raw.is_null() {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::ENOENT) => Ok(None),
                _ if unsupported(&e) => Ok(None),
                _ => Err(e),
            };
        }
        let acl = Acl(raw);
        let mut entry: AclEntryT = std::ptr::null_mut();
        // SAFETY: `acl.0` is a valid acl_t and `entry` is a writable out
        // pointer; the entry it receives is owned by `acl` and not used.
        let has_entry = unsafe { acl_get_entry(acl.0, ACL_FIRST_ENTRY, &mut entry) } == 0;
        Ok(has_entry.then_some(acl))
    }

    pub fn strip_acl(file: &File) -> io::Result<()> {
        let fd = file.as_raw_fd();
        if entries(fd)?.is_none() {
            return Ok(());
        }
        // SAFETY: acl_init allocates an empty ACL; null is checked below.
        let raw = unsafe { acl_init(0) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let empty = Acl(raw);
        // Entries exist, so every failure here is an error (fail closed),
        // "not supported" included.
        // SAFETY: `fd` is an open descriptor and `empty.0` a valid acl_t that
        // outlives the call; the call does not take ownership of it.
        if unsafe { acl_set_fd_np(fd, empty.0, ACL_TYPE_EXTENDED) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if entries(fd)?.is_some() {
            return Err(io::Error::other("ACL entries remain after clearing"));
        }
        Ok(())
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    pub fn strip_acl(_file: &std::fs::File) -> std::io::Result<()> {
        Ok(())
    }
}
