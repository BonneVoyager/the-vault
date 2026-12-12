//! Gatekeeper quarantine for files the user saves out of the vault (security
//! review 2026-12-11 finding L-61, owner decision 2026-12-11).
//!
//! An attachment can arrive by sync from another Mac. Saved as an ordinary local
//! file it would open without any of the warnings macOS shows for a download, so
//! a `.terminal` or `.command` attachment would just run. Marking the saved copy
//! as quarantined makes Finder/Gatekeeper treat it like a downloaded file.
//!
//! Uses the public `NSURLQuarantinePropertiesKey` resource value with
//! `kLSQuarantineTypeKey = kLSQuarantineTypeOtherDownload` and
//! `kLSQuarantineAgentNameKey = "Vault"`, `kLSQuarantineAgentBundleIdentifierKey =
//! BUNDLE_ID` (`LSQuarantine.h`), not a hand-built
//! `com.apple.quarantine` value and not `LSFileQuarantineEnabled` (which would
//! quarantine every file the app writes, vault and backups included).
//!
//! What lands on disk (checked on macOS 27.2, 2026-12-11): the inode gets
//! `com.apple.quarantine = "<flags hex>;<unix time hex>;<agent>;<event UUID>"`,
//! e.g. `0081;6b1c3e50;;AC19F30D-…`. The agent field is EMPTY: LaunchServices
//! keeps the agent name and bundle id in its QuarantineEventsV2 database under
//! the event UUID, and reading the resource value back (another process, fresh
//! `NSURL`) returns them. Tests therefore check the agent through the public
//! read-back, and the xattr only for presence and shape.

/// Agent name stored in the quarantine record (shown by Gatekeeper prompts).
pub const QUARANTINE_AGENT: &str = "Vault";

/// Marks the regular file at `path` as quarantined (an "other download" by
/// [`QUARANTINE_AGENT`]). The mark is an extended attribute on the inode, so it
/// survives a later rename into place.
///
/// Takes a path, not a descriptor: the only public API for the quarantine
/// record is path based (`NSURL`); the descriptor-based call is private.
///
/// Errors:
/// - `InvalidInput` if `path` is a symlink or not a regular file (never followed);
/// - `Unsupported` if the filesystem does not keep extended attributes
///   (`ENOTSUP`/`EOPNOTSUPP`, or the call reported success but no
///   `com.apple.quarantine` attribute is present afterwards);
/// - `PermissionDenied` on `EPERM`/`EACCES` (a refusal by policy or
///   permissions, not a filesystem limit);
/// - any other I/O error as reported.
///
/// Off macOS this does nothing and returns `Ok`.
pub fn mark_quarantined(path: &std::path::Path) -> std::io::Result<()> {
    imp::mark_quarantined(path)
}

#[cfg(target_os = "macos")]
mod imp {
    use std::io;
    use std::path::Path;

    use objc2_foundation::{
        NSDictionary, NSError, NSPOSIXErrorDomain, NSString, NSURL, NSURLQuarantinePropertiesKey,
        NSUnderlyingErrorKey,
    };

    use super::QUARANTINE_AGENT;

    // LaunchServices (CoreServices umbrella), <LaunchServices/LSQuarantine.h>.
    // SAFETY: each is declared `extern const CFStringRef` in the macOS SDK
    // (API_AVAILABLE macos(10.5)); a CFStringRef is a non-null pointer to an
    // immutable CFString, toll-free bridged to NSString, valid for the life of
    // the process.
    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        static kLSQuarantineTypeKey: &'static NSString;
        static kLSQuarantineAgentNameKey: &'static NSString;
        static kLSQuarantineAgentBundleIdentifierKey: &'static NSString;
        static kLSQuarantineTypeOtherDownload: &'static NSString;
    }

    const XATTR_NAME: &std::ffi::CStr = c"com.apple.quarantine";

    pub fn mark_quarantined(path: &Path) -> io::Result<()> {
        if !std::fs::symlink_metadata(path)?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quarantine: not a regular file",
            ));
        }
        let url = NSURL::from_file_path(path).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "quarantine: not a file path")
        })?;
        // SAFETY: reading immutable extern statics (see the declarations above
        // and objc2-foundation's binding of the Foundation constant).
        let (type_key, agent_key, bundle_key, other_download, props_key) = unsafe {
            (
                kLSQuarantineTypeKey,
                kLSQuarantineAgentNameKey,
                kLSQuarantineAgentBundleIdentifierKey,
                kLSQuarantineTypeOtherDownload,
                NSURLQuarantinePropertiesKey,
            )
        };
        let agent = NSString::from_str(QUARANTINE_AGENT);
        let bundle = NSString::from_str(crate::BUNDLE_ID);
        let props = NSDictionary::<NSString, NSString>::from_slices(
            &[type_key, agent_key, bundle_key],
            &[other_download, &agent, &bundle],
        );
        // SAFETY: NSURL.h documents NSURLQuarantinePropertiesKey as read-write
        // with value type NSDictionary; `props` is an NSDictionary of the
        // LSQuarantine.h keys to CFString (NSString) values, as that header
        // specifies for both keys.
        unsafe { url.setResourceValue_forKey_error(Some(&props), props_key) }
            .map_err(|e| ns_error_to_io(&e))?;
        // Some filesystems report success without keeping the attribute; check
        // the file at `path` (opened without following a link) carries it.
        post_check(has_xattr(path))
    }

    /// Outcome of the post-write check: present → Ok, absent → `Unsupported`,
    /// an errno → mapped by [`map_os`].
    pub(super) fn post_check(present: io::Result<bool>) -> io::Result<()> {
        match present {
            Ok(true) => Ok(()),
            Ok(false) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "quarantine: the filesystem did not keep the attribute",
            )),
            Err(e) => Err(map_os(e)),
        }
    }

    /// Test hook: `(LSQuarantineType, LSQuarantineAgentName)` read back through
    /// a fresh `NSURL`, or None if the file has no quarantine properties.
    #[cfg(feature = "test-support")]
    pub fn test_quarantine_properties(path: &Path) -> Option<(String, String)> {
        use objc2_foundation::NSArray;
        let url = NSURL::from_file_path(path)?;
        // SAFETY: reading immutable extern statics (see above).
        let (props_key, type_key, agent_key) = unsafe {
            (
                NSURLQuarantinePropertiesKey,
                kLSQuarantineTypeKey,
                kLSQuarantineAgentNameKey,
            )
        };
        let values = url
            .resourceValuesForKeys_error(&NSArray::from_slice(&[props_key]))
            .ok()?;
        let props = values
            .objectForKey(props_key)?
            .downcast::<NSDictionary>()
            .ok()?;
        let get = |k: &NSString| -> Option<String> {
            Some(
                props
                    .objectForKey(k)?
                    .downcast::<NSString>()
                    .ok()?
                    .to_string(),
            )
        };
        Some((get(type_key)?, get(agent_key)?))
    }

    fn has_xattr(path: &Path) -> io::Result<bool> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        // No-follow and non-blocking, like the readers in qr.rs and device.rs;
        // the attribute is then read from the opened inode itself.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        // SAFETY: the descriptor is owned by `file`, open across the call; the
        // name is NUL-terminated and 'static; a null buffer with size 0 only
        // asks for the attribute's length.
        let n = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                XATTR_NAME.as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                0,
            )
        };
        if n >= 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOATTR) {
            Ok(false)
        } else {
            Err(e)
        }
    }

    /// `ENOTSUP`/`EOPNOTSUPP` → `Unsupported` (a filesystem limit);
    /// `EPERM`/`EACCES` → `PermissionDenied` (a refusal, kept as the raw errno,
    /// whose kind std already reports as `PermissionDenied`); everything else
    /// kept.
    pub(super) fn map_os(e: io::Error) -> io::Error {
        match e.raw_os_error() {
            Some(code @ (libc::ENOTSUP | libc::EOPNOTSUPP)) => io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "quarantine: extended attributes not supported here ({})",
                    io::Error::from_raw_os_error(code)
                ),
            ),
            Some(code @ (libc::EPERM | libc::EACCES)) => io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "quarantine: refused ({})",
                    io::Error::from_raw_os_error(code)
                ),
            ),
            _ => e,
        }
    }

    /// The POSIX errno behind an NSError (the error itself or its underlying
    /// error, one level deep), mapped like [`map_os`]; otherwise `Other` with
    /// the localized description (no path content beyond what Foundation puts
    /// in it).
    fn ns_error_to_io(e: &NSError) -> io::Error {
        if let Some(code) = posix_code(e) {
            return map_os(io::Error::from_raw_os_error(code));
        }
        // SAFETY: reading an immutable Foundation extern static.
        let key = unsafe { NSUnderlyingErrorKey };
        if let Some(under) = e
            .userInfo()
            .objectForKey(key)
            .and_then(|o| o.downcast::<NSError>().ok())
            && let Some(code) = posix_code(&under)
        {
            return map_os(io::Error::from_raw_os_error(code));
        }
        io::Error::other(format!("quarantine: {}", e.localizedDescription()))
    }

    fn posix_code(e: &NSError) -> Option<i32> {
        // SAFETY: reading an immutable Foundation extern static.
        let posix = unsafe { NSPOSIXErrorDomain };
        if *e.domain() == *posix {
            i32::try_from(e.code()).ok()
        } else {
            None
        }
    }
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn test_quarantine_properties(path: &std::path::Path) -> Option<(String, String)> {
    #[cfg(target_os = "macos")]
    return imp::test_quarantine_properties(path);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        None
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    pub fn mark_quarantined(_path: &std::path::Path) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::io;

    // A filesystem that refuses extended attributes cannot be mounted from a
    // test (FAT and exFAT images emulate them with AppleDouble `._` files), so
    // the errno mapping is checked directly.
    #[test]
    fn errno_mapping() {
        use super::imp::map_os;
        for code in [libc::ENOTSUP, libc::EOPNOTSUPP] {
            let e = map_os(io::Error::from_raw_os_error(code));
            assert_eq!(e.kind(), io::ErrorKind::Unsupported, "errno {code}");
        }
        // A refusal by policy or permissions is not a filesystem limit.
        for code in [libc::EPERM, libc::EACCES] {
            let e = map_os(io::Error::from_raw_os_error(code));
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "errno {code}");
        }
        for code in [libc::ENOENT, libc::EIO, libc::EROFS, libc::ENOSPC] {
            let e = map_os(io::Error::from_raw_os_error(code));
            assert_eq!(e.raw_os_error(), Some(code), "passed through");
        }
        // The post-write check maps the same way.
        let e = super::imp::post_check(Err(io::Error::from_raw_os_error(libc::EPERM)));
        assert_eq!(e.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn success_without_attribute_is_unsupported() {
        use super::imp::post_check;
        assert!(post_check(Ok(true)).is_ok());
        let e = post_check(Ok(false)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        let e = post_check(Err(io::Error::from_raw_os_error(libc::ENOTSUP))).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        let e = post_check(Err(io::Error::from_raw_os_error(libc::ENOENT))).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }
}
