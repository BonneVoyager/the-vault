---
name: macos-acl-fs-quirks
description: macOS ACL / no-follow file quirks learned for vault-macos acl.rs (strip_acl) and icloud pin; libc crate lacks acl_* and setiopolicy_np
metadata:
  type: reference
---
Learned 2026-12-07 (Wave D, findings 40/81/27/65):

- libc 0.2.191 does NOT bind POSIX.1e `acl_*` on Apple, nor `filesec`/`fchmodx_np`, nor `setiopolicy_np`/IOPOL_*. Declare them in an `unsafe extern "C"` block (edition 2024) in vault-macos; constants from `$(xcrun --show-sdk-path)/usr/include/sys/{acl,resource}.h` (CommandLineTools SDK path does not exist here). ACL_TYPE_EXTENDED=0x100, ACL_FIRST_ENTRY=0.
- `acl_get_fd_np` -> NULL + ENOENT when the file has no ACL. Setting `acl_init(0)` via `acl_set_fd_np` removes all entries (ls -le shows none). FAT volume: chmod +a fails with ENOTSUP; strip_acl returns Ok there (checked with an hdiutil MS-DOS image, `-nobrowse -mountpoint`, no root needed).
- ACL inheritance (file_inherit) is applied at CREATE only; rename into/within an inheriting dir adds nothing (tests/acl.rs rename_does_not_reapply_inheritance). So fd strip on the temp before rename suffices.
- `ls -le` mode string shows `@` (xattrs) instead of `+` when both exist; count the " N: ..." entry lines instead.
- icloud pin: O_NOFOLLOW|O_NONBLOCK|O_EVTONLY open + fstat + futimens works on an O_EVTONLY fd. Pin thread sets IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES=OFF (thread scope) so the open never downloads a placeholder (not testable without real iCloud).
- Reviewer rules (2026-12-07): strip_acl fails closed on EVERY set failure once entries exist (Ok-on-unsupported only on the get path); pin skips the tick if setiopolicy_np fails; `unsafe extern` blocks get a SAFETY line citing the SDK header; tests assert our fixed messages, never OS strerror text. Err-path test recipe: `chflags uchg` on a file with an inherited entry -> acl_set_fd_np EPERM (clear with nouchg in a Drop guard).
- Pin tests: `drop(hooks)` joins the thread, which touches once before waiting, so no sleep is needed to know the touch ran.

See [[vault-macos-layout]], [[objc2-patterns]].
