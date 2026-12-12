//! Env-var behaviour of `try_device_id` and `device_id`. Separate test binary
//! with a single test so mutating the process environment cannot race other
//! tests, and so `device_id`'s per-process cache starts empty.

use uuid::Uuid;
use vault_macos::{DEVICE_ID_ENV, MacError, device_id, device_id_is_temporary, try_device_id};

#[test]
fn env_override_bad_value_and_cache() {
    let id = Uuid::new_v4();
    // SAFETY: this is the only test in this binary, so no other thread reads
    // or writes the environment concurrently.
    unsafe { std::env::set_var(DEVICE_ID_ENV, id.to_string()) };
    assert_eq!(try_device_id().unwrap(), id);
    assert!(
        !device_id_is_temporary(),
        "a valid override is not temporary"
    );
    assert_eq!(device_id(), id);

    // SAFETY: as above.
    unsafe { std::env::set_var(DEVICE_ID_ENV, "not-a-uuid") };
    assert!(matches!(try_device_id(), Err(MacError::Other(_))));
    // device_id() resolved once for the process: the change is not seen.
    assert_eq!(device_id(), id);
    assert!(!device_id_is_temporary());
}
