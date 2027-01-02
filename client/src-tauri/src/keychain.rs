//! OS keychain storage for the instance Secret Key.
//!
//! Lets the app remember the Secret Key on a trusted device (macOS Keychain /
//! Windows Credential Manager / freedesktop Secret Service on Linux — GNOME
//! Keyring, KWallet or whatever else implements it — / iOS Keychain) so unlock
//! can prefill it. This matches the core's "trusted device" unlock model. Active
//! wherever a native keychain exists (`native_keychain` — every target except
//! Android, still a no-op pending a Keystore-backed plugin).
//!
//! Two layers on purpose. The `*_now` functions do the work and MUST be called
//! from a blocking thread; the `#[tauri::command]`s are `async` wrappers that put
//! them there. That is a correctness requirement rather than a courtesy: a
//! non-`async` command runs on the main thread, and on Linux a keychain call is a
//! D-Bus round trip that can pop the keyring's own unlock prompt — a prompt served
//! by the very loop we would be blocking. macOS can prompt for its own reasons.
//! The thread this runs on is not a detail.

use std::sync::atomic::{AtomicU8, Ordering};

use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(all(native_keychain, not(target_os = "linux")))]
pub(crate) use keyring::Entry;
#[cfg(target_os = "linux")]
pub(crate) use linux::Entry;

use crate::error::{ApiError, ApiResult};

#[cfg(native_keychain)]
const SERVICE: &str = "me.goduni.unissh";
#[cfg(native_keychain)]
const ACCOUNT: &str = "secret-key";

#[cfg(native_keychain)]
fn ks_entry() -> Result<Entry, ApiError> {
    Entry::new(SERVICE, ACCOUNT).map_err(|_error| ApiError::other("keychain unavailable"))
}

/// Run a keychain call off the main thread. See the module note.
#[cfg(native_keychain)]
use crate::commands::blocking_api as off_main;

// ---------- blocking core (call only from a blocking thread) ----------

// Process-only comparison against an actual successful create/unlock. Never
// trust a write or an unverified prefill as proof of the current identity.
#[cfg(native_keychain)]
static REJECTED: std::sync::Mutex<Option<[u8; 32]>> = std::sync::Mutex::new(None);
static VERIFIED: std::sync::Mutex<Option<[u8; 32]>> = std::sync::Mutex::new(None);

fn fingerprint(key: &str) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    (key.len() == unissh_keychain::SECRET_KEY_LEN * 2 && key.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| Sha256::digest(Zeroizing::new(key.to_ascii_lowercase()).as_bytes()).into())
}

pub(crate) fn verified(key: &str) {
    #[cfg(native_keychain)]
    if let Ok(mut rejected) = REJECTED.lock() {
        *rejected = None;
    }
    if let Ok(mut current) = VERIFIED.lock() {
        *current = fingerprint(key);
    }
}

pub(crate) fn save_installed_key(key: &str) -> ApiResult<()> {
    verified(key);
    save_secret_key_now(key)
}

fn save_secret_key_now(secret_key: &str) -> ApiResult<()> {
    #[cfg(native_keychain)]
    {
        // A late or untrusted IPC write must not replace the current key.
        let current = VERIFIED.lock().ok().and_then(|v| *v);
        if current.is_none() || current != fingerprint(secret_key) {
            return Err(ApiError::InvalidCredentials);
        }
        let saved = ks_entry()?
            .set_password(secret_key)
            .map_err(|_error| ApiError::other("keychain write failed"));
        note_remembered(saved.as_ref().ok().map(|()| true));
        saved
    }
    #[cfg(not(native_keychain))]
    {
        let _ = secret_key;
        Err(ApiError::other("keychain unavailable on this platform"))
    }
}

/// Read the Secret Key, or `None` when this device has never stored one.
/// Blocking; see the module note on threads.
pub(crate) fn get_secret_key_now() -> ApiResult<Option<String>> {
    #[cfg(native_keychain)]
    {
        let direct = ks_entry().and_then(|e| match e.get_password() {
            Ok(s) => Ok(Some(s)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(ApiError::other("keychain access failed")),
        });
        let found = match direct {
            Ok(Some(s)) => Ok(Some(s)),
            // Nothing stored, or no store to ask: an older Linux build kept the
            // key somewhere else. Look there before answering "not stored".
            Ok(None) => Ok(carry_over_from_keyutils(ACCOUNT)),
            Err(e) => match carry_over_from_keyutils(ACCOUNT) {
                Some(s) => Ok(Some(s)),
                None => Err(e),
            },
        };
        note_remembered(found.as_ref().ok().map(Option::is_some));
        found
    }
    #[cfg(not(native_keychain))]
    {
        Ok(None)
    }
}

/// The stored Secret Key normalised the way the core parses it (spacing and
/// dashes stripped, exactly as the old JS unlock path did), or `None` when this
/// device has never stored one. Blocking. Shared by every unlock that happens
/// entirely in Rust — the trusted-device one below and the biometric one.
pub(crate) fn stored_secret_key_hex_now() -> ApiResult<Option<Zeroizing<String>>> {
    Ok(get_secret_key_now()?.map(|raw| {
        let raw = Zeroizing::new(raw);
        Zeroizing::new(
            raw.chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect(),
        )
    }))
}

/// What this process last learned about whether a Secret Key is stored:
/// unknown, no, yes. Set by every successful read, save and delete in this
/// module, so "is it remembered" costs one keychain access per process at
/// most. That matters on macOS, where a build whose code signature changed
/// since the item was written gets a Keychain dialog on every access.
static REMEMBERED: AtomicU8 = AtomicU8::new(UNKNOWN);
const UNKNOWN: u8 = 0;
const NO: u8 = 1;
const YES: u8 = 2;

#[cfg_attr(
    not(native_keychain),
    expect(
        dead_code,
        reason = "only the native keychain paths record an answer; Android's no-op stubs never call it"
    )
)]
fn note_remembered(answer: Option<bool>) {
    let v = match answer {
        None => UNKNOWN,
        Some(false) => NO,
        Some(true) => YES,
    };
    REMEMBERED.store(v, Ordering::Relaxed);
}

/// Whether this device remembers a Secret Key, without keeping it: the value
/// read to answer is wiped at once, and the answer is cached for the process
/// (see [`REMEMBERED`]). Blocking when it has to ask. A keychain error counts
/// as "no" and is not cached.
pub(crate) fn secret_key_remembered_now() -> bool {
    match REMEMBERED.load(Ordering::Relaxed) {
        YES => true,
        NO => false,
        _ => get_secret_key_now().is_ok_and(|k| k.map(Zeroizing::new).is_some()),
    }
}

// ---------- the pre-switch Linux store ----------
//
// Everything this app knows about keyutils lives in these two functions, and
// deliberately so: it is a store we read to empty it, never one we write to. The
// refresh-token module (`cloud::tokens`) shares the same service name and calls
// the same two, so there is exactly one description of the old world.

/// One-time carry-over from the store this app used on Linux before the switch to
/// the Secret Service: the kernel keyutils facility, which the `keyring` crate's
/// own docs describe as a cache that does not survive a reboot.
///
/// Anyone upgrading without having rebooted still has their credential sitting
/// there, and an update that silently forgets it is not an acceptable way to
/// change stores. What is found is promoted into the real keychain and the
/// volatile copy dropped — but only when the promote actually succeeded. On a
/// desktop with no Secret Service running the value is still returned and keyutils
/// keeps it, so that machine behaves exactly as it did before rather than losing
/// the credential on the way out.
#[cfg(target_os = "linux")]
pub(crate) fn carry_over_from_keyutils(account: &str) -> Option<String> {
    use keyring::credential::CredentialApi;
    let old =
        keyring::keyutils::KeyutilsCredential::new_with_target(None, SERVICE, account).ok()?;
    let value = old.get_password().ok()?;
    if Entry::new(SERVICE, account).is_ok_and(|e| e.set_password(&value).is_ok()) {
        log::info!("keychain: moved {account} from keyutils to the Secret Service");
        purge_keyutils_entry(&old, account);
    }
    Some(value)
}

#[cfg(all(native_keychain, not(target_os = "linux")))]
pub(crate) fn carry_over_from_keyutils(_account: &str) -> Option<String> {
    None
}

/// Drop an account from the old Linux store, best-effort.
///
/// Needed because `carry_over_from_keyutils` leaves a copy behind whenever the
/// promote could not happen (no Secret Service running), and every "forget this
/// credential" path must not leave a readable copy in a store the user cannot
/// see. Called by the delete paths in this module and in `cloud::tokens`.
#[cfg(target_os = "linux")]
pub(crate) fn purge_keyutils(account: &str) {
    if let Ok(old) = keyring::keyutils::KeyutilsCredential::new_with_target(None, SERVICE, account)
    {
        purge_keyutils_entry(&old, account);
    }
}

/// Delete one keyutils entry. Absence is success; any other failure is logged,
/// because a copy left in that store is still readable until the next reboot.
#[cfg(target_os = "linux")]
fn purge_keyutils_entry(old: &keyring::keyutils::KeyutilsCredential, account: &str) {
    use keyring::credential::CredentialApi;
    match old.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => {}
        Err(e) => log::warn!("keychain: failed to drop the keyutils copy of {account}: {e}"),
    }
}

#[cfg(all(native_keychain, not(target_os = "linux")))]
pub(crate) fn purge_keyutils(_account: &str) {}

/// Forget the Secret Key. Deleting what is not there is a success, not an error.
/// Blocking; see the module note on threads.
pub(crate) fn delete_secret_key_now() -> ApiResult<()> {
    #[cfg(native_keychain)]
    {
        // The old Linux store too, and first: "forget my Secret Key" that leaves a
        // readable copy behind is the one outcome this function must not have.
        purge_keyutils(ACCOUNT);
        let deleted = match ks_entry()?.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(ApiError::other("keychain access failed")),
        };
        note_remembered(deleted.as_ref().ok().map(|()| false));
        deleted
    }
    #[cfg(not(native_keychain))]
    {
        Ok(())
    }
}

// ---------- commands ----------

#[tauri::command]
#[expect(
    clippy::missing_const_for_fn,
    reason = "a #[tauri::command] is only ever called through the generated IPC wrapper, where const buys nothing"
)]
pub fn keychain_available() -> bool {
    cfg!(native_keychain)
}

#[tauri::command]
pub async fn keychain_save_secret_key(secret_key: String) -> ApiResult<()> {
    let secret_key = Zeroizing::new(secret_key);
    #[cfg(native_keychain)]
    {
        off_main(move || save_secret_key_now(&secret_key)).await
    }
    #[cfg(not(native_keychain))]
    {
        save_secret_key_now(&secret_key)
    }
}

#[derive(serde::Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
#[cfg_attr(
    not(native_keychain),
    expect(dead_code, reason = "only unsupported is returned without a backend")
)]
pub enum KeyRead {
    #[cfg(not(native_keychain))]
    Unsupported,
    Missing,
    Inaccessible,
    Unavailable,
    Stale,
    Prefill {
        key: String,
    },
    Current {
        key: String,
    },
}

#[cfg(native_keychain)]
fn classify(key: String, current: Option<[u8; 32]>) -> KeyRead {
    let Some(actual) = fingerprint(&key) else {
        return KeyRead::Stale;
    };
    if REJECTED.lock().ok().and_then(|v| *v) == Some(actual) {
        return KeyRead::Stale;
    }
    match current {
        None => KeyRead::Prefill { key },
        Some(expected) if expected == actual => KeyRead::Current { key },
        Some(_) => KeyRead::Stale,
    }
}

#[cfg(native_keychain)]
fn read_failure(error: keyring::Error, prefill: bool) -> KeyRead {
    if prefill {
        if let Some(key) = carry_over_from_keyutils(ACCOUNT) {
            let current = VERIFIED.lock().ok().and_then(|v| *v);
            let status = classify(key, current);
            return if let KeyRead::Current { key } = status {
                KeyRead::Prefill { key }
            } else {
                status
            };
        }
    }
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "unknown backend errors cannot establish deletion or denial"
    )]
    match error {
        keyring::Error::NoEntry => KeyRead::Missing,
        keyring::Error::NoStorageAccess(_) => KeyRead::Inaccessible,
        keyring::Error::BadEncoding(_) => KeyRead::Stale,
        _ => KeyRead::Unavailable,
    }
}

#[tauri::command]
pub async fn keychain_read_secret_key(
    prefill: bool,
    state: tauri::State<'_, crate::state::AppState>,
) -> ApiResult<KeyRead> {
    if !prefill && !state.core.is_unlocked() {
        return Err(ApiError::Locked);
    }
    #[cfg(native_keychain)]
    {
        off_main(move || {
            // A legacy volatile Linux copy can still help unlock, but must
            // never count as a fresh read of the persistent store in Settings.
            let result = Entry::new(SERVICE, ACCOUNT).and_then(|entry| entry.get_password());
            let status = match result {
                Ok(key) => {
                    let current = VERIFIED.lock().ok().and_then(|v| *v);
                    let status = classify(key, current);
                    if !prefill && matches!(status, KeyRead::Prefill { .. }) {
                        KeyRead::Unavailable
                    } else {
                        status
                    }
                }
                Err(error) => read_failure(error, prefill),
            };
            note_remembered(match status {
                KeyRead::Current { .. } | KeyRead::Prefill { .. } => Some(true),
                KeyRead::Missing | KeyRead::Stale => Some(false),
                KeyRead::Inaccessible | KeyRead::Unavailable => None,
            });
            Ok(status)
        })
        .await
    }
    #[cfg(not(native_keychain))]
    {
        let _ = prefill;
        Ok(KeyRead::Unsupported)
    }
}

pub(crate) async fn keychain_get_secret_key() -> ApiResult<Option<String>> {
    #[cfg(native_keychain)]
    {
        off_main(get_secret_key_now).await
    }
    #[cfg(not(native_keychain))]
    {
        get_secret_key_now()
    }
}

/// Trusted-device auto-unlock entirely inside Rust: read the Secret Key from the
/// OS keychain and hand it straight to the core's `unlock` — the key NEVER crosses
/// into the webview JS heap (where any future XSS could read it). The boot path
/// uses this instead of prefill plus manual unlock.
#[tauri::command]
pub async fn keychain_unlock(
    app: tauri::AppHandle,
    password: Option<String>,
    state: tauri::State<'_, crate::state::AppState>,
) -> ApiResult<()> {
    #[cfg(not(native_keychain))]
    let _ = &app;
    #[cfg(native_keychain)]
    {
        let secret_key_hex = off_main(stored_secret_key_hex_now)
            .await?
            .ok_or_else(|| ApiError::other("no Secret Key stored in keychain"))?;
        let core = state.core.clone();
        let attempts = state.unlock_attempts.clone();
        crate::commands::blocking(move || {
            // Not the biometric path: a prompt still up is over (see `unlock`).
            attempts.supersede();
            let passwordless =
                password.is_none() && core.instance_requires_password() == Some(false);
            let result = core.unlock(password, String::clone(&secret_key_hex));
            if passwordless && matches!(result, Err(unissh_ffi::FfiError::InvalidCredentials)) {
                if let Ok(mut rejected) = REJECTED.lock() {
                    *rejected = fingerprint(&secret_key_hex);
                }
            }
            result?;
            verified(&secret_key_hex);
            Ok(())
        })
        .await?;
        crate::commands::resume_after_unlock(&app);
        Ok(())
    }
    #[cfg(not(native_keychain))]
    {
        let _ = (password, state);
        Err(ApiError::other("keychain unavailable on this platform"))
    }
}

#[tauri::command]
pub async fn keychain_delete_secret_key() -> ApiResult<()> {
    #[cfg(native_keychain)]
    {
        off_main(delete_secret_key_now).await
    }
    #[cfg(not(native_keychain))]
    {
        delete_secret_key_now()
    }
}

#[cfg(all(test, native_keychain))]
mod tests {
    use super::*;

    #[test]
    fn read_errors_do_not_imply_deletion() {
        assert!(matches!(
            read_failure(keyring::Error::NoEntry, false),
            KeyRead::Missing
        ));
        assert!(matches!(
            read_failure(keyring::Error::NoStorageAccess("locked".into()), false),
            KeyRead::Inaccessible
        ));
        assert!(matches!(
            read_failure(keyring::Error::PlatformFailure("offline".into()), false),
            KeyRead::Unavailable
        ));
    }

    #[test]
    fn only_a_matching_verified_key_is_current() {
        let key = "ab".repeat(unissh_keychain::SECRET_KEY_LEN);
        let known = fingerprint(&key);
        assert!(matches!(
            classify(key.clone(), None),
            KeyRead::Prefill { .. }
        ));
        assert!(matches!(
            classify(key.to_uppercase(), known),
            KeyRead::Current { .. }
        ));
        assert!(matches!(
            classify("cd".repeat(unissh_keychain::SECRET_KEY_LEN), known),
            KeyRead::Stale
        ));
        assert!(matches!(classify("invalid".into(), None), KeyRead::Stale));
    }
}
