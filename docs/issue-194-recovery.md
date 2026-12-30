# What to save before losing a device · #194

**Decision for the client. Keep the required Emergency Kit confirmation.**
Let people choose where to keep the Secret Key and explain when they will
need it. They need no memorisation. Recommend a password manager accessible
without this device or a securely stored paper copy. For local profiles and
SSH keys, offer a separate reminder to export each vault and test the backup.

This still costs a setup step and leaves the user responsible for protecting
a sensitive copy. Skipping it trades that visible cost for a possible lockout
at the very next launch. Even a successful OS write cannot cover a lost phone.
The checkbox records the user's assertion only. Account creation and unlock
already precede the Kit overlay, so interruption before confirmation is a risk.
Do not promise a verified backup or a durable checkpoint across restarts.

## What survives

Source review at `23e015ac8055` (no device tests).

- **Encryption.** The [core](../rust-core/crates/keychain/README.md) protects
  vault keys through an encrypted keyset. Creating an instance always generates
  a Secret Key. Opening that keyset manually requires the Secret Key and, if
  configured, the master password. Omitting the password leaves the Secret Key
  as the sole unlock secret. Protect it accordingly.
- **Everyday unlock.** A remembered key can prefill unlock or allow automatic
  opening without a password. On supported, enrolled devices biometric unlock
  can also spare typing. Neither convenience survives arbitrary device loss.
  The [Kit](../client/src/overlays/Entry.tsx) contains the Secret Key in plain
  text, with no master password, keyset or vault contents. Clipboard history,
  downloads and print queues can expose it.
- **Portable data.** From an accessible vault, [export](../client/src/views/ViewSettings.tsx)
  a separate encrypted `.unisshbak` snapshot. Its own passphrase alone opens
  the file. Keep both available separately off device. [Import](../client/src-tauri/src/commands.rs)
  creates a new vault in an accessible instance. It cannot restore account
  membership or edits since export.
- **Server data.** [Escrow](../client/src-tauri/src/cloud/commands.rs) requires
  a previously enrolled encrypted keyset, reachable server, handle and matching
  unlock inputs. [Recovery](../client/src/store/recovery.ts) installs the
  identity, then normal sync needs access to the relevant vaults. Check these
  separately. A link can fail after installation. SSO alone supplies no vault
  keys. Sync cannot return local-only items or changes never uploaded.

## Failure and recovery matrix

Check surviving devices and exports **before** reset, reinstall or sign-out.
Reset destroys local state.

| Situation | What to try | Limit |
| --- | --- | --- |
| OS store absent, write failed, read denied or entry stale | Retry a locked store or enter the saved key and password if set. Replace a stale entry only after successful unlock. | A working session says nothing about the next launch. A failed read does not prove deletion. |
| Kit lost, trusted device survives | Unlock if possible. In Settings → Recovery try a fresh read and save another copy. Export accessible vaults now. | A locked device still needs working unlock. If the read fails, an open vault can still be exported. |
| Secret Key unavailable everywhere | Check for an open session or usable enrolled unlock. From a signed-in device consider supported pairing to transfer account keys. | A password alone cannot open the old keyset. Pairing needs a live peer and relay and does not copy local vault files. |
| Master password forgotten | Try existing biometric access or an open session and export. Check independent backups. | A Kit alone cannot open a password-protected keyset. Normal password change asks for old credentials. No password is needed for a Secret-Key-only keyset. |
| All devices lost, local-only vault | Import a surviving export with its passphrase, or check for a complete recoverable copy of local state and its unlock inputs. | With no surviving data copy, even all unlock inputs cannot recreate profiles or keys. |
| All devices lost, synced vault | Use escrow with server URL, handle, Secret Key and password if set. Check enrollment, permissions and last successful sync. | Without usable escrow or its inputs, sync alone gives no identity recovery. Check exports or ask another authorised holder about shared data. |
| Backup passphrase lost | Make a new export from a surviving accessible vault. | Neither the Kit nor a master password reset opens that snapshot. |

## Requirements by platform

The [native backend](../client/src-tauri/src/keychain.rs) can fail at runtime.
The [bridge](../client/src/bridge/secretKey.ts) caches the supplied value even
when persistence fails. Settings reads the OS store directly and currently
collapses errors and missing entries into the same empty state.

| Target | Prerequisite for remembering | Required fallback and test |
| --- | --- | --- |
| macOS | Accessible Keychain | Deny the prompt and retry manually. Test Touch ID separately on eligible signed builds. |
| iOS | Accessible iOS Keychain | Test unavailable entry after restart. Keep manual entry and independent saving available. |
| Windows | Credential Manager under the current user | Test denied write and deleted entry after relaunch. |
| Linux | Running, accessible Secret Service provider | Test absent service, locked collection and cancelled prompt. Allow retry without blocking manual entry. |
| Android | No native retention backend today (#78) | Assume manual entry after process death. Never promise Settings reveal. Require Keystore integration and cold-start tests before claiming retention. |

On every platform test a save destination that remains accessible after losing
the device. Offer file and print only where the platform supports them. Treat
cancellation, unsupported operations and failed writes as incomplete. Copying
to the clipboard must never tick the checkbox.

## Alternatives and migration

| Choice | Prerequisite and failure behaviour | Consequences for existing installs |
| --- | --- | --- |
| Keep confirmation and improve guidance (selected) | All targets. Preserve explicit confirmation, show manual saving even if OS storage fails. | No migration. Treat past retention as unknown until checked. Offer voluntary re-save where readable. |
| Defer saving until later (reject) | Would need verified persistence, durable pending state and reminders across restarts. Exclude Android and failed stores. Loss before the reminder can strand the user. | Would require a new onboarding state and rules for unknown legacy confirmations. Never infer consent from an existing keychain entry. |
| Use pairing to reduce retyping (complement) | Supported linked clients, available trusted peer and successful exchange. On cancellation retain the original device and use normal recovery. | Existing pairing needs no key conversion. Cannot replace first-device setup or last-device recovery. |
| Guide portable backup after setup (complement) | Writable destination and separately retained passphrase. Retry failed export and test import into a new vault. | Existing vaults can opt in without conversion. Costs another secret and periodic refresh, but covers local data independently. |

## RU and EN acceptance criteria

Update [RU](../client/src/i18n/locales/ru.ts) and [EN](../client/src/i18n/locales/en.ts)
together in a follow-up. Replace unconditional “shown once”, “stored nowhere”,
guaranteed storage and “lose both” claims. Use the same conditions in Settings,
unlock, the warning and the exported Kit.

| State | EN | RU |
| --- | --- | --- |
| Creation / Kit file | Save your Secret Key somewhere safe outside this device. The Kit contains the key only. Back up local vaults separately. | Сохраните Secret Key в надёжном месте вне этого устройства. В Emergency Kit только ключ. Сделайте отдельные резервные копии локальных хранилищ. |
| Retention unknown | You may need to enter the key again. | Возможно, ключ придётся ввести снова. |
| Unsupported or failed save | The key was not saved to the system keychain. Keep your own copy. | Ключ не сохранён в системной связке ключей. Сохраните свою копию. |
| Confirmed current key read | Key read from this device’s keychain. Save a separate copy. | Ключ прочитан из системной связки ключей этого устройства. Сохраните отдельную копию. |
| Settings read unavailable | We can’t show the key here now. Try your Kit or another trusted device. | Сейчас показать ключ здесь нельзя. Проверьте Emergency Kit или другое доверенное устройство. |
| Manual unlock with password | You need both the Secret Key and your master password. | Нужны и Secret Key, и мастер-пароль. |
| Manual unlock without password | You need your Secret Key. | Нужен Secret Key. |

## Implementation follow-ups

1. Report capability, write outcome and fresh read separately from cached
   prefill. Distinguish missing, denied and stale where observable. Until then
   use neutral copy. Keep all key validation and cryptography in Rust. Expose
   only necessary status to the UI and never log secrets.
2. Test both locales and password modes against the platform table, including
   forced exit before confirmation, cache-only success and failed reveal.
   Verify that only explicit acknowledgement enables initial Continue.
3. Exercise offline export and import with a wrong and correct passphrase,
   pairing interruption, missing escrow and partial sync. Ask users to explain
   what would restore a local profile after losing their last device.
4. Track Android retention under #78. Require separate approval and review
   against [SECURITY.md](../SECURITY.md) and [THREAT_MODEL.md](../THREAT_MODEL.md)
   before any trust, format or gate change. No password-only mode or change
   to encryption is proposed here.
