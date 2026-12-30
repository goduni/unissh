# Changelog

All notable changes to UniSSH are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

GitHub also generates release notes per tag from commit titles. This file exists
because those cannot answer the one question that actually matters here: **will
upgrading break the data I already have, or the server I already run?**

## Compatibility policy

UniSSH is pre-1.0, and [`README.md`](README.md) says plainly that the vault
format and the server protocol may still change. That is a licence to change
them, not a licence to change them quietly. So, for as long as the version
starts with `0.`:

- Every release states its **vault format** and **server protocol** status. If
  both are unchanged, this file says so — silence is not the signal, the
  explicit line is.
- A change to an on-disk or wire format arrives as a **new versioned scheme**,
  never as an edit to an existing one. Old data stays readable through frozen
  legacy codecs pinned by golden byte vectors; the discipline is specified in
  [`SECURITY.md`](SECURITY.md#on-disk-format-changes-migration-discipline) and
  enforced by CI, not by memory.
- Anything that *does* break — a format that stops being readable, a server that
  stops serving an older client, a setting that resets — appears under a
  **`Breaking changes`** heading at the very top of that release's entry, with
  what to do about it. If a release has no such heading, it broke nothing.
- **Server and client are versioned together but deploy separately.** Upgrade the
  server first; a newer server serves older clients, the reverse is not promised.

## [Unreleased]

### Compatibility

**Vault format: unchanged. Server protocol: unchanged.**

## [0.7.2] — 2026-12-30

### Added

- Language selector (`English` / `Русский`) is now available on initial setup,
  recovery and unlock before entering credentials. Explicit user choices are
  preserved across delayed OS locale detection and saved for subsequent launches.

### Changed

- **MCP grant stability, desktop UX & per-host policies:** Per-target security fingerprints keep MCP grants and live sessions alive across unrelated vault writes, preserve stable `target_id`s across lock/restart/re-grant, perform non-destructive grant updates when policy is not tightened, and migrate saved host selections across token rotation. Added per-host command approval overrides (`Manual`/`Trusted` within one integration), dynamic vault-level scopes (`All hosts in vault`) guarded by vault trust fingerprints, streamlined desktop MCP UI/UX (group/tag quick selection, inline rename, live token guide snippets, host context-menu quick access, sidebar badges, and one-click renew for expired grants). `open_ssh_session` and `run_command` now default `wait_ms` to `10000`, treat `request_key` as optional, and allow omitting `session_id` on one-shot `run_command`.

### Fixed

- Updated `zbus` across workspace and client lockfiles and moved Linux desktop
  keychain storage to `secret-service 5.2` (`rt-async-io-crypto-rust`), resolving
  `RUSTSEC-2026-0740` / `RUSTSEC-2026-0724` and refreshing yanked `field-offset`
  while preserving existing Secret Service entries, attributes and `keyutils`
  carry-over.
- Refreshed the Secrets → Identities tab counter immediately after adding or
  deleting an identity.

### Compatibility

**Vault format: unchanged. Server protocol: unchanged.** Device-local `mcp.access.v1` adds optional backward-compatible fields (`target_ids`, `target_fingerprints`, `target_approval_modes`, `vault_scopes`, `vault_trust_fingerprints`); existing saved consents continue to read unchanged. Linux Secret Service entries keep the same attributes and format; existing saved Secret Keys and cloud refresh tokens remain readable without re-entry.

## [0.7.1] — 2026-10-31

### Added

- Unified Linux command after optional desktop CLI installation: `unissh` runs
  the terminal client and `unissh --gui` opens the desktop app or AppImage.
  Application-menu entries keep opening the GUI. Existing user commands are
  preserved; the native `unissh-cli` command remains available.
- Native Windows CLI console support: hidden prompts, Unicode, interactive SSH,
  terminal resize, cancellation and recording playback. Device directories and
  secret files are created with private Windows ACLs and checked before use.
  Windows drive paths stay local in file copies, piped input is forwarded, and
  snippet editing supports Notepad and configured editor launchers.
- Standalone macOS universal and Windows x86-64/ARM64 CLI release artifacts,
  alongside the existing static Linux binaries.
- Optional CLI installation with the desktop app, offered on first run and in
  Settings → General. Installs the native CLI for the current user, registers PATH,
  updates managed copies with the app, and supports removal from Settings.

### Fixed

- Release uploads remain draft until all platform builds and verification finish,
  so installed clients keep receiving the previous complete updater manifest.
- macOS CLI terminal waits now respect deadlines and session shutdown when
  reading the controlling terminal.

### Compatibility

**Vault format: unchanged. Server protocol: unchanged.** The CLI enrolls as its
own device; installing it does not reuse the desktop app's session or keychain.


## [0.7.0] — 2026-10-30

### Breaking changes

**Legacy shared vaults may need an owner repair.** Reads now enforce the latest
known membership even if an older owner client did not persist its epoch floor.
If old shared records report an invalid/rolled-back epoch, the owner should use
the vault's Members panel to re-grant existing members with their verified
public keys and intended roles. This reissues the authenticated current snapshot
and every remaining member's grant. Upgrade granting devices before changing
membership. Records from revoked/demoted signers or an obsolete vault key are
not automatically re-signed: recover the intended content from a trusted backup
or recreate it explicitly as the owner. Never lower the epoch floor to bypass
this check. The vault format and server wire encoding are unchanged.

### Added

- In the app's host editor, a saved host that logs in through the system SSH
  agent (a hardware key, for example) can now be picked as a jump host, as
  `unissh hosts add|edit --jump` already allowed.
- Hosts and groups take a colour tag and an icon (#134), set under Appearance
  in the host editor and in Host groups. The colour shows beside the host in the
  hosts list, on its folder in the sidebar, on the terminal tab (a line along the
  top) and in the pane status bar, so a production session reads differently
  from staging before a command goes in. A host without a colour of its own
  takes the one its groups agree on, through parent groups; groups that
  disagree give it none. Colours are a fixed palette drawn per theme at 3:1
  against every surface, and each is named for screen readers.
- Saved password at password prompts (#135): on a host logged into with a saved
  password, a `sudo` or `doas` prompt for the login account shows an offer in
  the pane, on the edge away from the cursor, to insert that password (button or Ctrl+Shift+P / ⇧⌘P
  while the offer is shown); bare `Password:` prompts (`pkexec`, `login`) only with
  a second setting. It is typed without Enter, never through the clipboard, and
  never reaches the UI. The offer cannot tell which machine is asking and says
  so. Typing withdraws the offer; a password the prompt rejected is not typed
  again on that session until it is changed; a prompt that echoes the password
  has it masked on screen and in the recording, and the core clears the line.
  Never offered for hosts with a username template. Settings → Terminal turns
  the offers off.
- `unissh`, a command-line client for machines without a GUI, most often a
  server reached over plain SSH. `unissh login` signs the machine in as a device
  in one of three ways: pairing with a signed-in app, escrow (password and Secret
  Key), or joining with an invite as a separate account, which is the choice for
  shared servers (the invite is asked on the terminal). It keeps a synced,
  encrypted copy of the vaults. `unissh ssh`
  opens a terminal on a host or runs one command on it (stdin piped, exit code
  passed through), `unissh cp` copies a file, and `unissh` alone lists the hosts
  to pick from. Hosts resolve as in the app: personal identities, jump hosts,
  proxies, two-factor prompts and session recording all apply. Secrets are only
  ever asked on the terminal or read from an owner-only file; no session token
  is stored. `unissh logout` revokes the device and deletes its data. The old
  core harness is now the `unissh-harness` binary.
- `unissh recordings` lists the session recordings of every vault
  (`--json` for scripts), replays one in the terminal (`play`, with `--speed`
  and `--idle-limit`; Ctrl-C stops it and the terminal is put back), exports
  it as the asciicast v2 file `asciinema` plays (`export`), and deletes it
  (`rm`, sent to the server like any vault change).
- `unissh cp -r` copies a directory tree to or from a host, several files at
  once over one SFTP connection (`--parallel`, 4 by default). Symbolic links
  inside the tree are skipped and named, not followed; a file that fails is
  reported (a download by its remote path), the rest still copy, and the
  command exits non-zero. Downloaded files are owner-only (0600) on Unix.
- `unissh tunnel <host>` forwards ports as `ssh -N` does: `-L`, `-R` and `-D`
  (SOCKS5), any number of each, through the core's forwards. A forward listens
  on `127.0.0.1` unless an address is given, and SOCKS listens on loopback only.
  It prints a line per forward once it listens, fails as a whole if one cannot
  open, and closes them cleanly on Ctrl-C or SIGTERM.
- `unissh run` runs one command on many hosts, as the app's Fleet does: by tag,
  by group (with the hosts of groups listed as its members, but not of its
  subgroups) or by name, a bounded number at a time with a per-host deadline,
  each output line led by the host's label (or `--json`), a summary at the end
  and a non-zero exit when any host failed; `--dry-run` shows the plan without
  connecting. `{{name}}` parameters in the command are
  filled as the app's Fleet fills them (`--set name=value`, else asked on the
  terminal). `unissh snippets list` and `unissh snippets run` run saved
  snippets the same way.
  The parameter rules now also live in the core (`unissh_ffi::snippet_params`).
- `unissh` edits the vaults as the app does: `hosts add|edit|rm` (every field of
  the host editor: login, jump hosts, proxy, group, colour, icon, tags, startup
  snippets, recording, agent forwarding, personal identity), `groups`,
  `secrets` (passwords and notes, `show --reveal` as the gated reveal), `keys`
  (generate, import, public key, certificate, rotate in place; abandon a staged
  rotation), `identities` and `snippets add|edit|rm`. Secrets are asked on the
  terminal or read from stdin or an owner-only file, never taken as arguments;
  every change syncs at once unless `--offline`, and a vault you can only view
  refuses it before anything is stored.
- `unissh mcp`: the desktop's MCP server in the CLI, with the same tools and
  broker. It speaks stdio by default (`claude mcp add unissh -- unissh mcp`), or
  loopback HTTP with bearer tokens (`--http`). `unissh mcp integrations`,
  `grants` and `limits` do what the desktop's MCP screen does. Over stdio it asks
  nothing on any terminal and runs trusted grants only: confirm grants' commands
  and hosts that ask for a password or code fail with the new
  `approval_unavailable` tool error. Per-command confirmation is asked on the
  terminal of `unissh mcp --http` started in a terminal of its own and kept in
  its foreground. Granting, adding and rotating integrations print what they
  will do, then take the master password typed on the terminal as the
  confirmation, and run only in a terminal's foreground. On Linux it pauses on
  a logind session lock, `LockedHint` or sleep, following the session
  `$XDG_SESSION_ID` names when it is your own (so a tmux pane follows the login
  it was started in), and naming the session in a warning when it had to fall
  back to your graphical session or follows another one. An agent with a shell
  as you can do whatever the vaults allow with a password file, and can catch a
  typed password: the CLI's grants cannot constrain it. In the core, the MCP crate
  gains a stdio transport (`serve_stdio`, rmcp `transport-io`), and the broker
  gains `pending_approvals`, `is_pending`, `approval_unavailable`,
  `set_manual_approval_available`, `made_recordings`, `PromptFactory::can_ask`,
  the `logind` signal filter and the limits file helpers the desktop now uses
  too.
- `unissh keys rotation begin|run|finish` is the app's guided key rotation in
  the CLI: `begin` creates the new key beside the old one and lists the
  machines that have to learn it; `run` installs it on each machine and proves a
  key-only login with it, removing nothing, with a line per machine and
  `--host` to retry some; `finish` checks every machine again, names the ones a
  finish would lock out and asks, then removes the old key where the new one
  logs in, checks the old key is refused, and makes the new key current. The
  plan, the steps and the `authorized_keys` commands moved from the app into the
  core (`unissh_ffi::key_rotation_plan`), so the app's rotation dialog and the
  CLI run the same ones; the dialog looks and works as before.
- Bindings: `ExecHandleFfi::close_stdin` ends a streaming command's input and
  keeps its output coming; `Core::wait_for_recordings` waits for session
  recordings still to be written (a recorded session counts from the moment it
  opens), for a process about to exit.
- A device can name itself in the Devices list (`POST /v1/devices/label`,
  audited as `device_label`); the CLI does so after pairing or joining
  (`CLI · Linux`), and the app's Settings → Devices now shows these labels, so
  the owner can tell which device to revoke. A server without the call leaves
  the device unnamed. Labels with control or bidirectional-formatting
  characters are refused, at self-enroll too.
- Releases carry the command-line client as a static Linux binary for x86-64
  and ARM64 (`unissh-cli_<version>_linux-<arch>`, musl), in the signed
  `SHA256SUMS` with everything else.

### Changed

- The admin panel has a new look.
  - **Colour:** hueless carbon surfaces, one electric blue for actions and
    the current place, and green, amber and red only for states, each said
    in a word. Geologica is used for the panel's words, JetBrains Mono for
    ids, keys and values.
  - **Layout:** the sidebar folds to icons, and a header holds an account
    menu with the theme (light, dark or as the system has it), the language
    and lock. On phones the sidebar opens as a drawer, and wide tables
    scroll sideways.
  - **Tables:** they say how many rows they hold. Row actions sit in a menu
    instead of a red button on every row. The audit log is grouped by day.
  - **Removed:** the five accent colours. The fonts are now served from the
    panel itself.
  - **Words:** screens say what they are for in plain language, with the
    server's own name (`readyz`, a config key, an event type) in small type
    underneath. The menu follows tasks — Server, People, Vaults — and folds
    metrics, maintenance, device pairing and the sync log into a Technical
    group. Directory is gone; an account's key is in its card.
  - **Spaces:** a member is added by typing a name or login and picking the
    account; the account ID field is left only for when the accounts list
    cannot be read.
- One resolver for saved hosts, in the core (`Core::resolve_connection`): the
  app, the CLI and local automation now work out a host's user and credential
  the same way. For the app this means a host that names no user logs in as the
  account's default user (as automation already did) instead of with an empty
  one.

- Bindings: `SessionObserver::on_fill` is a new required method for
  implementors of the observer, and `Core::open_session` gained a trailing
  `password_fill: PasswordFillMode` parameter (pass `Off` for no fill).
  Observer callbacks (`on_fill`, and to be safe `on_data`) must not call back
  into the session synchronously from the calling thread.
- Bindings: the core mints item ids. `save_connection`, `save_group` and
  `save_snippet` now return the item's id (`String`, was nothing); an empty id
  is a new item and gets `slug(label)-<millis>`. New create-only functions
  `create_ssh_key`, `create_imported_ssh_key` and `create_identity` fail with
  `AlreadyExists` instead of replacing; `generate_ssh_key`, `import_ssh_key`
  and `save_identity` still create or replace. New `FfiError` variants `PassphraseRequired` and
  `WrongPassphrase` for an encrypted key imported without or with a wrong
  passphrase; `FfiError::AlreadyExists` now also covers a taken item id, and
  its text is "already exists" (was "instance already exists").
- The app's host editor and `unissh hosts add|edit` now save a host through
  one path in the core, with the same rules (#167): a label, an address, a
  user unless the host logs in with a personal identity, and a jump host that
  is another saved host of the same vault logging in with a key, a saved
  password or the system SSH agent. A password typed for a host is stored
  together with it, so a host that cannot be saved leaves no stray password.
  A new password never deletes the old one: when nothing else uses the host's
  saved password, the new one becomes its next version (the old one stays in
  its history); when something else shares it, the host gets a password of its
  own and the shared one is left alone. A host saved without its identity link
  now says so. Bindings: new `Core::save_host` (its result names the vault an
  identity link was written to, so a client syncs it) and
  `FfiError::InvalidHost`; `new_item_id` is gone.

### Fixed

- Terminal reconnects refresh their displayed host and session options from the
  same saved profile used to resolve the destination. Recording, agent
  forwarding, startup snippets and gateway password-fill exclusions follow the
  current profile rather than the pane's old snapshot.
- CLI downloads use an exclusively created private temporary file passed by
  handle, and publish it only after completion. Without `--force`, a file that
  appears during the download is preserved too. Failed copies leave no partial
  file and successful Unix downloads remain owner-only (0600).
- Recursive CLI copies report incompatible or colliding ordinary file and
  directory names as failures and exit non-zero. Intentional skips of symbolic
  links and special files remain informational.

- Vault-key rotation reissues deleted markers as well as live items before
  advancing the epoch floor, so later membership updates and integrity checks
  keep working. Owner-directed repair of a legacy below-floor row requires
  its signer to have write permission both then and now; live content must
  still decrypt with the current vault key. Revoked/demoted edits and malformed
  deletion markers are refused. Read and sync epoch-floor checks stay strict.

- Adding or re-granting a vault member issues fresh grants for all remaining
  members. Their public encryption keys are remembered on the granting device from
  the operator's explicit inputs. On an older or newly paired device, re-grant
  members whose keys are missing before retrying; membership stays unchanged
  while those keys are collected. An explicit re-grant updates its supplied
  recipient key; vault-key rotation refreshes the remembered keys of all
  remaining members so later grants never use obsolete encryption keys.


- Sharing a vault reissues its verified current items and tombstones at the new
  membership epoch, in the same transaction as its manifest and grants. Notes,
  keys and hosts created before the first share now reach trusted recipients;
  changing membership again repairs legacy owner-authored epoch-zero records.
  Invalid signatures and unauthorized member edits abort the membership change.

- Sharing an existing vault reissues its current items and tombstones at the
  new membership epoch in the same transaction as the manifest and grants.
  Previously, items created before the first share stayed at epoch 0 and
  could not be read or synced after sharing. Versions advance normally;
  signatures are verified before reissuing, and deleted items stay deleted.

- Saving a host in the app preserves its entire jump chain, including hops
  the editor does not show. Turning ProxyJump off removes the whole chain.
- Host imports, imported-key attachment and tag edits use the core host-save
  rules. An SSH config without `User` uses the account's default username;
  without either, the import is refused without partially writing the batch.
  A saved bastion cannot switch to an interactive or Personal login while
  other hosts reference it; the error names those hosts.
- Guided key rotation includes Personal hosts whose bound identity uses the
  key, through the ordinary destination-pin check. Broken relevant bindings
  stop planning instead of silently omitting a machine. Unpinned machines
  are skipped and remain in the explicit finish lockout warning; a scoped
  CLI run includes its key-bearing jump hosts. Concurrent app starts cannot
  replace a run still in flight.
- Key usage and delete warnings inspect references from other readable
  vaults, qualify host ids by vault, and name vaults not inspected. The Keys
  tab fetches all usage counts in one call.

- A teammate could never receive a vault shared with them, in the app or the
  CLI: their device rejected it, because it did not know the vault's owner and
  nothing let them say who that was. Now they confirm the owner's fingerprint
  once: `unissh sync` says how many shared vaults wait, `unissh vaults list`
  lists them, and `unissh vaults trust <id>` asks for the fingerprint the owner
  gave them (each account's own is in `unissh status`), then fetches the
  vault. The server is never trusted to say who the owner is. In the app,
  Settings → Cloud lists them under "Shared with you — not verified yet", with
  the owner the server claims and your role; "Verify owner…" takes the
  fingerprint the owner gave you (or, as a weaker check, shows it to compare
  and confirm), then fetches the vault. A vault whose owner changed since you
  trusted it is shown as a warning, never offered for trust. Your own
  fingerprint is in Settings → Cloud → Your fingerprint. The core and the app's
  "Pull from server" now share one single-vault pull, and it says when a pull
  was cut short instead of reporting it complete. "Restore deleted" keeps the
  owner you trusted for a teammate's vault.
- Creating a key or a personal identity under a name that is already taken no
  longer replaces what is there (#171). The app's New key dialog and its New
  identity form used to overwrite a key's private material or an identity
  silently; the app, `unissh keys generate|import` and `unissh identities add`
  now say the name is taken and change nothing. The check happens as the item
  is written, so a change synced from another device cannot slip in between.
- The app and `unissh` now agree on what still uses a key or password (#169):
  a host's own login, an inline jump hop, a jump hop to a saved host that logs
  in with it, a proxy password, and identities. Before, the app missed
  identities and proxy passwords and `unissh secrets rm` missed jump hops to
  saved hosts. The key list shows identities beside hosts, and deleting a
  password now warns when something still uses it.
- The admin panel's sign-in says that the password is optional: it is the
  account's master password from the UniSSH app (or the one set when the
  instance was set up); an account without one signs in with it empty.
  A refused sign-in with an empty password says the account may have one.
- On a server older than audit delivery and export, the admin panel's Audit
  screen says the server is too old for them instead of "Couldn't load this"
  with "HTTP 404".
- The app's sync keeps working when its session token expires during a sync:
  the sync transport now signs in again on a rejected token, as every other
  server call already did. Before, the sync after an expiry reported "version 0
  below the trusted cursor", a rollback warning for a server that had done
  nothing wrong.
- A cancelled or failed "Add device" no longer leaves a device on the account.
  The server registers the device before the pairing runs; it now stays pending
  until its first sign-in, is never listed, and is deleted a week later if the
  pairing never finished. Devices left by earlier failed pairings stay listed
  until revoked.
- Devices nobody can sign in as no longer pile up in the Devices lists:
  - A revoked or expired device (an admin panel sign-in expires after 30 days)
    drops out of the account's own list at once. The admin panel shows it as
    revoked or expired for 30 days, then the server deletes it with its
    sessions. Device counts leave such devices out.
  - Signing in again on a server the app is already linked to enrolls a fresh
    device: every SSO sign-in does, a weekly reassertion included, and so do
    escrow, a new pairing and a repeat join. The app now revokes the device it
    replaced, where it used to stay active for good.
  - Removing a server in the app revokes this device on it, since nothing
    could sign in as it again. Both are best effort: a server the app cannot
    reach keeps the device until it is revoked by hand.
- In a shared vault you can only view, editing or deleting an item (a host,
  key, password, note, snippet, group or identity), in the app or the `unissh`
  CLI, is now refused with "you can only view this vault" and changes nothing.
  It used to change this device's copy, which the server then refused: the
  copy no longer matched the other devices, and every later sync from this
  device failed. Bindings: new `FfiError::ReadOnlyVault`.
  - Session and MCP command recordings of hosts in a vault you can only view
    are no longer saved, for the same reason. MCP recording retention leaves
    such a vault alone: its expired recordings stay listed.
  - Moving a local vault to a server leaves references to it in a vault you
    can only view as they were.
- A device that had already made such an edit, before the fix above, syncs
  again (#166). An edit the server will not take no longer fails every sync.
  It stays on that device, everything else is sent, and the sync status (in
  the app and in `unissh sync`) names it.
  - "Discard unsent changes", next to "Pull from server" in the app, and
    `unissh vaults discard-unpushable <vault>` replace those edits with the
    server's copy, after asking. An edit this account may not make is
    replaced without being sent. One the server refused is sent once more
    and replaced only if the server refuses it again. An item the server does
    not have is removed, and a copy that does not verify replaces nothing.
  - Other members' such edits are kept and no longer sent. Other changes not
    sent yet are kept.
  - Only the server's own 403 leaves an item out; any other 403 fails the
    sync. `unissh sync --retry-refused` sends refused changes again.
  - Bindings: new `FfiSyncReport::unpushable`,
    `Core::discard_unpushable_changes` (`FfiDiscardReport`),
    `Core::unpushable_changes`, and `FfiError::UploadForbidden` (a sync
    transport returns it for the server's own HTTP 403 `forbidden`).

### Security

- Owner devices arm the epoch floor when publishing membership changes.
  Reads and sync enforce known later membership even when an older device left
  that floor unarmed, closing replay of old-epoch writes by demoted members.
  An identical manifest re-pull repairs legacy floor metadata only after its
  authority chain verifies; an unverified cached row cannot establish trust.


- A connection refuses a jump host that is a saved host of another vault. A
  synced host of a team vault could name a host of a member's personal vault
  as its jump host, and connecting would then log in to it with the member's
  own key or password. Such a host is now refused, in the app and the CLI
  alike, and saving one was already refused. For callers of the bindings: a
  jump hop that references a saved host must carry the placeholder login the
  core writes (a key or stored password of the host's own vault); one that
  carries a typed password or a system-agent key instead is now refused too.
- Saving a host that logs in with a personal identity moves the identity's
  pin only from where the host pointed before the save. When the host had
  already been pointed elsewhere (a synced change by someone else), the pin
  stays, connecting is still refused as redirected, and the save says so,
  instead of the member's next save silently accepting the new address. To
  accept the new address on purpose, link the identity again in the app, or
  run `unissh hosts edit <host> --move-pin`, which shows both addresses and
  asks first (`--yes` to skip the question).
- A server link may use plain `http://` only to a loopback host, and the check
  now reads the host the way the HTTP stack connects to it. It used to compare
  the start of the text, so links such as `http://localhost.attacker.example`
  or `http://localhost@attacker.example` passed it and sent the session tokens
  unencrypted to another machine — a pasted invite or pairing link was enough.
  The check runs when a server is added, so a server added by an earlier
  version is not checked again: one whose address starts with `http://` and is
  not this machine should be removed and added again over `https://`.
- The desktop's Linux lock watcher accepted lock, unlock and sleep signals from
  any local process: another user on the machine could resume agent access
  paused by a screen lock. It now accepts them only from logind. The approval
  dialog also spells out invisible format characters (zero-width and word
  joiners, invisible operators, soft hyphen, the Arabic letter mark) in a
  command.

### Compatibility

**Vault format unchanged. Server protocol changed additively** —
`POST /v1/devices/label`; an older server leaves the device unnamed, and an
older client never calls it. `GET /v1/devices` now lists only devices that can
sign in, and `/v1/admin/devices` gains the status `expired`; the app hides
revoked devices itself on an older server. No database migration: the server
reuses the devices table's expiry column. Rolling the server back after this
one leaves devices whose pairing was still pending: the older server refuses
them, lists them as `pending` (an older app shows them as revoked) and never
deletes them; revoke them by hand.

Colour and icon are new optional fields inside the existing encrypted host and
group bodies, stored as
ids rather than colour values; hosts without them serialize byte-for-byte as
before, and so do groups. Groups now also keep fields a newer client adds, as
hosts already did.

**Mixed-version caveat.** An older client keeps a host's colour and icon when it
edits the host, but editing a *group* in an older client clears that group's
colour and icon: older builds rewrote every group field they did not know.

**View-only members.** This version refuses, on the device, an edit to a shared
vault the account can only view. An older client still stores such an edit and
then cannot push it (the server refuses it), which stops that device's sync
until the change is dropped (#166); upgrade the clients of view-only members.

The command-line client keeps its MCP integrations, grants and limits in its
own data directory on that machine (`mcp.json`, `mcp-limits.json`); nothing of
them is synced, and `unissh logout` deletes them.

## [0.6.1] — 2026-10-16

### Changed

- The desktop updater says where an update is: contacting the download server,
  downloading (bytes and percent), installing, restarting. A download that
  receives nothing for 30 seconds is marked as stalled and offers the release
  page instead of an indefinite "Installing…".
- Local MCP resource limits are configurable: per integration in the access
  editor (connections, commands in progress, command and session history,
  output per command) and for all integrations in the local MCP server options
  (connections, command history, total output). History no longer blocks new
  work: past a history limit the oldest finished commands and closed sessions
  are dropped, so an integration no longer answers `busy` forever after 128
  commands or 32 sessions, and full output storage no longer truncates every
  new command. `busy` now means connections or commands in progress fill a
  limit, or the session is running another command.

### Security

- rustls updated to 0.23.46 (RUSTSEC-2026-0346, -0347, -0348, -0349): debug
  output of client session values could expose TLS secrets, application data
  could reach the outer server after an ECH rejection, certificate
  decompression could allocate up to 1 GiB before authentication, and an
  unauthenticated ServerHello could downgrade later connections to classical
  key exchange.

## [0.6.0] — 2026-10-11

### Added

- Inline images in the terminal: sixel and iTerm2 inline-image output renders in
  SSH and local panes and scrolls and clears with the text. A terminal setting
  (on by default on desktop, off on phones, applied to new panes) controls it; the
  pixel budget is 16 MP on desktop and 4 MP on phones, and recordings replay
  their images.
- Snippet parameters: a snippet command may contain `{{name}}` or
  `{{name:default}}`; picking it in the command palette asks for the values in a
  small form (Enter submits, Escape cancels) before typing it. `{{host}}`,
  `{{user}}` and `{{port}}` come from the host. Fleet can pick a snippet into its
  command field and resolves built-ins per target; parameterised startup snippets
  ask once at connect; the snippet editor lists the parameters it finds. Stored
  snippets are unchanged.
- Key hygiene: a key's detail panel in Secrets lists the hosts that log in with
  it and the hosts that reach a bastion with it; keys older than a device-local
  threshold (Settings → Security, default one year) carry a quiet chip. Staged
  rotation: Start creates a candidate key, a guided flow deploys it to every
  machine that uses the key (the same address behind a different bastion or
  proxy is a separate machine), verifies the login with the candidate only,
  removes the old key's line — whatever its comment or line ending; a line
  with options stays for you to remove — and then tries the old key and expects
  a refusal: a machine is "Switched" only once the old key is really refused.
  Finish writes the new material into the key (old material stays in local
  history) and is reached through the rotation dialog, which names the machines
  that would be locked out; Abandon drops the candidate. Hosts that need a
  second factor can be rotated. The in-place Replace key now says the old
  material is discarded immediately. After a rotation the key has to be offered
  to the system agent again.
- **Move to server…** for local vaults (Settings → Vaults): converts a local
  vault into a Cloud vault on a signed-in server and space, keeping its name,
  groups, items and host identities, then pushes it. The conversion is a
  re-keyed copy under a new vault id in one transaction; host jumps and
  Personal-identity bindings that referred to the vault follow it, and the
  account's Personal vault stays the Personal vault. Keys offered to the system
  agent, a key rotation in progress, MCP host selections, item dates (on this
  device) and the recordings of sessions open during the move follow the vault.
  The vault is personal unless you pick a space; picking one places it there on
  the server, where that space's admins can invite people to it but cannot read
  it. The confirmation shows what moves and offers **Export backup first**. Item version history starts fresh on
  the server. See [upgrading](docs/upgrading.md#moving-a-local-vault-to-a-server).
- Audit log export for self-hosted servers: an owner-only JSON Lines download
  from the admin audit screen (whole log or a sequence range) carries every field
  needed to verify the hash chain offline; an optional webhook sink (`[audit.webhook]`,
  HMAC-signed batches, at-least-once with a persisted cursor and exponential
  backoff) and a syslog sink (`[audit.syslog]`, RFC 5424 over UDP or TCP) deliver
  entries continuously; the admin screen shows each sink's lag and last error, and
  the Prometheus exporter gains per-sink metrics. The server now shuts down
  gracefully on SIGTERM. The audit entry format and chain are unchanged.
- System agent (desktop): Settings → Security can expose vault SSH keys to the
  system through a UniSSH ssh-agent — a Unix socket on macOS/Linux, a
  current-user named pipe on Windows — so `ssh`, `git` and other tools list the
  keys you share and every signature opens UniSSH's approval prompt naming the
  key, vault, user and the calling process. The agent follows the vault's lock
  state and stops on screen lock, sleep and exit. Requests are asked one at a
  time and the prompt says how many are waiting; locking the vault refuses all
  of them. On Windows the pipe is per user. Certificates are offered with
  their keys; RSA signatures honour the SHA-2 flags; a host profile that would
  loop through UniSSH's own agent is refused with a clear error.
- Biometric unlock (desktop, opt-in): Windows Hello on Windows, and Touch ID on
  macOS for builds you sign yourself (the official unsigned macOS build reports
  it unavailable). The master password is stored wrapped under a device secret
  that only the biometric prompt releases; the password always works; changing
  or replacing the password, reset and disabling wipe the stored material.
  Secret-key-only vaults can require the biometric prompt before the remembered
  Secret Key unlocks at startup. See THREAT_MODEL.md for what it does and does
  not protect against.

- SFTP: move between the two panes (`F6`, "Move to …"). One confirmation; each
  item is removed from the source only after it has arrived, and never when the
  destination may be the same file or folder (a bind mount, a share of the
  server, a second session) — that item is left untouched and the row says so.
  Within one location a move is a rename; across filesystems it falls back to
  copy-then-delete.
- SFTP: keyboard shortcuts for file operations — a rebindable `sftp` scope in
  Settings (switch pane, parent folder, rename, edit, copy, move, new folder,
  delete, select all).
- SFTP: "Calculate size" for folders (row menu, `Alt+Enter`), and "Find files"
  — a recursive search by name or glob below the current folder (`Alt+F7`),
  locally or over SFTP.
- Hosts: an "Ungrouped" filter, sorting by group and a Group column in the list
  layout.

### Fixed

- Agent signature prompts never appeared on desktop: every signature through a
  forwarded agent (since 0.2.0) was refused after 60 seconds. The prompt is now
  shown on desktop too, above Settings and the Emergency Kit; a new prompt takes
  no answer for half a second, and a request is withdrawn when its client or
  session goes away. MCP approvals and server auth prompts are no longer lost
  while the Emergency Kit is open.
- The local SFTP pane can rename, create, delete and edit outside the home
  directory.
- An idle SFTP channel no longer breaks rename, delete or the last step of a
  transfer; it is reopened. Server-to-server transfers show the file's size, not
  twice it.
- Cloud sync no longer loops forever when a server reports more pages without a
  usable or advancing cursor; it stops and resumes on the next sync.
- Cloud sync uploads in several requests instead of one, and a failed upload no
  longer stops the device from receiving. An item the server refuses as too
  large is named and stays on this device — "Sync now" retries it — instead of
  blocking everything else.
- A key or certificate rotated or replaced on another device stops being used
  here as soon as the change syncs, including by agent forwarding in open
  sessions.
- A backup restored after a move resolves its bastion jumps and its own
  Personal bindings.
- The unlock screen no longer waits on Touch ID or Windows Hello checks when
  biometric unlock was never enabled, and never holds the password field back
  for more than a moment.

### Security

- Server: the first-boot setup code is printed once on stdout (`SETUP CODE:`)
  and no longer repeated in the structured log, and `unissh-server setup-code`
  masks the password of the database URL it reports.
- A lock always wins over an unlock in progress, and a biometric prompt answered
  late can neither unlock a vault that was locked again nor replace an open
  session. Locking reliably stops MCP and system-agent access.
- The stored biometric password is wiped whenever the keyset on disk may have
  changed, including when a password change or recovery fails part-way;
  Settings always offers Forget for leftover material.

### Compatibility

**Vault format and server protocol are unchanged.** Moving a vault writes an
ordinary Cloud vault, and the server receives it like any new Cloud vault.

Server operators — see [upgrading](docs/upgrading.md):

- The server adds one table for the audit sinks' cursors on first start
  (migration `0005`); nothing to do.
- `limits.max_object_bytes` now defaults to 17 MiB and `limits.max_body_bytes`
  to 24 MiB, and the body limit is really applied to `POST /v1/sync/push` — it
  was 2 MiB in practice whatever the setting said. A reverse proxy in front
  needs `client_max_body_size 24m`. A config file that sets
  `max_object_bytes` explicitly keeps its value.
- `GET /v1/sync/delta` cuts a page at the new `limits.delta_max_page_bytes`
  (8 MiB by default). The response shape is unchanged and 0.5 clients keep
  syncing.
- A 0.6 client against a 0.5 server uploads in requests of at most 1 MiB and
  reports larger items instead of syncing them.

## [0.5.0] — 2026-10-02

### Added

- Terminal layouts persist on this device per vault: tab order, custom names,
  active panes and split sizes return after restart, unlock or a vault switch.
  Restored SSH and local shell panes wait for an explicit start. Layouts use
  version-2 local SQLCipher metadata, with migration from version 1; vault and
  sync formats are unchanged.
- Named terminal workspaces per vault: save, open, rename, explicitly update and
  delete tab/split layouts on this device. Opening asks before replacing tabs and
  leaves restored sessions stopped until explicitly started.

- Configurable client keyboard shortcuts in Settings: search, multiple bindings,
  disabling, conflict reassignment, per-action and full reset, and live shortcut hints.
  Preferences are stored on the device; terminal and SFTP editor commands are included.

- MCP activity search across full commands, hosts and directories; retained output
  now lasts until application exit or grant cleanup instead of expiring after 10 minutes.

- Desktop MCP activity with command previews, host context, timing, exit status,
  filters and expandable live stdout/stderr independent of session recording.

- MCP host context, caller-owned command discovery, access/limit diagnostics,
  bounded stdin and environment variables, native command-duration limits and
  opt-in progress notifications during pending calls.
- Host-enabled encrypted MCP command recordings with playback, search, failure
  filtering, CAST/TXT/JSON export and device-local capture/retention controls.
  Retention is disabled by default; terminal recordings are unaffected. Existing
  recordings remain readable; vault encryption and server protocols are unchanged.

- Opt-in embedded desktop MCP over authenticated loopback HTTP, with temporary
  host grants, per-command native confirmation, persistent SSH sessions or a
  separate connection per command, bounded output polling and cancellation.
  See [setup and security limits](docs/desktop-mcp.md).

### Changed

- Large SFTP directories render only visible rows and a small buffer. Keyboard
  navigation scrolls the focused row into view; filtering, sorting and range
  selection still operate on the complete listing.

- Compact SFTP transfer cards share a bounded grid and header controls.
- Directory transfers reuse cancellation tokens and parent paths. Remote target
  checks reuse one listing per directory, with individual checks for ambiguous
  entries, symlinks and servers that deny directory listing.

- Update russh to 0.63.3 and adapt host-key verification to its new API while
  preserving plain-key TOFU/pinning. Host CA trust remains unsupported; host
  certificates are not negotiated or accepted as ordinary pinned keys.
- Update Argon2 to 0.6 with explicit key-derivation features for native and
  browser builds. Frozen Argon2 0.5.3 key vectors verify password-derived key
  compatibility; no vault migration is required.

- Desktop MCP is now a main-menu workspace with per-application access, activity
  and token management. Select a vault before choosing its hosts.
- MCP access selection shows vaults alongside their hosts, offers duration presets
  and custom minutes/hours/days, and includes client-specific connection guides.
- MCP host grants can have no time limit. Tokens remain valid until rotation or
  deletion. Native access choices now persist in version 1 device-local encrypted
  metadata and resume after unlock/restart if security data is unchanged. Timed
  access retains its original expiry; revoke/rotation deletes saved permission.
  Existing databases remain readable; vault/wire encodings are unchanged.
  MCP session results return a nullable `expires_at` for unbounded grants.

### Fixed

- SFTP folder and single-item transfers preserve symbolic links, including
  relative and dangling targets. Links such as `.venv/lib64 -> lib` no longer
  fail as ordinary file downloads or use the link length as a file size.
  Overwrite replaces destination links without modifying their referents;
  existing directory links inside the destination tree are rejected.

- Applying a conflict choice to all files in an SFTP folder no longer repeatedly
  switches queue state for each file, blocking the interface. File completion
  updates are coalesced while preserving final progress and per-file retry choices.

- Local SFTP operations can create and access hidden files and directories inside
  their allowed filesystem scopes on macOS and Linux, including nested `.git`
  and `.claude` directories.

- Resolve all file conflicts in an SFTP folder transfer before starting its file
  writes, so a sibling write cannot fail and dismiss an unanswered dialog.
  Preserve metadata and directory-creation failures, and show the failing file
  in transfer errors.

- MCP access status reports no time-based output expiry, matching retained command
  history; `limits.output_retention_seconds` is now nullable.

- SFTP transfers: stabilize live speed and ETA, exclude skipped/resumed bytes from throughput, interrupt stalled network I/O on cancel, and prevent retries from racing unfinished writes. Add a collapsible transfer queue, explicit stop states, and individual history removal.
- SFTP cancellation now waits for buffered local writes and interrupts channel-pool waits and channel opening; folder status stays waiting until all file conflicts are resolved.
- Dropping files in an SFTP pane always targets its open directory, including when the pointer is over a folder row.
- Scanning folders for SFTP transfers skips unnecessary native path calls for individual files, reducing preparation time for large local folders.

- Existing self-hosted identities can sign in directly from a fresh device's
  onboarding screen. Escrow and Emergency-Kit recovery remember the installed
  identity's Secret Key in the OS keychain when available.
- Global shortcuts use Cmd on macOS and Ctrl+Shift on Windows/Linux, leaving
  bare Ctrl letters to the terminal. Section, help and zoom shortcuts use the
  same modifier and recognize shifted physical keys; the shortcut sheet matches.

- TXT recording exports preserve visible text between terminal OSC sequences.
- MCP recording cleanup advances in bounded, throttled batches on save and shares
  the existing history read pass, avoiding a full archive scan per command.

- Authentication prompt cancellation preserves other queued requests; MCP command
  approvals wait for authentication dialogs. Failed MCP connections dismiss their
  pending authentication prompts, and active HTTP requests survive connection reuse.

- Desktop builds move to Tauri 2.12 and `tauri-plugin-updater` 2.13.1. The
  AppImage still ships without `libwayland-*` (CI now asserts it), and its
  `GDK_BACKEND=x11` default moved from the launcher hook into the app itself;
  an exported `GDK_BACKEND` is still honoured.
- Android certificate verification uses `rustls-platform-verifier` 0.7.1, which
  also fixes an infinite loop when a system trust anchor has been disabled in
  Android settings. Its component is fetched from upstream's Maven archive at a
  pinned commit and checked against SHA-256 pins.

### Security

- Update rustls to 0.23.45 in the server/core and native client lockfiles to
  reject TLS 1.3 handshake messages crossing encryption-level boundaries
  (RUSTSEC-2026-0285).

### Compatibility

**Vault format and server protocol are unchanged** — local storage schema
version 9, AAD encodings, encrypted sync and the server HTTP surface `/v1` are
the same as in 0.4.0. Nothing here migrates a vault or changes what a server
must speak; upgrading the server first remains the rule, but this release asks
nothing new of it. Argon2 0.6 derives the same keys as 0.5.3, pinned by frozen
vectors, so existing passwords unlock existing vaults without conversion.

**Two visible changes land without asking.** On Windows and Linux, global
shortcuts move from bare `Ctrl` to `Ctrl+Shift`, so `Ctrl` letters reach the
terminal; **Settings → Keyboard shortcuts** rebinds any of them. SFTP overwrites
now stage the new file beside its destination and commit with
`posix-rename@openssh.com`: a server without that extension refuses the
overwrite and leaves the old file intact, where before it was replaced in place.

Everything else added here is local and per-device, and none of it syncs:
terminal layouts and named workspaces (version-2 local metadata, migrated from
version 1), shortcut bindings, and MCP registrations, grants and recordings
(version-1 local metadata). Mobile has no MCP listener.

**Building from source** needs Rust 1.95 or newer; the pinned project toolchain
satisfies this. See [Upgrading](docs/upgrading.md) for the step-by-step checks.

## [0.4.0] — 2026-08-25

### Added

- **The interface has a scale.** On a HiDPI monitor the text around the terminal
  was too small and nothing in Settings changed it. The nearest setting was
  **Interface density**, and it is the wrong axis — density moves *spacing*, so
  reaching for it made a cramped interface more cramped and the type no bigger.
  The terminal was fine, because the terminal has always had its own zoom; it was
  the host list, the sidebar, Settings, the SFTP panes and every label around it
  that did not answer to anything.

  **Settings → Appearance → Interface scale** now offers 90 / 100 / 110 / 125 /
  150 %, and a reset back to 100 %. There is no sample line beside it, because
  the pane you are reading is already at the chosen scale — you pick by looking
  at the app, not at a swatch of it. It applies at once,
  persists per device the way density and the terminal preferences already do,
  and is never synced — a laptop setting has no business following you onto a
  desktop where it is wrong.

  Scale and density stay independent, which is the whole point of adding a second
  axis rather than overloading the first: large type at compact spacing is a
  perfectly good way to fit a lot of readable rows on a laptop.

  **The terminal keeps its own zoom, and the two never compound.** Webview zoom
  would have been a one-line implementation and was rejected for exactly that
  reason — it scales the terminal too, and anyone who had used both controls
  would land on a size neither of them asked for. What ships instead is a root
  font size with every interface size expressed relative to it, so the terminal
  *chrome* — tab strip, pane headers, search box, status line — grows with the
  rest of the interface while the grid answers only to ⌘/Ctrl +, −, 0.

  At 90 % touch targets stay at their 44px minimum and hairlines stay one pixel:
  scaling down makes the type smaller, not the things you have to hit or the
  lines that separate them.

  On a **first launch** the starting point comes from the display instead of
  always being 100 % — but from the gap between the scale your desktop asked for
  and the one the webview actually applied, not from the raw scale factor. On a
  Retina Mac those agree and the answer is 100 %, which is correct, because macOS
  has already made the interface the right physical size. Once you have picked a
  value yourself, the display never gets a vote again — plugging in a monitor
  cannot undo your choice.

  Not offered on phones, which already scale through the OS, and nothing about
  phone sizing changed.

- **The vault locks when the screen does.** Auto-lock only ever watched UniSSH's
  own window: lock your screen and walk away, and the vault stayed open until an
  inactivity timer that had barely started happened to expire — or, with the
  timeout on "Never", indefinitely. Closing the lid was worse, because a
  suspended machine's idle timer does not tick at all. Locking the screen is the
  clearest "I am leaving" anyone gives a computer, and it was the one signal
  UniSSH ignored.

  It now locks with the OS, on by default, through the same lock the lock button
  and the idle timeout use — the same zeroize, the same teardown of terminals,
  tunnels, transfers and SFTP panes, the same unlock screen, which now says
  which of the two took your sessions away. A short grace period covers locking
  the screen for thirty seconds and coming straight back: come back inside it
  and the pending lock is cancelled with nothing lost. **Settings → Lock** has
  the control — off, at once, or a grace of 30 s, 1 min or 5 min. Sleep is never
  graced; the machine is going down and there is no changing one's mind.

  The two settings are independent, which matters most if your auto-lock is on
  **"Never"**: that switches off the *idle timer*, and it always did — it never
  meant "never lock". So a "Never" instance now locks when the screen does,
  which is the point. If that is not what you want, the new control has its own
  off switch.

  Sleep does, though, *wait*. Hearing "the machine is suspending" and merely
  asking for a lock would let it go down with the keys still in memory, which is
  the one thing this is for — so on Linux UniSSH holds a logind delay inhibitor
  and on Windows it holds the power broadcast open, releasing only once the
  vault is actually shut. Bounded in both cases — and bounded by what each OS
  says it allows, not by one number picked to suit: a laptop that will not sleep
  is worse than a vault that locked a moment late.

  On macOS the same promise is weaker, and deliberately so. Apple's own guidance
  draws the line — Cocoa's sleep notification is for hearing about a sleep, and
  only I/O Kit can delay one — so there UniSSH asks for the lock and the machine
  does not wait. Note also that macOS reports a screen lock when the screensaver
  or display sleep starts, whichever your "require password" setting says; for a
  tool holding SSH keys that is the right way round, and the grace period (and
  the off switch) are there for the machine with an aggressive screensaver.

  Detected from `com.apple.screenIsLocked` and the will-sleep notification on
  macOS, `WTS_SESSION_LOCK` and the power broadcast on Windows, and logind's
  session `Lock` plus `PrepareForSleep` on Linux, with the GNOME/KDE screensaver
  as a fallback where logind stays quiet. A desktop that emits neither signal
  behaves exactly as it did before rather than failing. Desktop only: nothing on
  a phone emits these, and app backgrounding there is a different question.

- **Hosts can be dragged into a group.** Filing a host was menu-only — open the
  overflow menu, find "Move to group", pick the target, and repeat for every
  host you wanted moved — while every other rearrangeable list in UniSSH is
  dragged. Pick up a host card or row and drop it on a group in the sidebar and
  it moves there, leaving whatever group it was in; drag one host out of a
  multi-selection and the whole selection goes with it, drag one that is *not*
  selected and only that host moves. The group under the pointer is ringed so
  the destination is visible before the release, Escape abandons the drag, and a
  drop on anything that is not a group — the toolbar, a tag chip, empty space —
  does nothing and says nothing. Dropping a host on the group it is already in
  writes nothing at all, so the list does not flicker for a no-op.

  The menu path is untouched, and it stays the only path on a phone, where a
  vertical drag is a scroll. It also gains **Copy address**: text on a
  `draggable` element cannot be selected, so dragging a card took away the one
  way there was of getting a host's address off this screen. The menu item is
  better than what it replaces — it works in the list layout too, where the
  address is ellipsised, and it does not depend on hitting 12px of mono type.

- **The host picker has a search box and a keyboard.** The `+` in the terminal
  and SFTP tab strips only offered a search past six saved hosts, so anyone with
  fewer never saw one; it now appears for any non-empty list. The list also
  answers to the keyboard: ↑/↓ move a highlight that wraps at both ends, Enter
  opens it, and the row under the pointer is the same highlight, so mouse and
  keyboard cannot disagree about what Enter would do. On a phone the field no
  longer grabs the caret on open — that pops the on-screen keyboard over the
  list before you have decided to type.

- **`~/.ssh/config` imports follow `Include`.** A top-level config that is
  little more than `Include project1/config project2/config` is an ordinary
  layout, and `ssh` has followed it for years; UniSSH listed those paths as
  "seen but not followed" and imported none of the hosts behind them. Picking a
  config now reads it the way `ssh` would — `~` expanded, relative paths
  resolved against the config's own directory, globs matched and sorted, an
  include that is missing or unreadable skipped rather than fatal, and a file
  reached twice read once so a config that includes itself terminates. Pasted
  config text is unchanged: it has no filesystem behind it, and still says which
  includes it could not follow.

  Because the directory layout usually **is** the grouping, each included file
  becomes a subgroup — `project1/config` → *project1* — created under the group
  the import targets rather than at the root, and reusing a group of that name
  if one is already there, so re-importing converges instead of multiplying
  groups. It is on by default, with a per-file opt-out and a switch for the lot.

  Following includes means reading files you did not name one by one, so the
  preview now lists **every file the import read**, attributes each host to the
  file it came from, shows the file → group mapping before anything is written,
  and names the includes it could not open. Directives UniSSH does not implement
  are still reported, now per file.

- **`~/.ssh/config` imports into the group you have open.** Selecting a group
  and importing put every host at the vault root — the import had no notion of a
  target at all. The preview now shows where they will land, defaults to the
  selected group, and lets you change it, including an explicit *No group* which
  is what the old behaviour was without saying so. Hosts that already belong to
  another group are **moved**, not added twice: membership is exclusive
  everywhere else in the app, and a host in two groups is a state the host
  editor silently repairs by dropping one of them.

- **A "Classic Console" terminal theme.** Every other built-in is a designed
  palette; this one is the terminal you already have — a true-black background
  and xterm's own ANSI ramp, written out rather than derived, so colours land
  where muscle memory expects them. ANSI black is the one deliberate departure:
  authored faithfully it would be #000000 on a #000000 background, i.e.
  invisible text, so it keeps the lifted tone every theme here uses. The rest of
  the ramp is xterm's as it is, dim channels included — that palette's blue is
  famously dark, and a Classic Console whose blue is not that blue is a
  different theme wearing the name. If you want those lifted, Settings →
  Terminal → minimum contrast does it for any theme. Custom themes cloned from a
  built-in now also keep an explicit bright ramp across a restart, where before
  the saved copy silently fell back to a derived one.

- **The terminal has a clipboard in both directions.** A remote `tmux` with
  `set-clipboard on`, `zellij` or `nvim` copying to the system clipboard sends
  OSC 52, and UniSSH dropped it — the multiplexer said "copied to clipboard" and
  nothing arrived, so the only way out was fighting Option/Shift for a local
  selection under an app that had taken the mouse. Those writes now land in your
  clipboard. Deliberately **write-only**: the `?` form of the sequence, which
  asks the terminal to *read* your clipboard back to the remote host, is never
  answered — that is an exfiltration channel, and no amount of convenience buys
  it. Oversized or malformed payloads are ignored rather than clobbering what
  you already copied.

  Keyboard paste on Linux and Windows: `Ctrl+V` and `Ctrl+Shift+V` both work.
  Windows had no keyboard paste at all, because WebView2 never delivers a native
  paste to the terminal; macOS keeps the system's own `⌘V`.

- **SFTP: make a file, not just a folder.** The pane could create a directory
  and not an empty file, so an arbitrary new file meant uploading a placeholder
  from somewhere else. **New file** sits next to **New folder** in the toolbar
  and the context menu. It creates *exclusively* — the server is asked for a
  create-if-absent open, so a name that already exists comes back as "«x» already
  exists" and the file behind it is untouched; losing that race costs an error
  message rather than a blanked file. Name validation is now shared by new
  folder, new file and rename, which also stops `.` and `..` reaching the server.

- **SFTP: edit a remote file in your own editor.** Open a remote file in whatever
  your OS opens it with — vim, VS Code, Preview — and every save is pushed back
  until you stop. The pane lists what is being edited, with the copy's path and a
  stop button. **Settings → SFTP** chooses whether **Open** means the built-in
  editor or the external one; the other stays in the file menu either way.

  Two things worth knowing before you use it. The copy handed to the editor is
  **the file in the clear** — it lives in a private `0700` scratch directory and
  is the only unencrypted copy — and it is deleted when the edit stops, when the
  app quits, and wholesale at startup, which is what covers a crash. And if the
  remote file changed underneath you, the upload stops and asks: overwrite, keep
  both, or keep theirs. Locking the vault suspends watching without deleting the
  copy, since editing elsewhere is exactly what makes this window idle enough to
  auto-lock. Desktop only.

- **Settings opens over your session, and answers `⌘,`.** It was a route, so
  opening it took the whole screen away from a running terminal, and there was no
  `⌘,` binding at all — a toolbar button and the command palette were the only
  ways in. `⌘,` / `Ctrl+,` now opens and closes it, over the current view on the
  desktop, matched on the physical key so a Cyrillic or Dvorak layout still
  reaches it. Every entry point behaves the same way, including the title-bar
  button, the palette and the terminal's theme chip. A phone keeps Settings as a
  full screen: there is no room to show a session behind a panel.

- **The shortcut sheet documents copy, paste and selection — and three chords it
  had been printing wrong.** Copy-on-select has worked since the first commit,
  and Option (macOS) or Shift elsewhere selects inside an app that has taken the
  mouse, but none of it was written down, so it read as missing. The sheet behind
  `⌘/` went from eight rows to eighteen in three labelled groups. Writing it down
  meant checking each row against the code that implements it, and three were
  lying: terminal zoom reset, section switching by digit off macOS, and the chord
  that opens the sheet itself all printed a `Shift` that turns the key into `)`,
  `@` or `?` and never matched. All three now print, and are, the bare `Ctrl`
  form.

- **The server's first-run setup code survives a restart.** Someone
  self-hosting hit a port conflict, restarted the container to fix it, and lost
  the setup code with the scrollback — the instance was still unclaimed and its
  data intact, but the only ways back were knowing an environment variable or the
  `reclaim` command. `unissh-server setup-code` now reports where the code stands
  (pinned in config, issued on an earlier boot, never issued, or claimed), and
  `unissh-server setup-code --rotate` mints a new one, taking effect immediately
  with no restart. It refuses on a claimed instance — `reclaim` is that path —
  and on a code pinned in the config, where a rotated value would be silently
  overwritten at the next boot. The unclaimed boot log now names that command,
  `docker compose exec` form included, instead of an environment variable.

- **The published ports are yours to move.** Both compose stacks hard-coded
  Caddy's host ports, so a machine already serving something on 80 or 443 had to
  edit a tracked file and own a merge conflict on that line at every upgrade.
  `UNISSH_HTTP_PORT` and `UNISSH_HTTPS_PORT` now carry today's values as their
  defaults, the HTTPS one moving its HTTP/3 UDP mapping with it so the two cannot
  drift apart. With neither set, the rendered compose config is byte-identical to
  before. Moving the HTTP port breaks ACME's HTTP-01 challenge, which is answered
  on the real public `:80` — that caveat and its two ways out are documented next
  to the variables.

- **Connect through an HTTP, SOCKS4 or SOCKS5 proxy.** A host can now carry an
  outbound proxy alongside (or instead of) a jump host: the proxy wraps the
  first TCP hop — the target, or the first bastion of a `ProxyJump` chain, so
  `proxy → bastion → target` works. Authentication is supported where the
  protocol has it (HTTP Basic, SOCKS5 RFC 1929; SOCKS4 sends the username as
  its ident and has no password). The proxy password is stored the way every
  other stored secret is — a reference to a vault password item, decrypted in
  the core at connect time — so a profile never carries the secret itself.
  Importing PuTTY sessions now brings `ProxyMethod` 1/2/3 across as well, where
  before they were dropped in silence. The CLI gains
  `--proxy scheme://[user[:pass]@]host:port`.
- **The proxy is part of the anti-redirect pin.** For a shared host that a
  member logs into with their personal identity, repointing the profile at a
  different proxy now changes the pinned destination and is refused as a
  redirect, exactly as inserting a jump host already was — the threat is the
  same one: routing someone else's credential through a machine of your
  choosing while `host:port` stays untouched. Existing pins are byte-identical
  and keep matching; only adding a proxy changes one.

Vault format: unchanged (the proxy is a new optional field inside the profile's
existing encrypted body; profiles without one serialize byte-for-byte as
before). Server protocol: unchanged.

**Mixed-version caveat, if you sync a vault to a team.** A client older than
this release reads a proxied profile without error and connects **directly**,
ignoring the proxy — its forward-compatibility rule is to preserve fields it
does not understand, not to refuse the record. Where the proxy is the mandated
egress path rather than a convenience, upgrade everyone who uses that vault
before setting one; this build refuses to connect past a proxy it cannot
understand, but it cannot make an older build do the same.

### Changed

- **The window buttons moved to the right on Windows and Linux, and the order
  changed with them.** UniSSH draws its own title bar there, and it had been
  drawing close / minimize / maximize in the top-*left* corner — macOS's layout,
  on desktops that have never used it. Two people reported the same thing from
  two different channels, which is what separates a wrong default from a matter
  of taste: the one button everybody reaches for without looking was in the wrong
  corner, and worse, **close** sat exactly where Windows puts **minimize**.

  They are now on the right, in minimize / maximize / close order, so the corner
  your hand goes to is the one your desktop taught it. **This will move the
  buttons on upgrade** for everyone on Windows and Linux — that is the point of
  the change, but it is a visible one. **Settings → Appearance → Window
  controls** puts them back on the left, in the old order, and remembers it. The
  order follows the side rather than being a second setting of its own: nobody
  wants close between the other two, and offering the two axes separately is the
  only way to end up there.

  **macOS is untouched** and is offered neither control. Its traffic lights are
  drawn by the system over our bar, in the corner every Mac window uses, and the
  bar's only job there is to reserve their strip — which it still does, and still
  gives back in full screen.

- **"Draw our own title bar" is now available on Windows, not just Linux.** Turn
  it off and you get the real system frame: the platform's own buttons, and with
  them snap layouts, the window menu and the maximize hover flyout that a
  custom-drawn bar cannot offer. Our own controls disappear rather than doubling
  up, and so does the window-controls setting — with a system frame there are no
  buttons of ours left to place. Linux behaviour is unchanged, including the
  part where an untouched setting keeps following your desktop: off under a
  tiling window manager, on everywhere else. macOS stays out, and not from
  caution — the runtime call that would do it there produces a square window
  with no close button.

  Vault format and server protocol: unchanged.

### Fixed

- **Every cloud/server operation on Android failed with `event loop thread
  panicked`.** Adding a server, signing in from another device, syncing a vault —
  all of it, on every Android build including v0.3.1, while the same server
  worked from desktop. The message named nothing useful: it is reqwest's, raised
  on reqwest's own internal thread after the *real* failure was thrown away.
  Certificate verification goes through `rustls-platform-verifier`, which on
  Android reaches the system trust store over JNI and has to be handed the JVM
  and the app `Context` before it verifies anything — and never was. It panicked
  where reqwest builds its client, and reqwest, unable to recover, panicked again
  with the string users saw. The verifier is now initialised before the first
  HTTPS request, and its Kotlin component is wired into the Android build.
  Android keeps verifying against the **system** trust store, like every other
  platform, so a self-hosted server behind a private CA still works by installing
  that CA's root on the device — no bundled root list. Desktop behaviour is
  unchanged.

- **A terminal on a phone would not scroll.** Dragging the output moved the whole
  interface sideways and left the text exactly where it was. The layer under your
  finger is the one xterm paints on, not the one it scrolls, and with nothing
  scrollable beneath the gesture the platform went looking for something it could
  move and found the app. A vertical drag now scrolls the scrollback, following
  the terminal's own zoom, and finger-down reveals older output like every other
  surface on the device. Desktops never saw this and are unchanged.

- **The on-screen keyboard made the whole interface slidable.** With a keyboard
  up you could pan the app around by roughly the keyboard's height. The shell was
  sized in viewport units, which follow the browser's disappearing chrome and know
  nothing about a keyboard, so it stayed a full screen tall inside a viewport that
  was much shorter — and an oversized fixed box is exactly what a platform lets
  you drag. The keyboard now comes off the shell's *height*. A device that
  already shrank its layout viewport measures a zero inset and is untouched.
  There is also, at last, **a key that puts the keyboard away**: it was covering
  two fifths of the output you were trying to read, and the only escape was
  leaving the session.

- **A host card could push a narrow phone screen sideways.** On a 360dp screen
  the card ran past the right edge and turned the list into something you drag
  horizontally to read. The touch layout gives every card a permanent **Connect**
  button whose label must stay readable, and a grid track sized `1fr` widens to
  fit exactly that kind of unshrinkable content instead of making it fit. The
  desktop layout keeps its 248px floor and is unchanged.

- **The search field wore a colour from no theme we ship.** On macOS and on the
  phones the filter box on Hosts came out brown against the dark theme, and a
  foreign grey against the light one. Neither is ours — the field is filled from
  the palette, and no palette here has a brown in it. The colour was the engine's
  own. `index.html` tells the webview the page supports both schemes and leaves
  the choice to the OS, and nothing ever narrowed that to the theme you actually
  picked, so everything the engine draws for itself — autofill fills, scrollbars,
  the caret, form-control defaults — followed your **system** setting instead.
  On a dark Mac that dropped WebKit's dark autofill wash, a desaturated yellow
  that reads brown, into our dark interface; with the app set to light on that
  same Mac it dropped the engine's dark greys into our light one. The webview is
  now told which scheme it is painting into, and autofill is stopped from
  washing a field we have already coloured.

  **The field also stopped carrying a fill.** With the colour right it still read
  as foreign, and that part was ours: it sat in a row where the sort control and
  the layout toggle are a frame and nothing else, and it was the only filled box
  among them — a grey pill against white on the light theme, a lit slab on the
  dark one. The frame alone says "field" next to neighbours that say it the same
  way, and focus still moves that frame. Its text matches them too now — the same
  size and weight as the sort control beside it, and a prompt in the same grey as
  every other label in that row, where before the engine picked that grey itself.

- **A reconnected pane could paste `^[[200~` into your shell.** A pane keeps its
  terminal across a reconnect so the scrollback survives — but the dead session's
  app may have left private terminal modes switched on, and the fresh shell on
  the other end starts from defaults. Stale bracketed paste wrapped every paste
  in escape codes that a server which never enabled the mode printed literally;
  stale mouse tracking ate clicks, a stale alternate screen hid the scrollback,
  and stale synchronized output looked like a hang. Reconnecting now switches
  those modes back off — exactly what a well-behaved app sends on exit — instead
  of resetting the terminal, which would destroy the scrollback the pane was kept
  alive for.

- **An error that named the request instead of the reason.** A failed cloud
  operation reported reqwest's outer message — "error sending request for
  url (…)" — which is equally true of a DNS failure, a refused connection, an
  unreachable network and a timeout. That is how the Android bug above hid for a
  whole release. The deepest cause is now appended when it adds anything, and the
  full chain is logged either way. A TLS failure goes further and says what to
  do: an untrusted issuer names installing that CA's root into this machine's
  trust store, with distinct wording for a hostname mismatch and an expired
  certificate.

- **A documented renewal path that ended in an outage.** `deploy/` told operators
  that rewriting `fullchain.pem` / `privkey.pem` was enough and no command was
  needed. Watching it disproved that: Caddy loads a file-based certificate once
  and keeps serving it — swapped under a running container, the original was
  still on the wire 75 seconds later, and a plain `caddy reload` is a no-op
  because the config has not changed. `caddy reload --force` or a restart is
  required, and that is now stated everywhere the file mode is mentioned, with a
  deploy hook to wire it into. The same page also handed out a `chmod 600` for a
  key that must be readable by the container's user, which makes the server exit
  at startup; the chown is now a command, and the error is in troubleshooting so
  it can be searched for.

- **A dependency advisory, on the server side only.** `h2` accepted and queued
  empty DATA frames without limit, so a peer that never drained its streams
  could push a server's memory up until it overflowed and panicked
  (RUSTSEC-2026-0258, low severity). The server reaches h2 only through hyper,
  and the client is not affected — it keeps its own lock file, which never
  carried the advisory. Taken at `h2` 0.4.17.

### Compatibility

**Vault format and server protocol are unchanged** — local storage schema
version 9, server HTTP surface `/v1`, the same baseline every release since
0.1.3 has held. Nothing in this release migrates a vault or asks a server to
speak differently, so an older client and this one can share both.

The one forward-compatibility caveat is the proxy, and it is stated in full
under **Added**: an older client reads a proxied profile without error and
connects **directly**, because its rule is to preserve fields it does not
understand rather than refuse the record. If a proxy is your mandated egress
path rather than a convenience, upgrade everyone who uses that vault first.

**Two visible changes land without asking.** On Windows and Linux the window
buttons move to the right in the platform's order — **Settings → Appearance →
Window controls** puts them back. On macOS, "lock when the screen locks" fires
when the screensaver or display sleep starts, whatever your "require password
after…" delay says; that is what the OS reports and the behaviour is
deliberate.

Everything else added here is local and per-device, and none of it syncs:
interface scale, the window-controls and title-bar settings, the choice between
the built-in and an external editor, and the plaintext scratch copies an
external edit makes (which are deleted when the edit stops, on quit, and
wholesale at startup).

**Operators:** `UNISSH_HTTP_PORT` and `UNISSH_HTTPS_PORT` default to today's
values, so an unchanged deployment renders a byte-identical compose config.
`unissh-server setup-code --rotate` takes effect on a running server with no
restart, and refuses on a claimed instance or a code pinned in the config.

## [0.3.1] — 2026-08-10

### Added

- **SFTP: the saved hosts are in the empty pane.** A pane slot with nothing in
  it used to show a line of advice pointing at the `+` in its tab strip; it now
  lists the hosts themselves, one click from a session. The `+` still works and
  still opens the same list — this only stops the empty state from being a
  signpost to a control instead of the thing itself.
- **SFTP: a drive picker in the local pane.** A machine with more than one disk
  had no way to reach the others: the pane opens in your home directory and
  *up* bottoms out at that volume's root, so `D:\` or a mounted USB stick was
  reachable only by typing its path into the breadcrumb. The breadcrumb now
  leads with the current volume, and the button lists the rest with their free
  and total space. It appears only when there is more than one volume, so a
  single-disk machine sees the breadcrumb it has today. Windows drive letters,
  `/Volumes` on macOS, and removable and secondary media on Linux
  (`/media`, `/run/media`, `/mnt`); the list is re-read each time it opens, so a
  stick plugged in after the fact shows up without a restart.

### Changed

- **One app icon everywhere.** The desktop, iOS and Android icons, the site
  favicon and the mark inside the app were four separate pieces of artwork that
  had drifted apart — the in-app one was a mono-font `›_` set as text, the
  favicon was a different colour scheme entirely. All of them are now rendered
  from a single master: a superellipse tile (continuous curvature, rather than a
  rounded rectangle's straight-then-arc corner) under a `>_` in white. The mark
  no longer follows the theme accent — it is the brand, and it should look the
  same whichever accent you picked; the `SSH` in the wordmark still does.
  Platform conventions are respected rather than flattened: iOS and the Windows
  tiles get full-bleed square art because the OS applies its own mask, and the
  Android adaptive layers stay split into a plain gradient background and a
  transparent foreground whose glyph fits the 66dp safe zone.

Vault format and server protocol: unchanged.

## [0.3.0] — 2026-08-01

### Added

- **A local terminal** on desktop: a shell on your own machine in a tab, living
  by the same rules as an SSH session — splits, zoom, search, themes,
  copy/paste, snippets, session recording. Three ways in: the `+` picker in the
  tab strip, `⌘⇧S` / `Ctrl+Shift+S` from anywhere (**S** for shell — `L` is
  "lock the instance" and a security control keeps its key; the Shift is because
  a bare `⌘S` saves in the SFTP file editor), and *Split → local shell* in a
  pane's menu. Not in the sidebar: every row there is a destination you return
  to, and a local shell is an action that opens a new tab each time. Settings →
  General picks
  the shell, its arguments and the starting directory; leave any of them empty
  and it follows the system (`$SHELL` → your `/etc/passwd` entry → `/bin/sh`;
  `pwsh` → `powershell` → `cmd` on Windows).

  A local pane is **always marked as local** — a laptop icon in the tab and the
  session rail, and the machine's own name with the word *local* in the status
  bar. Running the right command on the wrong machine is exactly the failure
  this feature could otherwise introduce, so telling the two apart is not left
  to memory. A local shell also never auto-reconnects: it does not drop off the
  network, it exits, and the pane offers **Restart** in the same place.

  Auto-lock closes local tabs along with everything else and terminates the
  processes running in them — Settings says so rather than leaving you to find
  out. Recording local sessions is off by default and, when switched on, writes
  to your **personal** vault where you have one, so a recording of your own
  machine does not sync to a shared team vault; if there is no personal vault,
  Settings names the vault it would use instead.

  **Not on mobile.** On iOS this is not a matter of effort: the sandbox forbids
  `fork`/`exec` and there is no shell in the bundle — which is why terminal apps
  there either link commands as a library or ship an x86 emulator. Android could
  do it and deliberately does not. The entry points are hidden there and the
  core answers "not available on this platform".
- **Windows builds for ARM64** (`_arm64-setup.exe` and `_arm64_en-US.msi`),
  alongside the existing x86-64 ones. Windows on ARM already ran the x64 build
  under emulation, so this is a performance gap rather than a coverage one — but
  emulation taxes exactly the two things this app does continuously, vault crypto
  and terminal I/O. Every desktop platform now ships both architectures. The
  bundles are built natively on `windows-11-arm` rather than cross-compiled,
  because cross-compiling would also have to cross-build the vendored OpenSSL
  that SQLCipher links on Windows.
- **The window frame can now be left to your window manager** — on Linux,
  Settings → Appearance → *Draw our own title bar*. Until you touch it, the
  answer follows your desktop: off under a tiling window manager (niri, sway,
  Hyprland, river, i3 and friends), which draws no title bar and closes windows
  from the keyboard, and on everywhere else, so no existing desktop changes
  shape. Off removes the bar entirely rather than emptying it, and hands the
  frame back to the compositor. macOS and Windows are untouched by this and do
  not show the setting: on macOS the traffic lights are drawn by the system over
  our bar, and it is our bar that reserves the strip they sit in.

### Fixed

- **The AppImage would not start at all on a current Wayland desktop**, dying
  before any window with `Could not create default EGL display: EGL_BAD_PARAMETER`.
  We bundled `libwayland-*`, and because the AppImage puts its own libraries
  first on the search path, the host's Mesa — which we do *not* bundle — loaded
  our copy instead of the one it was built against. The bundle no longer ships
  those four files; the host's are correct by construction. Worth stating plainly
  because the workarounds circulating for this error do not work: neither
  `EGL_PLATFORM=x11` nor `WEBKIT_DISABLE_DMABUF_RENDERER` helps, since the
  mismatch bites when Mesa loads the library, before any of those settings mean
  anything.
- **The window could not be closed at all** — not by the button, not by a WM
  hotkey, not by the compositor, leaving `Ctrl+C` in the launching terminal or
  killing the process as the only way out. Two separate causes, both fixed.

  The one that bit every platform: asking for the confirm-on-quit prompt is not a
  passive subscription. Once the app listens for the close, Tauri stops closing
  the window itself and waits for the app to finish the job — and finishing it
  needs a permission that *closing* does not, which we had never granted. So the
  final step was refused every time, silently, on every route out of the window.
  It went unnoticed for as long as it did because `⌘Q` on macOS quits the app
  without going through the window at all, and because on Linux the app drew its
  own close button until this release handed the frame to tiling window managers
  — which is how it surfaced, from an Arch/niri desktop where the compositor is
  the only way to close a window.

  The second: Tauri destroys the window only once our handler returns, and it
  neither catches exceptions nor times out, so any failure inside it disabled
  closing permanently rather than merely skipping the confirmation. Every path
  through that handler now fails open.
- **On Linux the Secret Key was remembered in the wrong place.** "Remember on
  this device" wrote to the kernel keyutils facility, which is a cache: it is
  held in memory, it is cleared by a reboot, and nothing in it appears in
  Seahorse, KWalletManager or any other tool where you would look for — or
  revoke — a stored credential. It now uses the Secret Service (GNOME Keyring,
  KWallet, or whatever your desktop provides), which is the actual counterpart of
  the macOS Keychain and the Windows Credential Manager: it survives a reboot and
  it is visible and revocable where you expect. A key an older build left in
  keyutils is moved across the first time it is read, so upgrading in a session
  you have not rebooted keeps your key; upgrading after a reboot means entering
  it once more, which was already true every time you rebooted. On a desktop
  running no Secret Service at all the feature cannot work and now says so in the
  log instead of appearing to work until the next boot.
- **"New snippet" jumped across the header one frame after opening Snippets**,
  and Recordings had the same defect. Both views sized themselves by their own
  content instead of filling the window, so the header was laid out twice: once
  against the width of the header alone, then again once the list underneath it
  arrived. One frame, but a very visible one on a fast display. Snippets,
  Recordings and Tunnels also gained the entry motion the rest of the app has
  had — they were the three views still appearing without any.
- **Resizing the window was laggy.** The root component kept the window width in
  state as a pixel value, so every frame of a resize re-rendered the entire app —
  though the only question ever asked of that number was whether the sidebar
  fits. It now holds the answer instead of the width. Most visible under tiling
  window managers, which resize windows constantly rather than only on a drag.
- `GDK_BACKEND` is no longer forced in the AppImage launcher. It still *defaults*
  to `x11`, which remains the right default for GTK on Wayland — but the launcher
  used to overwrite the variable outright, so exporting it yourself silently did
  nothing.

### Compatibility

Vault format unchanged. Server protocol unchanged. A recording of a local
session is an ordinary recording item — same type, same asciicast v2 document,
stamped `localhost` and your OS account — so an older client lists and plays it
without knowing where it came from.

`latest.json` gains a `windows-aarch64` key alongside `windows-x86_64`; the two
are separate entries and neither displaces the other. **An existing x64 install
on an ARM machine does not switch feeds and is not stranded** — the updater
matches the architecture a binary was compiled for, not the one it is running
on, so it keeps following `windows-x86_64` and keeps updating. Moving to the
native build is a deliberate, manual reinstall.

The window-chrome setting is stored locally, per install, alongside the other
appearance preferences — it is not part of the vault and does not sync. Leaving
it untouched keeps the detection live on every boot, which is what makes the
same vault behave correctly on a tiling session and a plain desktop; setting it
once freezes the answer for that install.

**Linux only:** the store behind "remember the Secret Key on this device"
changes (see Fixed), and the cloud refresh token moves with it. Nothing in the
vault or on the wire is affected, and no other platform is touched. Whatever the
old build left in keyutils is carried across on first read, so upgrading in a
session you have not rebooted keeps both your Secret Key and your server
session; if keyutils had already been cleared — by a reboot, which is what
keyutils does — you enter the Secret Key and sign in once more, and after that
they last.

## [0.2.0] — 2026-07-30

### Breaking changes

- **The per-host tmux toggle is gone.** It was typed, not executed: the attach
  went out as text into the PTY the moment the shell opened, which raced slow
  logins, landed blind on endpoints that are not a POSIX shell, and re-ran into
  whatever a reattached pane was already running. The replacement is honest
  about being a command: add a **startup snippet** with `tmux new -A -s main`
  (or your variant) to the same host. Profiles that carried the old flag keep
  it, inert — the field round-trips unknown, nothing needs migrating — but
  sessions stop self-attaching until you add the snippet.

### Added

- **Two-factor logins work.** A `keyboard-interactive` prompt that no stored
  secret can answer — a one-time code, a push confirmation, a forced password
  change — is now put to you instead of being answered with your password. That
  was the actual defect: a two-factor login sends two rounds, and both were
  answered from storage, so the second was always wrong and the failure looked
  like a bad password. The stored password still answers a plain PAM round by
  itself, so nothing prompts needlessly.
- **Hardware keys, through the system ssh-agent.** A per-host auth kind that
  delegates signing to the operating system's agent — which is how a FIDO/U2F
  token, a PKCS#11 smart card, a Secure Enclave key, 1Password or gpg-agent
  becomes usable at all. For such a host the key lives outside the vault, by
  definition; [`THREAT_MODEL.md`](THREAT_MODEL.md) states that plainly. What is
  stored is the public key, which is a handle.
- **Agent forwarding — one key, one confirmation at a time.** Off by default,
  per host. It exists so that git or ssh running *on* that machine can use your
  key without the key being copied there — the case ProxyJump cannot help with.
  Deliberately narrower than OpenSSH's: only the key this connection
  authenticated with is offered (the full agent is a map of everywhere you log
  in), and every signature raises a prompt that names where it would log in.
- **A portable, encrypted backup of the whole vault.** Export writes a
  `.unisshbak` that opens with its passphrase *alone* — no keyset, no account,
  no server — and restore, beside "Create vault", always creates a **new**
  vault next to the original rather than replacing anything live. The
  passphrase is asked for twice and never stored, and the dialog says what that
  buys and costs in those terms: a bundle any instance can open, and a typo you
  will not notice for months is an unrecoverable file. This is also the
  documented way *out* — the README now says so where it compares vendors.
- **Version history for passwords and notes.** The vault kept every earlier
  value all along; nothing in the app called the API, so overwriting a secret
  looked exactly like destroying it. A clock button now lists versions, newest
  first, live one marked — and each old value reveals on its own, through the
  same deliberate control as a live one, instead of sitting decrypted in a
  dialog.
- **The window chrome is ours.** The native title bar is gone; the app's own
  toolbar is the title bar. Windows and Linux get close/minimize/maximize to
  the left of the logo; macOS keeps its native traffic lights — untouched, with
  the zoom button's tiling menu intact — and the bar shapes itself to them
  instead of the other way round, collapsing the reserved space when native
  fullscreen hides the lights. A locked window still drags and closes, and an
  undecorated Linux window keeps its resize borders, invisibly.
- **Right-click a host.** Connect, SFTP, and group membership — a checkmark per
  group, click to add or remove, "Manage groups…" for the rest — titled with
  the host's name. The first per-host path to groups that does not detour
  through the editor or multi-select.
- **Terminal scrollback is a setting**, default 10 000 rows, with no ceiling
  beyond xterm's own — a live "≈ N MB per session" readout spends the honesty
  budget where a cap would have spent a workaround.
- **Authentication is a list, not five tiles.** Each auth kind carries its
  one-line description in the picker — "Personal" and "System agent" finally
  explain themselves — and the long switch copy for recording and forwarding
  moved behind a "?" instead of turning the switches into footnotes.
- **An expired access token rotates itself.** Meeting one is routine — they are
  short-lived on purpose — so sync refreshes and retries instead of failing
  with an error whose manual remedy only appeared to work on the second try.
- **Barbie** replaced Candy Holo as the opt-in theme family: same slot, pink
  light hero, dark twin, its own terminal palettes — with three colours
  deepened past their nominal values because the contrast is measured, not
  eyeballed.
- **Snippets** — a command library that is vault content, so it is encrypted at
  rest and syncs. Reachable from ⌘K, where selecting one types it into the
  active pane without running it, and linkable per host as startup commands,
  where they do run, in the order you picked them.
- **Session recording** as [asciicast v2], encrypted in the vault, per host.
  Exportable to a file that plays in `asciinema`, because a recording only its
  own tool can read is not evidence anyone else can check. Capped at 8 MB per
  session; a recording that reaches the cap says so instead of ending quietly.
- A **modern-only algorithm policy**: post-quantum key exchange required with no
  classical fallback, Ed25519 host keys, AEAD ciphers. Off by default, because a
  server without ML-KEM then stops connecting.
- **Post-quantum key exchange is now documented.** It is not new — the transport
  has negotiated the hybrid `mlkem768x25519-sha256` ahead of classical
  curve25519 since the first release. It had simply never been written down.
- **Shell integration (OSC 133)**: jump between prompts, and a gutter mark on a
  prompt whose command failed. Nothing is inferred — a shell that emits no marks
  produces none.
- **GPU terminal rendering on desktop**, opt-in. Phones already had it.
- `~/.ssh/config` import now applies `LocalForward`, `RemoteForward`,
  `DynamicForward`, `SetEnv`, `ServerAliveInterval`, `ConnectTimeout` and
  `Compression`, follows `Include`, and — the point — **reports every directive
  it cannot apply**, with its line. A real config is mostly directives UniSSH
  does not implement, and importing in silence left people believing their
  `ProxyCommand` came across.

[asciicast v2]: https://docs.asciinema.org/manual/asciicast/v2/

- Desktop builds for macOS now ship as a **universal binary** — one `.dmg` that
  runs on both Apple Silicon and Intel. Previously the release carried an
  arm64-only build, because GitHub's `macos-latest` runner is Apple Silicon, so
  Intel Macs silently had no artifact at all. Existing installs keep updating
  normally: the updater manifest still advertises `darwin-aarch64`, now alongside
  `darwin-x86_64`.
- Android builds now cover **every ABI**. The release carries a universal APK
  that installs on any device, plus smaller per-ABI APKs (`arm64`, `armv7`,
  `x86_64`, `x86`) for people who want them. Previously only `arm64` was built,
  which left x86-64 emulators and armv7 devices with nothing.
- **Linux builds for ARM64** (`.deb`, `.rpm`, `.AppImage`), alongside the existing
  x86-64 ones. This was the last remaining platform gap: an SSH client is used on
  Asahi, on ARM laptops and on a Raspberry Pi that has a screen attached, and none
  of those had an artifact. ARM *servers* are a different question and were already
  answered — the container images are multi-arch. Windows remains x86-64 only.
- Sideloading instructions for **Android and iOS** in
  [Installing unsigned builds](README.md#installing-unsigned-builds), including
  the Play Protect warning and what re-signing an unsigned `.ipa` with your own
  Apple ID does and does not cost you.
- `.github/dependabot.yml` covering all seven ecosystems (three Cargo
  workspaces, three npm projects, GitHub Actions), grouped so routine updates
  arrive as one pull request per ecosystem per month while security updates are
  not held back by that schedule.
- [Independent review status](SECURITY.md#independent-review-status) in
  `SECURITY.md` — an explicit statement that no third-party audit exists, what
  a stranger can verify without trusting the maintainer, and what remains
  unreviewed.
- This file.

### Changed

- **A chosen host is framed, not filled.** The selection tint recoloured the
  card itself — lightened in dark mode, darkened in light — which read as the
  object changing state rather than being chosen. Selection is now marked
  around the object, in the same voice as the active nav tick; hover keeps its
  faint fill, because pointer feedback is transient and state is not.
- **Sidebar numbers mean "running now", not "stored total".** Open terminals
  and active tunnels count, green-dotted, hidden at zero; the Secrets and
  Known-hosts inventory figures are gone; hosts and groups keep their filter
  counts. A tunnel you forgot you left open is exactly what a sidebar should
  hold in your peripheral vision — how many notes you own is not.
- Release notes and the README download table now name the **architecture** of
  every artifact, and name the architectures that are deliberately not built
  (Windows is x86-64 only; nothing ships 32-bit for desktop).

### Fixed

- **A remote forward (`-R`) bound its port and refused every connection to
  it.** RFC 4254 puts a port in the `tcpip-forward` reply only when the request
  asked for port 0; for a named port the reply is empty, and the delivery table
  was keyed on that emptiness — so the far side listened and every connection
  came back reset while `-L` on the same port worked.
- **Closing a tab threw the session recording away.** Ending the same session
  with `exit` saved it; the ✕ aborted the reader task that delivers the close
  event, and the close event is where recordings are written — deliberately,
  because a dropped connection is exactly the session you want the recording
  of.
- **⌘K opened the palette everywhere except the terminal** — the one place a
  snippet library is any use — and ⌘N, ⌘T, ⌘L, zoom and ⌘1–9 were equally dead
  while a pane had focus. xterm cancels every key it recognises before a
  bubble-phase listener can see it.
- **"Restore as" named the new vault after the source.** The name is a signed
  record inside the bundle, so restoring "Personal" beside the original
  produced two entries called Personal and the field you had just typed into
  did nothing but mint an invisible id. The restore now renames the vault to
  the entered name as part of the same operation — and if that half fails, the
  message leads with "restored, but", because "could not restore" would invite
  a second attempt against the vault the first one just created.
- **A recording could corrupt non-ASCII output at chunk boundaries.** A
  character split across two PTY reads is reassembled instead of becoming a
  replacement character; a genuinely invalid byte is still passed through
  rather than waited on, because a continuation that never comes would stall
  the recording for the rest of the session.
- In the host editor, adding a second new group reopened the input pre-filled
  with the first one's name — and typing then renamed it live. The input edits
  a draft now; Escape discards it, and the committed name only changes on
  Enter.
- Clicking the empty space around the auth picker activated it: the `<label>`
  wrapping the section forwarded every stray click to its first control.
- A fresh key claimed it was "updated 57 years ago" — seconds read as
  milliseconds land in January 1970 — plus five more small findings from the
  same test pass, and two earlier fixes that had only reached one of their two
  call sites.
- In compact density, the hover Connect button rode out of the row it belongs
  to: its offset was tuned for the comfortable card's padding.
- Android ships a real two-layer adaptive icon instead of Tauri's placeholder,
  with a CI check that proves the replacement happened.
- Release notes describe the release they are attached to.
- The docs site's internal links are checked in CI, as are the frontends.
- Documentation claimed `.deb` and `.rpm` installs do not auto-update. They do.
- Removed an unsupported claim that the shared core is "audited" — it is not.
  See [Independent review status](SECURITY.md#independent-review-status).
- **`Match` blocks in `~/.ssh/config` rewrote the host above them.** The
  directive was not recognised, so everything inside a `Match` was merged into
  the preceding `Host` — a config with `Host prod` followed by `Match user root`
  imported prod with the wrong user and the wrong address. Silent, and in the
  one place nobody rereads.
- **`Include` was appended instead of spliced.** Resolution is
  first-match-wins, so a config opening with `Include conf.d/*` and then a
  catch-all `Host *` handed every host the catch-all's user.
- **A FIDO/U2F (`sk-*`) key imported cleanly and then failed at
  authentication.** The file holds a key handle, not a private scalar, so it
  parsed; the opaque signing error that followed read as a broken client. It is
  now refused at import, with the reason.
- **Returning from the background is treated as a reconnect, not a retry.** A
  suspended phone spends its retry budget against a machine that was never going
  to answer, then makes you wait out a backoff computed for a flaky link.
- Unsolicited agent-forwarding channels are refused. russh accepts them by
  default and we inherited that; nothing leaked, since no agent protocol is
  served over such a channel, but accepting a channel whose purpose is to ask us
  to sign was the wrong answer.
- A session recording could deadlock the app. The write ran on a runtime worker
  and needed a lock a concurrent connect held across the network phase.
- The core lock is no longer held across a handshake at all, so a connection —
  30 seconds, or minutes while you type a one-time code or touch a token — stops
  freezing every other operation.

### Compatibility

**Vault format extended, additively. Server protocol unchanged.** Two new item
types — snippets and session recordings — and four new connection-profile fields
(startup snippets, session recording, agent forwarding, system-agent identity).
One field is retired: the per-host tmux attach (see Breaking changes). A profile
that still carries it round-trips with the key intact and inert, through the
same `extra`-map path that protects fields in the other direction. The
`.unisshbak` backup bundle is a new, self-contained format — it is opened by
its passphrase alone and does not touch the vault scheme.

Nothing breaks, and the discipline that makes that true is worth stating rather
than asserting: an older client filters items by type, so it ignores the two new
ones instead of choking on them; and profile fields it does not know round-trip
through the record's `extra` map, so re-saving a host on an old device does not
strip settings made on a new one. New fields are omitted from the encoding
entirely when unset, so existing signed items keep their exact bytes.

## [0.1.3] — 2026-07-25

Version bump only, cutting a release that carries the `v0.1.2` fixes to the
updater signing path (see below) in correctly-versioned artifacts.

### Compatibility

Vault format unchanged. Server protocol unchanged.

## [0.1.2] — 2026-07-25

### Added

- **Desktop auto-update**, verified against a minisign key compiled into the
  app. This is what makes an unsigned distributable safe to keep current: the
  client checks the release feed, verifies the payload's signature before
  executing anything, and installs on your click — never silently. Turn it off
  in Settings → About. The updater key is deliberately **separate** from the key
  that signs `SHA256SUMS`; one authorizes code execution, the other authorizes
  nothing.
- **Terminal appearance settings** — font, cursor, spacing, text colour and
  contrast — with eight built-in themes behind a contrast gate, a live preview
  built from the same options real panes use, and preferences applied to already
  open panes.
- A **Support** settings tab and a `/support` page on the site, with donation QR
  codes rendered offline.

### Fixed

- Updater artifacts were not actually signed on tag builds: an inverted
  GitHub Actions expression (`a && b || c` returns a *value*, and the empty
  string is falsy) resolved to `--no-sign` on exactly the builds that needed
  signing.
- The tag/manifest agreement guard ran under PowerShell on the Windows runner,
  where bash parameter expansion silently yields an empty string — so it had been
  "passing" without checking anything.
- Connection settings moved out of Appearance into General.

### Compatibility

Vault format unchanged. Server protocol unchanged. The first release whose
desktop artifacts carry updater metadata — 0.1.0 and 0.1.1 installs do not
auto-update and must be replaced by hand once.

## [0.1.1] — 2026-07-23

### Added

- **Mobile builds in the release pipeline** — a sideload Android APK signed by
  an identity-free self-signed key, and an unsigned iOS `.ipa`. Both get the same
  `SHA256SUMS` and SLSA provenance treatment as desktop.
- The **age public key** for encrypted vulnerability reports is published in
  `SECURITY.md`, along with the shipped integrity pipeline.
- Server-side **member vault catalog** and targeted delta sync; a client can pull
  or push one specific server vault instead of everything.

### Fixed

- **A vault could fail to bind.** An unbound cloud vault can now be bound from
  Settings, a re-pull binds a vault that landed unbound, pulled vaults are born
  bound, and Bind pushes immediately rather than waiting for the next sync.
- **Vault tombstones are version-gated on the server.** Without this, a delete
  could resurrect or duplicate vault state.
- **SQLCipher first-open is serialized** — the global crypto initialization
  raced, which could fail an open on a cold start.
- The mobile client no longer carries a 780-line fork of the hosts view; the
  shell is a shell. Layouts now collapse on *content* width rather than window
  width, which is what was overflowing on Russian text in narrow windows.

### Compatibility

Vault format unchanged. **Server protocol changed additively** — new catalog and
targeted-delta endpoints, plus version-gating on vault tombstones. Upgrade the
server before clients; older clients keep working against the newer server.

## [0.1.0] — 2026-07-15

First public release: 179 commits, no prior tag. Everything below is "added" by
definition, so it is summarized rather than enumerated.

### Added

- **Zero-knowledge vaults** — secrets encrypted client-side with a key the server
  never sees, built on RustCrypto, `hpke` (RFC 9180), Argon2id, SQLCipher, and
  Ed25519 with `verify_strict`.
- **A shared Rust core** of nine crates (`crypto`, `keychain`, `storage`,
  `vault`, `ssh-agent`, `ssh-transport`, `ffi`, `cli`, `sync`) behind a UniFFI
  boundary. Crypto, blob formats, storage, SSH, and agent logic exist only here —
  every client calls the same implementation.
- **Desktop clients** for macOS, Windows, and Linux (Tauri), with an embedded
  in-memory SSH agent whose keys never leave the core process.
- **An optional self-hosted sync server** (axum) and a **WASM admin panel**.
  Local-only operation is the default and needs no server.
- **Release integrity without a code-signing certificate** — `SHA256SUMS`, a
  `minisign` signature over it, and GitHub build provenance (SLSA attestations)
  proving the public CI built the exact artifacts from the exact public commit.

### Compatibility

The baseline everything below is measured against: local storage schema
version 9, server HTTP surface `/v1`. Both are unchanged as of 0.1.3 — no
release so far has broken a vault or a deployed server.

[0.4.0]: https://github.com/goduni/unissh/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/goduni/unissh/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/goduni/unissh/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/goduni/unissh/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/goduni/unissh/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/goduni/unissh/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/goduni/unissh/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/goduni/unissh/releases/tag/v0.1.0
