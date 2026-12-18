# Security Policy

UniSSH is a self-hosted, end-to-end-encrypted SSH client. Its core security
property is **zero-knowledge sync**: the server you host stores ciphertext and a
bit of routing metadata, and **cannot decrypt your vaults, mint access, or forge
records**. Because of that, security bugs in the cryptographic core and the sync
verify-before-apply path matter more than almost anything else in this repo — we
take reports about them seriously and want to make them easy to send.

The deeper model lives in [`THREAT_MODEL.md`](THREAT_MODEL.md) and in the
[zero-knowledge model docs](https://unissh.dev/architecture/zero-knowledge-model/).

## Supported versions

UniSSH is **pre-1.0**. There are no stable releases and no long-term support
branches yet — APIs, formats, and the server protocol can still change.

Security fixes land on **`main`** and in the **latest tagged release**. There is
no back-porting to older tags. If you run UniSSH today, track `main` (or the most
recent release) to stay current on fixes — on desktop the app does this for you,
see [Staying current](#staying-current-auto-update).

| Version            | Supported                          |
| ------------------ | ---------------------------------- |
| `main` (latest)    | ✅ fixes land here first            |
| latest release tag | ✅                                  |
| any older tag      | ❌ no back-ports (pre-1.0)          |

## Reporting a vulnerability

**Please report security issues privately. Do not open a public GitHub issue,
pull request, or discussion for a suspected vulnerability** — that discloses it
before a fix exists.

Email **`uni@goduni.me`**. You can also use GitHub's private
**["Report a vulnerability"](https://github.com/goduni/unissh/security/advisories/new)**
advisory form, which routes to the same maintainer.

Please include, as far as you can:

- **Affected component** — e.g. `rust-core/crates/crypto`, `rust-core/crates/sync`,
  `server/`, `server-ui/`, or `client/`, and the commit/tag you tested.
- **Reproduction** — minimal steps, a script, or a failing test. For crypto/sync
  issues, the exact inputs and the property you believe is violated.
- **Impact** — what an attacker gains (e.g. read plaintext, forge a record,
  bypass an epoch floor, roll back state) and under which adversary (see
  [`THREAT_MODEL.md`](THREAT_MODEL.md) for the adversaries we consider).
- Any suggested fix or mitigation, if you have one.

**What to expect.** This is an anonymously-maintained indie project, not a vendor
with an on-call team, so please set expectations accordingly:

- **Acknowledgement** of your report within **7 days**. If you don't hear back,
  re-send — mail can be lost.
- A **coordinated-disclosure** request: please give a reasonable window for a fix
  before public disclosure (we suggest up to **90 days**, shorter for issues
  under active exploitation). We'll keep you updated and credit you in the fix /
  advisory if you want credit (and only if you want it).
- If a report turns out to be a known limitation rather than a bug, we'll point
  you to where it's documented in [`THREAT_MODEL.md`](THREAT_MODEL.md) rather than
  silently closing it.

### Encrypted reports (age)

For especially sensitive reports you may want to encrypt the contents. The
project publishes a dedicated [age](https://age-encryption.org) public key:

```text
age16fdpvz77sqfauktyn84hajhnltuhxu56w7k228rprhnm4p70sveqvwftwq
```

Encrypt your report and attach the result to a plain e-mail:

```bash
age -a -r age16fdpvz77sqfauktyn84hajhnltuhxu56w7k228rprhnm4p70sveqvwftwq \
    -o report.txt.age report.txt
```

Trust only the key that appears **in this file on the `main` branch** — any key
claiming to speak for UniSSH elsewhere is not ours. If it is ever rotated, the
old key will be listed here as revoked alongside the new one. PGP is
deliberately not offered: one modern, hard-to-misuse tool beats a parallel
half-maintained one. If you cannot use age, email plain text omitting the
exploit payload and offer to send details over an encrypted channel, or use the
private GitHub advisory form.

## Release integrity / unsigned builds

**UniSSH release binaries are intentionally unsigned.** There is no Apple
Developer-ID / notarization and no Windows Authenticode certificate, because
obtaining one would tie the project to a verifiable legal identity, and UniSSH is
anonymously maintained. This is a deliberate privacy trade-off, **not** a request
to ignore integrity — we replace certificate-based trust with verifiability:

- **Open source.** The whole client, core, and server are public; nothing in a
  release is built from code you can't read.
- **Checksums.** Each release is meant to ship a `SHA256SUMS` file. Verify your
  download against it — see the README's
  [Verifying release integrity](https://github.com/goduni/unissh#verifying-release-integrity)
  steps (`shasum -a 256` / `Get-FileHash`).
- **Build provenance (SLSA attestations).** Releases are meant to carry GitHub
  build-provenance attestations, so you can prove the public CI built exactly
  that artifact from exactly that commit:

  ```bash
  gh attestation verify <artifact> --repo goduni/unissh
  # container images carry the same attestation, on the manifest list a pull resolves:
  gh attestation verify oci://ghcr.io/goduni/unissh-server:latest --repo goduni/unissh
  ```

  This needs **GitHub CLI 2.49 or newer** — the `attestation` subcommand was added
  there. An older `gh` does not report an unknown command; it prints its usage and
  exits, which reads like the verification failed rather than like the tool is too
  old. Check with `gh --version`, and note that distribution packages lag (Ubuntu
  ships 2.45). Verification is what stands in for a code-signing certificate here,
  so it is worth making sure the command actually ran.

- **Pseudonymous minisign signature.** Each release ships `SHA256SUMS.minisig`, a
  detached signature over `SHA256SUMS`. `minisign` keys are a bare Ed25519 public
  key with no name, email, or keyserver presence — which is why we can sign at all
  where GPG (identity in the UID) and cosign keyless (identity in the public Rekor
  log) would not fit. Verify with:

  ```bash
  minisign -Vm SHA256SUMS -P 'RWQvV7DIid665aUPiJiN5NXimAehmWEjgRS9uLgi2nSWIUiiBY7ZKCAs'
  ```

- **Build it yourself.** If you'd rather trust only your own toolchain, see
  [Build from source](https://github.com/goduni/unissh#build-from-source). A
  locally-built app is the strongest trust check.

> Do **not** suggest, or wait for, Apple/Windows code-signing: it's out of scope
> by design.

### Signing keys used by this project

Neither key below carries an identity; both are bare Ed25519 keypairs. They are
deliberately **separate**, because they authorize very different things.

| Key | Signs | If it were compromised |
| --- | --- | --- |
| `RWQvV7DIid665aUPiJiN5NXimAehmWEjgRS9uLgi2nSWIUiiBY7ZKCAs` | `SHA256SUMS` | A tampered download could be made to look verified — but only for someone checking by hand. |
| `RWSQS4RUDVgKVs0+1fFE1DEXV/Zv3pL6SQpSu5Koo2KlTIkUJQFpp23Q` | Auto-update payloads | Attacker code could be pushed to installed desktop clients. This is the more dangerous of the two. |

The second key is also compiled into the app
(`client/src-tauri/tauri.conf.json`), so a client only installs an update the
holder of that key signed. Report a suspected compromise of either key using the
process above — treat it as critical.

## Staying current (auto-update)

Because there are no back-ports, an old install is an unfixed install. Desktop
builds therefore update themselves: UniSSH asks GitHub's release feed whether a
newer version exists, verifies the download against the updater key above, and
installs when you click. Nothing is installed silently.

- **Turn it off** in **Settings → About → Check for updates automatically**. The
  check is the only outbound request UniSSH makes that isn't to a host you
  configured; it sends nothing about you or your hosts, but it does reveal your IP
  to GitHub — see [`THREAT_MODEL.md`](THREAT_MODEL.md).
- **Linux `.deb`/`.rpm`** update in place as well, via `dpkg -i` / `rpm -U`.
  That needs root, so expect a polkit prompt or a graphical password dialog; on
  a system offering neither, the install cannot complete from a desktop launcher
  and UniSSH opens the release page instead.
- **Not covered:** Android/iOS sideloads. Update those by hand.
- **v0.1.1 and earlier** predate this feature and have no updater compiled into
  them. Install the current release once by hand; from there it self-updates.

A captured warning ("developer cannot be verified" / SmartScreen) on first launch
is expected for unsigned builds and is **not** a security finding — see
[Installing unsigned builds](https://github.com/goduni/unissh#installing-unsigned-builds).

## Logging and redaction

UniSSH logs to help diagnose problems (stdout, a rotating file in the per-OS app
log dir, and the webview console on the client; structured `tracing` on the
server). Logs are held to a **hard redaction rule** — mirrored across the server
(`server/src/obs.rs`), the client core, and the frontend (`client/src/bridge/log.ts`):

> **Never** log private keys, passphrases, the master password, the Secret Key,
> refresh/access tokens, decrypted vault contents, or full public keys / crypto
> blobs. Log **metadata only** — host/port/user, key fingerprints, server/vault/item
> ids, error kinds, generation counters, and sync counts.

A log line that leaks any of the secret material above is a **security bug** —
please report it. (The intent at each instrumented call site is documented inline,
and CI runs `scripts/check-log-redaction.py` to fail the build if a log/print call
interpolates a secret-bearing identifier.)

The client log file rotates at ~5 MB and keeps one rotated copy (≈10 MB on disk).
Verbosity is `info` by default; set `UNISSH_LOG` (or `RUST_LOG`) to raise it without
a rebuild — e.g. `UNISSH_LOG=debug` or `UNISSH_LOG=info,unissh_sync=debug,russh=info`.

## SSH key rotation

A staged key rotation (start → finish) keeps the previous private key, encrypted
like any item version, in the key item's local version history, which is never
synced, until the key is deleted (at most the 20 newest versions are kept).
It is kept for reference only: the app offers no way to restore or use it.
"Replace key now" (in-place rotation) does not keep it. The device-local link
from a key to its candidate records the candidate's id and the SHA256
fingerprint of its public key, never private material.

## On-disk format changes (migration discipline)

Persisted crypto artifacts (the personal `EncryptedKeyset` sidecar, wrapped vault
keys, grants, manifests, backups) carry a **scheme version** that covers the *whole
recipe* — byte layout **plus** key derivation, IKM construction, AAD recipe,
domain-separation strings, and combine order — not only the algorithm id. The
3-byte crypto header (`format_version || alg_id`) versions the *primitive*; it does
**not** version the *construction*. A change to how a key is derived or what goes
into the AAD is a **format change even when the algorithm is unchanged**.

> **Rule:** if a change would make a previously-written blob decode, decrypt, or
> verify differently, it MUST move an explicit per-type scheme version. Never a
> silent semantic change under a stable tag.

Invariants:

- **Read many, write one.** Readers dispatch on the stored version and support
  every version ever shipped; writers only ever emit the current one.
- **Freeze old schemes.** Once a scheme ships, its derivation/serialization code is
  immutable — add `…_v{n+1}`, never edit `…_v{n}`. Each frozen scheme is pinned by
  a **golden byte vector** (a captured blob that must keep decoding). A change that
  breaks a frozen vector is a format break that needs a new version, not an edit.
- **Migrate lazily on open, atomically, verify-before-replace.** On opening an
  artifact below the current version, re-wrap under the current scheme and persist
  atomically; only then raise the anti-rollback floor (persist-before-raise, so a
  failed write can't brick the next launch). See `keychain::unlock_account_migrating`
  and the FFI `unlock` / `unlock_from_server_blob` call sites.
- **Refuse the future loudly.** A version newer than the reader knows → a clear
  "written by a newer app" error, never a misparse.

Checklist when touching any derivation / AAD / KDF-combine / domain string:

1. Bump the affected type's scheme version (write the new one; keep reading old).
2. Freeze the old derivation/codec as a `…_legacy_v{n}` function — do not mutate it.
3. Add a golden byte vector for the old scheme (captured once).
4. Add migrate-on-open: open old → re-wrap current → persist atomically → raise floor.
5. Add a round-trip test that an old-scheme artifact opens and migrates forward.

Two reference instances, with deliberately different strategies by risk profile:

- **keyset** (`keychain/src/keyset.rs`) — a single local, unsigned, unsynced record:
  full **migrate-on-open** (re-wrap to v3, generation+1, persist atomically before
  raising the floor). Cheap and safe to re-write, so it converges to one format.
- **vault** (`vault/src/vault.rs`) — Ed25519-signed, sync-replicated, multi-record
  (owner-VK + name + every item): **read-fallback** via frozen legacy codecs instead
  of re-writing. The owner-VK `info`, item-key keywrap, and content/name AEAD each try
  the current scheme then the pre-round-2 codec (`open_owner_vk` / `unwrap_key_compat`
  / `aead_decrypt_compat`). No re-sign, no version bump, no sync churn — so there is no
  way for the migration itself to brick a vault. New writes (`put_item`, `set_name`,
  `rotate_vk`) are current, so any modification upgrades that record naturally; pure
  reads of old data stay readable indefinitely. The signature mechanism never changed,
  so old records still verify. (No grant read-fallback is needed: the member
  `build_grant`/`open_grant` path has bound `vk_wrap_info(vault_id, member_ed, epoch)`
  since the initial commit — round 8 only unified the *dormant* `seal_vk_to_recipient`
  extension point, which has no opener and never stored data. Adding a raw-`vault_id`
  fallback there would re-introduce the weak binding round 8 removed.)

One deliberate exception: **device-wrap v1** (`keychain/src/device_wrap.rs`, the
sealed password behind desktop biometric unlock) is a *disposable* on-disk
construction. It holds nothing the password does not, so a construction change
does not migrate it: an unreadable or unknown-version blob is wiped and surfaces
as "turn biometric unlock on again". It still carries a version byte (bound into
its AAD) so that change is detected rather than misparsed; no golden vector.
What biometric unlock protects against, and what it does not, is stated in
`THREAT_MODEL.md` (*Biometric unlock*). On macOS it needs a build the user signs
themselves with an Apple certificate and the keychain entitlement; the official
unsigned release reports Touch ID unlock as unavailable.

The frozen codecs (`aead_*_pre_agility`, `derive_unlock_key_legacy_v1`,
`*_key_pre_agility`) are pinned by golden vectors; `pre_agility.rs::*_incompatible`
are the canaries that catch a construction change masquerading as a no-op.

## Authentication & onboarding surface

A server is one **instance** hosting many **spaces**. Accounts, sessions, and
roles are **server-trusted** — they gate what the server lets you *do*; the
zero-knowledge crypto boundary above is what actually protects vault *contents*.
The current onboarding / sign-in entry points all verify a **self-attested keyset
registration** and never see plaintext keys:

- **Claim** (`POST /v1/claim`) — a first-boot **setup code** (stored only as
  `sha256`; printed to the log while the instance is unclaimed **only when the
  server generated it**, since the log is then its sole channel — a code pinned
  via `[setup].code` / `UNISSH__SETUP__CODE` is never logged) plus a keyset
  registration wins a single-winner claim of the empty instance, creating the
  owner and first space. The code is valid only while unclaimed.
- **Invite / join** (`POST /v1/invite`, `POST /v1/join`) — a space admin issues a
  single-use invite; a joiner self-attests a keyset and is added at the invited
  role.
- **Escrow sign-in** (`GET /v1/escrow/params`, `POST /v1/escrow/fetch`) — a
  keyless device recovers its encrypted keyset from `(password, Secret Key)`. The
  server stores only `sha256(K_auth)`, never the decryption key `K_unlock`; both
  endpoints are enumeration-resistant (a deterministic per-handle decoy under a
  server-private secret; a constant-time `403` on the fetch).
- **SSO / OIDC** (`POST /v1/oidc/callback`, when `[oidc]` is enabled) — an
  IdP-signed `id_token` is verified against the issuer JWKS and bound to the
  keyset by a **nonce key-binding**, asserting identity + space memberships
  **only** — never vault keys.

See [`THREAT_MODEL.md`](THREAT_MODEL.md) for the full treatment (the two authority
planes, the escrow decoy secret, the nonce binding, and the admin-panel
web-crypto boundary).

Relevant config (server TOML, override with `UNISSH__` env): `[setup].code` pins a
fixed setup code (empty → one is generated at boot while unclaimed); the `[oidc]`
block sets issuer / client_id / audience / jwks_url / group_map / reassertion age
(disabled by default); and the optional `[ops].token` is a **server-trusted**
infrastructure token that grants **no** decryption — empty disables the
`/v1/ops/*` surface entirely.

## Independent review status

**No third-party security audit has been performed.** None has been commissioned,
none is scheduled, and no penetration test or cryptographic review by anyone
outside the project exists. If you have read a claim on this project's pages that
implied otherwise, that claim was wrong and has been corrected — treat this
section as the authoritative answer.

This matters most precisely where the project makes its strongest promise. A
zero-knowledge design asks you to believe that a server operator cannot read your
secrets, and "the source is open" is not the same as "someone qualified has
looked." Below is what a stranger *can* check today without trusting the
maintainer, and what remains unchecked.

**Verifiable today, by you, without trusting anyone here:**

- **The published artifact came from the published source.** Every release ships
  GitHub build provenance (SLSA attestations), a `SHA256SUMS` file, and a
  `minisign` signature over it — see
  [Release integrity / unsigned builds](#release-integrity--unsigned-builds).
  `gh attestation verify` proves the public CI built those exact bytes from that
  exact public commit.
- **No home-grown primitives.** The stack is RustCrypto, `hpke` (RFC 9180),
  Argon2id, SQLCipher, and Ed25519 with `verify_strict`. What *is* project-specific
  is the **composition** — the AEAD associated-data binding, the envelope layout,
  the key hierarchy, and the byte formats — and composition is exactly where
  reviewed primitives still get misused. That is the part no outsider has vetted.
- **The wire and on-disk formats cannot drift silently.** Frozen schemes are
  pinned by golden byte vectors; a change that breaks one fails CI as a format
  break rather than shipping — see
  [On-disk format changes](#on-disk-format-changes-migration-discipline).
- **Memory-unsafety surface is small and enumerable.** Six of the eight library
  crates carry `#![forbid(unsafe_code)]`. The two that do not are `ssh-agent`
  (three `unsafe` blocks, all `libc::mlock`/`munlock` in `locked.rs`, to keep key
  material off swap) and `ffi` (whose own source contains no `unsafe`, but
  `uniffi::setup_scaffolding!` generates some, which `forbid` would reject).
- **Dependency advisories are gated continuously.** `cargo-deny` runs weekly over
  all three Cargo workspaces; the npm side is covered by grouped Dependabot
  updates. Neither is a substitute for review of this project's own code.

**Not verified by anyone independent:** the composition above, the sync
verify-before-apply logic, the escrow and onboarding surface, and the admin-panel
wasm crypto. In other words, the parts listed under [Scope](#scope) — that list
doubles as the scope an audit should have, in roughly that priority order.

If you are qualified and want to look, findings are welcome through the process
in [Reporting a vulnerability](#reporting-a-vulnerability); a report of a real
composition flaw is worth considerably more to this project than a dependency
bump. If an audit is ever funded and performed, its report and its scope will be
linked from this section — including the findings that were not fixed.

## Scope

Reports are welcome anywhere in the repo, but the **highest-value review targets**
— where a bug most directly breaks the security promise — are:

- **`rust-core/crates/crypto`** — the cryptographic core (AEAD + associated-data
  binding, Ed25519 `verify_strict` signatures, HPKE/X25519 envelope encryption,
  Argon2id, zeroization). UniSSH does **not** roll its own primitives, but the
  composition and byte formats live here.
- **The sync verify-before-apply path (`rust-core/crates/sync`)** — the client
  treats the transport as **untrusted**. Anything that lets a malicious server
  get an unverified, rolled-back, foreign-signed, below-epoch-floor, or
  equivocating object **applied** to local state is a high-severity bug.
  One user-confirmed exception exists: discarding edits by this account that
  cannot be sent (`unissh vaults discard-unpushable`, the app's "Discard unsent
  changes", #166) deletes exactly those rows past version monotonicity, so that
  the server's lower version can take their place. Only those rows are
  affected, and only after the user confirms and a fresh check confirms that
  they cannot be sent. An edit its author may not make is dropped on the local
  author check without being sent. An edit the server refused is sent once
  more and dropped only if the server refuses it again. The server's copy is still verified before it is applied.
  If the copy for a dropped item does not verify, the discard rolls back and
  nothing is dropped. A dropped item the server holds nothing of is removed,
  and the confirmation says so. Anything else that lowers a version is in scope.

Also in scope: the server's defense-in-depth signature re-verification, the
admin-panel wasm crypto, anti-rollback floors, and any path that could route
plaintext private keys across the FFI/UI boundary (which must never happen). The
onboarding / sign-in surface counts here too — the escrow endpoints'
enumeration-resistance and constant-time behavior, the OIDC `id_token`
verification (JWKS, asymmetric-only algorithms, `iss`/`aud`/`exp`) and nonce
key-binding, and the single-winner claim CAS. So does the desktop **system
agent** (`rust-core/crates/ssh-transport/src/forward.rs`,
`rust-core/crates/ffi/src/system_agent.rs`): a local process obtaining a
signature without an in-app approval, a signature with a key the user did not
share, or any key material at all is a bug. What it does *not* defend against
(a same-user process the user approves) is set out in
[`THREAT_MODEL.md`](THREAT_MODEL.md#the-system-agent-vault-keys-for-local-programs-one-approval-at-a-time).
So does **password fill at terminal prompts**
(`rust-core/crates/ffi/src/password_fill.rs`): typing a secret other than the
session's own login password, into another session, at a prompt the core did
not classify, for an offer the user did not accept, more than once per prompt,
after the remote visibly rejected it (re-prompted within the window), followed
by Enter, or letting the plaintext reach
the UI, IPC or a recording is a bug. What it cannot do is tell which machine
prints a prompt: after a nested `ssh`, `telnet` or `ftp`, an accepted offer
sends the outer host's password to whatever is asking, and that is documented,
not a bug. Nor does it defend against a compromised webview, which already has
the ungated password-reveal call. The invariant and its limits are in
[`THREAT_MODEL.md`](THREAT_MODEL.md#saved-password-at-interactive-prompts).
So does the **command-line client** (the `unissh` binary of
`rust-core/crates/cli`; its `unissh-harness` is a debugging tool that takes
secrets as arguments by design, and out of scope): a secret (master
password, Secret Key, invite, typed host password) taken from argv or the
environment, written anywhere but the owner-only files it documents, or printed
to stdout; a kept Secret Key or password file used while others can read it; a
session token at rest; or server-, vault- or host-supplied text reaching the
terminal with its control characters. That whoever controls the machine it runs
on can read an unlocked process is the documented boundary, in
[`THREAT_MODEL.md`](THREAT_MODEL.md#the-command-line-client-a-device-wherever-it-runs).

Out of scope: the unsigned-build OS warnings above, and the documented
**server-trusted** (not cryptographic) limitations — revocation/live-grant expiry,
SSH-key offboarding, the TOFU onboarding gap, audit origin-vs-integrity, and the
server-trusted authority plane itself (instance owner / space roles, invites, and
OIDC-asserted identity + memberships assert what the server *permits*, not what
you can *decrypt*). These are known and explained in
[`THREAT_MODEL.md`](THREAT_MODEL.md); a report that one of them is server-trusted
isn't a vulnerability, but a way to make a documented limitation *worse* than
documented is — including anything that lets the SSO/escrow surface **yield a
decryption key**, which it must never do.

## Embedded desktop MCP

MCP is an opt-in loopback HTTP API inside the desktop application. A random
256-bit bearer token identifies a registered integration; its versioned local
configuration stores only a SHA-256 digest. Tokens never grant SSH access alone.
Native revocable grants select saved targets and a command approval mode.
Manual mode (the default) requires native confirmation of an immutable command
and optional working directory. Trusted mode is explicitly selected in the native
UI and permits immediate execution with the SSH user's authority; the external
application controls its own confirmations, which UniSSH cannot attest. MCP calls
cannot set or change grant policy. Both modes share final execution admission,
revision checks, deadlines and revocation. SSH keys, server passwords and authentication answers
are not exposed as MCP tools, arguments or results. Every hop requires a pinned
host key and uses the existing Core credential and Personal identity checks.

Native consent may have no time limit or an absolute expiry. Device-local version 1
consent metadata is stored inside SQLCipher; it contains target references/display
metadata, policy and a security-state fingerprint, never SSH credentials. It is not
synced. Live grants, sessions and output remain ephemeral and revision-bound.
Lock, observed screen lock/suspend and exit stop work before cleanup. Native
unlock/wake/restart can restore consent only while Core is unlocked, the original
expiry is valid and current security records match. Changed security data requires renewed consent. Explicit revoke and integration deletion remove saved consent; token rotation ends live sessions and migrates saved host selection to the rotated identity.
Connections and commands are never restored/replayed; HTTP cannot resume a native
suspension or renew consent. Queued native resume callbacks cannot override newer
lock/revocation events. Full encrypted database snapshot rollback remains outside
this local consent scheme's guarantees, like other device-local metadata.
The embedding logger excludes all `rmcp` diagnostic targets at every level,
including tracing-to-log events: SDK diagnostics can contain raw arguments and
output. Automation audit messages contain only IDs, decisions, outcomes and byte
counts; command/output text is not logged.

Loopback HTTP does not provide server authentication or OS-user isolation. A local
process can impersonate an absent listener and steal its client's token. In manual mode, native
approval reduces this token's authority but does not make a compromised desktop
safe. Approved command output may go to the AI provider and can include remote
secrets. Cancellation cannot guarantee termination of detached remote processes.
See [desktop MCP setup and limits](docs/desktop-mcp.md) and the threat model.

The headless CLI serves the same broker and tools (`unissh mcp`). Over stdio there
is no token: the OS user who starts the process is the caller, acting for one
integration chosen natively on the command line. Its `--http` mode is the desktop's
loopback transport and token scheme. Grants, revocation and limits are CLI
subcommands writing the same versioned local formats in the CLI's device directory.

**An agent with a shell on the same OS account is outside this boundary.** On a
device that unlocks without a typed password (a password file, or a copy without a
master password) it has whatever the vaults hold: it can read the password file and
run `unissh` itself, or read the device files; no grant, approval or confirmation of
the CLI constrains it. A typed master password only raises the bar: the same agent
can capture it the next time you type it, by putting its own `unissh` first on
`PATH` or editing your shell's rc files. It can also replace the token digests in
`mcp.json` to use an existing grant from a client of its own. Grants and approvals
limit what an agent does through MCP, not what it can do as you.

Within that limit the CLI fails closed. A stdio server asks nothing on any terminal:
the terminal belongs to the client that started it (a full-screen agent, say), where
whatever types into it could answer. It therefore runs trusted grants only: manual
grants' commands, and hosts that ask for a password or a one-time code, are refused
with `approval_unavailable`, and it starts only with an unlock that asks nothing
(`--password-file` or no master password, and a kept Secret Key). Manual approvals
exist only in `--http` mode when the server's stdin is its controlling terminal and
it runs in that terminal's foreground (the user started it in a terminal of their
own; sent to the background, it answers each question with `approval_unavailable`
instead of asking); they are asked on `/dev/tty`, with the
exact command and inputs in escaped notation, type-ahead discarded, and only a typed
`yes` allows. Commands that widen access (`grants set`, `integrations add`,
`integrations rotate`) print what they will do and then ask for the master password
typed on a terminal, as the confirmation, ignoring `--password-file`; they run only
in the foreground of a terminal of their own (not with stdin piped, as from a child
process), and revoking needs no password. On Linux a running server pauses on a
logind session lock (or `LockedHint`) or sleep, as the desktop does, and hears
those signals only from logind itself. Its stderr log applies the same `rmcp` suppression.

When a host enables session recording, authorized MCP commands are also persisted
as encrypted recording items in that host's vault. Command text, cwd, application
label and captured output then follow normal vault sync/export policy. The caller
has no recording control or retrieval tool. Core bounds raw capture and event
count, records partial/outcome metadata, and flushes active captures before lock
releases keys; it does not spool plaintext to disk. Process crashes and storage
failures can still lose recordings. Only local mutations confined to recording
items (type 10) are exempt from automation revision invalidation; type transitions,
credential/target/trust changes and external-connection writes still invalidate it.

MCP initial stdin and environment values are bounded, included in immutable
manual review and request-key matching, and never treated as SSH authentication.
Environment names use portable POSIX identifiers and values are quoted literally.
Native grants bound command duration; tool arguments cannot raise that ceiling.
Recordings include these inputs when host recording is enabled. Their native
retention preference defaults to no automatic deletion; configured cleanup only
deletes authenticated MCP recording items and propagates ordinary sync tombstones.
Access diagnostics and command discovery expose only the authenticated integration's
policy and retained tasks. Progress notifications contain fixed text and elapsed
time, stop with their request, and never extend grants.
