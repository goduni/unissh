---
title: Why UniSSH & comparison
description: How UniSSH compares to Termius, OpenSSH, Tabby, and infrastructure proxies — local-first zero-knowledge SSH vaults, optional self-hosted sync, post-quantum KEX, and built-in MCP for AI agents.
---

UniSSH is a **local-first, cross-platform, open-source (`MIT OR Apache-2.0`) SSH client** built around a shared Rust core, with an **optional self-hosted zero-knowledge sync server** and a **built-in MCP server for AI agents**.

Most modern SSH clients force a trade-off: either give up encrypted sync, team sharing, and mobile/GUI ergonomics by sticking to plain dotfiles, or hand your host inventory, SSH keys, and metadata to a proprietary SaaS vendor. UniSSH removes that trade-off: everything works locally on day one with no account, and when you want multi-device or team sync, you run a small Docker container whose database stores only client-encrypted ciphertext.

## Comparison at a glance

| Capability | UniSSH | Typical SaaS SSH clients (e.g. Termius) | Plain `ssh` + `~/.ssh/config` | Local GUI clients (e.g. Tabby, Electerm) |
| --- | --- | --- | --- | --- |
| **Works offline / without an account** | Yes (local SQLCipher vault by default) | Limited (account-centric) | Yes | Yes |
| **End-to-end encrypted vaults** | Yes (SQLCipher, Argon2id, XChaCha20-Poly1305, HPKE, Ed25519) | Vendor-managed E2E / cloud | Manual (dotfiles / separate vault) | Local storage / optional third-party sync |
| **Self-hosted zero-knowledge sync server** | Yes (optional Rust server, Docker, SQLite or PostgreSQL) | No (vendor cloud only) | No (DIY git/Syncthing) | No built-in zero-knowledge team server |
| **Team RBAC & tamper-evident audit log** | Yes (cryptographic vault roles + server audit hash-chain + webhooks) | Paid team tiers (vendor-hosted) | No | No |
| **Direct SSH traffic (no vendor relay)** | Always direct (or via your own `ProxyJump`) | Mostly direct | Direct | Direct |
| **Post-quantum SSH key exchange** | On by default (`mlkem768x25519-sha256`, optional strict mode) | Varies | OpenSSH 9.9+ | Depends on bundled SSH library |
| **Built-in MCP server for AI agents** | Yes (desktop HTTP & `unissh mcp` stdio/HTTP, host-scoped grants, per-command confirmation) | No | External wrapper scripts | No |
| **Fleet exec & broadcast PTYs** | Yes (bounded concurrency, timeouts, dry-run, SFTP fleet push) | Partial / paid tiers | External tools (`pssh`, `cssh`, Ansible) | Partial |
| **Platforms** | macOS, Windows, Linux, iOS, Android, static CLI | macOS, Windows, Linux, iOS, Android | POSIX + Windows OpenSSH | Desktop (usually no native mobile + CLI parity) |
| **Data portability & exit path** | Portable encrypted vault backups, `~/.ssh/config` export, explicit key export | Import-heavy; export varies | Plain text files | Varies |
| **License & pricing** | 100% open source (`MIT OR Apache-2.0`), free, no paid tier | Proprietary, subscription for sync/team/SFTP | Open source (BSD) | Open source (varies) |

## When UniSSH is the right choice

- **You want a free, open-source, self-hosted alternative to Termius.** You get a modern UI, multi-device sync, SFTP, port forwarding, snippets, fleet exec, and mobile clients without a vendor account or subscription lock-in.
- **You want local-first security without standing up infrastructure.** First run creates an encrypted local vault on your machine — no server required. If you add a self-hosted server later, **Settings → Vaults → Move to server…** migrates the vault without re-typing a single host.
- **You run AI coding agents (Claude Code, Codex, Cursor, OpenCode) against servers.** UniSSH's [embedded MCP server](../mcp/) exposes only explicitly granted hosts with native per-command approval, pinned host keys, and encrypted command recordings — never handing SSH private keys to an agent.
- **Your team operates hardened infrastructure.** UniSSH integrates with existing bastions (`ProxyJump`), hardware keys via the system ssh-agent (FIDO2/U2F, PKCS#11, Secure Enclave, 1Password, gpg-agent), two-factor `keyboard-interactive` prompts, OIDC SSO, and SIEM audit webhooks — without replacing your SSH servers.
- **You care about cryptographic honesty and verifiable builds.** No custom crypto (`russh`, RustCrypto, `hpke`, SQLCipher, Argon2id), hybrid post-quantum key exchange (`mlkem768x25519-sha256`) by default, an explicit [zero-knowledge threat model](../../architecture/zero-knowledge-model/), and SLSA build-provenance attestations on every release.

## When another tool may fit better

Being clear about what UniSSH is *not* saves everyone time:

- **You need App Store / Play Store / notarized binaries today.** UniSSH ships intentionally unsigned releases with cryptographic provenance (`SHA256SUMS`, minisign, SLSA) to avoid tying an anonymously maintained project to a legal developer identity. Desktop requires a one-time OS bypass; Android requires sideloading; iOS requires re-signing the `.ipa` with your own Apple ID. See [Install & prerequisites](../install/).
- **You want a server-side access proxy or short-lived SSH CA platform.** Tools like Teleport, HashiCorp Boundary, or Tailscale SSH sit in your infrastructure data plane and replace traditional SSH auth. UniSSH is a **client** (plus an optional ciphertext control plane) that connects directly to standard SSH servers you already run.
- **You only connect from one workstation and love plain `ssh`.** If `~/.ssh/config` and a local terminal emulator already cover your workflow, you don't need a vault or sync client.
- **You require a completed third-party security audit before adoption.** UniSSH's codebase is open and heavily tested, including property and parity tests, but it has **not yet undergone an independent third-party audit**.

## Data portability and zero lock-in

Many SSH tools make importing effortless while leaving the exit path undocumented. UniSSH supports both directions:

- **Import:** `~/.ssh/config` (with `Include` traversal and explicit line-numbered warnings for unsupported directives), `~/.ssh/known_hosts`, and PuTTY `.reg` exports.
- **Export & backup:** `~/.ssh/config` export, explicit user-initiated SSH private key export, standard [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/) session recordings, and **portable Argon2id-encrypted vault backups** that restore cleanly into any local or self-hosted UniSSH instance.

Next steps: read [What is UniSSH](../introduction/), see [Migrating from Termius, PuTTY & SSH config](../migrate/), explore [MCP server for AI agents](../mcp/), or check the [FAQ](../faq/).
