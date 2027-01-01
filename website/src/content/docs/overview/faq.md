---
title: Frequently asked questions
description: Direct answers to common questions about UniSSH — local-first usage, self-hosted sync, zero-knowledge encryption, Termius comparison, AI agent MCP access, post-quantum SSH, platforms, and release verification.
---

## General

### What is UniSSH?

UniSSH is a cross-platform, open-source (`MIT OR Apache-2.0`) SSH client with end-to-end encrypted vaults, real terminals, SFTP, port forwarding, fleet operations, a command-line client, a built-in MCP server for AI agents, and an optional self-hosted zero-knowledge sync server. Everything shares one Rust core (`rust-core`).

### Do I need to run a server to use UniSSH?

No. The client is complete on its own. On first launch it creates an encrypted **local** vault on your device — no account, no cloud service, and no server required. You only deploy the optional [self-hosted sync server](../../operations/deploy/) if you want the same vault across multiple devices or shared with a team. If you start local and add a server later, **Settings → Vaults → Move to server…** moves the vault onto the server without re-typing anything.

### Is UniSSH a free, open-source alternative to Termius?

Yes. UniSSH covers the core workflows people use Termius for — encrypted host and key vaults, multi-device and team sync, SFTP, SSH tunnels, snippets, fleet commands, and desktop + mobile apps — while remaining 100% open source (`MIT OR Apache-2.0`), local-first, and self-hostable with no paid tiers or vendor lock-in. See [Why UniSSH & comparison](../why-unissh/) for the full breakdown, including where UniSSH differs (such as unsigned releases on mobile).

### Which operating systems and architectures are supported?

- **Desktop GUI (Tauri v2 + React):** macOS (Apple Silicon & Intel universal `.dmg`), Windows (x86-64 and ARM64 `.exe` / `.msi`), Linux (x86-64 and ARM64 `.AppImage`, `.deb`, `.rpm`).
- **Mobile GUI:** Android (universal and per-ABI `.apk`, sideload) and iOS (unsigned `.ipa`, sideload via AltStore / Sideloadly).
- **Command-line client (`unissh` / `unissh-cli`):** Linux (static x86-64 & ARM64 binaries), macOS (universal), Windows (x86-64 & ARM64), also bundled optionally inside desktop builds.
- **Self-hosted sync server & admin panel:** Multi-arch Docker images (`amd64` / `arm64`) with SQLite or PostgreSQL, plus build-from-source via Cargo.

### What license does UniSSH use, and is there a paid version?

UniSSH is dual-licensed under **MIT OR Apache-2.0**. There is no company behind it, no commercial license, and no gated features.

## Security & cryptography

### How does UniSSH encrypt SSH keys and secrets?

UniSSH writes no custom cryptography. Local storage uses **SQLCipher** (one encrypted database per instance). Your Unlock Key is derived from your master password (**Argon2id**) combined via HKDF with a device-generated 128-bit **Secret Key** (stored in the OS keychain and your Emergency Kit, never sent to any server). Each vault has a random 256-bit Vault Key wrapped with **HPKE** (X25519), items are encrypted with per-item keys using **XChaCha20-Poly1305** with associated-data binding, and every record version is signed with **Ed25519** to prevent tampering and rollback. Private SSH keys stay inside the Rust core's in-memory agent (zeroized on drop, `mlock`-ed where supported). See [Crypto & key hierarchy](../../architecture/crypto-and-keys/).

### Does SSH traffic pass through the UniSSH sync server?

Never. The sync server is strictly a **control plane** (storing encrypted vault blobs, membership grants, and audit metadata). All SSH sessions, SFTP transfers, tunnels, and fleet commands flow **directly** from your device to your SSH hosts — or through your own bastion via `ProxyJump`.

### Does UniSSH support post-quantum SSH cryptography?

Yes. By default, UniSSH negotiates the hybrid post-quantum key exchange **`mlkem768x25519-sha256`** (ML-KEM-768 + X25519, NIST FIPS 203) ahead of classical `curve25519-sha256`, falling back cleanly on older servers. An optional per-host **modern-only** algorithm policy disables classical fallback and restricts connections to post-quantum KEX, Ed25519 host keys, and AEAD ciphers.

### Does UniSSH support hardware keys (YubiKey / FIDO2) and 2FA?

Yes. Per host, UniSSH can authenticate through your system `ssh-agent` — supporting FIDO2/U2F hardware tokens, PKCS#11 smart cards, macOS Secure Enclave, 1Password, and `gpg-agent`. Interactive two-factor (`keyboard-interactive`) prompts such as OTP codes or push approvals are presented directly to you. Agent forwarding is off by default and, when enabled per host, confirms every individual signature request. See [Connecting to hosts](../connecting/).

### Has UniSSH undergone an independent third-party security audit?

Not yet. The source code, threat model, and cryptographic design are fully public and covered by unit, integration, and byte-parity tests, but no third-party audit has been completed. See [Security & zero-knowledge model](../../architecture/zero-knowledge-model/) and `SECURITY.md` in the repository for the exact review status.

## AI agents & MCP

### Can AI agents (Claude Code, Codex, Cursor, OpenCode) use UniSSH over MCP?

Yes. Both the desktop app and the CLI (`unissh mcp`) include an opt-in **Model Context Protocol (MCP)** server. You grant an AI integration access to specific saved hosts with an optional expiry and choose either **Confirm in UniSSH** (default — every command requires your explicit approval before execution) or **Trust application**. The AI agent never receives SSH private keys, vault passwords, or access to ungranted hosts, and executed commands can be captured as encrypted vault recordings. See [MCP server for AI agents](../mcp/).

## Migration & releases

### Can I import my existing `~/.ssh/config`, `known_hosts`, or PuTTY sessions?

Yes. UniSSH imports `~/.ssh/config` (following `Include` directives and reporting every unsupported directive with its line number), `~/.ssh/known_hosts`, and PuTTY `.reg` exports. You can also export `~/.ssh/config`, export your own SSH private keys explicitly, export session recordings as standard `asciicast v2`, and create portable Argon2id-encrypted backups of entire vaults. See [Migrating from Termius, PuTTY & SSH config](../migrate/).

### Why are UniSSH release builds unsigned, and how do I verify them?

Obtaining Apple Developer ID, Windows Authenticode, or store signing certificates requires attaching a legal identity to an anonymously maintained open-source project. Instead, every release publishes `SHA256SUMS`, a `SHA256SUMS.minisig` signature, and GitHub **SLSA build-provenance attestations** (`gh attestation verify`) proving that public CI built the exact binary from the tagged commit. You can also [build every component from source](../../operations/build/).
