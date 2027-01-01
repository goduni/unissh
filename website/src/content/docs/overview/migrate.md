---
title: Migrating from Termius, PuTTY & SSH config
description: Move existing hosts, keys, and known_hosts into UniSSH from ~/.ssh/config, PuTTY (.reg), or Termius — start locally without a server, optionally move to a self-hosted sync server later, and keep a full exit path.
---

UniSSH is designed so you can adopt it incrementally without re-typing your host inventory or locking yourself into a new vendor. First launch creates a **local encrypted SQLCipher vault** on your machine — no account and no server required.

## From `~/.ssh/config` and `~/.ssh/known_hosts`

UniSSH includes built-in importers for standard OpenSSH configuration and host-key files:

1. **Import `~/.ssh/config`:** UniSSH traverses `Include` files and applies `Host` patterns (including `!` negation), `HostName`, `Port`, `User`, `IdentityFile`, `ProxyJump`, `LocalForward`, `RemoteForward`, `DynamicForward`, `SetEnv`, `ServerAliveInterval`, `ConnectTimeout`, and `Compression`.
2. **Review unsupported directives:** Every directive UniSSH does not implement (such as `ProxyCommand` or `Match` blocks) is **reported with its exact line number** in the import preview instead of being dropped silently.
3. **Import `~/.ssh/known_hosts`:** Bring existing host-key fingerprints into UniSSH's TOFU pin store so you do not have to re-verify every server on first connect (this also satisfies the pinned-host-key requirement for [MCP](../mcp/)).
4. **Keep hardware or external keys where they are:** If you use a YubiKey (FIDO2/U2F), PKCS#11 card, macOS Secure Enclave, 1Password SSH agent, or `gpg-agent`, set those hosts to **System agent** authentication instead of importing private keys into the vault. See [Connecting to hosts](../connecting/).

## From PuTTY (Windows)

Export your saved PuTTY sessions from the Windows Registry as a `.reg` file (`HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions`) and import the `.reg` file directly in UniSSH. Hosts, ports, usernames, and session settings are mapped into your encrypted vault.

## From Termius (or another SaaS SSH client)

If you are moving off Termius or a similar hosted SSH client to a free, open-source, self-hosted setup:

1. **Export what your current client allows:** Export your hosts as an OpenSSH `config` file (where supported) and export or locate your SSH private keys.
2. **Import into a local UniSSH vault:** Import the OpenSSH config and keys into UniSSH. Your vault is encrypted locally on-device with SQLCipher, Argon2id, HPKE, and XChaCha20-Poly1305 — no server needed yet.
3. **Verify host keys & bastion chains:** Confirm your `ProxyJump` bastions, tunnels, snippets, and known-host pins work directly from UniSSH.
4. **Optional — move the vault to your own sync server later:** Whenever you stand up the [self-hosted Docker sync server](../../operations/deploy/), sign in and use **Settings → Vaults → Move to server…**. Your local vault becomes a zero-knowledge Cloud vault with the same hosts, groups, and items — nothing re-typed, and the server only ever stores ciphertext.

## Leaving UniSSH (zero lock-in)

Migration works in both directions:

- **OpenSSH export:** Export your hosts back to standard `~/.ssh/config`.
- **Explicit key export:** Export any SSH private key you own directly from the vault (`export_ssh_key`, always user-initiated).
- **Standard session recordings:** Export interactive and MCP session recordings as [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/) (plus TXT/JSON for MCP runs) playable in `asciinema`.
- **Portable encrypted vault backups:** Export an entire vault under a passphrase + Argon2id and restore it into any other local or self-hosted UniSSH instance.

See also: [Why UniSSH & comparison](../why-unissh/), [Install & prerequisites](../install/), and [Frequently asked questions](../faq/).
