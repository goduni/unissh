import type { APIRoute } from 'astro';
import { getOrderedDocs } from '../lib/docs-corpus';
import { SITE_URL, EXTERNAL_LINKS } from '../lib/seo';

export const prerender = true;

export const GET: APIRoute = async () => {
  const docs = await getOrderedDocs();

  const sections = new Map<string, typeof docs>();
  for (const doc of docs) {
    const list = sections.get(doc.sectionLabel) ?? [];
    list.push(doc);
    sections.set(doc.sectionLabel, list);
  }

  const lines: string[] = [
    '# UniSSH',
    '',
    '> UniSSH is a cross-platform, 100% open-source (MIT OR Apache-2.0), local-first SSH client built on a shared Rust core — featuring end-to-end encrypted SQLCipher vaults, post-quantum SSH key exchange (mlkem768x25519-sha256), real terminals, parallel SFTP, tunnels, fleet exec/broadcast, a standalone CLI, a built-in Model Context Protocol (MCP) server for AI agents, and an optional self-hosted zero-knowledge sync server.',
    '',
    '## Quick Facts',
    '',
    '- **Category:** Open-source SSH client, zero-knowledge secrets vault, self-hosted team SSH manager (open-source Termius alternative), and SSH MCP server for AI coding agents.',
    '- **Local-first by default:** Works completely offline with no account and no server required. Add the optional self-hosted sync server only for multi-device sync, team RBAC, or tamper-evident audit logs.',
    '- **Direct SSH traffic:** SSH sessions, SFTP, tunnels, and fleet commands go directly from your device to your hosts (or through your own `ProxyJump` bastions) — never routed through the sync server.',
    '- **Zero-knowledge crypto:** Audited RustCrypto + HPKE (RFC 9180) + SQLCipher + Argon2id + XChaCha20-Poly1305 + Ed25519 signed monotonic versions; private keys stay in the in-memory Rust agent.',
    '- **Built-in MCP for AI agents:** Opt-in loopback Streamable HTTP (desktop) and stdio/HTTP (`unissh mcp` CLI) for Claude Code, OpenAI Codex, Cursor, and OpenCode — host-scoped grants, per-command human approval by default, pinned host keys required, encrypted command recordings, zero credential exposure.',
    '- **Platforms:** macOS (universal), Windows (x86-64/ARM64), Linux (x86-64/ARM64 AppImage/.deb/.rpm), Android (APK), iOS (unsigned IPA sideload), standalone CLI, and multi-arch Docker server images (SQLite or PostgreSQL).',
    '- **License & pricing:** Dual-licensed `MIT OR Apache-2.0`, free, no paid tier, verifiable via `SHA256SUMS`, minisign, and GitHub SLSA attestations.',
    `- **Official links:** Website ${SITE_URL}/ | Source ${EXTERNAL_LINKS.github} | Releases ${EXTERNAL_LINKS.latestRelease} | Telegram ${EXTERNAL_LINKS.telegram} | Discord ${EXTERNAL_LINKS.discord}`,
    '',
  ];

  for (const [sectionLabel, items] of sections.entries()) {
    lines.push(`## ${sectionLabel}`, '');
    for (const doc of items) {
      const desc = doc.description ? `: ${doc.description}` : '';
      lines.push(`- [${doc.title}](${doc.mdUrl})${desc}`);
    }
    lines.push('');
  }

  lines.push(
    '## Optional',
    '',
    `- [Full documentation corpus (single file)](${SITE_URL}/llms-full.txt): Complete Markdown text of all UniSSH documentation pages concatenated in reading order.`,
    `- [Landing page summary](${SITE_URL}/index.md): Concise product overview, capabilities, and FAQ in Markdown.`,
    `- [Support UniSSH](${SITE_URL}/support.md): Free ways to support the project and verified donation addresses.`,
    `- [GitHub repository](${EXTERNAL_LINKS.github}): Source code, issue tracker, releases, and SLSA provenance attestations.`,
    `- [Security policy](${EXTERNAL_LINKS.securityPolicy}): Private vulnerability reporting and independent review status.`,
    `- [Full threat model](${EXTERNAL_LINKS.threatModel}): Detailed cryptographic threat model and honest limits.`,
    '',
  );

  return new Response(lines.join('\n'), {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
    },
  });
};
