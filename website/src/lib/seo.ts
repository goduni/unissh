/**
 * Shared SEO, GEO, Open Graph, and Schema.org (JSON-LD) metadata for unissh.dev.
 *
 * Single source of truth used by index.astro, support.astro, StarlightHead.astro,
 * and the generated llms.txt / index.md endpoints so structured data and visible
 * prose never drift apart.
 */

export const SITE_URL = 'https://unissh.dev';
export const SITE_NAME = 'UniSSH';
export const SITE_DESCRIPTION =
  'Open-source, local-first, zero-knowledge SSH client with end-to-end encrypted vaults, optional self-hosted sync, post-quantum key exchange, fleet operations, SFTP, tunnels, CLI, and a built-in MCP server for AI agents.';

export const OG_IMAGE_URL = `${SITE_URL}/og-image.png`;
export const OG_IMAGE_WIDTH = 1200;
export const OG_IMAGE_HEIGHT = 630;
export const OG_IMAGE_ALT =
  'UniSSH — open-source, zero-knowledge SSH client and built-in MCP server for macOS, Windows, Linux, iOS, Android, and CLI';

export const EXTERNAL_LINKS = {
  github: 'https://github.com/goduni/unissh',
  releases: 'https://github.com/goduni/unissh/releases',
  latestRelease: 'https://github.com/goduni/unissh/releases/latest',
  issues: 'https://github.com/goduni/unissh/issues/new/choose',
  discussions: 'https://github.com/goduni/unissh/discussions',
  telegram: 'https://t.me/unissh',
  discord: 'https://discord.gg/x4JXMSCeRH',
  contributing: 'https://github.com/goduni/unissh/blob/main/CONTRIBUTING.md',
  securityPolicy: 'https://github.com/goduni/unissh/blob/main/SECURITY.md',
  threatModel: 'https://github.com/goduni/unissh/blob/main/THREAT_MODEL.md',
  mcpSpec: 'https://github.com/goduni/unissh/blob/main/docs/desktop-mcp.md',
  licenseSpdx: 'https://spdx.org/licenses/MIT.html',
  contactEmail: 'uni@goduni.me',
} as const;

export interface FaqItem {
  question: string;
  answer: string;
}

/**
 * Core FAQ pairs rendered on the landing page AND emitted as FAQPage JSON-LD
 * so visible answers and structured data stay identical.
 */
export const LANDING_FAQ: FaqItem[] = [
  {
    question: 'Do I need to run a server to use UniSSH?',
    answer:
      'No. UniSSH is local-first: first launch creates an end-to-end encrypted SQLCipher vault on your device with no account and no server required. You only run the optional self-hosted sync server when you want multi-device sync, team sharing with RBAC, or a server-side audit log.',
  },
  {
    question: 'Is UniSSH a free, open-source alternative to Termius?',
    answer:
      'Yes. UniSSH is 100% open source (MIT OR Apache-2.0) with no paid tiers or vendor lock-in. It provides encrypted host and key vaults, real terminals, SFTP, SSH tunnels, snippets, fleet exec and broadcast, desktop and mobile clients, a CLI, and optional self-hosted zero-knowledge sync.',
  },
  {
    question: 'Can AI agents like Claude Code, Codex, Cursor, or OpenCode use UniSSH via MCP?',
    answer:
      'Yes. Both the desktop app (loopback Streamable HTTP) and the CLI (unissh mcp over stdio or loopback HTTP) include an opt-in Model Context Protocol (MCP) server. You grant an AI client access to specific saved hosts with optional expiry and per-command approval in UniSSH — without ever exposing SSH private keys or vault passwords.',
  },
  {
    question: 'How does UniSSH protect SSH keys and vault secrets?',
    answer:
      'UniSSH uses audited RustCrypto crates, HPKE (RFC 9180), SQLCipher, Argon2id, XChaCha20-Poly1305, and Ed25519 signed monotonic versions. Private SSH keys stay in an in-memory agent inside the Rust core (zeroized on drop, mlock-ed where available), and SSH traffic always goes directly from your device to your hosts — never through the sync server.',
  },
  {
    question: 'Which platforms does UniSSH support?',
    answer:
      'Desktop GUI clients run on macOS (Apple Silicon and Intel), Windows (x86-64 and ARM64), and Linux (x86-64 and ARM64 via AppImage, .deb, and .rpm). Mobile clients target Android and iOS (sideload). A standalone CLI runs on Linux, macOS, and Windows, and the optional self-hosted server ships as multi-arch Docker images.',
  },
  {
    question: 'Does UniSSH support post-quantum SSH and hardware security keys?',
    answer:
      'Yes. UniSSH negotiates hybrid post-quantum key exchange (mlkem768x25519-sha256, NIST FIPS 203) by default with an optional strict modern-only policy. Per host, it supports FIDO2/U2F tokens, PKCS#11 smart cards, Secure Enclave, 1Password, and gpg-agent via the system ssh-agent, plus interactive 2FA prompts.',
  },
];

export const FEATURE_LIST: string[] = [
  'Local-first end-to-end encrypted vaults (SQLCipher, Argon2id, HPKE, XChaCha20-Poly1305, Ed25519)',
  'Optional self-hosted zero-knowledge sync server (Rust, Docker, SQLite or PostgreSQL, RBAC, tamper-evident audit log)',
  'Built-in Model Context Protocol (MCP) server for AI agents (Claude Code, Codex, Cursor, OpenCode) with host-scoped grants and per-command confirmation',
  'Direct client-to-host SSH via russh with ProxyJump chains, local/remote/SOCKS5 tunnels, and parallel SFTP',
  'Hybrid post-quantum key exchange (mlkem768x25519-sha256) by default and optional strict modern-only algorithm policy',
  'Hardware key support via system ssh-agent (FIDO2/U2F, PKCS#11, Secure Enclave, 1Password, gpg-agent) and interactive 2FA',
  'Fleet operations: bounded-concurrency multi-host exec, live PTY broadcast, and SFTP fleet push',
  'Encrypted vault snippets, OSC 133 shell integration, and encrypted asciicast v2 session recordings',
  'Cross-platform desktop (macOS, Windows, Linux), mobile (Android, iOS), and standalone CLI',
  '~/.ssh/config, known_hosts, and PuTTY import plus portable Argon2id-encrypted vault backups',
];

export function buildOrganizationNode() {
  return {
    '@type': 'Organization',
    '@id': `${SITE_URL}/#organization`,
    name: SITE_NAME,
    url: SITE_URL,
    logo: `${SITE_URL}/icon-512.png`,
    sameAs: [EXTERNAL_LINKS.github, EXTERNAL_LINKS.telegram, EXTERNAL_LINKS.discord],
  };
}

export function buildWebSiteNode() {
  return {
    '@type': 'WebSite',
    '@id': `${SITE_URL}/#website`,
    name: SITE_NAME,
    url: SITE_URL,
    description: SITE_DESCRIPTION,
    inLanguage: 'en',
    publisher: { '@id': `${SITE_URL}/#organization` },
  };
}

export function buildSoftwareApplicationNode() {
  return {
    '@type': 'SoftwareApplication',
    '@id': `${SITE_URL}/#software`,
    name: SITE_NAME,
    alternateName: ['unissh', 'UniSSH Client', 'UniSSH MCP Server'],
    applicationCategory: 'DeveloperApplication',
    applicationSubCategory: 'SSH Client, Secrets Manager, MCP Server',
    operatingSystem: 'macOS, Windows, Linux, iOS, Android',
    url: SITE_URL,
    downloadUrl: EXTERNAL_LINKS.latestRelease,
    softwareHelp: `${SITE_URL}/overview/introduction/`,
    releaseNotes: EXTERNAL_LINKS.releases,
    screenshot: OG_IMAGE_URL,
    image: OG_IMAGE_URL,
    description: SITE_DESCRIPTION,
    license: 'https://opensource.org/licenses/MIT',
    isAccessibleForFree: true,
    offers: {
      '@type': 'Offer',
      price: '0',
      priceCurrency: 'USD',
    },
    featureList: FEATURE_LIST,
    codeRepository: EXTERNAL_LINKS.github,
    programmingLanguage: ['Rust', 'TypeScript'],
    sameAs: [EXTERNAL_LINKS.github, EXTERNAL_LINKS.telegram, EXTERNAL_LINKS.discord],
    author: { '@id': `${SITE_URL}/#organization` },
    publisher: { '@id': `${SITE_URL}/#organization` },
  };
}

export function buildFaqPageNode(items: FaqItem[], pageUrl: string) {
  return {
    '@type': 'FAQPage',
    '@id': `${pageUrl}#faq`,
    url: pageUrl,
    mainEntity: items.map((item) => ({
      '@type': 'Question',
      name: item.question,
      acceptedAnswer: {
        '@type': 'Answer',
        text: item.answer,
      },
    })),
  };
}

export function buildLandingJsonLd() {
  return {
    '@context': 'https://schema.org',
    '@graph': [
      buildOrganizationNode(),
      buildWebSiteNode(),
      buildSoftwareApplicationNode(),
      buildFaqPageNode(LANDING_FAQ, `${SITE_URL}/`),
    ],
  };
}

export function buildSupportJsonLd() {
  return {
    '@context': 'https://schema.org',
    '@graph': [
      buildOrganizationNode(),
      {
        '@type': 'WebPage',
        '@id': `${SITE_URL}/support/#webpage`,
        url: `${SITE_URL}/support/`,
        name: 'Support UniSSH',
        description:
          'UniSSH is free, open source, and has no company behind it. Ways to help — most of them free — and verified donation addresses.',
        isPartOf: { '@id': `${SITE_URL}/#website` },
        inLanguage: 'en',
      },
    ],
  };
}

const SECTION_LABELS: Record<string, string> = {
  overview: 'Overview',
  architecture: 'Architecture',
  components: 'Components',
  operations: 'Operations',
};

export function buildDocJsonLd(params: {
  slug: string;
  title: string;
  description: string;
  pageUrl: string;
  faqItems?: FaqItem[];
}) {
  const { slug, title, description, pageUrl, faqItems } = params;
  const [section] = slug.split('/');
  const sectionLabel = SECTION_LABELS[section] ?? 'Documentation';

  const graph: Record<string, unknown>[] = [
    buildOrganizationNode(),
    buildWebSiteNode(),
    {
      '@type': 'TechArticle',
      '@id': `${pageUrl}#article`,
      headline: title,
      name: title,
      description,
      url: pageUrl,
      image: OG_IMAGE_URL,
      inLanguage: 'en',
      isPartOf: { '@id': `${SITE_URL}/#website` },
      author: { '@id': `${SITE_URL}/#organization` },
      publisher: { '@id': `${SITE_URL}/#organization` },
      about: { '@id': `${SITE_URL}/#software` },
      mainEntityOfPage: {
        '@type': 'WebPage',
        '@id': pageUrl,
      },
    },
    {
      '@type': 'BreadcrumbList',
      '@id': `${pageUrl}#breadcrumb`,
      itemListElement: [
        {
          '@type': 'ListItem',
          position: 1,
          name: 'UniSSH',
          item: `${SITE_URL}/`,
        },
        {
          '@type': 'ListItem',
          position: 2,
          name: sectionLabel,
          item: `${SITE_URL}/overview/introduction/`,
        },
        {
          '@type': 'ListItem',
          position: 3,
          name: title,
          item: pageUrl,
        },
      ],
    },
  ];

  if (faqItems && faqItems.length > 0) {
    graph.push(buildFaqPageNode(faqItems, pageUrl));
  }

  return {
    '@context': 'https://schema.org',
    '@graph': graph,
  };
}
