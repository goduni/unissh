/**
 * Shared helpers to read, order, and render UniSSH's documentation collection
 * as clean CommonMark for AI agents (/llms.txt, /llms-full.txt, and per-page .md mirrors).
 */
import { getCollection, type CollectionEntry } from 'astro:content';
import { SITE_URL, EXTERNAL_LINKS, LANDING_FAQ, FEATURE_LIST } from './seo';

export interface DocSectionDef {
  key: string;
  label: string;
  slugs: string[];
}

/**
 * Canonical reading order matching astro.config.mjs sidebar.
 * Any doc not listed here is appended at the end so new docs are never dropped.
 */
export const DOC_SECTIONS: DocSectionDef[] = [
  {
    key: 'overview',
    label: 'Overview',
    slugs: [
      'overview/introduction',
      'overview/why-unissh',
      'overview/install',
      'overview/quickstart',
      'overview/connecting',
      'overview/migrate',
      'overview/cli',
      'overview/mcp',
      'overview/faq',
    ],
  },
  {
    key: 'architecture',
    label: 'Architecture & Security',
    slugs: [
      'architecture/system-overview',
      'architecture/zero-knowledge-model',
      'architecture/crypto-and-keys',
      'architecture/sync-model',
    ],
  },
  {
    key: 'components',
    label: 'Components',
    slugs: [
      'components/rust-core',
      'components/crates',
      'components/server',
      'components/server-audit',
      'components/audit-webhook',
      'components/client',
      'components/server-ui',
    ],
  },
  {
    key: 'operations',
    label: 'Self-Hosting & Operations',
    slugs: [
      'operations/deploy',
      'operations/deploy-scenarios',
      'operations/configuration',
      'operations/backups',
      'operations/build',
      'operations/ci-cd',
    ],
  },
];

export function normalizeDocSlug(id: string): string {
  return id.replace(/\.(md|mdx)$/i, '').replace(/\/index$/i, '');
}

/**
 * Convert Starlight :::admonition blocks into standard Markdown blockquotes
 * so any LLM or agent reader gets clean, portable CommonMark.
 */
export function cleanStarlightMarkdown(raw: string): string {
  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  const out: string[] = [];
  let inAdmonition = false;

  for (const line of lines) {
    const openMatch = line.match(/^:::(note|tip|caution|danger)(?:\[([^\]]+)\])?\s*$/);
    if (openMatch && !inAdmonition) {
      inAdmonition = true;
      const kind = openMatch[1].charAt(0).toUpperCase() + openMatch[1].slice(1);
      const title = openMatch[2] ? `${kind} — ${openMatch[2]}` : kind;
      out.push(`> **${title}:**`);
      continue;
    }
    if (inAdmonition && line.trim() === ':::') {
      inAdmonition = false;
      continue;
    }
    if (inAdmonition) {
      out.push(line.trim() === '' ? '>' : `> ${line}`);
    } else {
      out.push(line);
    }
  }

  return out.join('\n').trim();
}

export interface OrderedDoc {
  slug: string;
  title: string;
  description: string;
  htmlUrl: string;
  mdUrl: string;
  body: string;
  sectionLabel: string;
}

export async function getOrderedDocs(): Promise<OrderedDoc[]> {
  const entries = await getCollection('docs');
  const bySlug = new Map<string, CollectionEntry<'docs'>>();
  for (const entry of entries) {
    bySlug.set(normalizeDocSlug(entry.id), entry);
  }

  const ordered: OrderedDoc[] = [];
  const seen = new Set<string>();

  for (const section of DOC_SECTIONS) {
    for (const slug of section.slugs) {
      const entry = bySlug.get(slug);
      if (!entry) continue;
      seen.add(slug);
      ordered.push(toOrderedDoc(slug, entry, section.label));
    }
  }

  for (const [slug, entry] of [...bySlug.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    if (seen.has(slug)) continue;
    ordered.push(toOrderedDoc(slug, entry, 'Additional Documentation'));
  }

  return ordered;
}

function toOrderedDoc(
  slug: string,
  entry: CollectionEntry<'docs'>,
  sectionLabel: string,
): OrderedDoc {
  return {
    slug,
    title: entry.data.title,
    description: entry.data.description ?? '',
    htmlUrl: `${SITE_URL}/${slug}/`,
    mdUrl: `${SITE_URL}/${slug}.md`,
    body: cleanStarlightMarkdown(entry.body ?? ''),
    sectionLabel,
  };
}

export function renderDocAsMarkdown(doc: OrderedDoc): string {
  const lines = [
    `# ${doc.title}`,
    '',
    ...(doc.description ? [`> ${doc.description}`, ''] : []),
    `Canonical URL: ${doc.htmlUrl}`,
    `Markdown Index: ${SITE_URL}/llms.txt`,
    '',
    doc.body,
    '',
  ];
  return lines.join('\n');
}

export function renderLandingAsMarkdown(): string {
  const lines = [
    '# UniSSH — Open-Source, Zero-Knowledge SSH Client & MCP Server',
    '',
    '> A modern, cross-platform, 100% open-source (MIT OR Apache-2.0) SSH client that works local-first without a server — with end-to-end encrypted vaults, real terminals, SFTP, tunnels, fleet operations, a standalone CLI, a built-in MCP server for AI agents, and an optional self-hosted zero-knowledge sync server.',
    '',
    `Canonical URL: ${SITE_URL}/`,
    `GitHub Repository: ${EXTERNAL_LINKS.github}`,
    `Latest Releases: ${EXTERNAL_LINKS.latestRelease}`,
    `Documentation Index (llms.txt): ${SITE_URL}/llms.txt`,
    `Full Documentation Corpus: ${SITE_URL}/llms-full.txt`,
    '',
    '## Key Capabilities',
    '',
    ...FEATURE_LIST.map((f) => `- ${f}`),
    '',
    '## Quick Links',
    '',
    `- [What is UniSSH](${SITE_URL}/overview/introduction.md)`,
    `- [Why UniSSH & comparison (vs Termius, OpenSSH, Tabby)](${SITE_URL}/overview/why-unissh.md)`,
    `- [MCP server for AI agents (Claude Code, Codex, Cursor, OpenCode)](${SITE_URL}/overview/mcp.md)`,
    `- [Migrating from Termius, PuTTY & ~/.ssh/config](${SITE_URL}/overview/migrate.md)`,
    `- [Install & prerequisites](${SITE_URL}/overview/install.md)`,
    `- [Command-line client](${SITE_URL}/overview/cli.md)`,
    `- [Security & zero-knowledge model](${SITE_URL}/architecture/zero-knowledge-model.md)`,
    `- [Docker Compose self-hosting](${SITE_URL}/operations/deploy.md)`,
    `- [Frequently asked questions](${SITE_URL}/overview/faq.md)`,
    '',
    '## Frequently Asked Questions',
    '',
    ...LANDING_FAQ.flatMap((q) => [`### ${q.question}`, '', q.answer, '']),
  ];
  return lines.join('\n');
}

/**
 * Extract Q&A items from markdown headings (### Question\n\nAnswer) for FAQPage JSON-LD.
 */
export function extractFaqItemsFromMarkdown(raw: string): Array<{ question: string; answer: string }> {
  const cleaned = cleanStarlightMarkdown(raw);
  const items: Array<{ question: string; answer: string }> = [];
  const regex = /^###\s+(.+?)\n+([\s\S]*?)(?=\n##|\n###|$)/gm;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(cleaned)) !== null) {
    const question = match[1].trim();
    const answer = match[2]
      .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
      .replace(/`([^`]+)`/g, '$1')
      .replace(/\*\*([^*]+)\*\*/g, '$1')
      .replace(/\s+/g, ' ')
      .trim();
    if (question && answer) {
      items.push({ question, answer });
    }
  }
  return items;
}
