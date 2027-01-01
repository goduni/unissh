import type { APIRoute } from 'astro';
import { SITE_URL, EXTERNAL_LINKS } from '../lib/seo';

export const prerender = true;

export const GET: APIRoute = async () => {
  const body = `# Support UniSSH

> UniSSH is free, open source (MIT OR Apache-2.0), and has no company behind it. Donations do not buy priority support or private builds.

Canonical URL: ${SITE_URL}/support/
Markdown Index: ${SITE_URL}/llms.txt

## Ways to help (free)

- Star the repository: ${EXTERNAL_LINKS.github}
- Report bugs with reproduction steps: ${EXTERNAL_LINKS.issues}
- Join the community: Telegram (${EXTERNAL_LINKS.telegram}), Discord (${EXTERNAL_LINKS.discord}), GitHub Discussions (${EXTERNAL_LINKS.discussions})
- Contribute code, documentation, or translations: ${EXTERNAL_LINKS.contributing}

## Donations & contact

For verified cryptocurrency donation addresses, compare at least two sources: ${SITE_URL}/support/, the GitHub README (${EXTERNAL_LINKS.github}), and Settings → Support inside the UniSSH client.

General contact (not for bug reports): ${EXTERNAL_LINKS.contactEmail}
`;

  return new Response(body, {
    headers: {
      'Content-Type': 'text/markdown; charset=utf-8',
    },
  });
};
