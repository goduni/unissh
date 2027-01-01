import type { APIRoute } from 'astro';
import { getOrderedDocs, renderDocAsMarkdown, renderLandingAsMarkdown } from '../lib/docs-corpus';

export const prerender = true;

export const GET: APIRoute = async () => {
  const docs = await getOrderedDocs();

  const parts: string[] = [
    renderLandingAsMarkdown().trim(),
    ...docs.map((doc) => renderDocAsMarkdown(doc).trim()),
  ];

  return new Response(`${parts.join('\n\n---\n\n')}\n`, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
    },
  });
};
