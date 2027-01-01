import type { APIRoute } from 'astro';
import { renderLandingAsMarkdown } from '../lib/docs-corpus';

export const prerender = true;

export const GET: APIRoute = async () => {
  return new Response(renderLandingAsMarkdown(), {
    headers: {
      'Content-Type': 'text/markdown; charset=utf-8',
    },
  });
};
