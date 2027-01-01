import type { APIRoute, GetStaticPaths } from 'astro';
import { getOrderedDocs, renderDocAsMarkdown, type OrderedDoc } from '../lib/docs-corpus';

export const prerender = true;

export const getStaticPaths: GetStaticPaths = async () => {
  const docs = await getOrderedDocs();
  return docs.map((doc) => ({
    params: { slug: doc.slug },
    props: { doc },
  }));
};

export const GET: APIRoute = async ({ props }) => {
  const doc = props.doc as OrderedDoc;
  return new Response(renderDocAsMarkdown(doc), {
    headers: {
      'Content-Type': 'text/markdown; charset=utf-8',
    },
  });
};
