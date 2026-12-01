/**
 * sitemap.xml — 검색엔진이 새 글을 빨리 찾도록 published 페이지 목록을 정적으로 낸다.
 * 글은 영어(/cve/<id>/)·한국어(/ko/cve/<id>/) 두 URL을 hreflang 으로 서로 연결한다.
 */
import type { APIRoute } from 'astro';
import { getPublishedPosts, fmtDate } from '../lib/posts';
import { CWE_CATALOG } from '../data/cwe';
import { abs, postPath } from '../lib/url';

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');

export const GET: APIRoute = async () => {
  const posts = await getPublishedPosts();
  const latest = posts[0]?.date;
  const entries: string[] = [];
  const page = (path: string, lastmod?: Date, alternates?: { lang: string; href: string }[]) => {
    const alt = (alternates ?? [])
      .map((a) => `<xhtml:link rel="alternate" hreflang="${a.lang}" href="${esc(a.href)}"/>`)
      .join('');
    const mod = lastmod && lastmod.getTime() > 0 ? `<lastmod>${fmtDate(lastmod)}</lastmod>` : '';
    entries.push(`<url><loc>${esc(abs(path))}</loc>${mod}${alt}</url>`);
  };

  for (const p of ['', 'archive/', 'classes/', 'ai-security/', 'quiz/']) page(p, p === '' || p === 'archive/' ? latest : undefined);

  for (const post of posts) {
    const alts = [
      { lang: 'en', href: abs(postPath(post.id, 'en')) },
      { lang: 'ko', href: abs(postPath(post.id, 'ko')) },
      { lang: 'x-default', href: abs(postPath(post.id, 'en')) },
    ];
    page(postPath(post.id, 'en'), post.date, alts);
    page(postPath(post.id, 'ko'), post.date, alts);
  }

  const cwes = new Set([...CWE_CATALOG.map((c) => c.id), ...posts.map((p) => p.cwe)]);
  for (const cwe of cwes) page(`class/${cwe}/`);

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
${entries.join('\n')}
</urlset>
`;
  return new Response(xml, { headers: { 'Content-Type': 'application/xml; charset=utf-8' } });
};
