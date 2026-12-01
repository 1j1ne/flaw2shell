/** RSS 2.0 피드 생성 — 영어(/rss.xml)·한국어(/ko/rss.xml) 공용. published 글만. */
import { getPublishedPosts } from './posts';
import { UI } from './i18n';
import { abs, postPath } from './url';

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export async function rssResponse(lang: 'en' | 'ko'): Promise<Response> {
  const posts = (await getPublishedPosts()).slice(0, 50);
  const self = abs(lang === 'ko' ? 'ko/rss.xml' : 'rss.xml');
  const items = posts.map((p) => {
    const title = lang === 'en' ? p.titleEn ?? p.title : p.title;
    const summary = lang === 'en' ? p.summaryEn ?? p.summary : p.summary;
    const link = abs(postPath(p.id, lang));
    return `<item>
  <title>${esc(`${p.id} — ${title}`)}</title>
  <link>${esc(link)}</link>
  <guid isPermaLink="true">${esc(link)}</guid>
  <pubDate>${p.date.toUTCString()}</pubDate>
  <category>${esc(p.cwe)}</category>
  <category>${esc(p.severity)}</category>
  <description>${esc(`CVSS ${p.cvss} ${p.severity} · ${p.cwe} ${p.cweLabel}. ${summary}`)}</description>
</item>`;
  });
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
<channel>
  <title>flaw2shell${lang === 'ko' ? ' (한국어)' : ''}</title>
  <link>${esc(abs(lang === 'ko' ? 'ko/' : ''))}</link>
  <atom:link href="${esc(self)}" rel="self" type="application/rss+xml"/>
  <description>${esc(UI['site.desc'][lang])}</description>
  <language>${lang === 'ko' ? 'ko-KR' : 'en'}</language>
  ${posts[0] ? `<lastBuildDate>${posts[0].date.toUTCString()}</lastBuildDate>` : ''}
${items.join('\n')}
</channel>
</rss>
`;
  return new Response(xml, { headers: { 'Content-Type': 'application/rss+xml; charset=utf-8' } });
}
