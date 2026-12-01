/**
 * llms-full.txt — 공개 글 전문(영어 원문)을 한 파일로. AI 답변 엔진이 사이트 전체를 한 번에 읽을 수 있게 한다.
 * published 글만, 무기화 패턴 줄은 scrub() 으로 제거한 원문을 쓴다.
 */
import type { APIRoute } from 'astro';
import { getPublishedPosts, scrub, fmtDate } from '../lib/posts';
import { answerSentence } from '../lib/answer';
import { abs, postPath } from '../lib/url';

export const GET: APIRoute = async () => {
  const posts = await getPublishedPosts();
  const parts = [
    '# flaw2shell — full text of all published CVE explainers',
    '',
    `> Source: ${abs('')} · Index: ${abs('llms.txt')} · Each post is fact-checked against NVD, the vendor advisory and the official patch commit. No weaponized exploits.`,
    '',
  ];
  for (const p of posts) {
    const body = scrub(p.en?.body ?? p.entry.body ?? '').trim();
    const meta = [
      `URL: ${abs(postPath(p.id))}`,
      `Korean: ${abs(postPath(p.id, 'ko'))}`,
      `CVSS: ${p.cvss} ${p.severity}${p.cvssVector ? ` (${p.cvssVector})` : ''}`,
      `CWE: ${p.cwe} ${p.cweLabel}`,
      p.facts ? `Product: ${p.facts.product} · Affected: ${p.facts.affected} · Fixed in: ${p.facts.fixed}` : '',
      `Published: ${fmtDate(p.date)}${p.verified ? ` · Fact-checked: ${fmtDate(p.verified)}` : ''}${p.modified ? ` · Updated: ${fmtDate(p.modified)}` : ''}`,
    ].filter(Boolean);
    parts.push('---', '', `# ${p.id}: ${p.titleEn ?? p.title}`, '', answerSentence(p).en, '', ...meta, '', body.replace(/^## /gm, '## '), '');
  }
  return new Response(parts.join('\n'), { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
};
