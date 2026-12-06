/**
 * llms.txt (https://llmstxt.org) — AI 크롤러·답변 엔진에게 사이트가 무엇이고 어떤 글이 있는지 알려 주는 안내문.
 * published 글만 싣는다 (verify-build 가 비공개 id 노출을 검사).
 */
import type { APIRoute } from 'astro';
import { getPublishedPosts, fmtDate } from '../lib/posts';
import { abs, postPath } from '../lib/url';

export const GET: APIRoute = async () => {
  const posts = await getPublishedPosts();
  const lines = [
    '# flaw2shell',
    '',
    '> Concept-first explanations of public CVEs: how each flaw leads to code execution, and exactly where the official patch breaks that chain. Every post is checked against NVD, the vendor advisory and the real patch commit before publication. No weaponized exploits.',
    '',
    'Each CVE post has the same eight sections: TL;DR, flaw classification, root cause, exploit flow (conceptual), trigger conditions, patch analysis (with the real diff when available), detection & mitigation, and official references.',
    'Every post exists in English (default) and Korean. CVSS, severity and CWE match NVD at publication time.',
    '',
    '## CVE explainers',
    '',
    ...posts.map((p) => {
      const title = p.titleEn ?? p.title;
      const summary = (p.summaryEn ?? p.summary).replace(/\s+/g, ' ');
      return `- [${p.id}: ${title}](${abs(postPath(p.id))}): CVSS ${p.cvss} ${p.severity}, ${p.cwe} ${p.cweLabel}, published ${fmtDate(p.date)}. ${summary} (Korean: ${abs(postPath(p.id, 'ko'))})`;
    }),
    '',
    '## Site',
    '',
    `- [Archive](${abs('archive/')}): every published explainer, searchable by CVE ID, product or weakness`,
    `- [Vulnerability classes](${abs('classes/')}): posts grouped by CWE with typical root causes and patch patterns`,
    `- [AI security track](${abs('ai-security/')}): LLM/ML vulnerability classes and related CVEs`,
    `- [About and disclosure principles](${abs('about/')}): purpose, review process and responsible-disclosure rules`,
    '',
    '## Optional',
    '',
    `- [Full text of all posts](${abs('llms-full.txt')}): every published explainer in one file`,
    `- [RSS feed](${abs('rss.xml')})`,
    `- [Sitemap](${abs('sitemap.xml')})`,
    '',
  ];
  return new Response(lines.join('\n'), { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
};
