#!/usr/bin/env node
/**
 * GEO 핵심 사실 — 프런트매터의 facts(제품·영향 버전·수정 버전), cvss_vector, verified 를 채운다.
 *
 *   extractFacts()  검토된 영어 본문 + NVD 설명에서 제품/버전을 "뽑기만" 한다 (새 사실을 만들지 않음, 없으면 빈 값)
 *   isVerified()    factcheck 결과가 "검증 완료" 표시를 붙여도 되는지
 *   setFrontmatter() 프런트매터에 필드를 넣거나 바꾼다
 *
 * CLI (이미 공개된 글 보강):
 *   node --env-file=.env pipeline/facts.mjs content/posts/<id>.md ...   (API 비용 소량, 웹 검색 없음)
 *   --modified <id>,<id>   해당 글에 modified: 오늘 날짜 추가
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import Anthropic from '@anthropic-ai/sdk';
import { config } from './config.mjs';
import { fetchCveById } from './nvd.mjs';
import { factCheck, parsePost } from './factcheck.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));

const SYSTEM = `You extract three facts about one CVE from a reviewed article and the NVD description.
Use ONLY what these two texts state. Never infer, guess or add version numbers.
- product: the affected product or project name, short (e.g. "Argo CD", "MongoDB Server").
- affected: affected versions in language-neutral notation, symbols only, no words or parentheses,
  e.g. "< 0.20.0", "≤ 1.7.12", "13.0.0 ≤ v < 15.7.0", "0.9.0 ≤ v < 3.3.15 / 3.4.10 / 3.5.4", "10.6.1 – 10.6.27, 11.4.1 – 11.4.12".
- fixed: fixed versions, comma-separated (e.g. "3.3.15, 3.4.10, 3.5.4"). List every fixed version the texts give.
If a value is not stated in the texts, return an empty string for it.`;

const SCHEMA = {
  type: 'object',
  properties: {
    product: { type: 'string' },
    affected: { type: 'string' },
    fixed: { type: 'string' },
  },
  required: ['product', 'affected', 'fixed'],
  additionalProperties: false,
};

/** @returns {Promise<{product,affected,fixed}|null>} 셋 중 하나라도 비면 null (부분 정보는 싣지 않는다) */
export async function extractFacts(body, nvd, { model = config.model } = {}) {
  const client = new Anthropic();
  const res = await client.beta.messages.create({
    model,
    max_tokens: 2000,
    system: SYSTEM,
    output_config: { effort: 'low', format: { type: 'json_schema', schema: SCHEMA } },
    betas: ['server-side-fallback-2026-07-01'],
    fallbacks: 'default',
    messages: [{ role: 'user', content: `NVD description:\n${nvd?.description ?? '(none)'}\n\n--- ARTICLE ---\n${body}` }],
  });
  if (res.stop_reason === 'refusal') throw new Error(`추출 거절됨 (${res.stop_details?.category ?? 'unknown'})`);
  const text = res.content.filter((b) => b.type === 'text').map((b) => b.text).join('');
  const f = JSON.parse(text);
  // 너무 길면 버전 중간이 아니라 쉼표 경계에서 자른다 (잘린 버전 번호가 사실처럼 보이지 않도록)
  const clean = (s) => {
    const t = String(s ?? '').replace(/\s+/g, ' ').trim();
    if (t.length <= 200) return t;
    const cut = t.slice(0, 200);
    return cut.slice(0, Math.max(cut.lastIndexOf(','), 1)) + ', …';
  };
  const out = { product: clean(f.product), affected: clean(f.affected), fixed: clean(f.fixed) };
  return out.product && out.affected && out.fixed ? out : null;
}

/** 검증 표시 기준: 코드 검사에 ❌ 가 없고, 점수·diff 대조가 "확인 불가(🟡)"도 아닐 것. 링크 🟡(봇 차단)는 허용. */
export function isVerified(fc) {
  if (fc.overall === 'fail') return false;
  return !fc.checks.some((c) => (c.name === 'metadata' || c.name === 'diff') && c.level === 'warn');
}

const q = (s) => JSON.stringify(String(s));

/** 프런트매터에서 key(와 그 하위 들여쓴 줄)를 지우고 새 값을 맨 끝에 넣는다. value=null 이면 삭제만. */
export function setFrontmatter(text, key, value) {
  const m = text.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!m) throw new Error('프런트매터 없음');
  const lines = m[1].split('\n');
  const kept = [];
  for (let i = 0; i < lines.length; i++) {
    if (new RegExp(`^${key}:`).test(lines[i])) {
      while (i + 1 < lines.length && /^\s+\S/.test(lines[i + 1])) i++;
      continue;
    }
    kept.push(lines[i]);
  }
  if (value !== null && value !== undefined) {
    if (typeof value === 'object') kept.push(`${key}:`, ...Object.entries(value).map(([k, v]) => `  ${k}: ${q(v)}`));
    else kept.push(`${key}: ${value}`);
  }
  return text.replace(m[0], `---\n${kept.join('\n')}\n---`);
}

const today = () => new Date().toISOString().slice(0, 10);

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const args = process.argv.slice(2);
  const mi = args.indexOf('--modified');
  const modifiedIds = mi >= 0 ? args.splice(mi, 2)[1].split(',') : [];
  for (const rel of args.filter((a) => !a.startsWith('--'))) {
    const file = rel.startsWith('/') ? rel : join(root, rel);
    let text = readFileSync(file, 'utf8');
    const post = parsePost(text);
    const enFile = join(dirname(file), 'en', basename(file));
    const enBody = existsSync(enFile) ? parsePost(readFileSync(enFile, 'utf8')).body : post.body;
    const nvd = await fetchCveById(post.id, config.nvdApiKey).catch(() => null);

    const fc = await factCheck(file, { nvd });
    const facts = await extractFacts(enBody, nvd);
    if (nvd?.vector) text = setFrontmatter(text, 'cvss_vector', q(nvd.vector));
    if (facts) text = setFrontmatter(text, 'facts', facts);
    if (isVerified(fc)) text = setFrontmatter(text, 'verified', today());
    if (modifiedIds.includes(post.id)) text = setFrontmatter(text, 'modified', today());
    writeFileSync(file, text);
    console.log(`${post.id}\t${isVerified(fc) ? 'verified' : 'NOT verified (' + fc.overall + ')'}\t${facts ? `${facts.product} | ${facts.affected} | ${facts.fixed}` : '(facts 없음)'}\t${nvd?.vector ?? '(vector 없음)'}`);
  }
}
