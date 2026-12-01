#!/usr/bin/env node
/**
 * 사실 확인 — 초안(또는 공개 글)을 공식 출처와 자동 대조한다.
 *
 *   코드 검사 (확실, 비용 없음)
 *     metadata   CVSS·심각도·CWE 가 NVD 와 같은가
 *     links      본문 링크가 실제로 열리는가
 *     diff       본문의 패치 diff 줄이 실제 커밋 diff 에 있는가 (지어낸 코드 방지)
 *     translation 한/영 파일의 diff 코드가 같은가 (번역 중 코드 변형 방지)
 *   AI 교차 검증 (참고용, --ai 또는 파이프라인에서만)
 *     claims     버전·함수명·근본 원인 등 핵심 주장을 별도 모델이 공식 문서로 재확인
 *
 * 결과 등급: pass(✅) · warn(🟡 사람이 그 부분만 확인) · fail(❌ 공개 금지) · info(참고)
 * 원칙: ❌ 는 코드 검사로 "틀렸다"가 확인된 경우에만. 네트워크 오류·AI 판단은 🟡 를 넘지 않는다.
 *
 * 사용:
 *   npm run factcheck                         content/posts/*.md 전부 (코드 검사만)
 *   npm run factcheck -- content/posts/X.md   특정 파일
 *   npm run factcheck -- --ai X.md            AI 교차 검증 포함 (API 비용 발생)
 *   --strict-published                        status: published 글에 ❌ 가 있을 때만 exit 1 (CI 용)
 */
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join, basename, dirname, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import Anthropic from '@anthropic-ai/sdk';
import { fetchCveById } from './nvd.mjs';
import { config } from './config.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const RANK = { info: 0, pass: 1, warn: 2, fail: 3 };
export const ICON = { pass: '✅', warn: '🟡', fail: '❌', info: 'ℹ️' };
const worst = (levels) => levels.reduce((a, b) => (RANK[b] > RANK[a] ? b : a), 'pass');

// ───────────────────────── 파싱 ─────────────────────────

export function parsePost(text) {
  const m = text.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  const fm = m?.[1] ?? '';
  const get = (k) => fm.match(new RegExp(`^${k}:\\s*["']?([^"'#\\n]+?)["']?\\s*(#.*)?$`, 'm'))?.[1]?.trim();
  return {
    id: get('id'),
    cvss: get('cvss') !== undefined ? Number(get('cvss')) : undefined,
    severity: get('severity')?.toUpperCase(),
    cwe: get('cwe'),
    status: get('status'),
    sample: get('sample') === 'true',
    body: m?.[2] ?? text,
  };
}

/** 본문의 ```diff / ```diff-<lang> 블록에서 +/- 줄만 뽑는다 (정규화된 문자열). */
export function diffLines(body) {
  const added = [];
  const removed = [];
  for (const block of body.matchAll(/^```diff(?:-[\w+-]+)?[^\n]*\n([\s\S]*?)^```/gm)) {
    for (const line of block[1].split('\n')) {
      if (/^(\+\+\+|---|@@)/.test(line)) continue;
      const sign = line[0];
      const code = norm(line.slice(1));
      if (code.length < 3) continue; // "}" 같은 한두 글자 줄은 어디에나 있어 의미 없음
      if (sign === '+') added.push(code);
      else if (sign === '-') removed.push(code);
    }
  }
  return { added, removed };
}

const norm = (s) => s.replace(/\s+/g, ' ').trim();

/** 마크다운 링크 URL 목록 (중복 제거) */
export function links(body) {
  return [...new Set([...body.matchAll(/\]\((https?:\/\/[^)\s]+)\)/g)].map((m) => m[1]))];
}

/** 커밋/PR 링크 → 원본 diff URL */
export function patchDiffUrls(urls) {
  const out = new Set();
  for (const u of urls) {
    let m;
    if ((m = u.match(/^https:\/\/github\.com\/([^/]+\/[^/]+)\/commit\/([0-9a-f]{7,40})/i))) out.add(`https://github.com/${m[1]}/commit/${m[2]}.diff`);
    else if ((m = u.match(/^https:\/\/github\.com\/([^/]+\/[^/]+)\/pull\/(\d+)\/commits\/([0-9a-f]{7,40})/i))) out.add(`https://github.com/${m[1]}/commit/${m[3]}.diff`);
    else if ((m = u.match(/^https:\/\/github\.com\/([^/]+\/[^/]+)\/pull\/(\d+)/i))) out.add(`https://github.com/${m[1]}/pull/${m[2]}.diff`);
    else if ((m = u.match(/^(https:\/\/[^/]*gitlab[^/]*\/.+?)\/-\/commit\/([0-9a-f]{7,40})/i))) out.add(`${m[1]}/-/commit/${m[2]}.diff`);
  }
  return [...out];
}

// ───────────────────────── 네트워크 ─────────────────────────

const UA = { 'user-agent': 'flaw2shell-factcheck/1.0 (+security education site)' };

async function get(url, { timeout = 20_000, text = false } = {}) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), timeout);
  try {
    const res = await fetch(url, { headers: UA, redirect: 'follow', signal: ac.signal });
    const body = text && res.ok ? await res.text() : '';
    if (!text) res.body?.cancel().catch(() => {});
    return { status: res.status, ok: res.ok, body };
  } finally {
    clearTimeout(t);
  }
}

async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k]); }
  }));
  return out;
}

// ───────────────────────── 코드 검사 ─────────────────────────

async function checkMetadata(post, nvdHint) {
  const name = 'metadata';
  const title = 'CVSS·심각도·CWE 가 NVD 와 같은가';
  let nvd = nvdHint;
  if (!nvd) {
    try {
      nvd = await fetchCveById(post.id, config.nvdApiKey);
    } catch (e) {
      if (e.status === 404) nvd = null;
      else return [{ name, title, level: 'warn', detail: `NVD 조회 실패 (${String(e.message).slice(0, 80)}) — NVD 페이지에서 직접 확인` }];
    }
  }
  if (!nvd) return [{ name, title, level: post.sample ? 'info' : 'fail', detail: `NVD 에 ${post.id} 가 없음${post.sample ? ' (sample: true 글)' : ' — CVE 번호 확인'}` }];

  const out = [];
  if (nvd.cvss == null) out.push({ name, title, level: 'warn', detail: 'NVD 에 아직 CVSS 점수가 없음 (분석 대기 중일 수 있음)' });
  else if (Math.abs((post.cvss ?? -1) - nvd.cvss) > 0.05) out.push({ name, title, level: 'fail', detail: `CVSS 불일치: 글 ${post.cvss} ↔ NVD ${nvd.cvss}` });
  else out.push({ name, title, level: 'pass', detail: `CVSS ${nvd.cvss} 일치` });

  if (nvd.severity && post.severity !== nvd.severity) out.push({ name, title, level: 'fail', detail: `심각도 불일치: 글 ${post.severity} ↔ NVD ${nvd.severity}` });

  if (!nvd.cwes.length) out.push({ name, title, level: 'info', detail: `NVD 에 CWE 미지정 — 글은 ${post.cwe} (모델이 고른 값)` });
  else if (!nvd.cwes.includes(post.cwe)) out.push({ name, title, level: 'warn', detail: `CWE 다름: 글 ${post.cwe} ↔ NVD ${nvd.cwes.join(', ')} — 의도한 선택인지 확인` });
  else out.push({ name, title, level: 'pass', detail: `CWE ${post.cwe} 일치` });
  return out;
}

async function checkLinks(urls) {
  const name = 'links';
  const title = '본문 링크가 열리는가';
  if (!urls.length) return [{ name, title, level: 'warn', detail: '링크가 하나도 없음 — References 확인' }];
  const results = await mapLimit(urls, 5, async (u) => {
    try {
      const r = await get(u, { timeout: 15_000 });
      return { u, status: r.status };
    } catch (e) {
      return { u, status: 0, err: e.name === 'AbortError' ? '시간 초과' : e.message };
    }
  });
  const dead = results.filter((r) => r.status === 404 || r.status === 410);
  const unsure = results.filter((r) => r.status === 0 || (r.status >= 400 && r.status !== 404 && r.status !== 410));
  const out = [];
  for (const r of dead) out.push({ name, title, level: 'fail', detail: `없는 페이지(${r.status}): ${r.u}` });
  // 403/429 등은 봇 차단인 경우가 많아 "틀림"으로 단정하지 않는다
  for (const r of unsure) out.push({ name, title, level: 'warn', detail: `자동 확인 불가(${r.status || r.err}): ${r.u} — 브라우저로 열어 확인` });
  if (!out.length) out.push({ name, title, level: 'pass', detail: `링크 ${urls.length}개 모두 열림` });
  return out;
}

async function checkDiff(post, urls, nvdRefs) {
  const name = 'diff';
  const title = '패치 diff 가 실제 커밋에 있는가';
  const { added, removed } = diffLines(post.body);
  if (!added.length && !removed.length) return [{ name, title, level: 'info', detail: '본문에 패치 diff 없음 (개념 설명만)' }];

  const sources = patchDiffUrls([...urls, ...nvdRefs]);
  if (!sources.length) return [{ name, title, level: 'warn', detail: '본문에 diff 가 있지만 GitHub/GitLab 커밋 링크가 없어 대조 불가 — 출처를 찾아 확인' }];

  const real = { added: [], removed: [] };
  const fetched = [];
  for (const s of sources.slice(0, 6)) {
    try {
      const r = await get(s, { text: true, timeout: 30_000 });
      if (!r.ok) continue;
      fetched.push(s);
      for (const line of r.body.split('\n')) {
        if (/^(\+\+\+|---)/.test(line)) continue;
        if (line[0] === '+') real.added.push(norm(line.slice(1)));
        else if (line[0] === '-') real.removed.push(norm(line.slice(1)));
      }
    } catch { /* 다음 출처 시도 */ }
  }
  if (!fetched.length) return [{ name, title, level: 'warn', detail: `커밋 diff 를 받지 못함 (${sources[0]} 등) — 직접 대조` }];

  // 모델이 긴 줄을 줄여 인용하는 경우를 위해 "포함"도 일치로 본다.
  // "..." / "…" 는 생략 표시 — 생략 기호만 있는 줄은 건너뛰고, 줄 중간의 생략은 앞뒤 조각을 각각 찾는다.
  const found = (line, pool) => {
    const frags = line.split(/\s*(?:\.\.\.|…)\s*/).map((f) => f.replace(/^[\s{}]+|[\s{}]+$/g, '')).filter((f) => f.replace(/[\s{}();,/*]/g, '').length >= 3);
    if (!frags.length) return true;
    return frags.every((f) => pool.some((r) => r === f || r.includes(f)));
  };
  const missA = added.filter((l) => !found(l, real.added));
  const missR = removed.filter((l) => !found(l, real.removed));
  const total = added.length + removed.length;
  const miss = [...missR.map((l) => `- ${l}`), ...missA.map((l) => `+ ${l}`)];
  if (!miss.length) return [{ name, title, level: 'pass', detail: `diff ${total}줄 모두 실제 커밋에 있음` }];
  return [{
    name, title, level: 'fail',
    detail: `실제 커밋에 없는 diff ${miss.length}/${total}줄 (지어냈거나 다른 커밋일 수 있음): ${miss.slice(0, 4).map((l) => `\`${l.slice(0, 90)}\``).join(', ')}${miss.length > 4 ? ' …' : ''}`,
  }];
}

function checkTranslation(post, enPost) {
  const name = 'translation';
  const title = '한/영 diff 코드가 같은가';
  if (!enPost) return [];
  const a = diffLines(post.body);
  const b = diffLines(enPost.body);
  // 코드 주석은 번역될 수 있으므로 주석을 뗀 "코드 부분"만 비교한다
  const strip = (l) => norm(l.replace(/\/\*.*?(\*\/|$)|^\s*\*.*$|\/\/.*$|\s#\s.*$/g, ''));
  const code = (xs) => xs.map(strip).filter((l) => l.length >= 3);
  const key = (d) => JSON.stringify([code(d.added), code(d.removed)]);
  if (key(a) === key(b)) return [{ name, title, level: a.added.length + a.removed.length ? 'pass' : 'info', detail: '한/영 diff 동일' }];
  return [{ name, title, level: 'fail', detail: '한국어·영어 파일의 diff 코드가 서로 다름 — 번역 중 코드가 바뀌었을 수 있음' }];
}

// ───────────────────────── AI 교차 검증 ─────────────────────────

const VERIFY_SYSTEM = `You are a fact-checker for flaw2shell, a security-education site. You did NOT write the draft you are given.
Your job is to find factual errors, not to improve the writing.

1. Pick the 5-12 most important checkable factual claims in the draft. Prioritise: affected and fixed versions,
   function/file/component names, the stated root cause, what the patch changes, and attack prerequisites
   (authentication, network reach). The CVE's CVSS score, severity and CWE are already checked against NVD by code:
   do not list them as claims.
2. Verify each claim ONLY against official sources: the NVD entry, the vendor/project advisory, the patch commit,
   the project's issue tracker. Use web_fetch on the reference links you are given; use web_search only to find
   the official advisory if no link covers it.
3. Verdicts:
   - "supported": an official source states it.
   - "contradicted": an official source states something different. Quote what the source says.
   - "unverified": you could not find it in official sources (this includes plausible-sounding details).
   Be strict: if you are unsure, use "unverified", never "supported".

Do not write exploits or attack inputs. Output nothing except one \`\`\`json fenced block in this shape:
\`\`\`json
{"claims":[{"claim":"<short quote or paraphrase from the draft>","verdict":"supported|contradicted|unverified","source":"<url or empty>","note":"<what the source says, max 30 words>"}]}
\`\`\``;

export async function aiCrossCheck(post, nvd, { model = config.model } = {}) {
  const name = 'claims';
  const title = 'AI 교차 검증 (참고용)';
  const refs = [...new Set([...(nvd?.references ?? []).map((r) => r.url), ...links(post.body)])].slice(0, 25);
  const user = [
    `CVE: ${post.id}`,
    nvd ? `NVD description: ${nvd.description}` : '',
    nvd ? `NVD CVSS: ${nvd.cvss} ${nvd.vector}` : '',
    nvd ? `NVD CWE: ${nvd.cwes.join(', ') || '(none)'}` : '',
    '',
    'Official reference links:',
    ...refs.map((u) => `- ${u}`),
    '',
    '--- DRAFT START ---',
    post.body,
    '--- DRAFT END ---',
  ].join('\n');

  try {
    const client = new Anthropic();
    const messages = [{ role: 'user', content: user }];
    let final;
    for (let turn = 0; turn < 5; turn++) {
      const stream = client.beta.messages.stream({
        model,
        max_tokens: 32000,
        system: VERIFY_SYSTEM,
        messages,
        output_config: { effort: 'medium' },
        betas: ['server-side-fallback-2026-07-01'],
        fallbacks: 'default',
        tools: [
          { type: 'web_search_20260209', name: 'web_search', max_uses: 4 },
          { type: 'web_fetch_20260209', name: 'web_fetch', max_uses: 10 },
        ],
      });
      final = await stream.finalMessage();
      if (final.stop_reason !== 'pause_turn') break;
      messages.push({ role: 'assistant', content: final.content });
    }
    if (final.stop_reason === 'refusal') throw new Error(`검증 모델이 거절함 (${final.stop_details?.category ?? 'unknown'})`);
    if (final.stop_reason === 'max_tokens') throw new Error('검증 출력이 max_tokens 에서 잘림');
    const text = final.content.filter((b) => b.type === 'text').map((b) => b.text).join('');
    const json = [...text.matchAll(/```json\s*([\s\S]*?)```/g)].pop()?.[1] ?? text;
    const claims = JSON.parse(json).claims ?? [];
    if (!claims.length) return [{ name, title, level: 'warn', detail: '검증할 주장을 뽑지 못함 — 직접 확인' }];

    const out = [];
    for (const c of claims) {
      const src = c.source ? ` (${c.source})` : '';
      if (c.verdict === 'contradicted') out.push({ name, title, level: 'warn', detail: `반대 근거 발견: "${c.claim}" → ${c.note}${src}` });
      else if (c.verdict === 'unverified') out.push({ name, title, level: 'warn', detail: `공식 출처에서 확인 안 됨: "${c.claim}"` });
    }
    const ok = claims.filter((c) => c.verdict === 'supported').length;
    out.unshift({ name, title, level: out.length ? 'info' : 'pass', detail: `핵심 주장 ${claims.length}개 중 ${ok}개 공식 출처로 확인` });
    return out;
  } catch (e) {
    return [{ name, title, level: 'warn', detail: `AI 검증 실행 실패: ${String(e.message).slice(0, 120)}` }];
  }
}

// ───────────────────────── 진입점 ─────────────────────────

/**
 * @param file  content/posts/<id>.md (루트 기준 또는 절대 경로)
 * @param opts.nvd  이미 받아 둔 normalize() 결과 (파이프라인에서 재조회 방지)
 * @param opts.ai   AI 교차 검증 실행 여부
 * @returns {{ id, file, status, overall, checks: {name,title,level,detail}[] }}
 */
export async function factCheck(file, { nvd: nvdHint, ai = false, model } = {}) {
  const abs = file.startsWith('/') ? file : join(root, file);
  const post = parsePost(readFileSync(abs, 'utf8'));
  const enAbs = join(dirname(abs), 'en', basename(abs));
  const enPost = existsSync(enAbs) ? parsePost(readFileSync(enAbs, 'utf8')) : null;

  let nvd = nvdHint ?? null;
  if (!nvd) {
    try { nvd = await fetchCveById(post.id, config.nvdApiKey); } catch { nvd = null; }
  }
  const urls = links(post.body);
  const checks = [
    ...(await checkMetadata(post, nvd)),
    ...(await checkLinks(urls)),
    ...(await checkDiff(post, urls, (nvd?.references ?? []).map((r) => r.url))),
    ...checkTranslation(post, enPost),
  ];
  // AI 는 영어 본문(메인, 모델이 처음 쓴 원문)을 검증한다
  if (ai) checks.push(...(await aiCrossCheck(enPost ?? post, nvd, { model })));

  return {
    id: post.id,
    file: relative(root, abs),
    status: post.status,
    overall: worst(checks.map((c) => c.level)),
    checks,
  };
}

export function formatText(r) {
  const head = `${ICON[r.overall]} ${r.id} (${r.file}, status: ${r.status})`;
  return [head, ...r.checks.map((c) => `   ${ICON[c.level]} [${c.name}] ${c.detail}`)].join('\n');
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const args = process.argv.slice(2);
  const ai = args.includes('--ai');
  const strictPublished = args.includes('--strict-published');
  let files = args.filter((a) => !a.startsWith('--'));
  if (!files.length) {
    files = readdirSync(join(root, 'content/posts'))
      .filter((f) => f.endsWith('.md') && !f.startsWith('_'))
      .map((f) => `content/posts/${f}`);
  }
  files = files.filter((f) => !/\/en\//.test(f)); // 번역 파일은 원문과 함께 검사됨

  let failed = 0;
  for (const f of files) {
    const r = await factCheck(f, { ai });
    console.log(formatText(r) + '\n');
    if (r.overall === 'fail' && (!strictPublished || r.status === 'published')) failed++;
  }
  if (failed) {
    console.error(`[factcheck] ❌ ${failed}건 — 공개 전에 고쳐야 합니다.`);
    process.exit(1);
  }
  console.log('[factcheck] 완료');
}
