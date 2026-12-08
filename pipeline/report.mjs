/**
 * 검토 요청 본문 — PR 본문(markdown)과 메일(text/html)이 같은 내용을 쓰도록 한 곳에서 만든다.
 * 입력: pipeline-output.json ({ drafts: [{ id, title, cvss, severity, cwe, cweLabel, warnings, reviewNotes, factcheck }], errors })
 */
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { ICON } from './factcheck.mjs';

const VERDICT = {
  pass: '✅ 사실 확인 통과 — 읽어 보고 괜찮으면 공개해도 됩니다',
  warn: '🟡 일부 확인 필요 — 아래 🟡 항목만 공식 링크와 비교하세요',
  fail: '❌ 공개 금지 — 사실과 다른 부분이 확인됨. 고치거나 버리세요',
  info: '✅ 사실 확인 통과',
};

export const HOW_TO = [
  '1. 각 초안의 판정을 본다.',
  '   ✅ → 3번으로.  🟡 → 🟡 항목만 해당 링크를 열어 맞는지 확인하고 고친다.  ❌ → 고칠 자신이 없으면 그 파일을 지운다.',
  '2. "검토 메모(모델 작성)"에 적힌 불확실한 부분도 같은 방식으로 확인한다.',
  '   🚩 실습 랩이 있으면 labs/<id>/ 에서 docker compose run --rm lab 으로 재현·패치 확인이 되는지 본다. 마음에 안 들면 그 폴더와 글의 challenge 블록을 지운다.',
  '3. 공개할 글은 프런트매터의 status: needs_review 를 status: published 로 바꿔 이 PR 브랜치에 커밋한다.',
  '4. PR 을 머지하면 사이트가 자동 배포된다. (❌ 가 남은 글을 published 로 바꾸면 CI 가 머지를 막는다.)',
  '   하나도 공개하지 않을 거면 PR 을 닫으면 된다.',
];

const levelOrder = { fail: 0, warn: 1, pass: 2, info: 3 };

/** 🚩 실습 랩 결과 → 줄 목록 */
function labLines(lab) {
  if (!lab) return [];
  if (lab.status === 'created') {
    return [
      `🚩 실습 랩: \`${lab.dir}/\` (${lab.files.length}개 파일) — 글에 challenge 블록 추가됨`,
      `${ICON[lab.verify.level]} ${lab.verify.detail}`,
      ...lab.warnings.map((w) => `⚠ ${w}`),
    ];
  }
  return [`🚩 실습 랩 ${lab.status === 'error' ? '생성 실패' : '건너뜀'}: ${lab.reason}`];
}

function factLines(fc) {
  if (!fc) return [];
  return [...fc.checks]
    .sort((a, b) => levelOrder[a.level] - levelOrder[b.level])
    .map((c) => `${ICON[c.level]} ${c.detail}`);
}

export function prBody(result) {
  const out = [
    '자동 생성된 초안입니다. **모두 `status: needs_review`** 라 머지해도 공개되지 않습니다.',
    '',
    '### 검토 방법',
    ...HOW_TO,
    '',
  ];
  for (const d of result.drafts) {
    out.push(
      `### ${d.factcheck ? ICON[d.factcheck.overall] + ' ' : ''}${d.id} — ${d.title}`,
      `CVSS ${d.cvss} ${d.severity} · ${d.cwe} ${d.cweLabel} · [NVD](https://nvd.nist.gov/vuln/detail/${d.id})`,
      '',
    );
    if (d.factcheck) out.push(`**${VERDICT[d.factcheck.overall]}**`, '', ...factLines(d.factcheck).map((l) => `- ${l}`), '');
    if (d.warnings.length) out.push('**⚠ 형식 검사 경고**', ...d.warnings.map((w) => `- ${w}`), '');
    if (d.lab) out.push('**실습 랩**', ...labLines(d.lab).map((l) => `- ${l}`), '');
    out.push('**검토 메모(모델 작성)**', d.reviewNotes, '');
  }
  if (result.errors.length) out.push('### 처리 오류', ...result.errors.map((e) => `- ${e.id}: ${e.error}`));
  return out.join('\n');
}

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const COLOR = { pass: '#067647', warn: '#b54708', fail: '#b42318', info: '#067647' };

/** 메일용 { text, html } — 초안별 블록 */
export function mailDraftBlock(d) {
  const text = [`■ ${d.factcheck ? ICON[d.factcheck.overall] + ' ' : ''}${d.id} — ${d.title}`, `  CVSS ${d.cvss} ${d.severity} · ${d.cwe} ${d.cweLabel}`, `  파일: ${d.file}`];
  const html = [`<h3>${d.factcheck ? ICON[d.factcheck.overall] + ' ' : ''}${esc(d.id)} — ${esc(d.title)}</h3><p>CVSS ${d.cvss} ${esc(d.severity)} · ${esc(d.cwe)} ${esc(d.cweLabel)}<br>파일: <code>${esc(d.file)}</code><br><a href="https://nvd.nist.gov/vuln/detail/${esc(d.id)}">NVD</a></p>`];
  if (d.factcheck) {
    const lines = factLines(d.factcheck);
    text.push(`  ${VERDICT[d.factcheck.overall]}`, ...lines.map((l) => `    ${l}`));
    html.push(`<p style="color:${COLOR[d.factcheck.overall]}"><b>${esc(VERDICT[d.factcheck.overall])}</b></p><ul>${lines.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>`);
  }
  if (d.warnings.length) {
    text.push('  ⚠ 형식 검사 경고:', ...d.warnings.map((w) => `    - ${w}`));
    html.push(`<p style="color:#b42318"><b>⚠ 형식 검사 경고</b></p><ul>${d.warnings.map((w) => `<li>${esc(w)}</li>`).join('')}</ul>`);
  }
  if (d.lab) {
    const lines = labLines(d.lab);
    text.push('  실습 랩:', ...lines.map((l) => `    ${l}`));
    html.push(`<p><b>실습 랩</b></p><ul>${lines.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>`);
  }
  text.push('  검토 메모(모델 작성):', ...d.reviewNotes.split('\n').map((l) => `    ${l}`), '');
  html.push(`<p><b>검토 메모(모델 작성)</b></p><pre style="white-space:pre-wrap">${esc(d.reviewNotes)}</pre>`);
  return { text, html };
}

// CLI: node pipeline/report.mjs > pr-body.md  (CI 에서 PR 본문 생성)
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const result = JSON.parse(readFileSync(new URL('../pipeline-output.json', import.meta.url), 'utf8'));
  process.stdout.write(prBody(result));
}
