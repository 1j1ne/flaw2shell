#!/usr/bin/env node
/**
 * 5) 검토 요청 메일 — pipeline-output.json 을 읽어 REVIEW_EMAIL 로 보낸다.
 *    SMTP 설정(SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASS)이 없으면 건너뛴다.
 *    사용: node pipeline/notify.mjs [PR_URL]
 */
import { readFileSync, existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import nodemailer from 'nodemailer';
import { config } from './config.mjs';
import { mailDraftBlock, HOW_TO } from './report.mjs';

const OUTPUT = new URL('../pipeline-output.json', import.meta.url);
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

export async function sendReviewMail(result, prUrl = '') {
  const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM } = process.env;
  if (!config.reviewEmail) return console.log('[notify] REVIEW_EMAIL 미설정 — 메일 생략');
  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) return console.log('[notify] SMTP 미설정 — 메일 생략');
  if (!result.drafts.length && !result.errors.length) return console.log('[notify] 새 초안 없음 — 메일 생략');

  const n = result.drafts.length;
  const subject = n
    ? `[flaw2shell] 검토 요청: 새 초안 ${n}건 (${result.drafts.map((d) => d.id).join(', ')})`
    : `[flaw2shell] 파이프라인 오류 ${result.errors.length}건`;

  const lines = [];
  const html = [];
  if (n) {
    lines.push(`검토가 필요한 초안 ${n}건이 생성되었습니다. 모두 status: needs_review 상태라 아직 공개되지 않습니다.`, '');
    html.push(`<p>검토가 필요한 초안 <b>${n}건</b>이 생성되었습니다. 모두 <code>status: needs_review</code> 상태라 아직 공개되지 않습니다.</p>`);
    if (prUrl) {
      lines.push(`검토 PR: ${prUrl}`, '');
      html.push(`<p><a href="${esc(prUrl)}">▶ 검토 PR 열기</a></p>`);
    }
    for (const d of result.drafts) {
      const b = mailDraftBlock(d);
      lines.push(...b.text);
      html.push(...b.html);
    }
    const how = ['검토 방법:', ...HOW_TO];
    lines.push(...how);
    html.push(`<p>${how.map(esc).join('<br>')}</p>`);
  }
  if (result.errors.length) {
    lines.push('', '처리 중 오류:', ...result.errors.map((e) => `- ${e.id}: ${e.error}`));
    html.push(`<p><b>처리 중 오류</b></p><ul>${result.errors.map((e) => `<li>${esc(e.id)}: ${esc(e.error)}</li>`).join('')}</ul>`);
  }

  const transport = nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT || 465),
    secure: Number(SMTP_PORT || 465) === 465,
    auth: { user: SMTP_USER, pass: SMTP_PASS },
  });
  await transport.sendMail({
    from: SMTP_FROM || `flaw2shell pipeline <${SMTP_USER}>`,
    to: config.reviewEmail,
    subject,
    text: lines.join('\n'),
    html: html.join('\n'),
  });
  console.log(`[notify] 검토 요청 메일 발송 완료 (${n}건)`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  if (!existsSync(OUTPUT)) {
    console.log('[notify] pipeline-output.json 없음 — 생략');
  } else {
    await sendReviewMail(JSON.parse(readFileSync(OUTPUT, 'utf8')), process.argv[2] || '');
  }
}
