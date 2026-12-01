/**
 * GEO — "CVE-X 가 뭐야?" 같은 질문에 AI·검색엔진이 그대로 인용할 수 있는 한 문장 답과 공격 조건.
 * 모두 프런트매터(검토된 값)에서 기계적으로 만든다. 본문을 다시 쓰지 않으므로 새 사실이 생기지 않는다.
 */
import type { Post } from './posts';

type L = { en: string; ko: string };

/** CVSS 벡터(v3.x / v4.0) → 공격 조건 (네트워크·인증·사용자 상호작용) */
export function attackConditions(vector?: string): L[] {
  if (!vector) return [];
  const m = Object.fromEntries(vector.split('/').map((kv) => kv.split(':')).filter((x) => x.length === 2));
  const out: L[] = [];
  const AV: Record<string, L> = {
    N: { en: 'Remote (network)', ko: '원격 (네트워크)' },
    A: { en: 'Adjacent network', ko: '인접 네트워크' },
    L: { en: 'Local access', ko: '로컬 접근' },
    P: { en: 'Physical access', ko: '물리적 접근' },
  };
  const PR: Record<string, L> = {
    N: { en: 'No authentication', ko: '인증 불필요' },
    L: { en: 'Low-privilege account', ko: '일반 권한 계정 필요' },
    H: { en: 'High-privilege account', ko: '관리자급 권한 필요' },
  };
  const UI: Record<string, L> = {
    N: { en: 'No user interaction', ko: '사용자 상호작용 불필요' },
    R: { en: 'User interaction required', ko: '사용자 상호작용 필요' },
    P: { en: 'User interaction required (passive)', ko: '사용자 상호작용 필요 (수동)' },
    A: { en: 'User interaction required (active)', ko: '사용자 상호작용 필요 (능동)' },
  };
  if (AV[m.AV]) out.push(AV[m.AV]);
  if (PR[m.PR]) out.push(PR[m.PR]);
  if (UI[m.UI]) out.push(UI[m.UI]);
  return out;
}

const article = (w: string) => (/^[aeiou]/i.test(w) ? 'an' : 'a');

/** 한 문장 답. facts 가 없으면 메타데이터만으로 짧게. */
export function answerSentence(p: Post): L {
  const f = p.facts;
  if (f) {
    return {
      en: `${p.id} is ${article(p.cweLabel)} ${p.cweLabel} (${p.cwe}) vulnerability in ${f.product}, rated CVSS ${p.cvss} (${p.severity}). Affected: ${f.affected}. Fixed in: ${f.fixed}.`,
      ko: `${p.id}는 ${f.product}의 ${p.cweLabel}(${p.cwe}) 취약점으로, CVSS ${p.cvss}(${p.severity})입니다. 영향 버전: ${f.affected_ko ?? f.affected}. 수정 버전: ${f.fixed}.`,
    };
  }
  return {
    en: `${p.id} is ${article(p.cweLabel)} ${p.cweLabel} (${p.cwe}) vulnerability rated CVSS ${p.cvss} (${p.severity}).`,
    ko: `${p.id}는 CVSS ${p.cvss}(${p.severity})의 ${p.cweLabel}(${p.cwe}) 취약점입니다.`,
  };
}
