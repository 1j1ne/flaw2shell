/**
 * 사이트 운영 정보 — 사람이 운영한다는 신호(서명·운영자 노트)를 한 곳에서 관리한다.
 */

/** 글 서명과 운영자 노트에 쓰는 이름. 비워 두면 이름 없이 "검토 후 게시"로만 표시한다. */
export const AUTHOR: { ko: string; en: string } = { ko: '', en: '' };

/**
 * 홈 상단 "운영자 노트" — 최신 항목 하나만 표시한다. 사실만 쓰고, 날짜는 YYYY-MM-DD.
 * 공개 전(needs_review) 글의 CVE 번호는 쓰지 말 것 — verify-build 가 비공개 id 노출로 배포를 막는다.
 * 새 노트는 배열 맨 앞에 추가한다.
 */
export const NOTES: { date: string; ko: string; en: string }[] = [
  {
    date: '2026-12-01',
    ko: '밀려 있던 11월 초안 14건을 검토해 13건을 올렸습니다. MongoDB 서버 취약점 1건은 일부 세부 내용을 공식 출처에서 확인하지 못해 보류했습니다. CVE-2026-129514는 NVD에 등록된 점수에 맞춰 CVSS를 10에서 8.8로 고쳤습니다.',
    en: 'Reviewed the 14 backlogged November drafts and published 13. One MongoDB Server issue is on hold because some details could not be confirmed in official sources. CVE-2026-129514 was corrected from CVSS 10 to 8.8 to match the score listed in NVD.',
  },
];
