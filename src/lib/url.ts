/** base 경로(GitHub Pages 하위 경로 배포 등)를 고려한 내부 링크 */
const BASE = import.meta.env.BASE_URL.endsWith('/') ? import.meta.env.BASE_URL : import.meta.env.BASE_URL + '/';
export const url = (p = '') => BASE + p.replace(/^\//, '');
export const BASE_URL = BASE;
/** 절대 URL (sitemap·RSS·JSON-LD·og 처럼 사이트 밖에서 읽히는 곳용) */
export const abs = (p = '') => new URL(url(p), import.meta.env.SITE).href;
/** 글 상세 경로 — 영어가 기본(/cve/<id>/), 한국어는 /ko/cve/<id>/ */
export const postPath = (id: string, lang: 'en' | 'ko' = 'en') => `${lang === 'ko' ? 'ko/' : ''}cve/${id}/`;
