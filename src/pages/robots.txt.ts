/**
 * robots.txt — 모든 크롤러(검색엔진·AI 포함) 허용 + 사이트맵 위치.
 * 주의: 검색엔진은 "도메인 루트"의 robots.txt 만 읽는다. GitHub Pages 하위 경로(/flaw2shell/)로 배포하면
 * 이 파일은 무시되므로 사이트맵을 Search Console 에 직접 제출해야 한다. 커스텀 도메인을 쓰면 그대로 동작한다.
 */
import type { APIRoute } from 'astro';
import { abs } from '../lib/url';

export const GET: APIRoute = () =>
  new Response(`User-agent: *\nAllow: /\n\nSitemap: ${abs('sitemap.xml')}\n`, {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
