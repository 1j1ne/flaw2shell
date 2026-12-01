/** 공유 이미지: /og/<CVE id>.png (글마다) + /og/default.png (그 외 페이지). published 글만 만든다. */
import type { APIRoute, GetStaticPaths } from 'astro';
import { getPublishedPosts, type Post } from '../../lib/posts';
import { renderOg, needsNonLatin } from '../../lib/og';

export const getStaticPaths: GetStaticPaths = async () => {
  const posts = await getPublishedPosts();
  return [
    { params: { slug: 'default' }, props: { post: undefined } },
    ...posts.map((post) => ({ params: { slug: post.id }, props: { post } })),
  ];
};

export const GET: APIRoute = async ({ props }) => {
  const post = (props as { post?: Post }).post;
  const png = post
    ? await renderOg({
        id: post.id,
        // 영어 제목이 없거나 라틴 글꼴로 못 그리면 CWE 라벨로 대신한다
        title: post.titleEn && !needsNonLatin(post.titleEn) ? post.titleEn : post.cweLabel,
        severity: post.severity,
        cvss: post.cvss,
        cwe: post.cwe,
        cweLabel: post.cweLabel,
      })
    : await renderOg({ title: 'Concept-first explanations of public CVEs — from flaw to shell, and where the patch breaks the chain.' });
  return new Response(new Uint8Array(png), { headers: { 'Content-Type': 'image/png' } });
};
