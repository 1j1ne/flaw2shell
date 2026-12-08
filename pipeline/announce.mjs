#!/usr/bin/env node
/**
 * 새로 공개된 글 알리기 — IndexNow(검색엔진 색인 요청) + Bluesky 게시.
 *
 *   node pipeline/announce.mjs detect [--dist dist]
 *     빌드 산출물(dist/sitemap.xml)과 지금 살아 있는 사이트의 sitemap.xml 을 비교해
 *     이번 배포로 새로 생기는 글 id 를 찾는다. 배포 "전" 에 실행해야 한다.
 *     결과는 stdout(한 줄에 하나)과, GitHub Actions 안이면 출력 `ids`(쉼표 구분)로 낸다.
 *     살아 있는 sitemap 을 못 읽으면 아무것도 내지 않는다(전체 글을 새 글로 오인해 뿌리지 않도록).
 *
 *   node pipeline/announce.mjs publish <id,id,...>
 *     배포 "후" 에 실행. 각 글의 en/ko URL 을 IndexNow 로 제출하고, 글마다 Bluesky 에 한 번 게시한다.
 *     - IndexNow 키: public/<32자리 hex>.txt (파일 이름 = 내용). 사이트 루트에 그대로 서빙된다.
 *     - Bluesky: BLUESKY_HANDLE, BLUESKY_APP_PASSWORD(앱 비밀번호). 없으면 Bluesky 는 건너뛴다.
 *     - 같은 링크를 이미 게시했으면(최근 피드 확인) 다시 올리지 않는다 → 재실행해도 중복 게시 없음.
 *
 * 환경 변수: SITE_URL(기본 https://flaw2shell.com), F2S_DRY_RUN=1(외부 요청 없이 출력만),
 *           F2S_ANNOUNCE_MAX(한 번에 게시할 최대 글 수, 기본 5)
 */
import { readFileSync, readdirSync, existsSync, appendFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SITE = (process.env.SITE_URL || 'https://flaw2shell.com').replace(/\/$/, '');
const DRY = process.env.F2S_DRY_RUN === '1';
const MAX = Number(process.env.F2S_ANNOUNCE_MAX || 5);
const BSKY = 'https://bsky.social/xrpc';
const ID_RE = /^CVE-\d{4}-\d{4,}$/;

const log = (...a) => console.error(...a);
const warn = (msg) => console.log(process.env.GITHUB_ACTIONS ? `::warning::${msg}` : `warning: ${msg}`);

/** sitemap 안의 영어 글 URL(/cve/<id>/)에서 id 집합을 뽑는다 */
const postIds = (xml) => new Set([...xml.matchAll(/<loc>[^<]*\/cve\/(CVE-\d{4}-\d{4,})\/<\/loc>/g)].filter((m) => !m[0].includes('/ko/cve/')).map((m) => m[1]));

async function detect(distDir) {
  const built = postIds(readFileSync(resolve(ROOT, distDir, 'sitemap.xml'), 'utf8'));
  let live;
  try {
    const res = await fetch(`${SITE}/sitemap.xml`, { headers: { 'cache-control': 'no-cache' } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    live = postIds(await res.text());
  } catch (e) {
    warn(`살아 있는 sitemap 을 읽지 못해 새 글 알림을 건너뜀: ${e.message}`);
    return [];
  }
  if (live.size === 0) {
    warn('살아 있는 sitemap 에 글이 하나도 없어 새 글 알림을 건너뜀 (첫 배포이거나 응답이 이상함)');
    return [];
  }
  return [...built].filter((id) => !live.has(id)).sort();
}

// ── IndexNow ─────────────────────────────────────────────────────────────

function indexNowKey() {
  const dir = join(ROOT, 'public');
  for (const f of readdirSync(dir)) {
    const m = f.match(/^([a-f0-9]{32})\.txt$/);
    if (m && readFileSync(join(dir, f), 'utf8').trim() === m[1]) return m[1];
  }
  return null;
}

async function submitIndexNow(urls) {
  const key = indexNowKey();
  if (!key) return warn('public/ 에 IndexNow 키 파일이 없어 IndexNow 를 건너뜀');
  const body = { host: new URL(SITE).host, key, keyLocation: `${SITE}/${key}.txt`, urlList: urls };
  if (DRY) return log('[dry] IndexNow', JSON.stringify(body, null, 2));
  const res = await fetch('https://api.indexnow.org/indexnow', {
    method: 'POST',
    headers: { 'content-type': 'application/json; charset=utf-8' },
    body: JSON.stringify(body),
  });
  // 200 OK / 202 Accepted(키 확인 대기) 둘 다 성공
  if (res.status !== 200 && res.status !== 202) throw new Error(`IndexNow HTTP ${res.status}: ${await res.text()}`);
  log(`IndexNow: URL ${urls.length}개 제출 (HTTP ${res.status})`);
}

// ── Bluesky ──────────────────────────────────────────────────────────────

const decode = (s) =>
  s.replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n)).replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#39;/g, "'").replace(/&amp;/g, '&');

/** 배포된 글 페이지의 og 메타 — 페이지가 아직 CDN 에 안 퍼졌으면 잠시 기다렸다 다시 시도 */
async function pageMeta(url) {
  for (let i = 0; i < 6; i++) {
    const res = await fetch(url, { headers: { 'cache-control': 'no-cache' } });
    if (res.ok) {
      const html = await res.text();
      const meta = (p) => decode(html.match(new RegExp(`<meta property="${p}" content="([^"]*)"`))?.[1] ?? '');
      return { title: meta('og:title').replace(/ · flaw2shell$/, ''), description: meta('og:description'), image: meta('og:image') };
    }
    await new Promise((r) => setTimeout(r, 10_000));
  }
  throw new Error(`${url} 이(가) 아직 열리지 않음`);
}

/** 프런트매터 한 줄 값 (cvss, severity) */
function front(id, key) {
  const p = join(ROOT, 'content/posts', `${id}.md`);
  if (!existsSync(p)) return '';
  return readFileSync(p, 'utf8').match(new RegExp(`^${key}:\\s*"?([^"\\n]*)"?$`, 'm'))?.[1]?.trim() ?? '';
}

const graphemes = (s) => [...new Intl.Segmenter().segment(s)].length;
const cut = (s, n) => {
  const g = [...new Intl.Segmenter().segment(s)].map((x) => x.segment);
  return g.length <= n ? s : g.slice(0, n - 1).join('') + '…';
};

/** 본문과 facet(링크·해시태그) — facet 위치는 UTF-8 바이트 기준 */
function buildPost(id, title, url) {
  const score = [front(id, 'cvss'), front(id, 'severity')].filter(Boolean).join(' ');
  const head = score ? `${id} (CVSS ${score})` : id;
  const tags = ['CVE', 'infosec'];
  const tail = `\n\n${url}\n\n${tags.map((t) => `#${t}`).join(' ')}`;
  // 제목이 이미 id 로 시작하면 중복 제거
  const name = title.startsWith(id) ? title.slice(id.length).replace(/^\s*—\s*/, '') : title;
  const text = `${head}\n${cut(name, 300 - graphemes(head) - 1 - graphemes(tail))}${tail}`;

  const enc = new TextEncoder();
  const span = (needle, from = 0) => {
    const i = text.indexOf(needle, from);
    const byteStart = enc.encode(text.slice(0, i)).length;
    return { byteStart, byteEnd: byteStart + enc.encode(needle).length };
  };
  const facets = [{ index: span(url), features: [{ $type: 'app.bsky.richtext.facet#link', uri: url }] }];
  for (const t of tags) facets.push({ index: span(`#${t}`, text.lastIndexOf('\n')), features: [{ $type: 'app.bsky.richtext.facet#tag', tag: t }] });
  return { text, facets };
}

async function xrpc(method, { token, body, query, raw, contentType } = {}) {
  const qs = query ? `?${new URLSearchParams(query)}` : '';
  const res = await fetch(`${BSKY}/${method}${qs}`, {
    method: body ? 'POST' : 'GET',
    headers: {
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(body ? { 'content-type': contentType || 'application/json' } : {}),
    },
    body: body ? (raw ? body : JSON.stringify(body)) : undefined,
  });
  if (!res.ok) throw new Error(`Bluesky ${method} HTTP ${res.status}: ${await res.text()}`);
  return res.json();
}

async function postBluesky(ids) {
  const identifier = process.env.BLUESKY_HANDLE;
  const password = process.env.BLUESKY_APP_PASSWORD;
  if (!identifier || !password) return warn('BLUESKY_HANDLE / BLUESKY_APP_PASSWORD 가 없어 Bluesky 게시를 건너뜀');

  let session;
  let already = new Set();
  if (!DRY) {
    session = await xrpc('com.atproto.server.createSession', { body: { identifier, password } });
    const feed = await xrpc('app.bsky.feed.getAuthorFeed', { token: session.accessJwt, query: { actor: session.did, limit: '50' } });
    already = new Set(feed.feed.map((f) => f.post?.record?.embed?.external?.uri).filter(Boolean));
  }

  const failures = [];
  for (const id of ids) {
    const url = `${SITE}/cve/${id}/`;
    if (already.has(url)) {
      log(`Bluesky: ${id} 은(는) 이미 게시됨, 건너뜀`);
      continue;
    }
    try {
      const meta = await pageMeta(url);
      const { text, facets } = buildPost(id, meta.title, url);
      const external = { uri: url, title: meta.title, description: meta.description };
      if (DRY) {
        log(`[dry] Bluesky ${id}\n${text}\n(${graphemes(text)}자, card: ${meta.title} / thumb: ${meta.image})\n`);
        continue;
      }
      if (meta.image) {
        const img = await fetch(meta.image);
        const buf = Buffer.from(await img.arrayBuffer());
        // Bluesky 썸네일 한도 1MB — 넘으면 썸네일 없이 카드만
        if (img.ok && buf.length < 1_000_000) {
          const { blob } = await xrpc('com.atproto.repo.uploadBlob', { token: session.accessJwt, body: buf, raw: true, contentType: img.headers.get('content-type') || 'image/png' });
          external.thumb = blob;
        }
      }
      const record = {
        $type: 'app.bsky.feed.post',
        text,
        facets,
        langs: ['en'],
        createdAt: new Date().toISOString(),
        embed: { $type: 'app.bsky.embed.external', external },
      };
      const out = await xrpc('com.atproto.repo.createRecord', { token: session.accessJwt, body: { repo: session.did, collection: 'app.bsky.feed.post', record } });
      log(`Bluesky: ${id} 게시 완료 (${out.uri})`);
    } catch (e) {
      failures.push(`${id}: ${e.message}`);
    }
  }
  if (failures.length) throw new Error(`Bluesky 게시 실패\n${failures.join('\n')}`);
}

// ── main ─────────────────────────────────────────────────────────────────

const [cmd, ...args] = process.argv.slice(2);

if (cmd === 'detect') {
  const i = args.indexOf('--dist');
  const ids = await detect(i >= 0 ? args[i + 1] : 'dist');
  log(ids.length ? `새로 공개되는 글: ${ids.join(', ')}` : '새로 공개되는 글 없음');
  if (ids.length) console.log(ids.join('\n'));
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `ids=${ids.join(',')}\n`);
} else if (cmd === 'publish') {
  let ids = (args[0] || '').split(',').map((s) => s.trim()).filter(Boolean);
  const bad = ids.filter((id) => !ID_RE.test(id));
  if (bad.length) throw new Error(`잘못된 id: ${bad.join(', ')}`);
  if (!ids.length) {
    log('알릴 글 없음');
    process.exit(0);
  }
  if (ids.length > MAX) {
    warn(`새 글이 ${ids.length}개라 Bluesky 에는 앞의 ${MAX}개만 게시 (F2S_ANNOUNCE_MAX 로 조정)`);
  }
  const errors = [];
  const urls = ids.flatMap((id) => [`${SITE}/cve/${id}/`, `${SITE}/ko/cve/${id}/`]);
  await submitIndexNow(urls).catch((e) => errors.push(e.message));
  ids = ids.slice(0, MAX);
  await postBluesky(ids).catch((e) => errors.push(e.message));
  if (errors.length) {
    console.error(errors.join('\n'));
    process.exit(1);
  }
} else {
  console.error('usage: announce.mjs detect [--dist dist] | publish <id,id,...>');
  process.exit(2);
}
