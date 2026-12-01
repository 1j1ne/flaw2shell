/**
 * 1) 수집 — NVD CVE API 2.0 에서 최근 공개된 CVE 를 가져온다.
 *    https://nvd.nist.gov/developers/vulnerabilities
 * 2) 선별 — CVSS 기준, 이미 있는 글 제외, 점수·패치 링크 유무로 정렬.
 */
const API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// NVD 형식: 2026-10-21T00:00:00.000+00:00
const nvdDate = (d) => d.toISOString().replace('Z', '+00:00');

export async function fetchRecentCves({ lookbackHours, apiKey }) {
  const end = new Date();
  const start = new Date(end.getTime() - lookbackHours * 3600_000);
  const out = [];
  let startIndex = 0;
  for (;;) {
    const params = new URLSearchParams({
      pubStartDate: nvdDate(start),
      pubEndDate: nvdDate(end),
      // 작은 페이지가 더 안정적이다 — 큰 응답은 NVD 가 중간에 연결을 끊는 일이 잦다
      resultsPerPage: '500',
      startIndex: String(startIndex),
      noRejected: '',
    });
    const url = `${API}?${params.toString().replace('noRejected=', 'noRejected')}`;
    const data = await fetchJsonWithRetry(url, apiKey);
    out.push(...(data.vulnerabilities ?? []).map((v) => v.cve));
    startIndex += data.resultsPerPage ?? 0;
    if (!data.resultsPerPage || startIndex >= data.totalResults) break;
    await sleep(apiKey ? 700 : 6500); // 키 없으면 30초에 5회 제한
  }
  return out;
}

/** CVE 하나를 id 로 조회 → normalize() 결과. NVD 에 없으면 null. (사실 확인 단계에서 사용) */
export async function fetchCveById(id, apiKey) {
  const data = await fetchJsonWithRetry(`${API}?cveId=${encodeURIComponent(id)}`, apiKey);
  const cve = data.vulnerabilities?.[0]?.cve;
  return cve ? normalize(cve) : null;
}

const RETRYABLE = [403, 429, 500, 502, 503, 504];

/**
 * 요청 한 번 — 헤더부터 본문(res.json())까지 같은 60초 타임아웃·abort 범위 안에서 처리한다.
 * NVD 는 큰 응답의 "본문 다운로드 중"에 소켓을 끊는 일이 잦은데, 그 오류가 재시도 밖에서
 * 터지지 않도록 본문 읽기까지 이 함수가 감싼다.
 */
async function fetchJson(url, apiKey) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 60_000);
  try {
    const res = await fetch(url, { headers: apiKey ? { apiKey } : {}, signal: ac.signal });
    if (!res.ok) {
      const err = new Error(`NVD API ${res.status}: ${await res.text().catch(() => '')}`);
      err.status = res.status;
      throw err;
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJsonWithRetry(url, apiKey, tries = 5) {
  let lastErr;
  for (let i = 0; i < tries; i++) {
    try {
      return await fetchJson(url, apiKey);
    } catch (e) {
      // 재시도 불가 상태코드(404 등)는 즉시 실패. 네트워크 오류(소켓 끊김·타임아웃)·재시도 가능 상태는 다시 시도
      if (e.status && !RETRYABLE.includes(e.status)) throw e;
      lastErr = e;
      console.warn(`[nvd] 요청 실패 (${i + 1}/${tries}): ${String(e.message).slice(0, 120)} — 재시도`);
    }
    await sleep(Math.min(10_000 * (i + 1), 30_000));
  }
  throw lastErr;
}

/** NVD 레코드 → 사이트에 필요한 필드로 정규화 */
export function normalize(cve) {
  const m = cve.metrics ?? {};
  const all = [...(m.cvssMetricV31 ?? []), ...(m.cvssMetricV30 ?? []), ...(m.cvssMetricV40 ?? [])];
  // NVD 자체 평가(Primary)를 우선, 없으면 CNA(Secondary)
  const metric = all.find((x) => x.type === 'Primary') ?? all[0];
  const cvss = metric?.cvssData?.baseScore;
  const severity = metric?.cvssData?.baseSeverity;
  const cwes = (cve.weaknesses ?? [])
    .flatMap((w) => w.description ?? [])
    .map((d) => d.value)
    .filter((v) => /^CWE-\d+$/.test(v));
  const description = (cve.descriptions ?? []).find((d) => d.lang === 'en')?.value ?? '';
  const references = (cve.references ?? []).map((r) => ({ url: r.url, tags: r.tags ?? [] }));
  return {
    id: cve.id,
    published: cve.published,
    status: cve.vulnStatus,
    cvss: typeof cvss === 'number' ? cvss : null,
    vector: metric?.cvssData?.vectorString ?? '',
    severity: severity ? String(severity).toUpperCase() : null,
    cwes: [...new Set(cwes)],
    description,
    references,
    hasPatchRef: references.some((r) => r.tags.includes('Patch') || /\/commit\/[0-9a-f]{7,}/i.test(r.url)),
  };
}

/**
 * 입문 난이도 CWE — src/data/cwe.ts 카탈로그에서 difficulty: 'intro' 인 것과 같게 유지한다.
 * (파이프라인은 TS 를 직접 읽지 않으므로 목록을 복사해 둔다)
 */
export const INTRO_CWES = new Set([
  'CWE-79', 'CWE-89', 'CWE-78', 'CWE-22', 'CWE-352', 'CWE-434', 'CWE-862', 'CWE-306', 'CWE-798', 'CWE-200',
]);

/**
 * 심각도 구간 — 매주 초안을 한 구간에 몰지 않고 섞는다. 슬롯 i 는 TIERS[i % 3] 에서 고른다.
 * 해당 구간에 후보가 없으면 남은 후보 중 가장 좋은 것으로 채운다.
 */
export const TIERS = [
  { name: 'critical', min: 9.0, max: 10.0 },
  { name: 'high', min: 7.0, max: 8.9 },
  { name: 'medium', min: 4.0, max: 6.9, preferIntro: true },
];

// 공통 우선순위: 실제 패치 커밋이 있는 것(사실 확인에서 diff 대조 가능) → (입문 CWE) → 점수
const rank = (preferIntro) => (a, b) =>
  Number(b.hasPatchRef) - Number(a.hasPatchRef) ||
  (preferIntro ? Number(b.cwes.some((c) => INTRO_CWES.has(c))) - Number(a.cwes.some((c) => INTRO_CWES.has(c))) : 0) ||
  b.cvss - a.cvss;

/**
 * @param mode 'mix' (기본, 구간을 섞음) | 'top' (예전 방식: 점수 높은 순)
 */
export function select(cves, { minCvss, maxDrafts, existingIds, mode = 'mix' }) {
  const pool = cves
    .map(normalize)
    .filter((c) => c.cvss !== null && c.cvss >= minCvss)
    .filter((c) => ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(c.severity))
    .filter((c) => c.description.length > 40 && !/^\*\* ?(REJECT|DISPUTED)/i.test(c.description))
    .filter((c) => !existingIds.has(c.id));

  if (mode === 'top') return pool.sort(rank(false)).slice(0, maxDrafts).map((c) => ({ ...c, tier: 'top' }));

  const tiers = TIERS.filter((t) => t.max >= minCvss);
  const used = new Set();
  const picked = [];
  for (let i = 0; i < maxDrafts && used.size < pool.length; i++) {
    const t = tiers[i % tiers.length];
    let c = t && pool.filter((x) => !used.has(x.id) && x.cvss >= t.min && x.cvss <= t.max).sort(rank(t.preferIntro))[0];
    let tier = t?.name;
    if (!c) {
      // 이 구간에 후보가 없으면 남은 것 중 가장 좋은 것으로
      c = pool.filter((x) => !used.has(x.id)).sort(rank(false))[0];
      tier = `${t?.name ?? 'any'}→fallback`;
    }
    if (!c) break;
    used.add(c.id);
    picked.push({ ...c, tier });
  }
  return picked;
}
