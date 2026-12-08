# flaw2shell

> 패치 한 줄이 왜 RCE를 막는가 — 공개 CVE를 **원리 중심**으로 해설하는 보안 교육용 정적 사이트.

exploit-db식 무기 저장소가 아니라, 결함(flaw)이 어떻게 코드 실행(shell)까지 이어지는지와 **패치가 그 흐름을 어디서 끊는지**를 설명합니다. 무기화된 PoC는 싣지 않습니다.

- 스택: **Astro 5 (static output)** — 선택 이유는 `astro.config.mjs` 상단 주석 참고
- 콘텐츠: `content/posts/*.md` — `pipeline/` 이 매주 초안을 만들고 사람이 검토해 공개
- 런타임 외부 호출 없음 (폰트 self-host, 검색 인덱스는 정적 JSON, 다이어그램은 빌드타임 인라인 SVG)

---

## 빠른 시작

```bash
npm ci            # Node 22 (.nvmrc)
npm run dev       # http://localhost:4321
npm run build     # astro build + scripts/verify-build.mjs (게이트 검증)
npm run preview   # dist/ 미리보기
npm run clean     # dist/ 와 콘텐츠 캐시 삭제 (플러그인 수정 후 필요)
```

> remark/rehype 플러그인(`src/plugins/*`)을 고친 뒤에는 `npm run clean` 을 먼저 하세요. Astro 콘텐츠 레이어가 렌더 결과를 캐시합니다.

---

## 폴더 구조

```
content/
  posts/                 ← 파이프라인 출력 (*.md, 최상위만 로드)
    CVE-2026-6722.md       샘플 (8섹션 + flow + diff)
    en/CVE-2026-6722.md    선택: 영문 번역 (같은 id)
  drafts/                ← 빌드에서 완전히 무시 (검토 대기)
src/
  content.config.ts      ← §3 프런트매터 스키마 (Zod) + published 게이트
  data/cwe.ts            ← CWE 카탈로그 (클래스 페이지·퀴즈·난이도 추정)
  lib/
    posts.ts             ← 유일한 포스트 접근 계층 (status 게이트, 요약/검색 텍스트)
    sections.mjs         ← 8개 고정 섹션 정의
    quiz.ts              ← 퀴즈/플래시카드 생성
    i18n.ts              ← UI 문자열 (ko/en)
  plugins/
    remark-safety.mjs    ← 무기화 코드 렌더 차단
    safety-patterns.mjs  ← 차단 패턴 목록 (빌드·검증 공용)
    remark-flow.mjs      ← ```flow → 단계 다이어그램 SVG
    remark-diff.mjs      ← ```diff / ```diff-<lang> → added/removed 하이라이트
    rehype-sections.mjs  ← 섹션 안정 앵커(#tldr … #references) + <section> 래핑
    rehype-external-links.mjs ← 외부 링크 새 탭 + 헤딩 앵커
  components/ layouts/ pages/ styles/
scripts/verify-build.mjs ← 빌드 후 산출물 검증 (실패 시 exit 1 → 배포 중단)
pipeline/                ← 자동 초안 파이프라인 (NVD → Claude → needs_review → 메일)
```

## 라우트

| 경로 | 내용 |
| --- | --- |
| `/` | 최신 피드 (심각도·CWE·난이도·날짜) + 클라이언트 검색 + 난이도/심각도 필터 (`?q=&d=&s=` URL 동기화, `/` 키로 검색 포커스) |
| `/cve/[id]` | 상세: 8섹션, 목차(TOC)·앵커, flow 다이어그램, 패치 diff, 고지, 공식 참조 |
| `/class/[cwe]` | CWE별 모음 + 근본 원인/전형적 패치 패턴 요약 |
| `/classes` | 전체 클래스 인덱스 (계열별) |
| `/quiz` | 객관식 + 플래시카드 (`?post=<id>`, `?cwe=<CWE>` 프리셋, 틀린 문제 반복) |
| `/ai-security` | LLM/ML 트랙 (track: ai, AI 계열 CWE, ai/llm/ml 태그) + 개념 프라이머 |
| `/about` | 사이트 목적 + 책임있는 공개 원칙 |
| `/search.json` | 검색 인덱스 (published 만) |
| `/ko/cve/[id]` | 같은 글의 한국어 URL (`lang="ko"` 고정). 영어 URL 과 `hreflang` 으로 연결, 언어 버튼이 두 URL 사이를 이동 |
| `/sitemap.xml` · `/robots.txt` | 검색엔진용 (published 만, 글은 en/ko 대체 URL 포함) |
| `/rss.xml` · `/ko/rss.xml` | RSS 피드 (최근 50건) |
| `/llms.txt` · `/llms-full.txt` | AI 답변 엔진용 사이트 안내 + 글 목록 ([llmstxt.org](https://llmstxt.org)) / 공개 글 전문 |
| `/og/[id].png` | 글별 공유 이미지 1200×630 (빌드 시 satori + resvg 로 생성, 런타임 외부 호출 없음) |

글 상세 페이지에는 `TechArticle` + `BreadcrumbList` JSON-LD(CVE 번호·CWE·공식 출처)가 들어갑니다.

> GitHub Pages 하위 경로(`/flaw2shell/`)에서는 검색엔진이 `robots.txt` 를 읽지 않습니다(도메인 루트만 읽음). Google Search Console·네이버 서치어드바이저에 `sitemap.xml` 주소를 직접 제출하세요. 커스텀 도메인을 연결하면 그대로 동작합니다.

---

## 새 포스트 추가

### 1) 프런트매터 (파이프라인 스키마 — 변경 금지)

```yaml
---
id: CVE-2026-6722          # 고유 식별자 = 라우트 키 (/cve/CVE-2026-6722/)
cvss: 9.8                  # number 0–10
severity: CRITICAL         # CRITICAL | HIGH | MEDIUM | LOW
cwe: CWE-416               # 1차 CWE (CWE-<번호>)
cwe_label: Use-After-Free  # 사람이 읽는 라벨
status: published          # published 만 렌더. needs_review / draft 는 제외
difficulty: advanced       # intro | intermediate | advanced (없으면 CWE로 추정, 뱃지에 * 표시)
generated_by: pipeline     # 있으면 "파이프라인 생성 · 사람 검토 후 게시" 배지
---
```

`status: published` 문서는 위 필드를 **엄격 검증**합니다(형식이 틀리면 빌드 실패). 비공개 문서는 필드가 덜 채워져 있어도 빌드를 깨지 않지만 어디에도 렌더되지 않습니다.

선택 확장 필드 (없어도 됨):

| 필드 | 없을 때 |
| --- | --- |
| `title` | `"<id>: <cwe_label>"` |
| `date` | 파일 수정 시각 → **파이프라인에서 넣는 것을 권장** (CI 체크아웃 시각이 되므로) |
| `summary` | TL;DR 섹션 첫 문장들 |
| `tags`, `track: ai` | AI 트랙 분류에 사용 |
| `quiz: [{q, choices, answer, explain}]` | 메타데이터 기반 자동 문제만 생성 |
| `sample: true` | 시연용 배너 표시 |
| `facts: {product, affected, fixed, affected_ko?}` | 글 위 "핵심 정보" 표·한 문장 답에서 제품/버전 생략 (파이프라인이 본문에서 추출, 버전은 `0.9.0 ≤ v < 3.3.15` 같은 언어 중립 표기) |
| `cvss_vector` | 공격 조건(원격·인증·사용자 상호작용) 행 생략 (파이프라인이 NVD 값으로 채움) |
| `verified: YYYY-MM-DD` | "NVD·공식 패치와 자동 대조 완료" 표시 생략 (코드 사실 확인 통과 시 파이프라인이 채움) |
| `modified: YYYY-MM-DD` | 공개 후 내용을 고쳤을 때 "수정" 날짜와 JSON-LD `dateModified` |
| `corrections: [{date, ko, en?}]` | 글 왼쪽 "정정 기록" 생략 |

홈 상단 "운영자 노트"는 `src/data/site.ts` 의 `NOTES` 에서 관리합니다. 노트에는 공개 전 글의 CVE 번호를 쓰지 마세요(빌드 검증이 배포를 막습니다).

이미 공개된 글에 facts·벡터·검증 날짜를 채우려면: `node --env-file=.env pipeline/facts.mjs content/posts/<id>.md` (`--modified <id>` 로 수정 날짜도).

### 2) 본문 — 8개 고정 H2 섹션 (이 순서)

```markdown
## 1. TL;DR
## 2. Flaw 분류
## 3. 근본 원인
## 4. 익스플로잇 흐름(개념)
## 5. 트리거 조건
## 6. 패치 분석
## 7. 탐지·완화
## 8. References
```

번호(`4.`)가 있으면 번호로, 없으면 키워드로 섹션을 인식해 언어와 무관한 앵커(`#tldr`, `#classification`, `#root-cause`, `#exploit-flow`, `#trigger`, `#patch`, `#detection`, `#references`)를 붙입니다. 빠진 섹션은 빌드 경고와 함께 목차에 취소선으로 표시됩니다.

**흐름 다이어그램** — `->` 로 단계를 잇고, `라벨(보조설명)` 형식을 쓸 수 있습니다. 마지막 단계는 영향(impact)으로 강조됩니다. 명령어처럼 보이는 단계는 `[명령 생략]` 으로 대체됩니다.

````markdown
```flow
트리거(중복키로 해제) -> 힙 재점유(문자열 할당) -> dangling 포인터 역참조 -> RCE
```
````

**패치 diff** — 통합 diff를 그대로 붙입니다. `diff-<언어>` 로 쓰면 +/- 를 뗀 코드에 구문 강조가 적용됩니다.

````markdown
```diff-c
@@ static int decode_pair(...)
-        value_release(old);
+        decode_ctx_defer_release(ctx, old);
```
````

### 3) 영문 번역 (선택)

`content/posts/en/<id>.md` 에 같은 `id` 로 작성합니다 (`title`, `summary`, `quiz` 번역 가능; quiz 의 `answer` 는 원문 것을 사용). 번역이 없으면 EN 모드에서 안내 문구와 함께 한국어 원문을 보여 줍니다.

### 4) 게시 흐름

```
파이프라인 → content/drafts/ 또는 content/posts/ (status: needs_review)
         → 사람 검토 → status: published 로 변경 + content/posts/ 로 이동 → 커밋
         → CI: build + verify → 배포
```

---

## 자동 초안 파이프라인 (`pipeline/`)

```
매주 월요일 09:13 KST (GitHub Actions: cve-pipeline.yml)
 1) 수집   NVD API 에서 최근 170시간 공개 CVE
 2) 선별   심각도 구간 섞기: 9.0+ / 7.0–8.9 / 4.0–6.9(입문 CWE 우선) 에서 1건씩, 이미 있는 글 제외, 패치 커밋 있는 것 우선 (구간이 비면 남은 후보로 채움)
 3) 초안   Claude API (claude-sonnet-5-5 + 웹 검색/페치로 공식 출처 확인) → 영어 8섹션 초안 → 한국어 번역
 4) 저장   content/posts/<id>.md (+ en/<id>.md), status: needs_review  ← 사이트에 공개되지 않음
           형식 검사: 무기화 패턴 줄 삭제, 섹션·flow·diff 유무 확인 → 경고로 기록
 5) 사실확인 pipeline/factcheck.mjs — 아래 "자동 사실 확인" 참고 → 초안마다 ✅/🟡/❌ 판정
 5b) 실습 랩 pipeline/lab.mjs — ❌ 가 아닌 초안에 labs/<id>/ 교육용 재현 하네스 + 글에 challenge 블록 (아래 "실습 랩 자동 생성")
 6) 알림   drafts/<날짜> 브랜치로 검토 PR 생성 → REVIEW_EMAIL 로 검토 요청 메일 (판정·검토 메모·경고 포함)
 7) 공개   사람이 PR 에서 고치고 status: published 로 바꿔 머지 → deploy.yml 이 재배포
```

모델에게는 확인한 사실만 쓰고, 확인하지 못한 부분은 `REVIEW_NOTES` 로 따로 보고하도록 지시합니다(메일과 PR 본문에 그대로 들어감).

### 실습 랩 자동 생성 (`pipeline/lab.mjs`)

실행마다 `F2S_LABS`개(기본 1)의 초안에 `labs/CVE-2026-6722` 와 같은 형식의 랩을 만듭니다. 실제 제품 코드가 아니라 결함의 **모양만 재현하는 작은 프로그램**이고, 취약/패치 두 빌드와 재현 스크립트(`run.sh`)가 들어 있습니다. 모델이 "장난감으로 안전하게 보여 줄 수 없다"고 판단하면 건너뜁니다.

모델 출력을 그대로 믿지 않고 다음을 강제합니다. 하나라도 어기면 랩을 쓰지 않고 PR 에 사유만 남깁니다.

- 파일 경로·확장자·크기 제한, 무기화 패턴 검사, 네트워크 코드(소켓·HTTP 클라이언트 등) 금지, Dockerfile `EXPOSE` 금지
- `docker-compose.yml` 은 파이프라인의 고정 템플릿(인터넷 차단 `internal` 네트워크, `cap_drop: ALL`, `no-new-privileges`, 메모리·프로세스 제한)
- 플래그는 파이프라인이 무작위로 만들고, 소스에는 평문이 아니라 XOR 로 섞은 바이트와 키만 넣는다. 프로그램이 결함 경로에서만 풀어 출력하고, 글에는 SHA-256 해시만 둔다 (평문이 어느 파일에든 남거나 README·run.sh·inputs 에 들어가면 거부). 로컬 랩이라 소스를 분석하면 풀 수는 있지만, 파일을 열어 보는 것만으로는 보이지 않는다
- `F2S_LAB_VERIFY=1`(CI 기본)이면 네트워크를 끈 채 Docker 로 빌드하고, 네트워크 없는 컨테이너에서 `run.sh` 를 돌려 **재현됨 / 패치 확인됨** 표시와 플래그 비노출을 확인하고, 모델이 따로 낸 풀이 스크립트(저장하지 않음)로 **취약 빌드에선 플래그가 풀리고 패치 빌드에선 안 풀리는지** 확인. 실패하면 랩을 버린다

검토자는 PR 에서 `labs/<id>/` 를 `docker compose run --rm lab` 으로 돌려 보고, 마음에 안 들면 그 폴더와 글의 `challenge:` 블록을 지우면 됩니다.

### 자동 사실 확인 (`pipeline/factcheck.mjs`)

| 검사 | 방법 | 실패 시 |
| --- | --- | --- |
| metadata | CVSS·심각도·CWE 를 NVD API 값과 비교 | 점수·심각도 불일치, NVD 에 없는 CVE → ❌ / CWE 다름 → 🟡 |
| links | 본문 링크마다 HTTP 요청 | 404·410 → ❌ / 403·시간 초과 등(봇 차단 가능) → 🟡 |
| diff | 본문 diff 의 +/- 줄을 GitHub/GitLab 커밋·PR 의 실제 `.diff` 와 줄 단위 대조 | 실제 커밋에 없는 줄 → ❌ / 커밋 링크 없음 → 🟡 |
| translation | 한/영 파일의 diff 코드(주석 제외)가 같은지 | 다름 → ❌ |
| claims (AI) | 초안을 쓰지 않은 별도 Claude 호출이 버전·함수명·근본 원인 등을 공식 문서로 재확인 | 반대 근거·확인 불가 → 🟡 (AI 판단은 ❌ 를 만들지 않음) |

- ❌ 는 **코드 검사로 틀렸다는 게 확인된 경우에만** 나옵니다. 네트워크 오류나 AI 판단은 🟡 까지만 올라갑니다.
- PR CI(`deploy.yml`)가 PR 에서 바뀐 글을 코드 검사로 다시 확인하고, **`status: published` 글에 ❌ 가 있으면 머지를 막습니다.**
- AI 교차 검증은 초안마다 Claude 호출이 1번 더 들어 비용이 늘어납니다. 끄려면 Variables 에 `F2S_AI_FACTCHECK=0`.

```bash
npm run factcheck                              # content/posts 전체 (코드 검사만, 비용 없음)
npm run factcheck -- content/posts/<id>.md     # 특정 글
node --env-file=.env pipeline/factcheck.mjs --ai content/posts/<id>.md   # AI 교차 검증 포함
```

### 메일을 받으면 (검토 순서)

1. 초안마다 붙은 판정을 본다.
   - ✅ → 한 번 읽어 보고 3번으로.
   - 🟡 → 🟡 항목만 옆에 적힌 링크를 열어 맞는지 확인하고, 틀리면 고친다.
   - ❌ → 고칠 자신이 없으면 그 파일(`content/posts/<id>.md`, `content/posts/en/<id>.md`)을 지운다.
2. "검토 메모(모델 작성)"의 불확실한 부분도 같은 방식으로 확인한다.
3. 공개할 글만 `status: needs_review` → `status: published` 로 바꿔 PR 브랜치에 커밋한다.
4. CI 가 통과하면 머지 → 자동 배포. 하나도 공개하지 않을 거면 PR 을 닫는다.

### GitHub 설정 (한 번만)

1. **Settings → Secrets and variables → Actions → Secrets** 에 추가:

   | 이름 | 값 |
   | --- | --- |
   | `ANTHROPIC_API_KEY` | Claude API 키 (console.anthropic.com) |
   | `REVIEW_EMAIL` | 검토 메일 받을 주소 |
   | `SMTP_HOST` / `SMTP_PORT` | Gmail 이면 `smtp.gmail.com` / `465` |
   | `SMTP_USER` / `SMTP_PASS` | 보내는 계정 / Gmail **앱 비밀번호**(2단계 인증 후 생성) |
   | `NVD_API_KEY` (선택) | NVD 요청 한도 완화 |

   받는 주소를 Secret 으로 두는 이유: 공개 저장소 코드에 메일 주소가 남으면 스팸 수집 대상이 됩니다.
2. **Settings → Actions → General** → "Allow GitHub Actions to create and approve pull requests" 체크.
3. (선택) **Variables** 에 `F2S_MIN_CVSS`(기본 4.0), `F2S_MAX_DRAFTS`, `F2S_LOOKBACK_HOURS`, `F2S_AI_FACTCHECK`, `F2S_SELECT_MODE`(`top` 이면 예전처럼 점수 높은 순), `F2S_LABS`(실행당 랩 수, 0 이면 끔), `F2S_LAB_VERIFY`(0 이면 Docker 실행 확인 끔).
4. **Actions → cve-pipeline → Run workflow** 로 바로 한 번 실행해 볼 수 있습니다.

### 로컬 실행

```bash
cp .env.example .env              # 값 채우기
node --env-file=.env pipeline/run.mjs        # 초안 생성 + (SMTP 설정 시) 메일
npm run pipeline:dry                          # Claude 호출 없이 후보 선별만 확인
```

비용 상한은 `F2S_MAX_DRAFTS`(실행당 초안 수)로 조절합니다. 초안 1건당 Claude 호출은 작성·번역·AI 사실 확인 3번이고, 랩을 만드는 초안은 1번 더 듭니다(`F2S_LABS`).

---

## 책임있는 설계 (§7) — 어떻게 강제되는가

| 원칙 | 구현 |
| --- | --- |
| 무기화 코드 금지 | `remark-safety` 가 리버스쉘·인코딩된 PowerShell·페이로드 생성기·셸코드 바이트열·`curl … \| sh` 등의 패턴이 있는 블록을 **렌더 차단**. 검색 인덱스·요약·퀴즈 텍스트에서도 해당 줄 제거. `F2S_STRICT_SAFETY=1` (CI 기본값)이면 원본에 패턴이 있을 때 **배포 실패** |
| 사람 검토 게이트 | 빌드: `getPublishedPosts()` 만 라우트/검색/퀴즈 생성 · 렌더: 상세 페이지가 비공개 문서면 throw · 산출물: `verify-build.mjs` 가 비공개 id 가 `dist/` 어디에도 없는지 검사 |
| 방어·교육 고지 | 모든 상세 페이지 상단 고지 (verify 가 존재 확인) + 푸터 + `/about` |
| 격리 실습 전제 | 고지문·`/about`·샘플 7장 "격리된 실습(로컬 Docker 랩)" |
| 공식 패치로 연결 | CVE id 면 NVD/CVE.org 링크 자동 생성, References 외부 링크는 새 탭(`noopener noreferrer`) |
| 저작권 | 뉴스는 요약+링크만 (푸터·`/about` 명시) |

패턴 목록은 `src/plugins/safety-patterns.mjs` 에서 관리합니다. 오탐이 있으면 패턴을 좁히고, 미탐이 있으면 추가하세요.

---

## 배포

### GitHub Pages (`.github/workflows/deploy.yml`)
1. 저장소 Settings → Pages → Source: **GitHub Actions**
2. `main` push, 수동 실행, 또는 파이프라인의 `repository_dispatch` 로 재빌드:
   ```bash
   gh api repos/<owner>/<repo>/dispatches -f event_type=content-updated
   ```
3. PR 에서는 빌드·검증만 실행 → 파이프라인이 PR 로 올리면 CI 통과 + 사람 리뷰 후 머지.
4. 하위 경로(`/<repo>/`)는 `BASE_PATH` 로 처리됩니다. 커스텀 도메인이면 워크플로의 `SITE_URL`/`BASE_PATH` 를 수정하세요.

### Netlify / Vercel
저장소를 연결하면 `netlify.toml` / `vercel.json` 설정으로 커밋마다 재빌드됩니다 (보안 헤더·CSP 포함).

### 환경 변수
| 이름 | 기본값 | 설명 |
| --- | --- | --- |
| `SITE_URL` | `https://flaw2shell.example` | canonical URL |
| `BASE_PATH` | `/` | 하위 경로 배포 시 |
| `F2S_STRICT_SAFETY` | (없음) | `1` 이면 원본의 무기화 패턴을 배포 실패로 처리 |

---

## 확인된 사항

- 라이트/다크 × 데스크톱(1366px)/모바일(390px) 전 페이지에서 가로 스크롤 없음, JS 오류 없음 (Playwright로 검증)
- flow 다이어그램: 데스크톱 가로 / 모바일 세로 자동 전환, 스크린리더용 `<ol>` 병기
- 심각도: 색 + 라벨 텍스트 + 막대 개수(4/3/2/1)로 구분 — 색만으로 구분하지 않음
- 밝은 테마 기본(다크 선택 가능), 테마·언어 선택은 `localStorage` 에 저장 (페인트 전 적용, 깜빡임 없음)
- 글꼴은 Noto Sans KR 하나(굵기 400/700, self-host), 코드만 JetBrains Mono

## 샘플 콘텐츠에 대한 주의

`CVE-2026-6722` 는 실제 CVE ID 입니다. 하지만 샘플 본문의 기술 세부(코드·diff·흐름)는 **렌더링 시연용 예시**이며, 페이지에 `SAMPLE` 배너로 표시됩니다. 실제 게시 전에는 공식 어드바이저리 기준으로 다시 작성하고 `sample: true` 를 제거하세요. `content/posts/CVE-0000-00001-needs-review.md` 와 `content/drafts/` 는 게이트 시연용입니다.
