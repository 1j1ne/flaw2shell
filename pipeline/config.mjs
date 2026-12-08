/**
 * 파이프라인 설정 — 모두 환경 변수로 덮어쓸 수 있다 (GitHub Actions: Settings → Secrets and variables).
 */
const num = (v, d) => (v === undefined || v === '' ? d : Number(v));

export const config = {
  /** 최근 몇 시간 안에 공개된 CVE를 볼지 (매주 실행 기준 168 + 여유) */
  lookbackHours: num(process.env.F2S_LOOKBACK_HOURS, 170),
  /** 이 점수 이상만 후보 (구간 섞기의 바닥값) */
  minCvss: num(process.env.F2S_MIN_CVSS, 4.0),
  /** 'mix' = 9.0+ / 7.0–8.9 / 4.0–6.9(입문 CWE 우선) 구간을 섞어 고름, 'top' = 점수 높은 순 */
  selectMode: process.env.F2S_SELECT_MODE === 'top' ? 'top' : 'mix',
  /** 한 번 실행에 만들 초안 최대 수 (API 비용 상한) */
  maxDrafts: num(process.env.F2S_MAX_DRAFTS, 3),
  /** 초안 작성 모델 */
  model: process.env.F2S_MODEL || 'claude-sonnet-5-5',
  /** 검토 요청 메일 받는 사람 (공개 저장소에 주소가 노출되지 않도록 Secret 으로 넣는다) */
  reviewEmail: process.env.REVIEW_EMAIL || '',
  nvdApiKey: process.env.NVD_API_KEY || '',
  /** 초안마다 AI 교차 검증(별도 Claude 호출, 웹 확인)을 할지. 끄려면 F2S_AI_FACTCHECK=0 */
  aiFactcheck: process.env.F2S_AI_FACTCHECK !== '0',
  /** 한 번 실행에 만들 실습 랩 최대 수 (0 이면 랩 생성 끔). ❌ 판정 초안에는 만들지 않는다 */
  maxLabs: num(process.env.F2S_LABS, 1),
  /** 1 이면 랩을 Docker 로 빌드하고 네트워크 없는 컨테이너에서 run.sh 를 돌려 재현/패치를 확인한다 (CI 기본 켬) */
  labVerify: process.env.F2S_LAB_VERIFY === '1',
  /** true 면 Claude 호출 없이 후보 선별까지만 (테스트용) */
  dryRun: process.env.F2S_DRY_RUN === '1',
};
