/**
 * 3b) 실습 랩 생성 — 초안 글마다 labs/<id>/ 에 CTF 형식의 "교육용 재현 하네스"를 만든다.
 *
 * 랩은 실제 제품 코드가 아니라 결함의 "모양"만 재현하는 작은 장난감 프로그램이다 (labs/CVE-2026-6722 와 같은 형식):
 *   - 취약 빌드와 패치 빌드(같은 소스, PATCHED 스위치)를 함께 둔다.
 *   - run.sh 는 결함 재현과 패치 확인만 하고 플래그는 주지 않는다. 플래그는 학습자가 결함을 직접 이용해야 나온다.
 *   - 무기화된 익스플로잇·실제 대상 공격 코드·네트워크 기능은 넣지 않는다.
 *
 * 안전장치 (모델 출력을 그대로 믿지 않는다):
 *   - 파일 경로·확장자·크기 화이트리스트, 무기화 패턴 검사(safety-patterns)
 *   - docker-compose.yml 은 모델이 아니라 이 파일의 고정 템플릿으로 쓴다 (internal 네트워크, cap_drop ALL, no-new-privileges)
 *   - 플래그는 모델이 아니라 여기서 무작위로 만든다. 소스에는 평문이 아니라 XOR 로 섞은 바이트(hex)와 키만 넣고,
 *     프로그램이 결함 경로에서만 풀어 출력한다. 글에는 SHA-256 해시만 남긴다. 저장된 어떤 파일에도 평문 플래그가 없어야 한다.
 *   - (선택) F2S_LAB_VERIFY=1 이면 Docker 로 빌드하고 네트워크 없는 컨테이너에서 run.sh 를 돌려
 *     "재현됨 / 패치 확인됨" 표시와 플래그 비노출을 확인하고, 모델이 따로 낸 풀이 스크립트(solve.sh, 저장하지 않음)로
 *     취약 빌드에서는 플래그가 나오고 패치 빌드에서는 안 나오는지(= 플래그가 실제로 풀리는지) 확인한다.
 *
 * 결과: { status: 'created' | 'skipped', dir, files, challenge, verify, warnings, reason }
 */
import Anthropic from '@anthropic-ai/sdk';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { join, dirname, normalize, isAbsolute } from 'node:path';
import { spawnSync } from 'node:child_process';
import { findWeaponized } from '../src/plugins/safety-patterns.mjs';

export const FLAG_ENC = '__F2S_FLAG_ENC__';
export const FLAG_KEY = '__F2S_FLAG_KEY__';
export const MARK_PATCHED_RUN = '[f2s] patched run';
export const MARK_REPRO = '[f2s] reproduced';
export const MARK_PATCH = '[f2s] patch verified';

const ALLOWED_EXT = /\.(c|h|cc|cpp|py|js|mjs|go|rs|java|php|rb|sh|txt|md|json|yml|yaml|toml|cfg|ini|html)$|(^|\/)(Dockerfile|Makefile|\.gitignore)$/;
const MAX_FILES = 16;
const MAX_FILE_BYTES = 40_000;
const MAX_TOTAL_BYTES = 160_000;

const SYSTEM = `You build hands-on teaching labs for flaw2shell, a security-education site.
Given one CVE write-up, you design a small, self-contained CTF-style "teaching harness" that reproduces
the SHAPE of the flaw — not the real product code — so a student can see the bug, see the patch stop it,
and recover a flag by demonstrating the flaw.

## Hard rules
- Toy program only: a minimal re-implementation of the vulnerable pattern (typically 60–250 lines).
  Never copy real product source, never target a real product, service, host or URL.
- No networking at all in the lab program (no sockets, no HTTP clients/servers that listen on public interfaces,
  no DNS, no downloads at run time). Input comes from stdin or files in inputs/.
- No weaponized content: no shellcode, reverse/bind shells, ROP chains, C2, credential theft, persistence,
  or payloads usable against real systems. The flag path must be a benign demonstration
  (e.g. a dangling read, a type confusion that prints a hidden value, an injected query that returns a hidden row,
  an auth check that is skipped) — never arbitrary code execution on the host.
- The same source must build two variants: vulnerable and patched (C/C++: -DPATCHED; others: env F2S_PATCHED=1).
  The patched variant applies the same idea as the real fix described in the write-up.
- The flag is never stored in plain text. In the lab program source put exactly two string literals:
  "${FLAG_ENC}" (hex of the encoded flag bytes) and "${FLAG_KEY}" (hex of the key bytes). The pipeline fills them in.
  Decode only on the flag path, at the moment the flaw is exploited: flag[i] = enc[i] XOR key[i % len(key)],
  then print the decoded text. Keep the decode helper short and plainly named (e.g. reveal_flag); no extra obfuscation.
  Both placeholders go only in the program source — never in README.md, run.sh or inputs/.
- run.sh reproduces the flaw on the vulnerable variant and confirms the patched variant blocks it. It must NOT
  reveal the flag. It must print the exact line "${MARK_REPRO}" after the flaw is observed and the exact line
  "${MARK_PATCH}" after the patched variant is confirmed clean, and exit 0 only if both happened.
  Prefer a sanitizer (ASan/UBSan) or an explicit check for evidence.
- Include inputs/01-reproduce.txt (the input run.sh uses). Do NOT include a solution input for the flag in the lab.
- Separately, write a private solve.sh (it is NOT saved in the lab; the pipeline only runs it to prove the flag is
  reachable). Run from the lab directory inside the built image, it must: exploit the vulnerable variant so the flag
  is printed, then print the exact line "${MARK_PATCHED_RUN}", then run the same exploit against the patched variant
  (which must NOT print the flag). Keep the exploit benign and local, as above.
- Use only the language's standard library and toolchain — no package installs (the image is built with networking disabled).
- Dockerfile: official slim base image (e.g. gcc:13-bookworm, python:3.12-slim, node:22-slim), build at image
  build time, create and switch to an unprivileged user, CMD ["./run.sh"]. No EXPOSE, no curl/wget at run time.
- Do NOT write docker-compose.yml (the pipeline adds a locked-down one).
- README.md (English): title "Lab — <CVE id> (<short flaw name>)", a "teaching harness, not the real target"
  disclaimer, Rules, Objective, Build & run (docker compose build / docker compose run --rm lab /
  docker compose run --rm lab bash), input format, Tasks, and how grading works (submit the flag in the post's
  challenge box; checked in the browser by SHA-256).

## Output format (no other text)
LAB: create            (or "LAB: skip" plus one line "REASON: ..." if the flaw cannot be shown safely as a toy)
---CHALLENGE---
{ JSON: {"objective":{"en":"...","ko":"..."},
         "tasks":[{"en":"...","ko":"..."}, ...3-5 items],
         "hints":[{"en":"...","ko":"..."}, ...2-3 items]} }
---FILE: README.md---
...content...
---FILE: Dockerfile---
...
---FILE: Makefile---          (if needed)
---FILE: run.sh---
---FILE: <program source>---
---FILE: inputs/01-reproduce.txt---
---FILE: .gitignore---         (ignore compiled binaries)
---SOLVE---
...private solve.sh content...
---END---

Korean ("ko") text: plain, precise Korean; keep identifiers, file names and commands unchanged.`;

function userPrompt({ id, title, cwe, cweLabel, difficulty, body }) {
  return [
    `Design the lab for this write-up.`,
    ``,
    `- ID: ${id}`,
    `- Title: ${title}`,
    `- CWE: ${cwe} ${cweLabel}`,
    `- Difficulty: ${difficulty ?? 'unknown'}`,
    ``,
    `Write-up (English):`,
    body,
  ].join('\n');
}

/** 모델 출력 → { skip, reason, challenge, files: [{ path, content }] } */
export function parseLab(text) {
  const start = text.indexOf('LAB:');
  if (start < 0) throw new Error('랩 출력 형식 오류: LAB 없음');
  const t = text.slice(start);
  const decision = t.match(/^LAB:\s*(\w+)/)?.[1]?.toLowerCase();
  if (decision === 'skip') return { skip: true, reason: t.match(/^REASON:\s*(.+)$/m)?.[1]?.trim() ?? '(사유 없음)' };
  if (decision !== 'create') throw new Error(`랩 출력 형식 오류: LAB: ${decision}`);
  const ch = t.split(/^---CHALLENGE---\s*$/m)[1]?.split(/^---FILE:/m)[0];
  if (!ch) throw new Error('랩 출력 형식 오류: ---CHALLENGE--- 없음');
  const json = ch.slice(ch.indexOf('{'), ch.lastIndexOf('}') + 1);
  let challenge;
  try { challenge = JSON.parse(json); } catch { throw new Error('랩 챌린지 JSON 파싱 실패'); }
  const files = [];
  const re = /^---FILE:\s*(.+?)\s*---\s*\n([\s\S]*?)(?=^---FILE:|^---SOLVE---|^---END---)/gm;
  for (const m of t.matchAll(re)) files.push({ path: m[1].trim(), content: m[2].replace(/\s+$/, '') + '\n' });
  if (!files.length) throw new Error('랩 출력 형식 오류: 파일 없음');
  const solve = t.match(/^---SOLVE---\s*\n([\s\S]*?)(?=^---END---|$(?![\s\S]))/m)?.[1]?.replace(/\s+$/, '');
  return { skip: false, challenge, files, solve: solve ? solve + '\n' : '' };
}

const pair = (v) => (v && typeof v.en === 'string' && typeof v.ko === 'string' ? { ko: v.ko.trim(), en: v.en.trim() } : null);

/** 생성물 검사 — 문제가 있으면 throw (랩을 쓰지 않음), 사소한 것은 warnings */
export function vetLab(lab) {
  const warnings = [];
  const seen = new Set();
  let total = 0;
  for (const f of lab.files) {
    const p = normalize(f.path).replace(/\\/g, '/');
    if (isAbsolute(p) || p.startsWith('..') || p.includes('/../') || !ALLOWED_EXT.test(p)) throw new Error(`허용되지 않은 파일 경로: ${f.path}`);
    if (/(^|\/)docker-compose\.ya?ml$/.test(p)) throw new Error('docker-compose.yml 은 모델이 쓰면 안 됨');
    if (seen.has(p)) throw new Error(`중복 파일: ${p}`);
    seen.add(p);
    f.path = p;
    const bytes = Buffer.byteLength(f.content);
    if (bytes > MAX_FILE_BYTES) throw new Error(`파일이 너무 큼: ${p} (${bytes}B)`);
    total += bytes;
    const hits = findWeaponized(f.content);
    if (hits.length) throw new Error(`무기화 패턴 발견 (${p}): ${hits.join(', ')}`);
    if (/\b(socket\s*\(|bind\s*\(|connect\s*\(|getaddrinfo|urllib\.request|requests\.|http\.client|fetch\s*\(|net\.createServer|https?\.request)/.test(f.content) && !/\.md$/.test(p)) {
      throw new Error(`네트워크 기능으로 보이는 코드 (${p}) — 랩은 오프라인이어야 함`);
    }
  }
  if (lab.files.length > MAX_FILES) throw new Error(`파일이 너무 많음 (${lab.files.length})`);
  if (total > MAX_TOTAL_BYTES) throw new Error(`랩 전체 크기 초과 (${total}B)`);
  for (const need of ['README.md', 'Dockerfile', 'run.sh', 'inputs/01-reproduce.txt']) {
    if (!seen.has(need)) throw new Error(`필수 파일 없음: ${need}`);
  }
  const holders = lab.files.filter((f) => f.content.includes(FLAG_ENC) || f.content.includes(FLAG_KEY)).map((f) => f.path);
  if (!lab.files.some((f) => f.content.includes(FLAG_ENC)) || !lab.files.some((f) => f.content.includes(FLAG_KEY))) {
    throw new Error(`플래그 자리표시자(${FLAG_ENC}, ${FLAG_KEY})가 소스에 없음`);
  }
  const leaked = holders.filter((p) => p === 'README.md' || p === 'run.sh' || p.startsWith('inputs/'));
  if (leaked.length) throw new Error(`플래그가 공개 파일에 들어감: ${leaked.join(', ')}`);
  if (lab.files.some((f) => f.content.includes('__F2S_FLAG__'))) throw new Error('평문 플래그 자리표시자를 씀 (인코딩된 형태만 허용)');
  if (!lab.solve) warnings.push('풀이 스크립트(solve.sh)가 없어 플래그가 실제로 풀리는지 확인하지 못함');
  else {
    const hits = findWeaponized(lab.solve);
    if (hits.length) throw new Error(`풀이 스크립트에 무기화 패턴: ${hits.join(', ')}`);
    if (!lab.solve.includes(MARK_PATCHED_RUN)) warnings.push('풀이 스크립트에 패치 실행 구분 표시가 없음');
  }
  const run = lab.files.find((f) => f.path === 'run.sh').content;
  if (!run.includes(MARK_REPRO) || !run.includes(MARK_PATCH)) throw new Error('run.sh 에 재현/패치 확인 표시가 없음');
  const docker = lab.files.find((f) => f.path === 'Dockerfile').content;
  if (/^\s*EXPOSE\b/mi.test(docker)) throw new Error('Dockerfile 에 EXPOSE 가 있음 (랩은 포트를 열지 않음)');
  if (!/^\s*USER\s+(?!root\b)\S+/mi.test(docker)) warnings.push('Dockerfile 이 비권한 사용자로 바꾸지 않음');
  if (/^\s*(CMD|ENTRYPOINT)\b.*\b(curl|wget)\b/mi.test(docker)) throw new Error('Dockerfile 이 실행 시 네트워크를 씀');

  const c = lab.challenge ?? {};
  const objective = pair(c.objective);
  const tasks = (c.tasks ?? []).map(pair).filter(Boolean);
  const hints = (c.hints ?? []).map(pair).filter(Boolean);
  if (!objective) throw new Error('챌린지 objective(en/ko)가 없음');
  if (tasks.length < 2) throw new Error('챌린지 과제가 2개 미만');
  if (!hints.length) warnings.push('챌린지 힌트가 없음');
  return { warnings, objective, tasks, hints };
}

/** 잠긴 docker-compose.yml — 인터넷 차단, 권한 최소화 */
function composeFile(id) {
  const image = `flaw2shell/lab-${id.toLowerCase().replace(/[^a-z0-9.-]/g, '-')}`;
  return `# Isolated lab (written by the flaw2shell pipeline, not by the model).
# The \`internal: true\` network has no route to the internet, so the container cannot reach anything
# outside Docker — you reproduce and study the flaw entirely offline, on a system you own.
services:
  lab:
    build: .
    image: ${image}
    init: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 256
    mem_limit: 512m
    networks:
      - isolated
    stdin_open: true
    tty: true

networks:
  isolated:
    internal: true   # 인터넷 차단 / no internet access
`;
}

/** Docker 로 빌드하고 네트워크 없는 컨테이너에서 run.sh 실행 → 재현/패치 표시 + 플래그 비노출 확인 */
export function verifyLab(dir, { id, flag, solve = '', timeoutSec = 300 }) {
  const has = spawnSync('docker', ['version', '--format', '{{.Server.Version}}'], { encoding: 'utf8' });
  if (has.status !== 0) return { level: 'warn', detail: 'Docker 가 없어 랩 실행 확인을 건너뜀 — 검토자가 직접 docker compose run --rm lab 으로 확인' };
  const tag = `f2s-verify-${id.toLowerCase().replace(/[^a-z0-9.-]/g, '-')}`;
  const build = spawnSync('docker', ['build', '--network', 'none', '-q', '-t', tag, dir], { encoding: 'utf8', timeout: timeoutSec * 1000 });
  if (build.status !== 0) return { level: 'fail', detail: `Docker 빌드 실패: ${(build.stderr || build.stdout || '').trim().slice(-400)}` };
  const run = spawnSync('docker', [
    'run', '--rm', '--network', 'none', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    '--pids-limit', '256', '--memory', '512m', tag,
  ], { encoding: 'utf8', timeout: timeoutSec * 1000 });
  // 풀이 확인: solve.sh 를 표준입력으로 넣어 같은 격리 조건에서 실행 (랩에는 저장하지 않음)
  const solved = solve ? spawnSync('docker', [
    'run', '--rm', '-i', '--network', 'none', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    '--pids-limit', '256', '--memory', '512m', tag, 'sh', '-s',
  ], { input: solve, encoding: 'utf8', timeout: timeoutSec * 1000 }) : null;
  spawnSync('docker', ['rmi', '-f', tag], { encoding: 'utf8' });
  const out = `${run.stdout ?? ''}\n${run.stderr ?? ''}`;
  if (out.includes(flag)) return { level: 'fail', detail: 'run.sh 출력에 플래그가 그대로 나옴 — 학습자가 풀 필요가 없음' };
  const repro = out.includes(MARK_REPRO), patch = out.includes(MARK_PATCH);
  if (run.status !== 0 || !repro || !patch) {
    return { level: 'fail', detail: `run.sh 확인 실패 (exit ${run.status ?? 'timeout'}, 재현 ${repro ? '○' : '×'}, 패치 ${patch ? '○' : '×'}): ${out.trim().slice(-400)}` };
  }
  if (!solved) return { level: 'warn', detail: '결함 재현 ○ · 패치 차단 ○ · 플래그 비노출 ○ — 풀이 스크립트가 없어 플래그가 풀리는지는 확인 못 함' };
  const sout = `${solved.stdout ?? ''}\n${solved.stderr ?? ''}`;
  const cut = sout.indexOf(MARK_PATCHED_RUN);
  const vulnPart = cut >= 0 ? sout.slice(0, cut) : sout;
  const patchPart = cut >= 0 ? sout.slice(cut) : '';
  if (!vulnPart.includes(flag)) return { level: 'fail', detail: `풀이 스크립트로 취약 빌드에서 플래그가 나오지 않음 (플래그 디코딩 또는 결함 경로 오류): ${sout.trim().slice(-300)}` };
  if (cut < 0) return { level: 'warn', detail: '결함 재현 ○ · 패치 차단 ○ · 플래그 풀림 ○ — 패치 빌드에 같은 풀이를 넣은 결과는 구분하지 못함' };
  if (patchPart.includes(flag)) return { level: 'fail', detail: '패치 빌드에서도 같은 풀이로 플래그가 나옴 — 패치가 결함을 막지 못함' };
  return { level: 'pass', detail: '격리 컨테이너에서 결함 재현 ○ · 패치 빌드에서 차단 ○ · 플래그 비노출 ○ · 풀이로 플래그 풀림 ○ (패치 빌드에선 안 풀림 ○)' };
}

/**
 * 랩 생성 + 검사 + labs/<id>/ 저장. 검사에서 막히면 아무것도 쓰지 않고 throw.
 * @returns {{ status:'created'|'skipped', reason?, dir?, files?, challenge?, verify?, warnings? }}
 */
export async function buildLab(post, { root, model, verify = false }) {
  const client = new Anthropic();
  const stream = client.beta.messages.stream({
    model,
    max_tokens: 32000,
    system: SYSTEM,
    messages: [{ role: 'user', content: userPrompt(post) }],
    output_config: { effort: 'high' },
    betas: ['server-side-fallback-2026-07-01'],
    fallbacks: 'default',
  });
  const final = await stream.finalMessage();
  if (final.stop_reason === 'refusal') return { status: 'skipped', reason: `모델이 랩 작성을 거절함 (${final.stop_details?.category ?? 'unknown'})` };
  if (final.stop_reason === 'max_tokens') throw new Error('랩 출력이 max_tokens 에서 잘림');
  const text = final.content.filter((b) => b.type === 'text').map((b) => b.text).join('');
  const lab = parseLab(text);
  if (lab.skip) return { status: 'skipped', reason: lab.reason };

  const { warnings, objective, tasks, hints } = vetLab(lab);

  // 플래그는 여기서 만든다 — 모델은 자리표시자만 안다
  const flag = `flaw2shell{${randomBytes(12).toString('hex')}}`;
  const rel = `labs/${post.id}`;
  const dir = join(root, rel);
  if (existsSync(dir)) throw new Error(`${rel} 가 이미 있음 — 덮어쓰지 않음`);
  try {
    // 평문 대신 XOR 로 섞은 바이트와 키(hex)를 넣는다 — 파일을 열어 보는 것만으로는 플래그가 보이지 않게
    const key = randomBytes(16);
    const enc = Buffer.from(flag).map((b, i) => b ^ key[i % key.length]);
    for (const f of lab.files) {
      const abs = join(dir, f.path);
      mkdirSync(dirname(abs), { recursive: true });
      const content = f.content.split(FLAG_ENC).join(enc.toString('hex')).split(FLAG_KEY).join(key.toString('hex'));
      if (content.includes(flag)) throw new Error(`${f.path} 에 평문 플래그가 남음`);
      writeFileSync(abs, content, f.path.endsWith('.sh') ? { mode: 0o755 } : undefined);
    }
    writeFileSync(join(dir, 'docker-compose.yml'), composeFile(post.id));
    if (!lab.files.some((f) => f.path === '.gitignore')) writeFileSync(join(dir, '.gitignore'), '# compiled lab binaries — build locally, never commit\n*.o\n*.dSYM/\n__pycache__/\n');

    const result = verify ? verifyLab(dir, { id: post.id, flag, solve: lab.solve }) : { level: 'warn', detail: '랩 실행 확인을 하지 않음 (F2S_LAB_VERIFY=1 로 켬) — 검토자가 직접 docker compose run --rm lab 으로 확인' };
    if (result.level === 'fail') throw new Error(`랩 실행 확인 실패: ${result.detail}`);

    const challenge = {
      flag_sha256: createHash('sha256').update(flag).digest('hex'),
      flag_format: 'flaw2shell{...}',
      env: 'docker-isolated',
      lab: rel,
      objective,
      tasks,
      hints,
    };
    return { status: 'created', dir: rel, files: [...lab.files.map((f) => f.path), 'docker-compose.yml'], challenge, verify: result, warnings };
  } catch (e) {
    rmSync(dir, { recursive: true, force: true }); // 반쯤 만든 랩을 남기지 않는다
    throw e;
  }
}

/** challenge 객체 → 프런트매터 YAML 줄 (setFrontmatter 는 1단계 객체만 쓰므로 직접 만든다) */
export function challengeYaml(c) {
  const q = (s) => JSON.stringify(String(s));
  const i18n = (indent, v) => [`${indent}ko: ${q(v.ko)}`, `${indent}en: ${q(v.en)}`];
  const list = (key, arr) => (arr.length ? [`  ${key}:`, ...arr.flatMap((v) => { const [ko, en] = i18n('      ', v); return [`    - ${ko.trimStart()}`, en]; })] : []);
  return [
    'challenge:',
    `  flag_sha256: ${c.flag_sha256}`,
    `  flag_format: ${q(c.flag_format)}`,
    `  env: ${c.env}`,
    `  lab: ${c.lab}`,
    '  objective:',
    ...i18n('    ', c.objective),
    ...list('tasks', c.tasks),
    ...list('hints', c.hints),
  ].join('\n');
}

/** 프런트매터 끝에 challenge 블록을 넣는다 (이미 있으면 그대로 둔다) */
export function addChallenge(text, c) {
  const m = text.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!m) throw new Error('프런트매터 없음');
  if (/^challenge:/m.test(m[1])) return text;
  return text.replace(m[0], `---\n${m[1]}\n${challengeYaml(c)}\n---`);
}
