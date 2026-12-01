/**
 * 공유 이미지(og:image, 1200×630 PNG) — 빌드 시점에 satori(SVG) → resvg(PNG) 로 만든다. 런타임 외부 호출 없음.
 * 폰트는 self-host 중인 JetBrains Mono(latin) 를 그대로 쓴다. 라틴 글꼴뿐이라 이미지 문구는 영어로만 쓴다.
 */
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import satori from 'satori';
import { Resvg } from '@resvg/resvg-js';

const require = createRequire(import.meta.url);
const fontDir = join(dirname(require.resolve('@fontsource/jetbrains-mono/package.json')), 'files');
const fonts = [
  { name: 'JetBrains Mono', data: readFileSync(join(fontDir, 'jetbrains-mono-latin-400-normal.woff')), weight: 400 as const, style: 'normal' as const },
  { name: 'JetBrains Mono', data: readFileSync(join(fontDir, 'jetbrains-mono-latin-700-normal.woff')), weight: 700 as const, style: 'normal' as const },
];

const SEV_COLOR: Record<string, string> = { CRITICAL: '#f04438', HIGH: '#f79009', MEDIUM: '#eaaa08', LOW: '#12b76a' };
const BG = '#0d1117';
const FG = '#e6edf3';
const MUTED = '#8b949e';
const ACCENT = '#3fb950';

type Node = { type: string; props: Record<string, unknown> & { children?: unknown } };
const h = (type: string, style: Record<string, unknown>, children?: unknown): Node => ({ type, props: { style, children } });

/** 라틴 글꼴로 그릴 수 없는 문자(한글 등)가 있으면 true */
export const needsNonLatin = (s: string) => /[^\u0000-ɏ -⁯←-⇿]/.test(s);

const clip = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

export interface OgInput {
  id?: string;
  title: string;
  severity?: string;
  cvss?: number;
  cwe?: string;
  cweLabel?: string;
}

export async function renderOg(o: OgInput): Promise<Buffer> {
  const sev = o.severity ? SEV_COLOR[o.severity] ?? MUTED : undefined;
  const title = o.title.length > 150 ? o.title.slice(0, 147) + '…' : o.title;
  const chip = (text: string, color: string) =>
    h('div', { display: 'flex', flexShrink: 0, whiteSpace: 'nowrap', padding: '10px 22px', border: `3px solid ${color}`, borderRadius: 10, color, fontSize: 26, fontWeight: 700 }, text);

  // 바깥은 색 띠(18px) + 안쪽 패널. 안쪽 패널에 고정 폭을 줘야 긴 제목이 줄바꿈된다
  const tree = h('div', { width: 1200, height: 630, display: 'flex', background: BG }, [
    h('div', { width: 18, height: 630, background: sev ?? ACCENT }),
    h('div', {
    width: 1182, height: 630, display: 'flex', flexDirection: 'column', justifyContent: 'space-between',
    padding: '52px 64px', boxSizing: 'border-box', color: FG, fontFamily: 'JetBrains Mono',
  }, [
    h('div', { display: 'flex', alignItems: 'center', fontSize: 34, color: MUTED }, [
      h('span', { color: ACCENT, marginRight: 16, fontWeight: 700 }, '$'),
      h('span', { display: 'flex' }, ['flaw', h('span', { color: ACCENT, fontWeight: 700 }, '2'), 'shell']),
    ]),
    h('div', { display: 'flex', flexDirection: 'column', width: 1054 }, [
      o.id ? h('div', { fontSize: 72, fontWeight: 700, marginBottom: 20, letterSpacing: -1 }, o.id) : null,
      h('div', { display: 'flex', width: 1054, fontSize: o.id ? 36 : 52, lineHeight: 1.35, fontWeight: o.id ? 400 : 700 }, title),
    ].filter(Boolean)),
    h('div', { display: 'flex', alignItems: 'center', gap: 18 }, [
      o.cvss !== undefined && o.severity ? chip(`CVSS ${o.cvss} ${o.severity}`, sev!) : null,
      o.cwe ? chip(clip(`${o.cwe}${o.cweLabel && !needsNonLatin(o.cweLabel) ? ` · ${o.cweLabel}` : ''}`, 40), MUTED) : null,
      !o.id ? h('div', { fontSize: 30, color: MUTED }, 'Why one patched line stops an RCE') : null,
    ].filter(Boolean)),
  ]),
  ]);

  const svg = await satori(tree as never, { width: 1200, height: 630, fonts });
  return new Resvg(svg, { fitTo: { mode: 'width', value: 1200 } }).render().asPng();
}
