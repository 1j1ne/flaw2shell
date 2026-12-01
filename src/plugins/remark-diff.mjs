import { visit } from 'unist-util-visit';
import { codeToHtml } from 'shiki';

/**
 * ```diff / ```diff-c / ```diff-python … 펜스 → added/removed 라인 하이라이트.
 * "diff-<lang>" 이면 +/- 접두어를 뗀 코드를 해당 언어로 구문 강조한 뒤 줄마다 상태 클래스를 붙인다.
 * 패치 분석(§6) 섹션의 실제 fix diff 가독성을 위한 것.
 */
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function classify(line) {
  if (/^(\+\+\+|---)\s/.test(line)) return 'meta';
  if (line.startsWith('@@')) return 'hunk';
  if (/^(diff --git|index [0-9a-f]+)/.test(line)) return 'meta';
  if (line.startsWith('+')) return 'add';
  if (line.startsWith('-')) return 'del';
  return 'ctx';
}

/**
 * 삭제 줄 묶음 바로 뒤에 추가 줄 묶음이 오면 줄끼리 짝지어, 공통 앞·뒤를 뺀 "바뀐 글자"만 표시한다.
 * 쉼표 하나처럼 한 줄 안의 작은 변화가 패치의 핵심일 때 눈으로 찾지 않아도 되게 하려는 것.
 * 줄 대부분이 바뀌었으면(유사도가 낮으면) 표시하지 않는다 — 줄 전체 배경으로 충분하다.
 */
function wordDecorations(lines, kinds) {
  const starts = [];
  let off = 0;
  for (const l of lines) { starts.push(off); off += l.length + 1; }
  const decos = [];
  const mark = (i, from, to, kind) => {
    if (to > from) decos.push({ start: starts[i] + from, end: starts[i] + to, properties: { class: `diff-word diff-word-${kind}` } });
  };
  let i = 0;
  while (i < lines.length) {
    if (kinds[i] !== 'del') { i++; continue; }
    const delStart = i;
    while (i < lines.length && kinds[i] === 'del') i++;
    const addStart = i;
    while (i < lines.length && kinds[i] === 'add') i++;
    const pairs = Math.min(addStart - delStart, i - addStart);
    for (let k = 0; k < pairs; k++) {
      const a = lines[delStart + k];
      const b = lines[addStart + k];
      let pre = 0;
      while (pre < a.length && pre < b.length && a[pre] === b[pre]) pre++;
      let suf = 0;
      while (suf < a.length - pre && suf < b.length - pre && a[a.length - 1 - suf] === b[b.length - 1 - suf]) suf++;
      const same = pre + suf;
      if (same < Math.max(a.length, b.length) * 0.5) continue;
      mark(delStart + k, pre, a.length - suf, 'del');
      mark(addStart + k, pre, b.length - suf, 'add');
    }
  }
  return decos;
}

export default function remarkDiff() {
  return async (tree, file) => {
    const en = /[\\/]posts[\\/]en[\\/]/.test(String(file?.path || file?.history?.[0] || ''));
    const jobs = [];
    visit(tree, 'code', (node, index, parent) => {
      if (!parent || !node.lang || !/^diff(-[\w+#.-]+)?$/.test(node.lang)) return;
      jobs.push({ node, index, parent });
    });
    for (const { node, index, parent } of jobs) {
      const inner = node.lang.includes('-') ? node.lang.slice(5) : 'text';
      const raw = node.value.replace(/\n$/, '').split('\n');
      const kinds = raw.map(classify);
      const lines = raw.map((l, i) => (['add', 'del', 'ctx'].includes(kinds[i]) ? l.slice(1) : l));
      const code = lines.join('\n');
      const decorations = wordDecorations(lines, kinds);
      let html;
      try {
        html = await codeToHtml(code, {
          lang: inner,
          themes: { light: 'github-light', dark: 'github-dark-dimmed' },
          defaultColor: false,
          decorations,
          transformers: [
            {
              line(el, n) {
                const k = kinds[n - 1];
                this.addClassToHast(el, ['diff-line', `diff-${k}`]);
                const sign = { add: '+', del: '-', ctx: ' ', hunk: '', meta: '' }[k];
                el.properties['data-sign'] = sign;
              },
              pre(el) {
                this.addClassToHast(el, ['astro-code', 'diff-block']);
              },
            },
          ],
        });
      } catch {
        html =
          '<pre class="astro-code diff-block"><code>' +
          raw.map((l, i) => `<span class="line diff-line diff-${kinds[i]}">${esc(l)}</span>`).join('\n') +
          '</code></pre>';
      }
      const added = kinds.filter((k) => k === 'add').length;
      const removed = kinds.filter((k) => k === 'del').length;
      parent.children[index] = {
        type: 'html',
        value:
          `<figure class="diff" aria-label="${en ? `Patch diff: ${added} added, ${removed} removed` : `패치 diff: ${added}줄 추가, ${removed}줄 삭제`}">` +
          `<figcaption><span class="diff-stat add">+${added}</span><span class="diff-stat del">−${removed}</span>` +
          `<span class="diff-lang">${esc(inner === 'text' ? 'diff' : inner)}</span></figcaption>${html}</figure>`,
      };
    }
  };
}
