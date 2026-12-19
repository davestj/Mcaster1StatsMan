// One line over time, with gaps where nothing was measured.

const NS = 'http://www.w3.org/2000/svg';
const H = 180, LEFT = 52, RIGHT = 12, TOP = 8, BOTTOM = 22;

function svg(tag, attributes = {}, text) {
  const node = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

function niceMax(max, whole) {
  if (max <= 0) return whole ? 4 : 1;
  const unit = 10 ** Math.floor(Math.log10(max));
  const nice = [1, 2, 4, 5, 8, 10].map(m => m * unit).find(m => m >= max);
  return whole ? Math.max(4, nice) : nice;
}

const compact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });

// points: [{t (unix seconds), y (number or null), tip: [value, label]}]
export function lineChart({ title, points, from, to, maxGap, whole }) {
  const box = document.createElement('div');
  box.className = 'chart';
  const heading = document.createElement('h3');
  heading.textContent = title;
  const root = svg('svg', { role: 'img', tabindex: '0', 'aria-label': title });
  const tip = document.createElement('div');
  tip.className = 'tip';
  tip.hidden = true;
  box.append(heading, root, tip);

  let width = 0, x, y, marks;
  const known = points.filter(p => p.y !== null);
  const top = niceMax(Math.max(0, ...known.map(p => p.y)), whole);

  function draw() {
    width = box.clientWidth;
    if (!width) return;
    x = t => LEFT + (t - from) / (to - from) * (width - LEFT - RIGHT);
    y = v => H - BOTTOM - v / top * (H - TOP - BOTTOM);
    root.setAttribute('viewBox', `0 0 ${width} ${H}`);
    root.replaceChildren();
    for (let i = 0; i <= 4; i++) {
      const v = top * i / 4;
      if (whole && !Number.isInteger(v)) continue;
      root.append(
        svg('line', { class: 'grid', x1: LEFT, x2: width - RIGHT, y1: y(v), y2: y(v) }),
        svg('text', { x: LEFT - 8, y: y(v) + 4, 'text-anchor': 'end' }, compact.format(v)));
    }
    const days = (to - from) / 86400;
    const label = new Intl.DateTimeFormat(undefined, days <= 2
      ? { hour: 'numeric', minute: '2-digit' } : { month: 'short', day: 'numeric' });
    const ticks = width < 500 ? 3 : 6;
    for (let i = 0; i <= ticks; i++) {
      const t = from + (to - from) * i / ticks;
      const anchor = i === 0 ? 'start' : i === ticks ? 'end' : 'middle';
      root.append(svg('text', { x: x(t), y: H - 4, 'text-anchor': anchor }, label.format(t * 1000)));
    }
    let path = '', previous = null;
    known.forEach((p, i) => {
      const joined = previous && p.t - previous.t <= maxGap && !points.some(
        q => q.y === null && q.t > previous.t && q.t < p.t);
      path += `${joined ? 'L' : 'M'}${x(p.t).toFixed(1)} ${y(p.y).toFixed(1)}`;
      // A lone sample has no line, so give it a dot.
      const next = known[i + 1];
      if (!joined && (!next || next.t - p.t > maxGap)) path += 'h0.01';
      previous = p;
    });
    root.append(svg('path', { class: 'line', d: path }));
    marks = svg('g');
    root.append(marks);
    if (!known.length) {
      root.append(svg('text', { x: width / 2, y: H / 2, 'text-anchor': 'middle' }, 'No data for this period yet'));
    }
  }

  let current = -1;
  function show(index) {
    current = index;
    marks.replaceChildren();
    tip.hidden = index < 0;
    if (index < 0) return;
    const p = known[index];
    marks.append(
      svg('line', { class: 'cross', x1: x(p.t), x2: x(p.t), y1: TOP, y2: H - BOTTOM }),
      svg('circle', { class: 'dot', cx: x(p.t), cy: y(p.y), r: 5 }));
    const value = document.createElement('b');
    value.textContent = p.tip[0];
    const when = document.createElement('span');
    when.className = 'muted';
    when.textContent = `${p.tip[1]} · ${new Date(p.t * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}`;
    tip.replaceChildren(value, when);
    const left = x(p.t) + 12;
    tip.style.left = `${left + tip.offsetWidth > width ? Math.max(0, x(p.t) - 12 - tip.offsetWidth) : left}px`;
  }
  root.addEventListener('pointermove', e => {
    if (!known.length) return;
    const px = e.clientX - root.getBoundingClientRect().left;
    let best = 0;
    known.forEach((p, i) => { if (Math.abs(x(p.t) - px) < Math.abs(x(known[best].t) - px)) best = i; });
    show(best);
  });
  root.addEventListener('pointerleave', () => show(-1));
  root.addEventListener('blur', () => show(-1));
  root.addEventListener('focus', () => { if (known.length && current < 0) show(known.length - 1); });
  root.addEventListener('keydown', e => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (!step || !known.length) return;
    e.preventDefault();
    show(Math.min(known.length - 1, Math.max(0, current + step)));
  });
  new ResizeObserver(() => { if (box.clientWidth !== width) { draw(); tip.hidden = true; } }).observe(box);
  return box;
}
