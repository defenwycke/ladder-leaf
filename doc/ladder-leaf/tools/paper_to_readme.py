#!/usr/bin/env python3
"""Generate the repository README.md from the paper (design_sheet_a4.html).

Inline SVG figures are rendered to doc/ladder-leaf/fig/figN.png with headless Chromium
(path in $CHROME). Run from the repository root:  python3 doc/ladder-leaf/tools/paper_to_readme.py
"""
import os, re, subprocess, sys
from bs4 import BeautifulSoup, NavigableString

DOC = 'doc/ladder-leaf'
SRC = f'{DOC}/design_sheet_a4.html'
CHROME = os.environ.get('CHROME', os.path.expanduser('~/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome'))

html = open(SRC).read()
soup = BeautifulSoup(html, 'html.parser')
style = soup.find('style').string or ''
page = soup.select_one('.page')

def esc(t):
    return t.replace('|', '\\|')

def inline(node):
    out = []
    for c in node.children:
        if isinstance(c, NavigableString):
            out.append(re.sub(r'\s+', ' ', str(c)))
            continue
        n = c.name
        inner = inline(c)
        if n in ('b', 'strong'):
            out.append(f'**{inner.strip()}**' if inner.strip() else inner)
        elif n in ('i', 'em'):
            out.append(f'*{inner.strip()}*' if inner.strip() else inner)
        elif n == 'code':
            out.append(f'`{c.get_text()}`')
        elif n == 'a':
            out.append(f'[{inner.strip()}]({c.get("href")})')
        elif n == 'br':
            out.append('<br>')
        elif n == 'sup':
            out.append(f'<sup>{inner}</sup>')
        elif n == 'sub':
            out.append(f'<sub>{inner}</sub>')
        elif n == 'span' and 'no' in (c.get('class') or []):
            out.append(inner.strip() + ' ')
        else:
            out.append(inner)
    return ''.join(out)

def table(t):
    rows = t.find_all('tr')
    lines = []
    for i, r in enumerate(rows):
        cells = [esc(inline(c).strip()) for c in r.find_all(['th', 'td'])]
        lines.append('| ' + ' | '.join(cells) + ' |')
        if i == 0:
            lines.append('|' + '---|' * len(cells))
    cap = t.find('caption')
    pre = [inline(cap).strip(), ''] if cap else []
    return '\n'.join(pre + lines)

fig_n = 0
def render_svg(svg):
    global fig_n
    fig_n += 1
    os.makedirs(f'{DOC}/fig', exist_ok=True)
    vb = [float(x) for x in (svg.get('viewBox') or svg.get('viewbox')).split()]
    w = 1000; h = int(w * vb[3] / vb[2]) + 4
    tmp = f'{DOC}/fig/_tmp.html'
    open(tmp, 'w').write(f'<!DOCTYPE html><html><head><meta charset="utf-8"><style>{style}\nbody{{margin:0;background:#fff}}svg{{width:{w}px;height:auto;display:block}}</style></head><body>{svg}</body></html>')
    out = f'{DOC}/fig/fig{fig_n}.png'
    subprocess.run([CHROME, '--headless', '--no-sandbox', '--disable-gpu', '--hide-scrollbars',
                    '--force-device-scale-factor=2', f'--window-size={w},{h}', f'--screenshot={os.path.abspath(out)}',
                    'file://' + os.path.abspath(tmp)], check=True, capture_output=True)
    os.remove(tmp)
    return f'doc/ladder-leaf/fig/fig{fig_n}.png'

def block(el):
    n = el.name
    cls = el.get('class') or []
    if n is None:
        return ''
    if n == 'p' and 'title' in cls:
        return '# ' + el.get_text(' ', strip=True)
    if n == 'p' and ('author' in cls or 'date' in cls):
        return inline(el).strip()
    if n in ('h2', 'h3', 'h4'):
        return {'h2': '## ', 'h3': '### ', 'h4': '#### '}[n] + inline(el).strip()
    if n == 'p':
        t = inline(el).strip()
        return t
    if n in ('ol', 'ul'):
        out = []
        for i, li in enumerate(el.find_all('li', recursive=False), 1):
            mark = f'{i}.' if n == 'ol' else '-'
            out.append(f'{mark} ' + inline(li).strip())
        return '\n'.join(out)
    if n == 'table':
        return table(el)
    if n == 'pre':
        return '```\n' + el.get_text().strip('\n') + '\n```'
    if n == 'figure':
        parts = []
        for c in el.children:
            if getattr(c, 'name', None) == 'svg':
                lab = c.get('aria-label', 'Figure')
                parts.append(f'![{lab}]({render_svg(c)})')
            elif getattr(c, 'name', None) == 'img':
                src = c.get('src')
                parts.append(f'![{c.get("alt", "")}](doc/ladder-leaf/{src})')
            elif getattr(c, 'name', None) == 'figcaption':
                parts.append('<sub>' + inline(c).strip() + '</sub>')
            elif getattr(c, 'name', None) in ('div', 'table'):
                parts.append(block(c))
        return '\n\n'.join(p for p in parts if p)
    if n == 'div' and 'grammar' in cls:
        for sup in el.find_all('sup'):
            sup.replace_with('^' + sup.get_text())
        return '```\n' + el.get_text().strip('\n') + '\n```'
    if n == 'div' and any(isinstance(c, NavigableString) and c.strip() for c in el.children):
        t = inline(el).strip()
        t = re.sub(r'^\*\*Abstract\*\*\s*', '**Abstract.** ', t)
        return '\n'.join('> ' + l for l in t.split('\n'))
    if n == 'div':
        if 'abstract' in cls or 'parts' in cls or not cls or 'box' in cls:
            inner = '\n\n'.join(x for x in (block(c) for c in el.children if getattr(c, 'name', None)) if x)
            if 'abstract' in cls or 'parts' in cls or 'box' in cls:
                return '\n'.join('> ' + l if l else '>' for l in inner.split('\n'))
            return inner
        return '\n\n'.join(x for x in (block(c) for c in el.children if getattr(c, 'name', None)) if x)
    if n == 'svg':
        return f'![{el.get("aria-label", "Figure")}]({render_svg(el)})'
    return inline(el).strip()

out = []
for el in page.children:
    if getattr(el, 'name', None):
        b = block(el)
        if b:
            out.append(b)
    if getattr(el, 'name', None) == 'p' and 'date' in (el.get('class') or []):
        out.append('**Read the paper:** [online](https://defenwycke.github.io/ladder-leaf/) · '
                   '[PDF](https://defenwycke.github.io/ladder-leaf/ladder_leaf.pdf) · '
                   'code, build and test: [doc/ladder-leaf/README.md](doc/ladder-leaf/README.md)\n\n'
                   '*This README is generated from the paper by `doc/ladder-leaf/tools/paper_to_readme.py`. '
                   'Regtest prototype on a Bitcoin Core v32.1 fork; not for real funds. '
                   "Bitcoin Core's own README is at [doc/README-bitcoin-core.md](doc/README-bitcoin-core.md).*")
md = '\n\n'.join(out)
md = re.sub(r'\n{3,}', '\n\n', md).strip() + '\n'
open('README.md', 'w').write(md)
print(f'README.md: {len(md.split())} words, {fig_n} rendered figures')
