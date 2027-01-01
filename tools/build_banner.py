"""Build the README banner: docs/banner.svg (animated) and docs/banner-still.svg.

    pip install fonttools brotli
    python tools/build_banner.py

Text becomes outlines because GitHub blocks fonts inside images. Every element's
resting style is the finished frame, so leaving out the animation gives the still
version, which the README serves to people who have reduced motion switched on. The code, findings and score
match what `quantumsafe scan` reports for CODE below.
"""
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = Path(__file__).resolve().parent.parent
FONTS = ROOT / "frontend" / "fonts"
W, H = 1000, 330
LOOP = 12.0                       # seconds
START, END = 1.0, 4.6             # when the scan line enters and leaves the code

CODE = [
    'def issue(data):',
    '    key = RSA.generate(2048)',
    '    sig = ECC.generate(curve="P-256")',
    '    tag = hashlib.md5(data)',
    '    return key, sig, tag',
]
HITS = [(1, "RSA", "ML-KEM"), (2, "ECC", "ML-DSA"), (3, "md5", "SHA3-256")]
KEYWORDS, STRINGS = ("def", "return"), ('"P-256"',)

TEXT, MUTED, ACCENT, HI = "#e6edf3", "#9aa4b0", "#5b73e8", "#8ea0f2"
RED, GREEN, AMBER = "#ff7b72", "#56d364", "#d29922"


class Face:
    def __init__(self, file, weight):
        self.font = instantiateVariableFont(TTFont(FONTS / file), {"wght": weight})
        self.glyphs, self.cmap = self.font.getGlyphSet(), self.font.getBestCmap()
        self.upm = self.font["head"].unitsPerEm
        self.id = f"{file[0]}{weight}"

    def width(self, text, size, track=0.0):
        return sum(self.glyphs[self.cmap[ord(c)]].width * size / self.upm + track for c in text)


INTER_BOLD, INTER = Face("inter-latin.woff2", 750), Face("inter-latin.woff2", 450)
INTER_SEMI = Face("inter-latin.woff2", 620)
MONO, MONO_BOLD = Face("jetbrains-mono-latin.woff2", 450), Face("jetbrains-mono-latin.woff2", 700)
defs, css = {}, []


def text(face, value, x, y, size, fill, track=0.0):
    """Outlined text with its baseline at (x, y)."""
    scale, out = size / face.upm, []
    for c in value:
        glyph = face.glyphs[face.cmap[ord(c)]]
        if c != " ":
            key = f"{face.id}-{ord(c)}"
            if key not in defs:
                pen = SVGPathPen(face.glyphs, ntos=lambda v: f"{v:.0f}")
                glyph.draw(pen)
                defs[key] = f'<path id="{key}" d="{pen.getCommands()}"/>'
            out.append(f'<use href="#{key}" x="{(x / scale):.0f}"/>')
        x += glyph.width * scale + track
    return f'<g fill="{fill}" transform="translate(0 {y}) scale({scale:.5f} {-scale:.5f})">{"".join(out)}</g>'


def pct(seconds):
    return f"{100 * seconds / LOOP:.2f}%"


def animate(name, frames, ease="cubic-bezier(.2,.7,.2,1)"):
    """Add a looping animation; frames is [(seconds, css), ...]."""
    body = "".join(f"{pct(t)}{{{style}}}" for t, style in frames)
    css.append(f"@keyframes {name}{{{body}}}.{name}{{animation:{name} {LOOP:g}s {ease} infinite}}")


def appear(name, at, hidden, shown, took=0.5):
    """Hidden until `at`, shown until the loop resets."""
    animate(name, [(0, hidden), (at, hidden), (at + took, shown), (LOOP - 0.9, shown), (LOOP - 0.2, hidden), (LOOP, hidden)])


# ---- code panel ----------------------------------------------------------
PX, PY, PW, PH = 474, 34, 492, 262
SIZE, LEAD, TOP = 14.5, 31, PY + 72
CX = PX + 54
CHAR = MONO.width("m", SIZE)
LAST_BASE = TOP + LEAD * (len(CODE) - 1)
BEAM_FROM, BEAM_TO = PY + 42, PY + PH - 52


def base(line):
    return TOP + LEAD * line


def reached(y):
    return START + (END - START) * (y - BEAM_FROM) / (BEAM_TO - BEAM_FROM)


panel = [
    f'<rect x="{PX}" y="{PY}" width="{PW}" height="{PH}" rx="12" fill="#10151c" stroke="#2f3744"/>',
    f'<path d="M{PX} {PY + 40.5}H{PX + PW}M{PX} {PY + PH - 50.5}H{PX + PW}" stroke="#232a34"/>',
    text(MONO, "auth.py", PX + 20, PY + 26, 13, MUTED),
]
for i, line in enumerate(CODE):
    panel.append(text(MONO, f"{i + 10}", PX + 20, base(i), 12.5, "#566070"))
    hit = next((h for h in HITS if h[0] == i), None)
    marks = [(w, HI) for w in KEYWORDS if line.strip().startswith(w)] + [(s, "#a5c8f0") for s in STRINGS if s in line]
    if hit:
        marks.append((hit[1], TEXT))
    pos = 0
    for word, colour in sorted(marks, key=lambda m: line.index(m[0])):
        at = line.index(word)
        panel.append(text(MONO, line[pos:at], CX + pos * CHAR, base(i), SIZE, "#c3ccd6"))
        if not (hit and word == hit[1]):
            panel.append(text(MONO, word, CX + at * CHAR, base(i), SIZE, colour))
        pos = at + len(word)
    panel.append(text(MONO, line[pos:], CX + pos * CHAR, base(i), SIZE, "#c3ccd6"))

for n, (i, word, fix) in enumerate(HITS):
    t, x, y = reached(base(i) - 5), CX + CODE[i].index(word) * CHAR, base(i)
    w = len(word) * CHAR
    appear(f"hit{n}", t, "opacity:0", "opacity:1", 0.3)
    css.append(f"@keyframes un{n}{{0%,{pct(t)}{{opacity:1}}{pct(t + .3)},{pct(LOOP - .9)}{{opacity:0}}{pct(LOOP - .2)},100%{{opacity:1}}}}"
               f".un{n}{{opacity:0;animation:un{n} {LOOP:g}s linear infinite}}")
    panel.append(f'<g class="un{n}">{text(MONO, word, x, y, SIZE, "#c3ccd6")}</g>')
    panel.append(f'<g class="hit{n}"><rect x="{x - 4:.1f}" y="{y - 16}" width="{w + 8:.1f}" height="22" rx="5" '
                 f'fill="#f85149" fill-opacity=".16" stroke="#f85149" stroke-opacity=".55"/>{text(MONO_BOLD, word, x, y, SIZE, RED)}</g>')
    fw = MONO_BOLD.width(fix, 12.5)
    bx = PX + PW - 18 - fw - 38
    appear(f"fix{n}", t + 0.35, "opacity:0;transform:translateX(-10px)", "opacity:1;transform:none", 0.6)
    panel.append(f'<g class="fix{n}"><rect x="{bx:.1f}" y="{y - 17}" width="{fw + 38:.1f}" height="24" rx="12" fill="#12261b" stroke="#2f7d41"/>'
                 f'<path d="M{bx + 11:.1f} {y - 5}h9m-3.5 -3.5l3.5 3.5l-3.5 3.5" fill="none" stroke="{GREEN}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>'
                 f'{text(MONO_BOLD, fix, bx + 27, y - .5, 12.5, GREEN)}</g>')

# score: 15 points per HIGH finding
FY = PY + PH - 20
panel.append(text(INTER, "Risk score", PX + 20, FY, 14, MUTED))
mx, mw = PX + 104, 222
panel.append(f'<rect x="{mx}" y="{FY - 9}" width="{mw}" height="8" rx="4" fill="#232a34"/>')
times = [reached(base(i) - 5) for i, _, _ in HITS]
steps = [(0, "transform:scaleX(0)")]
for n, t in enumerate(times):
    steps += [(t, f"transform:scaleX({n / 3:.4f})"), (t + 0.5, f"transform:scaleX({(n + 1) / 3:.4f})")]
animate("bar", steps + [(LOOP - 0.9, "transform:scaleX(1)"), (LOOP - 0.2, "transform:scaleX(0)"), (LOOP, "transform:scaleX(0)")])
css.append(f".bar{{transform-origin:{mx}px 0}}")
panel.append(f'<clipPath id="m"><rect x="{mx}" y="{FY - 9}" width="{mw}" height="8" rx="4"/></clipPath>'
             f'<g clip-path="url(#m)"><rect class="bar" x="{mx}" y="{FY - 9}" width="{mw * .45:.1f}" height="8" rx="4" fill="{AMBER}"/></g>')
bounds = [0] + times + [LOOP - 0.55]
for n, score in enumerate((0, 15, 30, 45)):
    a, b = bounds[n], bounds[n + 1]
    on, off = "opacity:1", "opacity:0"
    frames = [(0, on if n == 0 else off)]
    if n:
        frames += [(a, off), (a + 0.01, on)]
    frames += [(b, on), (b + 0.01, off), (LOOP - 0.54, on if n == 0 else off), (LOOP, on if n == 0 else off)]
    animate(f"s{n}", frames, "linear")
    label = f"{score}/100"
    rest = "" if n == 3 else ' opacity="0"'
    panel.append(f'<g class="s{n}"{rest}>{text(INTER_SEMI, label, PX + PW - 20 - INTER_SEMI.width(label, 15), FY, 15, TEXT)}</g>')
appear("band", times[-1] + 0.3, "opacity:0", "opacity:1")
panel.append(f'<g class="band">{text(INTER_SEMI, "Medium", mx + mw + 14, FY, 14, AMBER)}</g>')

# scan line
animate("beam", [(0, "opacity:0;transform:none"), (START - 0.3, "opacity:0;transform:none"), (START, "opacity:1;transform:none"),
                 (END, f"opacity:1;transform:translateY({BEAM_TO - BEAM_FROM}px)"), (END + 0.4, f"opacity:0;transform:translateY({BEAM_TO - BEAM_FROM}px)"),
                 (LOOP, f"opacity:0;transform:translateY({BEAM_TO - BEAM_FROM}px)")], "linear")
panel.append(f'<clipPath id="p"><rect x="{PX + 1}" y="{PY + 41}" width="{PW - 2}" height="{PH - 92}"/></clipPath><g clip-path="url(#p)">'
             f'<g class="beam" opacity="0"><rect x="{PX}" y="{BEAM_FROM - 60}" width="{PW}" height="60" fill="url(#trail)"/>'
             f'<rect x="{PX}" y="{BEAM_FROM - 1}" width="{PW}" height="2" fill="url(#line)"/></g></g>')

# ---- left side -----------------------------------------------------------
# The logo's corners settle onto the Q when the scan starts.
LX, LY = 42, 74
left = []
animate("focus", [(0, "transform:none"), (0.3, "transform:scale(1.14)"), (1.0, "transform:none"), (LOOP, "transform:none")])
css.append(f".focus{{transform-origin:{LX + 24}px {LY + 24}px}}")
left.append(f'<g fill="none" stroke="{HI}" stroke-linecap="round" stroke-linejoin="round"><path class="focus" stroke-width="3.2" '
            f'd="M{LX} {LY + 12}V{LY}h12M{LX + 36} {LY}h12v12M{LX + 48} {LY + 36}v12h-12M{LX + 12} {LY + 48}h-12v-12"/>'
            f'<circle cx="{LX + 23.5}" cy="{LY + 23}" r="12.5" stroke-width="4"/><path stroke-width="4" d="M{LX + 29} {LY + 29}l7.5 7.5"/></g>')
left.append(text(INTER_BOLD, "QuantumSafe", LX + 64, LY + 41, 50, TEXT, -1.3))
left.append(text(INTER, "Finds the cryptography in your code", LX, 168, 20.5, "#b3bdc8"))
x = LX + INTER.width("that ", 20.5)
left.append(text(INTER, "that", LX, 197, 20.5, "#b3bdc8"))
left.append(text(INTER_SEMI, "quantum computers will break", x, 197, 20.5, "#a9b6fb"))
cmd = "pip install quantumsafe-scan"
cw = MONO.width(cmd, 14.5)
left.append(f'<rect x="{LX + .5}" y="226.5" width="{cw + 50:.0f}" height="38" rx="8" fill="#131a2b" stroke="#35427a"/>')
left.append(text(MONO, "$", LX + 16, 250.5, 14.5, "#6f7fc9"))
left.append(text(MONO, cmd, LX + 34, 250.5, 14.5, "#c5cffc"))

style = "".join(css)
svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" aria-labelledby="t d">
<title id="t">QuantumSafe</title>
<desc id="d">A scan passes over five lines of Python, marks RSA, ECC and MD5, suggests ML-KEM, ML-DSA and SHA3-256, and gives a risk score of 45 out of 100.</desc>
<!-- Generated by tools/build_banner.py. Edit that, not this file. -->
<style>{style}</style>
<defs>
<pattern id="dots" width="25" height="25" patternUnits="userSpaceOnUse"><circle cx="12.5" cy="12.5" r="1.1" fill="{HI}"/></pattern>
<radialGradient id="glow" cx=".72" cy=".5" r=".62"><stop stop-color="{ACCENT}" stop-opacity=".22"/><stop offset="1" stop-color="{ACCENT}" stop-opacity="0"/></radialGradient>
<radialGradient id="fade" cx=".72" cy=".5" r=".6"><stop stop-color="#fff" stop-opacity=".34"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient>
<mask id="k"><rect width="{W}" height="{H}" fill="url(#fade)"/></mask>
<linearGradient id="trail" x2="0" y2="1"><stop stop-color="{ACCENT}" stop-opacity="0"/><stop offset="1" stop-color="{ACCENT}" stop-opacity=".26"/></linearGradient>
<linearGradient id="line"><stop stop-color="{HI}" stop-opacity="0"/><stop offset=".15" stop-color="{HI}"/><stop offset=".85" stop-color="{HI}"/><stop offset="1" stop-color="{HI}" stop-opacity="0"/></linearGradient>
{"".join(defs.values())}
</defs>
<rect x=".5" y=".5" width="{W - 1}" height="{H - 1}" rx="14" fill="#0d1117" stroke="#2a313c"/>
<rect width="{W}" height="{H}" rx="14" fill="url(#glow)"/><rect width="{W}" height="{H}" fill="url(#dots)" mask="url(#k)"/>
{"".join(left)}
{"".join(panel)}
</svg>
'''
(ROOT / "docs" / "banner.svg").write_text(svg, encoding="utf-8")
still = svg.replace(style, ".un0,.un1,.un2{opacity:0}")
(ROOT / "docs" / "banner-still.svg").write_text(still, encoding="utf-8")
print(f"docs/banner.svg: {len(svg) / 1024:.0f} KB")
