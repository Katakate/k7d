"""Build the k7d brand kit: SVG masters (wordmark as outlines) per layout x variant."""
import math, sys, pathlib
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.boundsPen import BoundsPen

OUT = pathlib.Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
FONT = "/usr/share/fonts/opentype/inter/InterDisplay-Bold.otf"
WORD, TRACK = "k7d", -0.02          # tracking in em

INK, COPY = "#0F5E57", "#10B981"    # deep teal (source + lines), emerald (copies)
VARIANTS = {                         # name: (ink, copy, word)
    "color": (INK, COPY, INK),       # on light backgrounds
    "dark":  ("#E6FFFA", "#34D399", "#E6FFFA"),  # color, for dark backgrounds
    "black": ("#111111", "#111111", "#111111"),
    "white": ("#FFFFFF", "#FFFFFF", "#FFFFFF"),
}

def _hept(cx, cy, r):
    """Regular heptagon, vertex up."""
    return [(cx + r * math.cos(math.radians(90 + k * 360 / 7)),
             cy - r * math.sin(math.radians(90 + k * 360 / 7))) for k in range(7)]

def _d(pts):
    return "M" + " L".join(f"{x:.2f} {y:.2f}" for x, y in pts) + "Z"

def _ff(cx, cy, s):
    """Fast-forward (two arrows), black: used as a cut-out in a mask."""
    w, h = 9 * s, 13 * s
    out = ""
    for o in (-w / 2 + 0.6 * s, w / 2 + 0.6 * s):
        tri = [(cx + o - w / 2, cy - h / 2), (cx + o - w / 2, cy + h / 2), (cx + o + w / 2, cy)]
        out += (f'<path d="{_d(tri)}" fill="#000" stroke="#000" stroke-width="{2 * s:.2f}" '
                'stroke-linejoin="round"/>')
    return out

def _rollback(cx, cy, s, c):
    """Counter-clockwise arrow (rollback): a 290-degree ring, gap at the top,
    arrowhead on the open end."""
    r, sweep, a0 = 7 * s, 290, 125
    pts = [(cx + r * math.cos(math.radians(a0 + sweep * k / 40)),
            cy - r * math.sin(math.radians(a0 + sweep * k / 40))) for k in range(41)]
    ae = math.radians(a0 + sweep)
    ex, ey = pts[-1]
    tx, ty = -math.sin(ae), -math.cos(ae)      # direction of travel
    nx, ny = math.cos(ae), -math.sin(ae)       # outward radial
    head = [(ex + tx * 4.6 * s, ey + ty * 4.6 * s), (ex + nx * 3.8 * s, ey + ny * 3.8 * s),
            (ex - nx * 3.8 * s, ey - ny * 3.8 * s)]
    line = "M" + " L".join(f"{x:.2f} {y:.2f}" for x, y in pts[:-3])
    return (f'<path d="{line}" fill="none" stroke="{c}" stroke-width="{3.2 * s:.2f}" '
            'stroke-linecap="round" stroke-linejoin="round"/>'
            f'<path d="{_d(head)}" fill="{c}" stroke="{c}" stroke-width="{1.2 * s:.2f}" stroke-linejoin="round"/>')

# Source heptagon (outline, back) and its copy (filled, front).
SRC, SRC_R, SRC_W = (22, 22.5), 17.5, 4.5
CPY, CPY_R, CPY_W = (41.5, 41.5), 18.5, 3.0
GAP = 6        # cut around the copy where it overlaps the source

def icon(ink, copy):
    """64x64 mark: the source (outline, with a rollback arrow) and its copy
    (filled, with fast-forward cut out). Snapshot, rollback, fork, fast-forward.
    Cut-outs are SVG masks, so arrows and the gap are real holes on any background."""
    back, front = _hept(*SRC, SRC_R), _hept(*CPY, CPY_R)
    m = 'maskUnits="userSpaceOnUse" x="0" y="0" width="64" height="64"'
    return (f'<defs><mask id="k7d-src" {m}><rect width="64" height="64" fill="#fff"/>'
            f'<path d="{_d(front)}" fill="#000" stroke="#000" stroke-width="{GAP}" stroke-linejoin="round"/></mask>'
            f'<mask id="k7d-cpy" {m}><rect width="64" height="64" fill="#fff"/>{_ff(CPY[0], CPY[1] + 0.3, 0.95)}</mask></defs>'
            f'<g mask="url(#k7d-src)"><path d="{_d(back)}" fill="none" stroke="{ink}" stroke-width="{SRC_W}" '
            f'stroke-linejoin="round"/>{_rollback(SRC[0] - 0.5, SRC[1] + 0.5, 0.82, ink)}</g>'
            f'<path d="{_d(front)}" fill="{copy}" stroke="{copy}" stroke-width="{CPY_W}" stroke-linejoin="round" '
            'mask="url(#k7d-cpy)"/>')

_b, _f = _hept(*SRC, SRC_R + SRC_W / 2), _hept(*CPY, CPY_R + CPY_W / 2)
ICON_BOX = (min(x for x, _ in _b + _f), min(y for _, y in _b + _f),
            max(x for x, _ in _b + _f), max(y for _, y in _b + _f))  # visible bounds incl. strokes

font = TTFont(FONT); gs = font.getGlyphSet(); cmap = font.getBestCmap()
upm = font["head"].unitsPerEm
def wordmark():
    """Outlined glyph paths in font units (y up), plus their ink bounds."""
    x, parts, b = 0, [], [1e9, 1e9, -1e9, -1e9]
    for ch in WORD:
        g = cmap[ord(ch)]
        pen = SVGPathPen(gs); gs[g].draw(pen)
        bp = BoundsPen(gs); gs[g].draw(bp)
        if bp.bounds:
            x0, y0, x1, y1 = bp.bounds
            b = [min(b[0], x + x0), min(b[1], y0), max(b[2], x + x1), max(b[3], y1)]
        parts.append(f'<path transform="translate({x} 0)" d="{pen.getCommands()}"/>')
        x += gs[g].width + TRACK * upm
    return "".join(parts), b
WPATHS, WB = wordmark()

def word_group(color, x, y_base, cap_px):
    """Place the wordmark so its 'k' ascender height = cap_px, baseline at y_base."""
    s = cap_px / WB[3]
    return (f'<g fill="{color}" transform="translate({x - WB[0]*s:.3f} {y_base:.3f}) scale({s:.5f} {-s:.5f})">'
            f'{WPATHS}</g>'), (WB[2] - WB[0]) * s

def svg(w, h, body, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.2f} {h:.2f}" '
            f'width="{w:.0f}" height="{h:.0f}" role="img" aria-label="{title}"><title>{title}</title>{body}</svg>\n')

PAD = 6  # margin around the visible mark in every layout (viewBox units)
MX0, MY0, MX1, MY1 = ICON_BOX
MW, MH = MX1 - MX0, MY1 - MY0
for name, (ink, copy, word) in VARIANTS.items():
    # Icon: the full 64 grid, mark centered.
    (OUT / f"k7d-icon-{name}.svg").write_text(svg(64, 64, icon(ink, copy), "k7d"))

    # Horizontal: mark at left; wordmark ascender = 62% of mark height,
    # vertically centered on the mark; gap = 1/3 of mark height.
    cap = MH * 0.62
    gap = MH / 3
    x_word = PAD + MW + gap
    base = MY0 + (MH + cap) / 2
    wg, ww = word_group(word, x_word, base - MY0 + PAD, cap)
    W, H = x_word + ww + PAD, MH + 2 * PAD
    body = f'<g transform="translate({PAD - MX0} {PAD - MY0})">{icon(ink, copy)}</g>{wg}'
    (OUT / f"k7d-horizontal-{name}.svg").write_text(svg(W, H, body, "k7d"))

    # Stacked: mark on top, wordmark centered below, gap = 22% of mark height.
    cap_s = MH * 0.42
    _, ws = word_group(word, 0, 0, cap_s)
    W = max(MW, ws) + 2 * PAD
    y_word = PAD + MH + MH * 0.22 + cap_s
    wg, _ = word_group(word, (W - ws) / 2, y_word, cap_s)
    H = y_word + PAD
    body = f'<g transform="translate({(W - MW) / 2 - MX0:.3f} {PAD - MY0})">{icon(ink, copy)}</g>{wg}'
    (OUT / f"k7d-stacked-{name}.svg").write_text(svg(W, H, body, "k7d"))
# App-icon tile: the dark mark on a rounded dark square. For favicons, tab icons
# and avatars that must work on both light and dark backgrounds.
TILE_BG = "#0B1220"
ink, copy, _ = VARIANTS["dark"]
k = 0.78
(OUT / "k7d-tile.svg").write_text(svg(64, 64,
    f'<rect width="64" height="64" rx="14" fill="{TILE_BG}"/>'
    f'<g transform="translate({32 - k * (ICON_BOX[0] + ICON_BOX[2]) / 2:.3f} {32 - k * (ICON_BOX[1] + ICON_BOX[3]) / 2:.3f}) scale({k})">'
    f'{icon(ink, copy)}</g>', "k7d"))
print("ok", sorted(p.name for p in OUT.iterdir()))
