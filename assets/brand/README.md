# k7d brand

![k7d](png/k7d-horizontal-color-128.png)

## The mark

Two heptagons: the source (deep teal outline, back) and its copy
(emerald, filled, front). The source carries a rollback arrow, the copy a
fast-forward cut out of it: snapshot, roll back, fork, run ahead. That is
what k7d does: copy a running VM or cluster while it runs, every copy
starting from the same state, roll back to any checkpoint, and compress
the waiting by owning the guest clock. Heptagons nod to k7 and the
Kubernetes heptagon without reusing either.

The overlap, the arrows and the fast-forward are real cut-outs (SVG
masks), so the mark works on any background and in one color. Keep the
gap between the two heptagons visible. Geometry lives in `icon()` in
`src/build.py` (`SRC*`, `CPY*`, `GAP`).

## Files

| Layout | Use it for | SVG (master) | PNG |
|---|---|---|---|
| Icon | favicons, avatars, small spaces, the CNCF landscape | `svg/k7d-icon-*.svg` | `png/k7d-icon-*-{64,128,256,512,1024}.png` |
| Horizontal | README headers, docs navbar, slides | `svg/k7d-horizontal-*.svg` | `png/k7d-horizontal-*-{64,128,256}.png` (height) |
| Stacked | square-ish spaces, stickers, title slides | `svg/k7d-stacked-*.svg` | `png/k7d-stacked-*-{256,512}.png` (height) |
| Tile (app icon) | favicons, tab icons and avatars that must work on light **and** dark backgrounds (docs site, GitHub org) | `svg/k7d-tile.svg` | `png/k7d-tile-{64,128,180,256,512}.png` |
| Favicon | browsers, docs site | `svg/k7d-icon-color.svg` | `k7d-favicon.ico` (16/32/48), `png/k7d-favicon-{16,32,48,180,192}.png` |
| Social preview | GitHub repository social image (Settings → Social preview) | — | `png/k7d-social-1280x640.png` |

Variants (`*` above):

| Variant | Background | Colors |
|---|---|---|
| `color` | light | ink `#0F5E57`, copies `#10B981`, wordmark `#0F5E57` |
| `dark` | dark (e.g. `#0B1220`) | ink `#E6FFFA`, copies `#34D399`, wordmark `#E6FFFA` |
| `black` | light, one-color print | `#111111` |
| `white` | dark, one-color print | `#FFFFFF` |

All SVGs are flat vector: no gradients, no effects, no embedded images,
and the wordmark is converted to outlines, so nothing depends on an
installed font.

## Rules

- **Clear space:** at least the width of one copy square (14/64 of the
  icon's height) on every side.
- **Minimum size:** icon 16 px; horizontal lockup 24 px tall.
- **Do not** recolor outside the four variants, add glow, shadows,
  gradients or outlines, rotate or stretch it, put the wordmark inside the
  icon, or place it on a busy photo.
- **k7 family:** k7 keeps its orange; k7d is emerald and teal. Do not mix
  the two palettes in one mark.

## Typography

Wordmark: **Inter Display Bold**, tracking −2%, outlined. Inter is by
Rasmus Andersson and licensed under the SIL Open Font License 1.1; the
outlined glyphs are used as artwork. Use Inter for any text set next to
the logo.

## Regenerate

```bash
# fonttools pinned; Playwright and Chromium as in the dev container; ImageMagick for the .ico
python3 -m venv /tmp/k7d-brand && /tmp/k7d-brand/bin/pip install fonttools==4.55.3
/tmp/k7d-brand/bin/python src/build.py svg          # SVG masters (needs InterDisplay-Bold.otf)
python3 src/jobs.py . /tmp/k7d-brand-work          # PNG job list + social page
node src/export.js /tmp/k7d-brand-work/jobs.json   # PNGs (fails loudly if an image does not load)
cd png && convert k7d-favicon-16.png k7d-favicon-32.png k7d-favicon-48.png ../k7d-favicon.ico
```

`src/build.py` reads `/usr/share/fonts/opentype/inter/InterDisplay-Bold.otf`;
edit `FONT` if Inter lives elsewhere. The geometry of the mark is in
`icon()` in the same file.
