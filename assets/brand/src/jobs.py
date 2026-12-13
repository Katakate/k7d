"""Write the PNG export job list (and the social-preview page) for export.js.

    python3 jobs.py <brand_dir> <work_dir>   # brand_dir = assets/brand
"""
import json
import pathlib
import sys

B, W = (pathlib.Path(a).resolve() for a in sys.argv[1:3])
(B / "png").mkdir(parents=True, exist_ok=True)
W.mkdir(parents=True, exist_ok=True)
jobs = []
for v in ("color", "dark", "black", "white"):
    for h in (64, 128, 256, 512, 1024):
        jobs.append({"svg": str(B / f"svg/k7d-icon-{v}.svg"), "out": str(B / f"png/k7d-icon-{v}-{h}.png"), "h": h})
    for h in (64, 128, 256):
        jobs.append({"svg": str(B / f"svg/k7d-horizontal-{v}.svg"), "out": str(B / f"png/k7d-horizontal-{v}-{h}.png"), "h": h})
    for h in (256, 512):
        jobs.append({"svg": str(B / f"svg/k7d-stacked-{v}.svg"), "out": str(B / f"png/k7d-stacked-{v}-{h}.png"), "h": h})
for h in (64, 128, 180, 256, 512):
    jobs.append({"svg": str(B / "svg/k7d-tile.svg"), "out": str(B / f"png/k7d-tile-{h}.png"), "h": h})
for h in (16, 32, 48, 180, 192):
    jobs.append({"svg": str(B / "svg/k7d-icon-color.svg"), "out": str(B / f"png/k7d-favicon-{h}.png"), "h": h})

social = W / "social.html"
social.write_text(f"""<!doctype html><meta charset="utf-8"><body style="margin:0;width:1280px;height:640px;background:#0B1220;
display:flex;flex-direction:column;align-items:center;justify-content:center;gap:38px;font-family:Inter,sans-serif">
<img src="file://{B}/svg/k7d-horizontal-dark.svg" style="height:190px">
<div style="color:#CDEFE6;font-size:44px;font-weight:600;letter-spacing:-0.5px">Sandboxed Kubernetes clusters</div>
<div style="color:#7FA39B;font-size:30px;margin-top:-14px">Fork · Rewind · Fast-forward</div></body>""")
jobs.append({"html": str(social), "out": str(B / "png/k7d-social-1280x640.png"), "w": 1280, "h": 640})
(W / "jobs.json").write_text(json.dumps(jobs))
print(f"{len(jobs)} jobs -> {W / 'jobs.json'}")
