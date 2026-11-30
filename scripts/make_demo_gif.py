"""Joins docs/screenshots/demo-*.png into docs/demo.gif, in file-name order.

uv run --with pillow python scripts/make_demo_gif.py
"""

from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
FRAMES = sorted((ROOT / "docs" / "screenshots").glob("demo-*.png"))
WIDTH = 960  # README width; full-size frames make a GIF of several MB
SECONDS_PER_FRAME = 2.5

if not FRAMES:
    raise SystemExit("no docs/screenshots/demo-*.png; record them first (see e2e/demo.spec.ts)")

images = []
for path in FRAMES:
    with Image.open(path) as img:
        img = img.convert("RGB")
        img = img.resize((WIDTH, round(img.height * WIDTH / img.width)), Image.LANCZOS)
        images.append(img.quantize(colors=128, method=Image.Quantize.MEDIANCUT))

out = ROOT / "docs" / "demo.gif"
images[0].save(
    out,
    save_all=True,
    append_images=images[1:],
    duration=int(SECONDS_PER_FRAME * 1000),
    loop=0,
    optimize=True,
)
print(f"{out.relative_to(ROOT)}: {len(images)} frames, {out.stat().st_size / 1024:.0f} KB")
