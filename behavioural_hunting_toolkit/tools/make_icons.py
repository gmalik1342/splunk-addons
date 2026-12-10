#!/usr/bin/env python3
"""Draw the app icons (36/72 px, light and alt) into package/static. Needs Pillow."""
import os
from PIL import Image, ImageDraw

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STATIC = os.path.join(ROOT, "package", "static")


def icon(size, bg, fg):
    s = 8  # draw large, then downsample for smooth edges
    n = size * s
    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, n - 1, n - 1], radius=n // 5, fill=bg)
    # magnifying glass over a pulse line: behaviour + hunting
    w = max(2, n // 14)
    pts = [(n * 0.10, n * 0.58), (n * 0.30, n * 0.58), (n * 0.38, n * 0.40), (n * 0.48, n * 0.74),
           (n * 0.56, n * 0.50), (n * 0.64, n * 0.58)]
    d.line(pts, fill=fg, width=w, joint="curve")
    cx, cy, r = n * 0.50, n * 0.54, n * 0.27
    d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=fg, width=w)
    d.line([(cx + r * 0.72, cy + r * 0.72), (n * 0.90, n * 0.90)], fill=fg, width=int(w * 1.6))
    return img.resize((size, size), Image.LANCZOS)


if __name__ == "__main__":
    os.makedirs(STATIC, exist_ok=True)
    for name, size, bg, fg in (("appIcon.png", 36, (31, 92, 74, 255), (255, 255, 255, 255)),
                               ("appIcon_2x.png", 72, (31, 92, 74, 255), (255, 255, 255, 255)),
                               ("appIconAlt.png", 36, (255, 255, 255, 255), (31, 92, 74, 255)),
                               ("appIconAlt_2x.png", 72, (255, 255, 255, 255), (31, 92, 74, 255))):
        icon(size, bg, fg).save(os.path.join(STATIC, name), optimize=True)
