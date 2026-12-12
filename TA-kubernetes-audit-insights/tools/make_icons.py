#!/usr/bin/env python3
"""Draw the add-on icons (36/72 px, light and alt) into package/static. Needs Pillow.
An original design (audit list under a magnifier); it deliberately uses no Kubernetes logo."""
import os
from PIL import Image, ImageDraw

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STATIC = os.path.join(ROOT, "package", "static")


def icon(size, bg, fg):
    s = 8
    n = size * s
    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, n - 1, n - 1], radius=n // 5, fill=bg)
    w = max(2, n // 16)
    for i, length in enumerate((0.50, 0.38, 0.46)):
        y = n * (0.26 + i * 0.16)
        d.ellipse([n * 0.14 - w, y - w, n * 0.14 + w, y + w], fill=fg)
        d.line([(n * 0.24, y), (n * (0.24 + length), y)], fill=fg, width=w)
    cx, cy, r = n * 0.62, n * 0.64, n * 0.17
    d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=fg, width=w)
    d.line([(cx + r * 0.7, cy + r * 0.7), (n * 0.88, n * 0.90)], fill=fg, width=int(w * 1.5))
    return img.resize((size, size), Image.LANCZOS)


if __name__ == "__main__":
    os.makedirs(STATIC, exist_ok=True)
    blue, white = (50, 108, 229, 255), (255, 255, 255, 255)
    for name, size, bg, fg in (("appIcon.png", 36, blue, white), ("appIcon_2x.png", 72, blue, white),
                               ("appIconAlt.png", 36, white, blue), ("appIconAlt_2x.png", 72, white, blue)):
        icon(size, bg, fg).save(os.path.join(STATIC, name))
