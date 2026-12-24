"""Draws assets/icon.png (an envelope with a terminal prompt). Run: python3 assets/make_icon.py"""
from pathlib import Path
from PIL import Image, ImageDraw

S = 1024  # drawn large, then scaled down for smooth edges
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))

# Background: rounded square with a top-to-bottom gradient.
top, bottom = (46, 64, 92), (18, 24, 34)
grad = Image.new("RGBA", (S, S))
gd = ImageDraw.Draw(grad)
for y in range(S):
    t = y / (S - 1)
    gd.line([(0, y), (S, y)], fill=tuple(round(a + (b - a) * t) for a, b in zip(top, bottom)) + (255,))
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).rounded_rectangle([32, 32, S - 32, S - 32], radius=210, fill=255)
img.paste(grad, (0, 0), mask)
d = ImageDraw.Draw(img)

# Envelope.
d.rounded_rectangle([150, 270, 874, 754], radius=56, fill=(236, 242, 250, 255))
d.line([(182, 318), (512, 566), (842, 318)], fill=(96, 132, 178, 255), width=40, joint="curve")

# Terminal prompt badge.
cx, cy = 744, 712
d.ellipse([cx - 196, cy - 196, cx + 196, cy + 196], fill=(18, 24, 34, 255))
d.ellipse([cx - 160, cy - 160, cx + 160, cy + 160], fill=(61, 214, 126, 255))
ink = (12, 44, 26, 255)
d.line([(cx - 84, cy - 70), (cx - 8, cy), (cx - 84, cy + 70)], fill=ink, width=42, joint="curve")
for x, y in [(cx - 84, cy - 70), (cx - 84, cy + 70)]:
    d.ellipse([x - 21, y - 21, x + 21, y + 21], fill=ink)
d.rounded_rectangle([cx + 14, cy + 50, cx + 100, cy + 92], radius=20, fill=ink)

out = Path(__file__).with_name("icon.png")
img.resize((256, 256), Image.LANCZOS).save(out)
print("wrote", out)
