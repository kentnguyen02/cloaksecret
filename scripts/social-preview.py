"""Render the GitHub social preview card for Cloak.

Deterministic, local, no network. Uses the shipped shield icon and Segoe UI so
the card can be regenerated identically after any rebrand.

    python scripts/social-preview.py
    -> assets/social-preview.png   (1280x640, GitHub's recommended size)
"""

import pathlib
import sys

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
ICON = ROOT / "assets" / "cloak-shield.ico"
OUT = ROOT / "assets" / "social-preview.png"

W, H = 1280, 640
BG_TOP = (10, 15, 28)
BG_BOTTOM = (4, 9, 23)
ACCENT = (212, 175, 55)  # mirror gold, matches the product mark
TITLE = (243, 246, 252)
BODY = (150, 162, 184)

BOLD = "C:/Windows/Fonts/segoeuib.ttf"
REG = "C:/Windows/Fonts/segoeui.ttf"


def vertical_gradient(size, top, bottom):
    w, h = size
    img = Image.new("RGB", (1, h))
    px = img.load()
    for y in range(h):
        t = y / max(h - 1, 1)
        px[0, y] = tuple(round(top[i] + (bottom[i] - top[i]) * t) for i in range(3))
    return img.resize((w, h), Image.BILINEAR)


def glow(size, center, radius, color, alpha):
    layer = Image.new("RGBA", size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    cx, cy = center
    draw.ellipse([cx - radius, cy - radius, cx + radius, cy + radius],
                 fill=color + (alpha,))
    return layer.filter(ImageFilter.GaussianBlur(radius // 2))


def main():
    if not ICON.exists():
        sys.exit(f"missing icon: {ICON}")

    card = vertical_gradient((W, H), BG_TOP, BG_BOTTOM).convert("RGBA")
    card = Image.alpha_composite(card, glow((W, H), (250, 250), 330, ACCENT, 26))
    card = Image.alpha_composite(card, glow((W, H), (1120, 470), 260, (60, 110, 220), 22))
    draw = ImageDraw.Draw(card)

    # hairline frame
    draw.rectangle([0, 0, W - 1, H - 1], outline=(28, 36, 54), width=2)

    # product mark
    icon = Image.open(ICON).convert("RGBA")
    icon = icon.resize((132, 132), Image.LANCZOS)
    card.alpha_composite(icon, (96, 100))

    # dashboard panel on the right: shows the real product, fills the dead zone.
    # Trim the caption strip off the source so the frame has even padding inside the card.
    shot = Image.open(ROOT / "assets" / "dashboard.png").convert("RGB")
    shot = shot.crop((0, 0, shot.width, shot.height - 38))
    shot_w = 610
    shot = shot.resize((shot_w, round(shot.height * shot_w / shot.width)), Image.LANCZOS)
    radius = 18

    shadow = Image.new("RGBA", (shot_w + 80, shot.height + 80), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle(
        [40, 40, 40 + shot_w, 40 + shot.height], radius=radius, fill=(0, 0, 0, 170))
    shadow = shadow.filter(ImageFilter.GaussianBlur(18))
    shot_x, shot_y = 596, (H - shot.height) // 2
    card.alpha_composite(shadow, (shot_x - 40, shot_y - 40))

    mask = Image.new("L", shot.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, shot_w, shot.height], radius=radius, fill=255)
    card.paste(shot, (shot_x, shot_y), mask)
    ImageDraw.Draw(card).rounded_rectangle(
        [shot_x, shot_y, shot_x + shot_w, shot_y + shot.height],
        radius=radius, outline=(44, 54, 78), width=2)

    title_font = ImageFont.truetype(BOLD, 86)
    sub_font = ImageFont.truetype(REG, 30)
    kicker_font = ImageFont.truetype(BOLD, 24)

    draw.text((96, 268), "Cloak", font=title_font, fill=TITLE)

    # measure the wordmark so the gold rule sits exactly under it
    tw = draw.textlength("Cloak", font=title_font)
    draw.rectangle([96, 372, 96 + int(tw), 378], fill=ACCENT)

    draw.text((96, 408), "Keep API keys out of AI app configs", font=sub_font, fill=BODY)
    draw.text((96, 450), "on Windows", font=sub_font, fill=BODY)

    draw.text((96, 552), "LOCAL  ENCRYPTED  VAULT", font=kicker_font, fill=ACCENT)
    draw.text((96 + 372, 552), "·", font=kicker_font, fill=(70, 84, 110))
    draw.text((96 + 396, 552), "PROXY-ROUTED KEYS", font=kicker_font, fill=(120, 136, 164))

    card.convert("RGB").save(OUT, "PNG", optimize=True)
    print(f"wrote {OUT.relative_to(ROOT)}  {OUT.stat().st_size // 1024} KB  {W}x{H}")


if __name__ == "__main__":
    main()
