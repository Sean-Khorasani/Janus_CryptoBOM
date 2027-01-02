#!/usr/bin/env python3
"""Deterministically generate Janus CryptoBOM brand assets.

Outputs:
- docs/images/brand/: logo marks/wordmarks (SVG), app icons/favicon (PNG/ICO),
  social preview (1280x640), README banner (1280x400).
- website/assets/img/: the same brand assets plus hero art/screenshots used by
  the static project site.

Requires Pillow (raster composition). The generated files are committed, so CI
does not need Pillow to publish the site.
"""
from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont, ImageOps

ROOT = Path(__file__).resolve().parent.parent
BRAND = ROOT / "docs" / "images" / "brand"
WEB = ROOT / "website"
WEB_IMG = WEB / "assets" / "img"

BG = "#07130f"
BG2 = "#0c241c"
PANEL = "#0b1a15"
BORDER = "#1f4034"
TEXT = "#e6f4ee"
MUTED = "#9eb8ac"
DIM = "#6f8f80"
EMERALD = "#34d399"
EMERALD_DARK = "#11845b"
CYAN = "#22d3ee"
AMBER = "#fbbf24"
SANS = "ui-sans-serif, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"

FONT_DIRS = [
    Path("/usr/share/fonts/truetype/dejavu"),
    Path("/usr/share/fonts/truetype/liberation"),
    Path("/usr/share/fonts/truetype/lato"),
]


def find_font(candidates: list[str]) -> str:
    for directory in FONT_DIRS:
        for name in candidates:
            p = directory / name
            if p.exists():
                return str(p)
    for directory in FONT_DIRS:
        if directory.exists():
            for p in sorted(directory.glob("*.ttf")):
                return str(p)
    return ""


FONT_BOLD = find_font(["DejaVuSans-Bold.ttf", "LiberationSans-Bold.ttf"])
FONT_REG = find_font(["DejaVuSans.ttf", "LiberationSans-Regular.ttf"])
FONT_MONO = find_font(["DejaVuSansMono.ttf", "LiberationMono-Regular.ttf"])


def font(path: str, size: int) -> ImageFont.FreeTypeFont:
    if path:
        return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def hex_rgb(value: str) -> tuple[int, int, int]:
    value = value.lstrip("#")
    return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)


def lerp(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))  # type: ignore[return-value]


def vertical_gradient(w: int, h: int, top: str, bottom: str) -> Image.Image:
    c1, c2 = hex_rgb(top), hex_rgb(bottom)
    img = Image.new("RGB", (1, h))
    d = ImageDraw.Draw(img)
    for y in range(h):
        d.point((0, y), fill=lerp(c1, c2, y / max(1, h - 1)))
    return img.resize((w, h))


def horizontal_gradient(w: int, h: int, left: tuple[int, int, int, int], right: tuple[int, int, int, int]) -> Image.Image:
    img = Image.new("RGBA", (1, h))
    d = ImageDraw.Draw(img)
    for y in range(h):
        t = y / max(1, h - 1)
        d.point((0, y), fill=tuple(int(left[i] + (right[i] - left[i]) * t) for i in range(4)))  # type: ignore[arg-type]
    return img.resize((w, h))


HEX_VERTS = [(128, 34), (207, 80), (207, 176), (128, 222), (49, 176), (49, 80)]


def svg_mark(include_bg: bool = True, title: str = "Janus CryptoBOM logo mark") -> str:
    pts = " ".join(f"{x},{y}" for x, y in HEX_VERTS)
    lattice = "".join(
        f'<line x1="128" y1="128" x2="{x}" y2="{y}" stroke="#34d399" stroke-opacity="0.20" stroke-width="2"/>'
        for x, y in HEX_VERTS
    )
    bg = ""
    if include_bg:
        bg = f'''<rect x="2" y="2" width="252" height="252" rx="56" fill="url(#badge)" stroke="#245c48" stroke-width="3"/>
  <rect x="18" y="18" width="220" height="220" rx="44" fill="none" stroke="#34d399" stroke-opacity="0.10" stroke-width="1.5"/>'''
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256" role="img" aria-label="{title}">
  <title>{title}</title>
  <defs>
    <linearGradient id="badge" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#123329"/><stop offset="0.55" stop-color="#081712"/><stop offset="1" stop-color="#06110d"/>
    </linearGradient>
    <linearGradient id="ring" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="{EMERALD}"/><stop offset="1" stop-color="{CYAN}"/>
    </linearGradient>
    <linearGradient id="key" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#a7f3d0"/><stop offset="0.5" stop-color="{EMERALD}"/><stop offset="1" stop-color="{CYAN}"/>
    </linearGradient>
    <radialGradient id="halo" cx="50%" cy="46%" r="52%">
      <stop offset="0" stop-color="#34d399" stop-opacity="0.28"/><stop offset="1" stop-color="#34d399" stop-opacity="0"/>
    </radialGradient>
  </defs>
  {bg}
  <circle cx="128" cy="126" r="106" fill="url(#halo)"/>
  <polygon points="{pts}" fill="#34d399" fill-opacity="0.08" stroke="url(#ring)" stroke-width="10" stroke-linejoin="round"/>
  {lattice}
  <g fill="{EMERALD}">
    <circle cx="128" cy="34" r="4"/><circle cx="207" cy="80" r="4"/><circle cx="207" cy="176" r="4"/>
    <circle cx="128" cy="222" r="4"/><circle cx="49" cy="176" r="4"/><circle cx="49" cy="80" r="4"/>
  </g>
  <g fill="url(#key)">
    <circle cx="128" cy="102" r="19"/>
    <path d="M 115 116 L 141 116 L 150 165 Q 128 184 106 165 Z"/>
  </g>
  <circle cx="122" cy="96" r="5" fill="#e6fff5" fill-opacity="0.55"/>
</svg>
'''


def svg_wordmark(dark: bool) -> str:
    title_color = TEXT if dark else "#07130f"
    sub_color = "#92b9a6" if dark else "#3f6758"
    label = "dark" if dark else "light"
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="880" height="208" viewBox="0 0 880 208" role="img" aria-label="Janus CryptoBOM wordmark ({label})">
  <title>Janus CryptoBOM wordmark ({label})</title>
  <defs>
    <linearGradient id="badge" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#123329"/><stop offset="0.55" stop-color="#081712"/><stop offset="1" stop-color="#06110d"/>
    </linearGradient>
    <linearGradient id="ring" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="{EMERALD}"/><stop offset="1" stop-color="{CYAN}"/>
    </linearGradient>
    <linearGradient id="key" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#a7f3d0"/><stop offset="0.5" stop-color="{EMERALD}"/><stop offset="1" stop-color="{CYAN}"/>
    </linearGradient>
    <radialGradient id="halo" cx="50%" cy="46%" r="52%">
      <stop offset="0" stop-color="#34d399" stop-opacity="0.28"/><stop offset="1" stop-color="#34d399" stop-opacity="0"/>
    </radialGradient>
  </defs>
  <g transform="translate(24 28) scale(0.60)">
    <rect x="2" y="2" width="252" height="252" rx="56" fill="url(#badge)" stroke="#245c48" stroke-width="3"/>
    <circle cx="128" cy="126" r="106" fill="url(#halo)"/>
    <polygon points="128,34 207,80 207,176 128,222 49,176 49,80" fill="#34d399" fill-opacity="0.08" stroke="url(#ring)" stroke-width="10" stroke-linejoin="round"/>
    <g fill="url(#key)">
      <circle cx="128" cy="102" r="19"/>
      <path d="M 115 116 L 141 116 L 150 165 Q 128 184 106 165 Z"/>
    </g>
  </g>
  <text x="204" y="112" font-family="{SANS}" font-size="60" font-weight="800" fill="{title_color}">Janus <tspan fill="{EMERALD if dark else EMERALD_DARK}">CryptoBOM</tspan></text>
  <text x="208" y="148" font-family="{SANS}" font-size="14.5" font-weight="600" letter-spacing="2.1" fill="{sub_color}">POST-QUANTUM CRYPTOGRAPHIC POSTURE &amp; SAFE MIGRATION</text>
</svg>
'''


def render_mark(size: int, rounded: bool = True, supersample: int = 4) -> Image.Image:
    S = size * supersample
    scale = S / 256.0
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    radius = int((56 if rounded else 0) * scale)
    if rounded:
        mask = Image.new("L", (S, S), 0)
        ImageDraw.Draw(mask).rounded_rectangle([0, 0, S - 1, S - 1], radius=radius, fill=255)
    else:
        mask = Image.new("L", (S, S), 255)

    # Diagonal-ish dark background with subtle glow.
    grad = vertical_gradient(S, S, "#103027", "#06110d")
    img.paste(grad, (0, 0), mask)
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    cx, cy = int(128 * scale), int(118 * scale)
    for r, alpha in [(112, 16), (92, 22), (68, 26), (44, 22)]:
        rr = int(r * scale)
        gd.ellipse([cx - rr, cy - rr, cx + rr, cy + rr], fill=(52, 211, 153, alpha))
    glow = glow.filter(ImageFilter.GaussianBlur(int(18 * scale)))
    img = Image.alpha_composite(img, Image.composite(glow, Image.new("RGBA", (S, S), (0, 0, 0, 0)), mask))
    if rounded:
        border = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        bd = ImageDraw.Draw(border)
        bd.rounded_rectangle([1.5 * scale, 1.5 * scale, S - 1.5 * scale, S - 1.5 * scale], radius=radius,
                             outline=(36, 92, 72, 255), width=max(1, int(3 * scale)))
        img = Image.alpha_composite(img, Image.composite(border, Image.new("RGBA", (S, S), (0, 0, 0, 0)), mask))
    overlay = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    hex_pts = [(x * scale, y * scale) for x, y in HEX_VERTS]
    od.polygon(hex_pts, fill=(52, 211, 153, 26))
    # Lattice lines.
    center = (128 * scale, 128 * scale)
    lw = max(1, int(2 * scale))
    for pt in hex_pts:
        od.line([center, pt], fill=(52, 211, 153, 45), width=lw)
    # Gradient hex ring (approximate emerald -> cyan around the loop).
    ew = max(2, int(10 * scale))
    c_emerald, c_cyan = hex_rgb(EMERALD), hex_rgb(CYAN)
    for i in range(len(hex_pts)):
        a = hex_pts[i]
        b = hex_pts[(i + 1) % len(hex_pts)]
        steps = 16
        for j in range(steps):
            t = (i * steps + j) / (len(hex_pts) * steps)
            c1 = lerp(c_emerald, c_cyan, t)
            p1 = (a[0] + (b[0] - a[0]) * j / steps, a[1] + (b[1] - a[1]) * j / steps)
            p2 = (a[0] + (b[0] - a[0]) * (j + 1) / steps, a[1] + (b[1] - a[1]) * (j + 1) / steps)
            od.line([p1, p2], fill=c1 + (255,), width=ew)
    for x, y in hex_pts:
        r = ew / 2
        od.ellipse([x - r, y - r, x + r, y + r], fill=(52, 211, 153, 255))
    img = Image.alpha_composite(img, Image.composite(overlay, Image.new("RGBA", (S, S), (0, 0, 0, 0)), mask))
    # Keyhole with soft halo and bright vertical gradient.
    key_mask = Image.new("L", (S, S), 0)
    kd = ImageDraw.Draw(key_mask)
    kcx, kcy = 128 * scale, 102 * scale
    kr = 19 * scale
    kd.ellipse([kcx - kr, kcy - kr, kcx + kr, kcy + kr], fill=255)
    kd.polygon([(115 * scale, 116 * scale), (141 * scale, 116 * scale), (150 * scale, 165 * scale), (106 * scale, 165 * scale)], fill=255)
    kd.ellipse([106 * scale, 148 * scale, 150 * scale, 184 * scale], fill=255)
    key_glow_mask = key_mask.filter(ImageFilter.GaussianBlur(int(10 * scale)))
    key_glow = Image.new("RGBA", (S, S), (52, 211, 153, 0))
    key_glow.putalpha(key_glow_mask.point(lambda v: int(v * 0.42)))
    img = Image.alpha_composite(img, key_glow)
    key_grad = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    kg_pixels = vertical_gradient(S, S, "#e6fff5", "#22d3ee")
    key_grad.paste(kg_pixels, (0, 0))
    key_grad = Image.composite(key_grad, Image.new("RGBA", (S, S), (0, 0, 0, 0)), key_mask)
    img = Image.alpha_composite(img, key_grad)
    d = ImageDraw.Draw(img, "RGBA")
    hr = 5.5 * scale
    d.ellipse([121 * scale - hr, 95 * scale - hr, 121 * scale + hr, 95 * scale + hr], fill=(255, 255, 255, 150))
    return img.resize((size, size), Image.LANCZOS)


def spaced_text(draw: ImageDraw.ImageDraw, xy: tuple[int, int], text: str, font_obj: ImageFont.FreeTypeFont,
                fill: tuple[int, int, int] | str, spacing: float = 1.8) -> int:
    x, y = xy
    for ch in text:
        draw.text((x, y), ch, font=font_obj, fill=fill)
        x += draw.textlength(ch, font=font_obj) + spacing
    return int(x)


def load_hero() -> Image.Image:
    path = BRAND / "hero-gate.webp"
    if path.exists():
        return Image.open(path).convert("RGB")
    # Deterministic abstract fallback if the source artwork is absent.
    w, h = 1600, 900
    img = vertical_gradient(w, h, "#0d2b23", "#06110d").convert("RGBA")
    d = ImageDraw.Draw(img, "RGBA")
    for i in range(6):
        r = 340 - i * 44
        cx, cy = 1100, 450
        pts = [(cx + r * math.cos(math.radians(60 * k - 30)), cy + r * math.sin(math.radians(60 * k - 30))) for k in range(6)]
        d.polygon(pts, outline=(52, 211, 153, 80))
    return img.convert("RGB")


def left_fade(width: int, height: int, solid_until: int, fade_to: int, color: tuple[int, int, int] = (5, 16, 13)) -> Image.Image:
    overlay = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    d = ImageDraw.Draw(overlay)
    for x in range(width):
        if x <= solid_until:
            alpha = 246
        elif x >= fade_to:
            alpha = 0
        else:
            t = (x - solid_until) / max(1, fade_to - solid_until)
            alpha = int(246 * (1 - t) ** 1.5)
        if alpha:
            d.line([(x, 0), (x, height)], fill=color + (alpha,))
    return overlay


def bottom_fade(width: int, height: int, start_y: int) -> Image.Image:
    overlay = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    d = ImageDraw.Draw(overlay)
    for y in range(start_y, height):
        t = (y - start_y) / max(1, height - start_y)
        d.line([(0, y), (width, y)], fill=(3, 10, 8, int(165 * t)))
    return overlay


def draw_pill(base: Image.Image, x: int, y: int, label: str, font_obj: ImageFont.FreeTypeFont, accent: tuple[int, int, int]) -> int:
    d = ImageDraw.Draw(base)
    tw = int(d.textlength(label, font=font_obj))
    w = tw + 40
    h = 42
    layer = Image.new("RGBA", base.size, (0, 0, 0, 0))
    ld = ImageDraw.Draw(layer)
    ld.rounded_rectangle([x, y, x + w, y + h], radius=21, fill=(11, 30, 24, 210), outline=accent + (190,), width=2)
    base.alpha_composite(layer)
    d = ImageDraw.Draw(base)
    d.text((x + 20, y + 11), label, font=font_obj, fill=(230, 244, 238, 255))
    return x + w


def make_social_preview() -> Image.Image:
    W, H = 1280, 640
    hero = ImageOps.fit(load_hero(), (W, H), method=Image.LANCZOS, centering=(0.62, 0.5)).convert("RGBA")
    hero = Image.alpha_composite(hero, left_fade(W, H, 430, 930))
    hero = Image.alpha_composite(hero, bottom_fade(W, H, 470))
    # Brand mark
    mark = render_mark(94)
    hero.alpha_composite(mark, (68, 62))
    d = ImageDraw.Draw(hero)
    f_eyebrow = font(FONT_BOLD, 13)
    f_title = font(FONT_BOLD, 68)
    f_sub = font(FONT_REG, 26)
    f_pill = font(FONT_BOLD, 16)
    f_small = font(FONT_REG, 15)
    spaced_text(d, (183, 84), "OPEN-SOURCE CRYPTOGRAPHIC POSTURE", f_eyebrow, (110, 231, 183))
    spaced_text(d, (183, 108), "MANAGEMENT & SAFE MIGRATION", f_eyebrow, (158, 184, 172))
    d.text((68, 174), "Janus CryptoBOM", font=f_title, fill=(230, 244, 238))
    d.text((72, 276), "Discover where cryptography lives.", font=f_sub, fill=(214, 235, 225))
    d.text((72, 314), "Migrate to post-quantum with signed, reversible proof.", font=f_sub, fill=(167, 243, 208))
    x = 72
    for label, accent in [("CBOM & discovery", (34, 211, 238)), ("PQC readiness", (52, 211, 153)),
                          ("Governed migration", (251, 191, 36))]:
        x = draw_pill(hero, x, 392, label, f_pill, accent) + 12
    d = ImageDraw.Draw(hero)
    d.text((72, 512), "14 dashboard views  ·  Multi-tenant control plane  ·  Rust agents  ·  OpenAPI / SDKs", font=f_small, fill=(166, 192, 179))
    d.line([(72, 548), (690, 548)], fill=(52, 211, 153, 70), width=1)
    d.text((72, 568), "sean-khorasani.github.io/Janus_CryptoBOM", font=f_small, fill=(158, 184, 172))
    d.text((W - 68, 568), "Apache-2.0  ·  Experimental", font=f_small, fill=(158, 184, 172), anchor="ra")
    return hero.convert("RGB")


def make_readme_banner() -> Image.Image:
    W, H = 1280, 400
    hero = ImageOps.fit(load_hero(), (W, H), method=Image.LANCZOS, centering=(0.66, 0.46)).convert("RGBA")
    hero = Image.alpha_composite(hero, left_fade(W, H, 560, 1040))
    hero = Image.alpha_composite(hero, bottom_fade(W, H, 280))
    mark = render_mark(66)
    hero.alpha_composite(mark, (44, 38))
    d = ImageDraw.Draw(hero)
    f_title = font(FONT_BOLD, 44)
    f_eyebrow = font(FONT_BOLD, 11)
    f_sub = font(FONT_REG, 18)
    f_pill = font(FONT_BOLD, 13)
    f_small = font(FONT_REG, 13)
    d.text((126, 56), "Janus CryptoBOM", font=f_title, fill=(230, 244, 238))
    spaced_text(d, (128, 108), "DISCOVERY  ·  CBOM  ·  PQC READINESS  ·  GOVERNED MIGRATION", f_eyebrow, (110, 231, 183))
    d.text((46, 152), "Cryptographic posture management with signed, reversible remediation.", font=f_sub, fill=(214, 235, 225))
    x = 46
    for label, accent in [("Rust agent", (34, 211, 238)), ("Policy & compliance", (52, 211, 153)),
                          ("Safe migration", (251, 191, 36)), ("OpenAPI / SDKs", (96, 165, 250))]:
        x = draw_pill(hero, x, 200, label, f_pill, accent) + 10
    d = ImageDraw.Draw(hero)
    d.text((46, 306), "sean-khorasani.github.io/Janus_CryptoBOM", font=f_small, fill=(158, 184, 172))
    d.text((46, 332), "Apache-2.0 · Experimental · Human review stays in the loop", font=f_small, fill=(127, 155, 142))
    return hero.convert("RGB")


def build() -> None:
    BRAND.mkdir(parents=True, exist_ok=True)
    WEB_IMG.mkdir(parents=True, exist_ok=True)
    (WEB / "assets" / "img" / "screenshots").mkdir(parents=True, exist_ok=True)
    (WEB / "assets" / "diagrams").mkdir(parents=True, exist_ok=True)

    # SVGs
    files: dict[str, str] = {
        "logo-mark.svg": svg_mark(True),
        "logo-mark-transparent.svg": svg_mark(False, "Janus CryptoBOM glyph"),
        "logo-wordmark-dark.svg": svg_wordmark(True),
        "logo-wordmark.svg": svg_wordmark(False),
    }
    for name, content in files.items():
        (BRAND / name).write_text(content, encoding="utf-8")
        (WEB_IMG / name).write_text(content, encoding="utf-8")
    (WEB / "favicon.svg").write_text(files["logo-mark.svg"], encoding="utf-8")

    # Raster icons
    for size, name in [(512, "icon-512.png"), (192, "icon-192.png"), (64, "icon-64.png"),
                       (32, "icon-32.png"), (16, "icon-16.png")]:
        img = render_mark(size)
        img.save(BRAND / name, optimize=True)
        img.save(WEB_IMG / name, optimize=True)
        if name == "icon-32.png":
            img.save(WEB_IMG / "favicon-32.png", optimize=True)
    apple = render_mark(180, rounded=False)
    apple.save(BRAND / "apple-touch-icon.png", optimize=True)
    apple.save(WEB_IMG / "apple-touch-icon.png", optimize=True)
    apple.save(WEB / "apple-touch-icon.png", optimize=True)
    ico_base = render_mark(256, rounded=False)
    ico_base.save(BRAND / "favicon.ico", format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])
    ico_base.save(WEB / "favicon.ico", format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])

    # Hero + generated banners
    if not (BRAND / "hero-gate.webp").exists():
        load_hero()  # fallback creation only; source artwork is normally committed
    social = make_social_preview()
    social.save(BRAND / "social-preview.png", optimize=True)
    social.save(WEB_IMG / "social-preview.png", optimize=True)
    banner = make_readme_banner()
    banner.save(BRAND / "readme-banner.png", optimize=True)
    banner.save(WEB_IMG / "readme-banner.png", optimize=True)

    print("built brand assets -> docs/images/brand and website/assets/img")


if __name__ == "__main__":
    build()
