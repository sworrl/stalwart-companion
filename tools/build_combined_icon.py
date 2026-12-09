"""Builds the unified Stalwart + Corset combined emblem PNGs and Windows .ico."""

import os
from collections import deque
from PIL import Image, ImageDraw, ImageFilter

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS_DIR = os.path.join(REPO, "corset-ui", "assets")
LIVE_ASSETS = os.path.join(
    os.environ.get("LOCALAPPDATA", ""),
    "Programs",
    "FalconTechnix",
    "Stalwart",
    "corset-ui",
    "assets",
)

def find_asset(names):
    for root in (ASSETS_DIR, LIVE_ASSETS):
        for n in names:
            p = os.path.join(root, n)
            if os.path.isfile(p):
                return p
    return None

def load_largest_rgba(path, target_size):
    im = Image.open(path)
    if getattr(im, "n_frames", 1) > 1:
        best = im
        best_w = im.size[0]
        for idx in range(im.n_frames):
            im.seek(idx)
            if im.size[0] >= best_w:
                best_w = im.size[0]
                best = im.copy()
        im = best
    return im.convert("RGBA").resize((target_size, target_size), Image.Resampling.LANCZOS)

def rounded_mask(size, radius):
    mask = Image.new("L", (size, size), 0)
    draw = ImageDraw.Draw(mask)
    draw.rounded_rectangle((0, 0, size - 1, size - 1), radius=radius, fill=255)
    return mask

def extract_corset_silhouette(im):
    """Flood-fills from outer edges to remove dark/maroon card background, keeping the crisp corset."""
    w, h = im.size
    px = im.load()
    visited = bytearray(w * h)
    q = deque()

    def is_bg(r, g, b, a):
        if a < 40:
            return True
        # Stop at the black outline of the corset (very dark neutral) OR bright gold rim
        mx = max(r, g, b)
        if r > 130 and g > 95 and b < 110:
            return False  # gold rim
        # Black outline around corset: dark and inside middle horizontal band
        if mx < 28:
            return False
        # Outer card background is deep dark/maroon with R < 95, G < 55, B < 65
        return r < 95 and g < 55 and b < 65

    for x in range(w):
        for y in (0, h - 1):
            idx = y * w + x
            visited[idx] = 1
            q.append((x, y))
    for y in range(h):
        for x in (0, w - 1):
            idx = y * w + x
            if not visited[idx]:
                visited[idx] = 1
                q.append((x, y))

    while q:
        x, y = q.popleft()
        for nx, ny in ((x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)):
            if 0 <= nx < w and 0 <= ny < h:
                idx = ny * w + nx
                if not visited[idx]:
                    r, g, b, a = px[nx, ny]
                    if is_bg(r, g, b, a):
                        visited[idx] = 1
                        q.append((nx, ny))

    # Also drop the outer black rounded border right at image periphery (edges/corners)
    out = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    opx = out.load()
    for y in range(h):
        for x in range(w):
            if visited[y * w + x]:
                continue
            # Distance from normalized corset center; drop outer rounded card bezel corners
            dx = abs(x - w * 0.5) / (w * 0.5)
            dy = abs(y - h * 0.5) / (h * 0.5)
            if dx > 0.62 or dy > 0.78:
                continue
            r, g, b, a = px[x, y]
            opx[x, y] = (r, g, b, a)
    return out

def main():
    size = 512
    stalwart_src = find_asset(["stalwart-1024.png", "stalwart.ico", "stalwart-64.png"])
    corset_src = find_asset(["corset-1024.png", "corset.ico", "corset-medium-128.png"])
    if not stalwart_src or not corset_src:
        raise SystemExit(f"Missing source icons: stalwart={stalwart_src}, corset={corset_src}")

    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    card = Image.new("RGBA", (size, size), (14, 11, 18, 255))
    mask = rounded_mask(size, int(size * 0.22))
    canvas.paste(card, (0, 0), mask)

    # Full-bleed vibrant Stalwart hexagon system emblem in the background
    st_img = load_largest_rgba(stalwart_src, int(size * 0.94))
    st_mask = rounded_mask(st_img.size[0], int(st_img.size[0] * 0.22))
    st_offset = ((size - st_img.size[0]) // 2, (size - st_img.size[1]) // 2)
    canvas.paste(st_img, st_offset, st_mask)

    # Soft translucent center backing so the cream/gold corset pops over the colorful hexagon
    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow)
    gdraw.ellipse((int(size * 0.24), int(size * 0.14), int(size * 0.76), int(size * 0.88)), fill=(14, 10, 16, 145))
    glow = glow.filter(ImageFilter.GaussianBlur(radius=18))
    canvas = Image.alpha_composite(canvas, glow)

    # Cleanly extracted Corset silhouette centered in front of the Stalwart hexagon
    co_raw = load_largest_rgba(corset_src, int(size * 0.82))
    co_fg = extract_corset_silhouette(co_raw)
    co_shadow = co_fg.split()[3].filter(ImageFilter.GaussianBlur(radius=9))
    shadow_img = Image.new("RGBA", co_fg.size, (0, 0, 0, 0))
    shadow_img.paste((0, 0, 0, 215), (0, 5), co_shadow)
    co_offset = ((size - co_fg.size[0]) // 2, (size - co_fg.size[1]) // 2 + 2)
    canvas.paste(shadow_img, co_offset, shadow_img)
    canvas.paste(co_fg, co_offset, co_fg)

    # Metallic champagne border ring
    rim = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    rdraw = ImageDraw.Draw(rim)
    rdraw.rounded_rectangle((5, 5, size - 6, size - 6), radius=int(size * 0.215), outline=(241, 180, 103, 195), width=5)
    canvas = Image.alpha_composite(canvas, rim)
    canvas.putalpha(mask)

    os.makedirs(ASSETS_DIR, exist_ok=True)
    for px in (256, 128, 64, 32):
        out_png = os.path.join(ASSETS_DIR, f"stalwart-corset-{px}.png")
        canvas.resize((px, px), Image.Resampling.LANCZOS).save(out_png, "PNG")
        print("Wrote", out_png)

    out_ico = os.path.join(ASSETS_DIR, "stalwart-corset.ico")
    canvas.save(out_ico, format="ICO", sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
    print("Wrote", out_ico)

if __name__ == "__main__":
    main()
