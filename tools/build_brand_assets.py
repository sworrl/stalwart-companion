"""Exports clean uncombined Stalwart PNGs and upgraded transparent-corner Corset-v2 PNGs + .ico."""

import os
import shutil
from collections import deque
from PIL import Image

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
GENERATED_CORSET_JPG = os.environ.get("CORSET_SOURCE_JPG", "")


def find_asset(names):
    for n in names:
        for root in (ASSETS_DIR, LIVE_ASSETS):
            p = os.path.join(root, n)
            if os.path.isfile(p):
                return p
    return None


def strip_white_outer_corners(im: Image.Image) -> Image.Image:
    im = im.convert("RGBA")
    w, h = im.size
    px = im.load()
    visited = bytearray(w * h)
    q = deque()

    def is_outer_white(r, g, b):
        return r >= 225 and g >= 225 and b >= 225

    for x in range(w):
        for y in (0, h - 1):
            r, g, b, _ = px[x, y]
            if is_outer_white(r, g, b):
                idx = y * w + x
                if not visited[idx]:
                    visited[idx] = 1
                    q.append((x, y))
    for y in range(h):
        for x in (0, w - 1):
            r, g, b, _ = px[x, y]
            if is_outer_white(r, g, b):
                idx = y * w + x
                if not visited[idx]:
                    visited[idx] = 1
                    q.append((x, y))

    while q:
        x, y = q.popleft()
        px[x, y] = (0, 0, 0, 0)
        for nx, ny in ((x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)):
            if 0 <= nx < w and 0 <= ny < h:
                idx = ny * w + nx
                if not visited[idx]:
                    r, g, b, _ = px[nx, ny]
                    if is_outer_white(r, g, b):
                        visited[idx] = 1
                        q.append((nx, ny))
    bbox = im.getbbox()
    if bbox:
        im = im.crop(bbox)
    return im.resize((1024, 1024), Image.Resampling.LANCZOS)


def export_square_set(base: Image.Image, prefix: str, sizes=(256, 128, 64, 32), write_ico: bool = False):
    for s in sizes:
        out_path = os.path.join(ASSETS_DIR, f"{prefix}-{s}.png")
        base.resize((s, s), Image.Resampling.LANCZOS).save(out_path, format="PNG")
    if write_ico:
        ico_path = os.path.join(ASSETS_DIR, f"{prefix}.ico")
        base.resize((256, 256), Image.Resampling.LANCZOS).save(
            ico_path,
            format="ICO",
            sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
        )


def main():
    st_src = find_asset(["stalwart-1024.png", "stalwart-64.png"])
    if not st_src:
        raise SystemExit("Missing stalwart-1024.png source")
    st_dst_1024 = os.path.join(ASSETS_DIR, "stalwart-1024.png")
    if os.path.abspath(st_src) != os.path.abspath(st_dst_1024):
        shutil.copy2(st_src, st_dst_1024)
    st_base = Image.open(st_dst_1024).convert("RGBA")
    export_square_set(st_base, "stalwart", sizes=(256, 128, 64, 32), write_ico=False)
    st_base.resize((256, 256), Image.Resampling.LANCZOS).save(
        os.path.join(ASSETS_DIR, "stalwart-v2.ico"),
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    cr_dst_1024 = os.path.join(ASSETS_DIR, "corset-v2-1024.png")
    if os.path.isfile(GENERATED_CORSET_JPG):
        raw_cr = Image.open(GENERATED_CORSET_JPG)
        cr_base = strip_white_outer_corners(raw_cr)
        cr_base.save(cr_dst_1024, format="PNG")
    elif os.path.isfile(cr_dst_1024):
        cr_base = Image.open(cr_dst_1024).convert("RGBA")
    else:
        raise SystemExit(f"Missing {GENERATED_CORSET_JPG} and {cr_dst_1024}")

    export_square_set(cr_base, "corset-v2", sizes=(256, 128, 64, 32), write_ico=True)
    print("Built stalwart-{1024,256,128,64,32}.png + stalwart-v2.ico and corset-v2-{1024,256,128,64,32}.png + corset-v2.ico cleanly.")


if __name__ == "__main__":
    main()
