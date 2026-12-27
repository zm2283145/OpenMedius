"""Add the installed SFOS cover previews to a freshly exported admin site.js."""

import argparse
import base64
import io
import json
from pathlib import Path

from PIL import Image


def bundle(site_js, assets):
    marker = b"\nwindow.sfosCoverPreviews="
    script = site_js.read_bytes().partition(marker)[0]
    if b"window.sfosCoverPreviews?.[reg]" not in script:
        raise ValueError("Expected an admin site.js with SFOS cover preview support")
    previews = {}
    for region in ("us", "pal", "jp"):
        with Image.open(assets / f"sfos_cover_{region}.png") as cover:
            preview = cover.convert("RGB").resize((272, 384), Image.Resampling.LANCZOS)
            buf = io.BytesIO()
            preview.save(buf, "WEBP", quality=92)
            previews[region] = "data:image/webp;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    site_js.write_bytes(script + marker + json.dumps(previews).encode("ascii") + b";\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site_js", type=Path)
    parser.add_argument("assets", type=Path)
    args = parser.parse_args()
    bundle(args.site_js, args.assets)
