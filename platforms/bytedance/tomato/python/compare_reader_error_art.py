"""Compare a 1080 x 2340 reader capture with the four measured 7.2.5.32 illustrations."""

import argparse
import json
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

from PIL import Image


# Scale and source coordinates at screen (540, 958), fitted to the first warning capture.
ALIGNMENTS = {
    "empty": (1.75, 98.5, 100.5),
    "book_removed": (4.625, 65.5, 37.0),
    "chapter_under_review": (4.425, 73.0, 39.5),
    "network_unavailable": (4.575, 83.0, 204.5),
}


def compare(apk_path, screenshot_path):
    with Image.open(screenshot_path) as image:
        if image.size != (1080, 2340):
            raise ValueError("expected the measured 1080 x 2340 reader layout")
        screen = image.convert("RGB")
    points = [(x, y, screen.getpixel((540 + x, 958 + y)))
              for y in range(-142, 145, 7) for x in range(-142, 145, 7)
              if x * x + y * y < 145 * 145]
    results = {}
    with ZipFile(apk_path) as apk:
        for name, (scale, center_x, center_y) in ALIGNMENTS.items():
            path = f"assets/{name}/images/img_1.png"
            with Image.open(BytesIO(apk.read(path))) as image:
                asset = image.convert("RGBA")
            total = 0
            for x, y, observed in points:
                sx, sy = round(x / scale + center_x), round(y / scale + center_y)
                if 0 <= sx < asset.width and 0 <= sy < asset.height:
                    pixel = asset.getpixel((sx, sy))
                    if pixel[3] == 255:
                        total += sum(abs(a - b) for a, b in zip(pixel[:3], observed))
                        continue
                total += 3 * 255
            results[name] = round(total / (3 * len(points)), 3)
    return {"sample_points": len(points), "mean_absolute_rgb_error": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("screenshot", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.apk, args.screenshot)))
