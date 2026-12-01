"""Compare a reader capture with the four measured 7.2.5.32 illustrations."""

import argparse
import hashlib
import json
import re
from io import BytesIO
from pathlib import Path
from xml.etree import ElementTree
from zipfile import ZipFile

from PIL import Image


# Scale and source coordinates at screen (540, 958), fitted to the first warning capture.
ALIGNMENTS = {
    "empty": (1.75, 98.5, 100.5),
    "book_removed": (4.625, 65.5, 37.0),
    "chapter_under_review": (4.425, 73.0, 39.5),
    "network_unavailable": (4.575, 83.0, 204.5),
}


def compare(apk_path, screenshot_path, ui_xml=None):
    with Image.open(screenshot_path) as image:
        bounds = (361, 780, 718, 1137)
        if ui_xml is None:
            if image.size != (1080, 2340):
                raise ValueError("supply --ui-xml for a different reader layout")
        else:
            nodes = [n for n in ElementTree.parse(ui_xml).iter("node")
                     if n.get("resource-id") == "com.dragon.read:id/d8l" and n.get("package") == "com.dragon.read"]
            if len(nodes) != 1:
                raise ValueError("expected one reader illustration in the UI hierarchy")
            match = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", nodes[0].get("bounds", ""))
            if not match:
                raise ValueError("invalid illustration bounds")
            bounds = tuple(map(int, match.groups()))
            left, top, right, bottom = bounds
            if right-left != 357 or bottom-top != 357 or right > image.width or bottom > image.height:
                raise ValueError("expected the measured 357 x 357 illustration within the screenshot")
        art = image.crop(bounds).convert("RGB")
    points = [(x, y, art.getpixel((179 + x, 178 + y)))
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
    result = {"sample_points": len(points), "mean_absolute_rgb_error": results}
    if ui_xml is not None:
        result.update(bounds=bounds, illustration_rgb_sha256=hashlib.sha256(art.tobytes()).hexdigest())
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("screenshot", type=Path)
    parser.add_argument("--ui-xml", type=Path, help="locate the 357 x 357 illustration using its UI bounds")
    args = parser.parse_args()
    print(json.dumps(compare(args.apk, args.screenshot, args.ui_xml)))
