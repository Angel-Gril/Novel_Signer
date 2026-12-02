"""Compare the payload and signing-block boundaries of two manifest-only test APKs."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import zipfile


def manifest_and_directory(apk):
    with zipfile.ZipFile(io.BytesIO(apk)) as archive:
        if archive.namelist() != ["AndroidManifest.xml"]:
            raise ValueError("expected exactly the fixture manifest")
        return archive.read("AndroidManifest.xml"), archive.start_dir


def signing_range(apk, directory):
    if directory < 32 or apk[directory - 16:directory] != b"APK Sig Block 42":
        raise ValueError("APK signing block missing")
    size, = struct.unpack_from("<Q", apk, directory - 24)
    start = directory - size - 8
    if size < 24 or start < 0 or struct.unpack_from("<Q", apk, start)[0] != size:
        raise ValueError("inconsistent signing block sizes")
    return start, directory


def compare(unsigned, first, second):
    manifest, _ = manifest_and_directory(unsigned)
    bounds = []
    for apk in (first, second):
        content, directory = manifest_and_directory(apk)
        if content != manifest:
            raise ValueError("manifest differs from unsigned input")
        bounds.append(signing_range(apk, directory))
    start, end = bounds[0]
    if bounds[0] != bounds[1] or first[:start] != second[:start] or first[end:] != second[end:]:
        raise ValueError("signed APKs differ outside the signing block")
    if first[start:end] == second[start:end]:
        raise ValueError("expected distinct signing blocks")
    return {"apk_bytes": len(first), "signing_block_start": start, "signing_block_end_exclusive": end,
            "manifest_sha256": hashlib.sha256(manifest).hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("unsigned", "first", "second"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.unsigned.read_bytes(), args.first.read_bytes(), args.second.read_bytes())))
