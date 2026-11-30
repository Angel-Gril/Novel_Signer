"""Compare the layout preload implementation in the two observed 7.2.5.32 APKs.

Supply a Java classpath containing baksmali 2.5.2 and its dependencies.
"""
import argparse
from hashlib import file_digest
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile


ARCHIVE = "95889d1a1ad0b11ed2451eedf0389516e1382640182026e82eb515e04fbc04fd"
CLOUD = "2aebb1e98f96f8f4f66e136c435a6b93b6576d849f836d3d6e2028e44cacb36b"
PACKAGE = "Lcom/dragon/read/asyncinflate/"
WARNING_VIEW = "Lcom/dragon/read/base/basescale/ScaleTextView;"
MEMBERS = ("classes7.dex", "classes9.dex", "resources.arsc", "res/g/ani.xml", "res/g/arp.xml")


def inspect_sample(apk, digest, output, classpath):
    with apk.open("rb") as src:
        if file_digest(src, "sha256").hexdigest() != digest:
            raise ValueError(f"unexpected APK digest for {apk.name}")
    with ZipFile(apk) as archive:
        members = {}
        for name in (*MEMBERS, "classes3.dex"):
            with archive.open(name) as entry:
                members[name] = file_digest(entry, "sha256").hexdigest()
    command = ["java", "-Xmx112m", "-cp", classpath, "org.jf.baksmali.Main"]
    dex = apk.as_posix() + "/classes3.dex"
    listing = subprocess.check_output([*command, "list", "classes", dex], text=True, encoding="utf-8")
    names = sorted(line for line in listing.splitlines() if line.startswith(PACKAGE) or line == WARNING_VIEW)
    if len(names) != 46 or WARNING_VIEW not in names:
        raise ValueError("expected 45 preload classes and the warning text view")
    subprocess.run([*command, "disassemble", "--jobs", "1", "--classes", ",".join(names),
                    "--debug-info", "false", "--accessor-comments", "false", "--sequential-labels",
                    "--output", str(output), dex], check=True)
    classes = {}
    for path in output.rglob("*.smali"):
        descriptor = "L" + path.relative_to(output).with_suffix("").as_posix() + ";"
        with path.open("rb") as src:
            classes[descriptor] = file_digest(src, "sha256").hexdigest()
    if set(classes) != set(names):
        raise ValueError("disassembler output does not cover the entire selection")
    return members, classes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("cloud", type=Path)
    parser.add_argument("--baksmali-classpath", required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as temp:
        left, left_classes = inspect_sample(args.archive, ARCHIVE, Path(temp) / "archive", args.baksmali_classpath)
        right, right_classes = inspect_sample(args.cloud, CLOUD, Path(temp) / "cloud", args.baksmali_classpath)
    mismatch = sorted(name for name in left_classes.keys() | right_classes.keys()
                      if left_classes.get(name) != right_classes.get(name))
    different_members = sorted(k for k in left if left[k] != right[k])
    print(json.dumps({"different_members": different_members,
                      "equal_members": {k: v for k, v in left.items() if v == right[k]},
                      "class_count_each": len(left_classes), "different_smali": mismatch}, indent=2))
    if different_members != ["classes3.dex"] or mismatch:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
