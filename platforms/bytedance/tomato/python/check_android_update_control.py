"""Check replace-install behavior on one Android 13 device using a disposable package."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
from tempfile import TemporaryDirectory
from uuid import uuid4


def run(*args, check=True, env=None):
    result = subprocess.run(args, capture_output=True, text=True, errors="replace",
                            timeout=90, env=env)
    output = (result.stdout + result.stderr).strip()
    if check and result.returncode:
        raise RuntimeError(output)
    return result.returncode, output


def prepare(folder, sdk, package):
    tools = sdk / "build-tools/35.0.0"
    env = {**os.environ, "FIXTURE_KEY_PASSWORD": secrets.token_hex(16)}
    for owner in ("original", "other"):
        run("keytool", "-J-Xmx64m", "-genkeypair", "-alias", owner, "-keyalg", "RSA",
            "-keystore", folder / (owner + ".p12"), "-storetype", "PKCS12",
            "-storepass:env", "FIXTURE_KEY_PASSWORD", "-dname", "CN=Update fixture",
            "-validity", "30", env=env)
    for version in (1, 2):
        manifest = folder / "AndroidManifest.xml"
        manifest.write_text(
            f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            f'package="{package}" android:versionCode="{version}">'
            '<uses-sdk android:minSdkVersion="26" android:targetSdkVersion="33"/>'
            '<application android:debuggable="true" android:hasCode="false"/></manifest>',
            encoding="ascii")
        unsigned = folder / f"v{version}.apk"
        run(tools / ("aapt2.exe" if os.name == "nt" else "aapt2"), "link", "--manifest", manifest,
            "-I", sdk / "platforms/android-33/android.jar", "-o", unsigned)
        for owner in (("original",) if version == 1 else ("original", "other")):
            run("java", "-Xmx96m", "-jar", tools / "lib/apksigner.jar", "sign",
                "--ks", folder / (owner + ".p12"), "--ks-pass", "env:FIXTURE_KEY_PASSWORD",
                "--out", folder / f"{owner}-{version}.apk", unsigned, env=env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sdk", type=Path, help="Android SDK with platform 33 and build-tools 35.0.0")
    args = parser.parse_args()
    serial = run("adb", "get-serialno")[1]
    adb = ("adb", "-s", serial)
    if run(*adb, "shell", "getprop", "ro.build.version.sdk")[1] != "33":
        raise ValueError("expected an API 33 device")
    package = "org.example.updatecontrol.p" + uuid4().hex
    list_args = (*adb, "shell", "pm", "list", "packages", package)
    if run(*list_args)[1]:
        raise ValueError("test package already exists")

    def inspect():
        info = run(*adb, "shell", "dumpsys", "package", package)[1]
        version = re.search(r"^\s*versionCode=(\d+)\b", info, re.M)
        if version is None:
            raise ValueError("installed version is missing")
        marker = run(*adb, "shell", "run-as", package, "test", "-f", "update-marker", check=False)[0]
        return {"version": int(version[1]), "private_marker_present": marker == 0}

    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        prepare(folder, args.sdk, package)
        try:
            run(*adb, "install", folder / "original-1.apk")
            run(*adb, "shell", "run-as", package, "touch", "update-marker")
            rc, message = run(*adb, "install", "-r", folder / "other-2.apk", check=False)
            if not rc or "INSTALL_FAILED_UPDATE_INCOMPATIBLE" not in message:
                raise ValueError(f"unexpected different-key install result: {message}")
            rejected = inspect()
            run(*adb, "install", "-r", folder / "original-2.apk")
            accepted = inspect()
            if rejected != {"version": 1, "private_marker_present": True} or accepted != {
                "version": 2, "private_marker_present": True
            }:
                raise ValueError(f"unexpected package state: {rejected}, {accepted}")
        finally:
            if run(*list_args)[1] == "package:" + package:
                run(*adb, "uninstall", package)
            if run(*list_args)[1]:
                raise RuntimeError("disposable package still installed")
    print(json.dumps({"device_api": 33, "different_key": "INSTALL_FAILED_UPDATE_INCOMPATIBLE",
                      "after_rejection": rejected, "after_same_key_update": accepted, "removed": True}))


if __name__ == "__main__":
    main()
