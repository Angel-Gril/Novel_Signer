"""Check replace-install behavior on one Android 13 device using a disposable package."""
import argparse
from contextlib import contextmanager, nullcontext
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


@contextmanager
def temporary_work_profile(adb):
    if run(*adb, "shell", "am", "get-current-user")[1] != "0":
        raise ValueError("expected the device owner in the foreground")
    name = "UpdateControl" + uuid4().hex

    def profile_id():
        users = run(*adb, "shell", "pm", "list", "users")[1]
        match = re.search(r"UserInfo\{([1-9]\d*):" + name + ":", users)
        return match[1] if match else None

    try:
        _, result = run(*adb, "shell", "pm", "create-user", "--profileOf", "0", "--managed", name)
        created = re.fullmatch(r"Success: created user id (\d+)", result)
        user = profile_id()
        if not created or user != created[1]:
            raise RuntimeError("could not identify the newly created work profile")
        run(*adb, "shell", "am", "start-user", "-w", user)
        yield user
    finally:
        user = profile_id()
        if user is not None:
            run(*adb, "shell", "pm", "remove-user", "--wait", user)
        if profile_id() is not None:
            raise RuntimeError("temporary work profile still present")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sdk", type=Path, help="Android SDK with platform 33 and build-tools 35.0.0")
    parser.add_argument("--work-profile", action="store_true",
                        help="install version 1 for user 0 and target version 2 at a temporary managed profile")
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

    def installed_for(user):
        return run(*adb, "shell", "pm", "list", "packages", "--user", user, package)[1] == "package:" + package

    def code_path(user):
        _, path = run(*adb, "shell", "pm", "path", "--user", user, package)
        if not path.startswith("package:") or not path.endswith("/base.apk"):
            raise ValueError("missing test package code path")
        return path

    profile_result = {}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        prepare(folder, args.sdk, package)
        with temporary_work_profile(adb) if args.work_profile else nullcontext() as user:
            owner_args = ("--user", "0") if user else ()
            target_args = ("--user", user) if user else ()
            try:
                run(*adb, "install", *owner_args, folder / "original-1.apk")
                if user and installed_for(user):
                    raise ValueError("owner-only installation unexpectedly present in work profile")
                run(*adb, "shell", "run-as", package, "touch", "update-marker")
                rc, message = run(*adb, "install", "-r", *target_args, folder / "other-2.apk", check=False)
                if not rc or "INSTALL_FAILED_UPDATE_INCOMPATIBLE" not in message:
                    raise ValueError(f"unexpected different-key install result: {message}")
                rejected = inspect()
                if user and installed_for(user):
                    raise ValueError("rejected test package present in work profile")
                run(*adb, "install", "-r", *target_args, folder / "original-2.apk")
                accepted = inspect()
                if rejected != {"version": 1, "private_marker_present": True} or accepted != {
                    "version": 2, "private_marker_present": True
                }:
                    raise ValueError(f"unexpected package state: {rejected}, {accepted}")
                if user:
                    if not installed_for(user) or not installed_for("0") or code_path(user) != code_path("0"):
                        raise ValueError("expected both Android users to see the updated APK at the same path")
                    profile_result = {"owner_only_before": True, "installed_in_profile_after_rejection": False,
                                      "shared_updated_apk_path": True}
            finally:
                if run(*list_args)[1] == "package:" + package:
                    run(*adb, "uninstall", package)
                if run(*list_args)[1]:
                    raise RuntimeError("disposable package still installed")
    if profile_result:
        profile_result["work_profile_removed"] = True
    print(json.dumps({"device_api": 33, "different_key": "INSTALL_FAILED_UPDATE_INCOMPATIBLE",
                      "after_rejection": rejected, "after_same_key_update": accepted, "removed": True,
                      **profile_result}))


if __name__ == "__main__":
    main()
