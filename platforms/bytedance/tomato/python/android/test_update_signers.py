"""Exercise the API 33 offline update checker with disposable signing keys."""

import argparse
import os
from pathlib import Path
import secrets
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent


def run_checks(build_tools, android_jar, work):
    jar = build_tools / "lib/apksigner.jar"
    aapt = build_tools / ("aapt2.exe" if os.name == "nt" else "aapt2")
    signer = ["java", "-Xmx128m", "-jar", jar]
    check = ["java", "-Xmx128m", "-cp", os.pathsep.join(map(str, [work, jar])),
             "ReadApkSignerHistory", "--compare-update"]

    def run(*cmd):
        subprocess.run(cmd, cwd=work, check=True, timeout=60)

    def expect(installed, candidate, code, output):
        proc = subprocess.run([*check, installed, candidate], cwd=work, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        verdict = [line.partition(" detail=")[0] for line in proc.stdout.splitlines()
                   if line.startswith("verdict=")]
        if proc.returncode != code or verdict != [output]:
            raise AssertionError(f"{installed} -> {candidate}: exit {proc.returncode}\n{proc.stdout}")
        print(f"{installed} -> {candidate}: {output}", flush=True)

    run("javac", "-cp", jar, "-d", work, HERE / "ReadApkSignerHistory.java")
    link = [aapt, "link", "-I", android_jar, "--manifest",
            HERE / "update_certificate_context/fixture/AndroidManifest.xml"]
    run(*link, "-o", "unsigned.apk")
    password = secrets.token_hex(16)
    keys = []
    for alias in ("old", "new"):
        store = alias + ".p12"
        run("keytool", "-genkeypair", "-storetype", "PKCS12", "-keystore", store,
            "-alias", alias, "-dname", "CN=Disposable test " + alias, "-keyalg", "EC",
            "-groupname", "secp256r1", "-validity", "30", "-storepass", password)
        keys.append(["--ks", store, "--ks-pass", "pass:" + password])
    old, new = keys

    def sign(output, *options, source="unsigned.apk"):
        run(*signer, "sign", "--v4-signing-enabled", "false", "--out", output,
            *options, source)

    sign("old.apk", *old)
    incompatible = "verdict=incompatible reason=no_signer_match_or_grant"
    same = "verdict=compatible reason=same_current_signers"
    for name, data, rollback in (("forward", "true", "false"), ("backward", "false", "true")):
        lineage = name + ".lineage"
        rotated = name + ".apk"
        run(*signer, "rotate", "--out", lineage, "--old-signer", *old,
            "--set-installed-data", data, "--set-rollback", rollback, "--new-signer", *new)
        options = [*old, "--next-signer", *new, "--lineage", lineage]
        sign(rotated, "--rotation-min-sdk-version", "33", *options)
        if name == "forward":
            expect("old.apk", rotated, 0, "verdict=compatible reason=candidate_grants_installed_data")
            expect(rotated, "old.apk", 1, incompatible)
            sign("future.apk", "--rotation-min-sdk-version", "34", *options)
            expect("old.apk", "future.apk", 0, same)
            sign("preview.apk", "--rotation-min-sdk-version", "33", "--rotation-targets-dev-release",
                 "true", *options)
            expect("old.apk", "preview.apk", 0, same)
        else:
            expect("old.apk", rotated, 1, incompatible)
            expect(rotated, "old.apk", 0, "verdict=compatible reason=installed_grants_rollback")

    sign("multi.apk", "--v3-signing-enabled", "false", *old, "--next-signer", *new)
    sign("reverse.apk", "--v3-signing-enabled", "false", *new, "--next-signer", *old)
    expect("multi.apk", "reverse.apk", 0, same)
    expect("multi.apk", "old.apk", 1, incompatible)
    expect("old.apk", "multi.apk", 1, incompatible)

    run(*link, "--rename-manifest-package", "local.reader.other", "-o", "other-unsigned.apk")
    sign("other.apk", *old, source="other-unsigned.apk")
    expect("old.apk", "other.apk", 2, "verdict=not_applicable reason=different_package")
    expect("old.apk", "unsigned.apk", 2, "verdict=invalid_apk input=candidate")
    (work / "broken.apk").write_bytes(b"invalid")
    expect("broken.apk", "old.apk", 2, "verdict=invalid_apk input=installed")
    expect("old.apk", "missing.apk", 2, "verdict=input_error input=candidate")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_tools", type=Path)
    parser.add_argument("android_jar", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run_checks(args.build_tools.resolve(), args.android_jar.resolve(), Path(directory))
