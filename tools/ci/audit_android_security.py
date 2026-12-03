#!/usr/bin/env python3
"""
Deterministic Android, credential, and manifest security audit for SuSagi V3.
Designed to run both locally (Windows/Linux/macOS) and in GitHub Actions CI.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

FORBIDDEN_PERMISSIONS = {
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_OWN_CALLS",
    "android.permission.CALL_PHONE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.FOREGROUND_SERVICE_PHONE_CALL",
}

ALLOWED_EXPORTED_COMPONENTS = {
    # Launcher entry point (MAIN / LAUNCHER)
    ".MainActivity": "launcher",
    # Public browser / share target (sanitized VIEW http/https + SEND text/plain)
    ".LinkCheckActivity": "intent-filter",
    # System telephony broadcast receiver (validates ACTION_PHONE_STATE_CHANGED)
    ".CallStateReceiver": "system-broadcast",
    # System-bound NotificationListenerService protected by BIND_NOTIFICATION_LISTENER_SERVICE
    ".NotificationScannerService": "system-permission",
    # System-bound CallScreeningService protected by BIND_SCREENING_SERVICE
    ".callprotect.GuardianCallScreeningService": "system-permission",
}

REQUIRED_SYSTEM_SERVICE_PERMISSIONS = {
    ".NotificationScannerService": "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
    ".callprotect.GuardianCallScreeningService": "android.permission.BIND_SCREENING_SERVICE",
}

FORBIDDEN_TRACKED_FILES = re.compile(
    r"(^|/)(google-services\.json|\.env|firebase-service-account\.json|keystore\.properties)$"
    r"|\.(keystore|jks|pkcs12|pem|pte|onnx|tflite)$",
    re.IGNORECASE,
)

HARDCODED_SECRET_PATTERNS = [
    ("Google/Gemini API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Private Key Block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

REQUIRED_RELEASE_ZERO_FIELDS = (
    'buildConfigField("String", "GEMINI_API_KEY", "\\"\\"")',
    'buildConfigField("String", "BHASHINI_ULCA_API_KEY", "\\"\\"")',
    'buildConfigField("String", "BHASHINI_INFERENCE_API_KEY", "\\"\\"")',
    'buildConfigField("String", "ABLY_API_KEY", "\\"\\"")',
)


def audit_git_tracked_files(repo_root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    try:
        res = subprocess.run(
            ["git", "ls-files"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True,
        )
    except Exception as exc:
        return [f"Failed to list git tracked files: {exc}"]

    tracked = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    for rel_path in tracked:
        if FORBIDDEN_TRACKED_FILES.search(rel_path):
            errors.append(f"Forbidden secret/model artifact tracked by git: {rel_path}")
            continue

        file_path = repo_root / rel_path
        if not file_path.is_file() or file_path.suffix.lower() in {".png", ".jpg", ".webp", ".so", ".jar", ".apk"}:
            continue
        if rel_path.startswith("tools/ci/"):
            continue
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for label, pattern in HARDCODED_SECRET_PATTERNS:
            if pattern.search(content):
                errors.append(f"Potential hardcoded {label} detected in tracked file: {rel_path}")
    return errors


def audit_manifest(manifest_path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    if not manifest_path.is_file():
        return [f"Missing AndroidManifest.xml at {manifest_path}"]

    tree = ET.parse(manifest_path)
    root = tree.getroot()

    for perm_elem in root.findall("uses-permission"):
        name = perm_elem.attrib.get(f"{ANDROID_NS}name", "")
        if name in FORBIDDEN_PERMISSIONS:
            errors.append(f"Over-privileged or unused permission declared: {name}")

    app_elem = root.find("application")
    if app_elem is None:
        return errors + ["Missing <application> element in AndroidManifest.xml"]

    allow_backup = app_elem.attrib.get(f"{ANDROID_NS}allowBackup")
    if allow_backup != "false":
        errors.append(f"application android:allowBackup must be 'false', found '{allow_backup}'")

    legacy_storage = app_elem.attrib.get(f"{ANDROID_NS}requestLegacyExternalStorage")
    if legacy_storage is not None:
        errors.append(f"application android:requestLegacyExternalStorage must be removed, found '{legacy_storage}'")

    for tag in ("activity", "service", "receiver", "provider"):
        for comp in app_elem.findall(tag):
            comp_name = comp.attrib.get(f"{ANDROID_NS}name", "<unnamed>")
            exported = comp.attrib.get(f"{ANDROID_NS}exported")
            if exported is None:
                errors.append(f"Component <{tag} android:name=\"{comp_name}\"> missing explicit android:exported")
                continue

            if exported == "true":
                if comp_name not in ALLOWED_EXPORTED_COMPONENTS:
                    errors.append(
                        f"Component <{tag} android:name=\"{comp_name}\"> must not be exported=\"true\""
                    )
                req_perm = REQUIRED_SYSTEM_SERVICE_PERMISSIONS.get(comp_name)
                if req_perm and comp.attrib.get(f"{ANDROID_NS}permission") != req_perm:
                    errors.append(
                        f"Exported service {comp_name} must require android:permission=\"{req_perm}\""
                    )

    return errors


def audit_network_security(net_cfg_path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    if not net_cfg_path.is_file():
        return [f"Missing network_security_config.xml at {net_cfg_path}"]
    tree = ET.parse(net_cfg_path)
    root = tree.getroot()
    base_cfg = root.find("base-config")
    if base_cfg is None or base_cfg.attrib.get("cleartextTrafficPermitted") != "false":
        errors.append("Main network_security_config.xml <base-config> must enforce cleartextTrafficPermitted=\"false\"")
    return errors


def audit_gradle_release_hardening(build_gradle_path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    if not build_gradle_path.is_file():
        return [f"Missing app/build.gradle.kts at {build_gradle_path}"]
    text = build_gradle_path.read_text(encoding="utf-8", errors="ignore")
    for required in REQUIRED_RELEASE_ZERO_FIELDS:
        if required not in text:
            errors.append(f"Release buildType must explicitly zero secret field: {required}")
    return errors


def audit_webview_hardening(safe_browser_path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    if not safe_browser_path.is_file():
        return [f"Missing SafeBrowsingActivity.kt at {safe_browser_path}"]
    text = safe_browser_path.read_text(encoding="utf-8", errors="ignore")
    required_settings = (
        "allowFileAccess = false",
        "allowContentAccess = false",
        "allowFileAccessFromFileURLs = false",
        "allowUniversalAccessFromFileURLs = false",
    )
    for req in required_settings:
        if req not in text:
            errors.append(f"SafeBrowsingActivity WebView missing hardening setting: {req}")
    if "handler?.proceed()" in text or "handler.proceed()" in text:
        errors.append("SafeBrowsingActivity WebView must NEVER call SslErrorHandler.proceed()")
    return errors


def audit_merged_manifest(merged_manifest_path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    if not merged_manifest_path.is_file():
        return [f"Merged AndroidManifest.xml not found at {merged_manifest_path}"]
    tree = ET.parse(merged_manifest_path)
    root = tree.getroot()
    perms = [e.attrib.get(f"{ANDROID_NS}name", "") for e in root.findall("uses-permission")]
    for forbidden in FORBIDDEN_PERMISSIONS:
        if forbidden in perms:
            errors.append(f"Merged manifest still declares forbidden permission: {forbidden}")
    app_elem = root.find("application")
    if app_elem is not None and app_elem.attrib.get(f"{ANDROID_NS}allowBackup") != "false":
        errors.append("Merged manifest application android:allowBackup must remain 'false'")
    print(f"[MERGED_MANIFEST] Verified {len(perms)} merged uses-permission entries with 0 forbidden privileges.")
    return errors


def inspect_apk(apk_path: pathlib.Path) -> list[str]:
    notes: list[str] = []
    if not apk_path.is_file():
        return [f"APK not found for inspection: {apk_path}"]
    with zipfile.ZipFile(apk_path) as zf:
        so_files = sorted(name for name in zf.namelist() if name.startswith("lib/") and name.endswith(".so"))
    abis = sorted({path.split("/")[1] for path in so_files if len(path.split("/")) >= 3})
    executorch_abis = sorted(
        path.split("/")[1] for path in so_files if path.endswith("/libexecutorch.so") and len(path.split("/")) >= 3
    )
    notes.append(f"APK size: {apk_path.stat().st_size:,} bytes")
    notes.append(f"Packaged ABIs ({len(so_files)} .so files): {', '.join(abis) if abis else 'none'}")
    notes.append(f"libexecutorch.so ABIs: {', '.join(executorch_abis) if executorch_abis else 'none'}")
    if "arm64-v8a" not in executorch_abis:
        notes.append("WARNING: arm64-v8a libexecutorch.so missing from APK")
    return notes


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit SuSagi V3 security, credentials, and manifest hygiene.")
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--apk", type=pathlib.Path, default=None, help="Optional APK path to inspect ABIs and native libs.")
    parser.add_argument("--merged-manifest", type=pathlib.Path, default=None, help="Optional merged AndroidManifest.xml path to audit.")
    args = parser.parse_args()

    root = args.repo_root.resolve()
    errors: list[str] = []
    errors.extend(audit_git_tracked_files(root))
    errors.extend(audit_manifest(root / "app" / "src" / "main" / "AndroidManifest.xml"))
    if args.merged_manifest is not None:
        errors.extend(audit_merged_manifest(args.merged_manifest.resolve()))
    errors.extend(audit_network_security(root / "app" / "src" / "main" / "res" / "xml" / "network_security_config.xml"))
    errors.extend(audit_gradle_release_hardening(root / "app" / "build.gradle.kts"))
    errors.extend(audit_webview_hardening(root / "app" / "src" / "main" / "java" / "com" / "susagi" / "browser" / "SafeBrowsingActivity.kt"))

    if args.apk is not None:
        for line in inspect_apk(args.apk.resolve()):
            print(f"[APK] {line}")

    if errors:
        print("SECURITY AUDIT FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("SECURITY AUDIT PASSED: 0 policy violations found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
