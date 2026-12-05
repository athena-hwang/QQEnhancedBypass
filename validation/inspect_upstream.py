"""Read-only inventory. Findings are evidence, not patched upstream code."""
import hashlib
import json
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
def read(path):
    return (root / path).read_text(encoding="utf-8")
entry = read("app/src/main/assets/xposed_init").strip()
build = read("app/build.gradle")
result = {
    "wrapper_missing": [p for p in ["gradlew", "gradlew.bat", "gradle/wrapper/gradle-wrapper.jar"] if not (root / p).is_file()],
    "entry": entry,
    "entry_source_exists": (root / "app/src/main/java" / (entry.replace(".", "/") + ".java")).is_file(),
    "entry_keep_rule_matches": bool(re.search(r"-keep\s+class\s+" + re.escape(entry) + r"\s*\{", read("app/proguard-rules.pro"))),
    "compile_sdk": re.search(r"compileSdk\s+(\d+)", build).group(1),
    "min_sdk": re.search(r"minSdk\s+(\d+)", build).group(1),
    "target_sdk": re.search(r"targetSdk\s+(\d+)", build).group(1),
    "native_abis": sorted(set(re.findall(r'"(arm64-v8a|armeabi-v7a|x86_64|x86)"', build))),
    "ndk_version_explicit": "ndkVersion" in build,
    "wrapper_checksum_present": "distributionSha256Sum=" in read("gradle/wrapper/gradle-wrapper.properties"),
    "license_sha256": hashlib.sha256((root / "LICENSE").read_bytes()).hexdigest(),
    "runtime_upstream_module_tested": False,
}
print(json.dumps(result, ensure_ascii=False, indent=2))
