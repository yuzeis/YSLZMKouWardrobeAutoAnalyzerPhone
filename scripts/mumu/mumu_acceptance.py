#!/usr/bin/env python3
"""Fail-closed MuMu install, launch, and VPN capture acceptance harness."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.parse
from pathlib import Path
from typing import Any, Iterable, Sequence


PACKAGE_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")
COMPONENT_RE = re.compile(r"^([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+)$")


class HarnessError(RuntimeError):
    pass


class CommandError(HarnessError):
    def __init__(self, label: str, returncode: int, stdout: str, stderr: str):
        detail = (stderr or stdout).strip().splitlines()
        tail = detail[-1] if detail else "no command output"
        super().__init__(f"{label} failed with exit code {returncode}: {tail}")
        self.label = label
        self.returncode = returncode


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def run_id() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def decode_output(data: bytes) -> str:
    return data.decode("utf-8-sig", errors="replace")


def write_json(path: Path, value: Any) -> None:
    payload = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(payload, encoding="utf-8")
    temp.replace(path)


def write_text(path: Path, value: str) -> None:
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(value, encoding="utf-8")
    temp.replace(path)


def redact_argv(argv: Sequence[str], secrets: Iterable[str]) -> list[str]:
    secret_values = {value for value in secrets if value}
    return ["<redacted>" if value in secret_values else value for value in argv]


def redact_text(value: str, secrets: Iterable[str]) -> str:
    redacted = value
    for secret in {item for item in secrets if item}:
        redacted = redacted.replace(secret, "<redacted>")
    return redacted


@dataclasses.dataclass
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float


class CommandRecorder:
    def __init__(self, evidence_dir: Path, timeout_seconds: int):
        self.path = evidence_dir / "commands.jsonl"
        self.timeout_seconds = timeout_seconds

    def run(
        self,
        argv: Sequence[str | Path],
        label: str,
        *,
        check: bool = True,
        timeout: int | None = None,
        secrets: Iterable[str] = (),
        sample_limit: int = 8192,
    ) -> CommandResult:
        command = [str(value) for value in argv]
        started = time.monotonic()
        started_utc = utc_now()
        try:
            proc = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                timeout=timeout or self.timeout_seconds,
                check=False,
            )
            stdout_bytes = proc.stdout
            stderr_bytes = proc.stderr
            returncode = proc.returncode
        except subprocess.TimeoutExpired as exc:
            stdout_bytes = exc.stdout or b""
            stderr_bytes = exc.stderr or b""
            returncode = -1
            timed_out = True
        else:
            timed_out = False

        duration = round(time.monotonic() - started, 3)
        secret_values = tuple(value for value in secrets if value)
        stdout = redact_text(decode_output(stdout_bytes), secret_values)
        stderr = redact_text(decode_output(stderr_bytes), secret_values)
        record = {
            "argv": redact_argv(command, secrets),
            "duration_seconds": duration,
            "exit_code": returncode,
            "label": label,
            "started_utc": started_utc,
            "stderr_bytes": len(stderr_bytes),
            "stderr_sample": stderr[:sample_limit],
            "stderr_sha256": sha256_bytes(stderr_bytes),
            "stdout_bytes": len(stdout_bytes),
            "stdout_sample": stdout[:sample_limit],
            "stdout_sha256": sha256_bytes(stdout_bytes),
            "timed_out": timed_out,
        }
        with self.path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

        if timed_out:
            raise HarnessError(f"{label} timed out after {timeout or self.timeout_seconds} seconds")
        if check and returncode != 0:
            raise CommandError(label, returncode, stdout, stderr)
        return CommandResult(command, returncode, stdout, stderr, duration)


class Adb:
    def __init__(self, executable: Path, serial: str, recorder: CommandRecorder):
        self.executable = executable
        self.serial = serial
        self.recorder = recorder

    def run(
        self,
        args: Sequence[str | Path],
        label: str,
        *,
        check: bool = True,
        timeout: int | None = None,
        secrets: Iterable[str] = (),
        sample_limit: int = 8192,
    ) -> CommandResult:
        return self.recorder.run(
            [self.executable, "-s", self.serial, *args],
            label,
            check=check,
            timeout=timeout,
            secrets=secrets,
            sample_limit=sample_limit,
        )


def resolve_executable(value: str | None, label: str) -> Path:
    if not value:
        raise HarnessError(f"{label} is required; pass the CLI option or its documented environment variable")
    path = Path(value).expanduser().resolve()
    if not path.is_file():
        raise HarnessError(f"{label} does not exist or is not a file: {path}")
    return path


def validate_package(value: str, label: str = "package") -> str:
    if not PACKAGE_RE.fullmatch(value):
        raise HarnessError(f"invalid {label}: {value!r}")
    return value


def normalize_component(package: str, value: str) -> str:
    validate_package(package)
    if "/" in value:
        match = COMPONENT_RE.fullmatch(value)
        if not match:
            raise HarnessError(f"invalid Android component: {value!r}")
        return value
    activity = value
    if activity.startswith("."):
        activity = package + activity
    elif "." not in activity:
        activity = package + "." + activity
    if not re.fullmatch(r"[A-Za-z0-9_.$]+", activity):
        raise HarnessError(f"invalid Android activity: {value!r}")
    return f"{package}/{activity}"


def component_package(component: str) -> str:
    match = COMPONENT_RE.fullmatch(component)
    if not match:
        raise HarnessError(f"invalid Android component: {component!r}")
    return validate_package(match.group(1), "component package")


def parse_mumu_info(raw: str, vm_index: str) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HarnessError(f"MuMuManager info returned invalid JSON: {exc}") from exc

    candidate: Any = None
    if isinstance(value, dict) and "index" in value:
        candidate = value
    elif isinstance(value, dict) and vm_index in value:
        candidate = value[vm_index]
    elif isinstance(value, list):
        matches = [item for item in value if isinstance(item, dict) and str(item.get("index")) == vm_index]
        if len(matches) == 1:
            candidate = matches[0]

    if not isinstance(candidate, dict):
        raise HarnessError(f"MuMuManager info did not contain exactly one record for VM index {vm_index}")
    if str(candidate.get("index")) != vm_index:
        raise HarnessError(
            f"MuMuManager returned VM index {candidate.get('index')!r}, expected {vm_index!r}"
        )
    if "error_code" not in candidate or isinstance(candidate["error_code"], bool) or not isinstance(candidate["error_code"], int):
        raise HarnessError("MuMuManager info is missing an integer error_code")
    if candidate["error_code"] != 0:
        raise HarnessError(f"MuMu VM {vm_index} reports error_code={candidate.get('error_code')}")
    for field in ("is_android_started", "is_process_started"):
        if field not in candidate or not isinstance(candidate[field], bool):
            raise HarnessError(f"MuMuManager info is missing a boolean {field}")
    if candidate["is_android_started"]:
        if not candidate["is_process_started"]:
            raise HarnessError("MuMuManager reports Android started while the VM process is stopped")
        if not isinstance(candidate.get("adb_host_ip"), str) or not candidate["adb_host_ip"].strip():
            raise HarnessError("Android-ready MuMuManager info is missing a string adb_host_ip")
        adb_port = candidate.get("adb_port")
        if isinstance(adb_port, bool) or not isinstance(adb_port, int) or not (1 <= adb_port <= 65535):
            raise HarnessError("Android-ready MuMuManager info is missing a valid integer adb_port")
    return candidate


def get_mumu_info(
    manager: Path, vm_index: str, recorder: CommandRecorder, *, check: bool = True
) -> dict[str, Any]:
    result = recorder.run(
        [manager, "info", "--vmindex", vm_index],
        "mumu_info",
        check=check,
    )
    return parse_mumu_info(result.stdout, vm_index)


def expected_serial(info: dict[str, Any]) -> str:
    host = str(info.get("adb_host_ip") or "").strip()
    port = info.get("adb_port")
    if not host or isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise HarnessError("MuMuManager info is missing a valid adb_host_ip/adb_port pair")
    return f"{host}:{port}"


def parse_adb_devices(raw: str) -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices attached") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        details: dict[str, str] = {}
        for token in parts[2:]:
            if ":" in token:
                key, value = token.split(":", 1)
                details[key] = value
        devices.append({"serial": parts[0], "state": parts[1], "details": details})
    return devices


def wait_for_unique_device(
    adb_executable: Path,
    serial: str,
    recorder: CommandRecorder,
    timeout_seconds: int,
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout_seconds
    last_devices: list[dict[str, Any]] = []
    connect_attempted = False
    while True:
        result = recorder.run([adb_executable, "devices", "-l"], "adb_devices")
        last_devices = parse_adb_devices(result.stdout)
        online = [item for item in last_devices if item["state"] == "device"]
        if len(online) > 1:
            serials = ", ".join(item["serial"] for item in online)
            raise HarnessError(f"multiple online adb devices detected; refusing to choose: {serials}")
        if len(online) == 1:
            if online[0]["serial"] != serial:
                raise HarnessError(
                    f"the only online adb device is {online[0]['serial']!r}, expected {serial!r}"
                )
            return last_devices

        if not connect_attempted:
            recorder.run([adb_executable, "connect", serial], "adb_connect", check=False)
            connect_attempted = True
        if time.monotonic() >= deadline:
            states = ", ".join(f"{item['serial']}={item['state']}" for item in last_devices) or "none"
            raise HarnessError(
                f"no unique online adb device became ready within {timeout_seconds} seconds; observed {states}"
            )
        time.sleep(1.0)


def parse_getprop(raw: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in raw.splitlines():
        match = re.fullmatch(r"\[([^]]+)\]: \[(.*)\]", line.strip())
        if match:
            result[match.group(1)] = match.group(2)
    return result


def collect_device(adb: Adb, mumu_info: dict[str, Any], devices: list[dict[str, Any]]) -> dict[str, Any]:
    props_result = adb.run(["shell", "getprop"], "device_getprop", sample_limit=4096)
    props = parse_getprop(props_result.stdout)
    wm_size = adb.run(["shell", "wm", "size"], "device_wm_size").stdout.strip()
    wm_density = adb.run(["shell", "wm", "density"], "device_wm_density").stdout.strip()
    return {
        "adb_devices": devices,
        "api_level": props.get("ro.build.version.sdk"),
        "build_fingerprint": props.get("ro.build.fingerprint"),
        "build_tags": props.get("ro.build.tags"),
        "manufacturer": props.get("ro.product.manufacturer"),
        "model": props.get("ro.product.model"),
        "product": props.get("ro.product.name"),
        "release": props.get("ro.build.version.release"),
        "security_patch": props.get("ro.build.version.security_patch"),
        "supported_abis": [item for item in props.get("ro.product.cpu.abilist", "").split(",") if item],
        "mumu": mumu_info,
        "serial": adb.serial,
        "wm_density": wm_density,
        "wm_size": wm_size,
    }


def require_private_capture_control_access(adb: Adb) -> None:
    result = adb.run(["shell", "id", "-u"], "capture_control_shell_uid")
    if result.stdout.strip() != "0":
        raise HarnessError(
            "YKAPhone CaptureCtrl is not exported. Capture modes require an isolated "
            "MuMu VM whose ADB shell already runs as UID 0. "
            "Use preflight or install-smoke to test an ordinary ADB shell."
        )


def first_match(pattern: str, text: str) -> str | None:
    match = re.search(pattern, text, re.MULTILINE)
    return match.group(1).strip() if match else None


def parse_dumpsys_version_name(text: str) -> str | None:
    value = first_match(r"^\s*versionName=(.*?)\s*$", text)
    if value and len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def parse_uid(list_output: str, dumpsys_output: str, package: str | None = None) -> int | None:
    match = None
    for line in list_output.splitlines():
        candidate = re.fullmatch(r"package:([^\s]+)\s+uid:(\d+)", line.strip())
        if candidate and (package is None or candidate.group(1) == package):
            match = candidate
            break
    if not match:
        match = re.search(r"\buserId=(\d+)\b", dumpsys_output)
        return int(match.group(1)) if match else None
    return int(match.group(2))


def resolve_apksigner(value: str | None) -> tuple[list[str], str]:
    candidate: Path | None = None
    if value:
        candidate = Path(value).expanduser().resolve()
        if not candidate.is_file():
            raise HarnessError(f"apksigner does not exist or is not a file: {candidate}")
    else:
        roots = [os.environ.get("ANDROID_SDK_ROOT"), os.environ.get("ANDROID_HOME")]
        tools: list[Path] = []
        for root_value in roots:
            if not root_value:
                continue
            build_tools = Path(root_value).expanduser() / "build-tools"
            if build_tools.is_dir():
                tools.extend(build_tools.glob("*/apksigner.bat"))
                tools.extend(build_tools.glob("*/apksigner"))
        if tools:
            def version_key(item: Path) -> tuple[int, ...]:
                parts = re.findall(r"\d+", item.parent.name)
                return tuple(int(part) for part in parts)

            candidate = sorted(tools, key=version_key, reverse=True)[0].resolve()

    if candidate is None:
        raise HarnessError(
            "apksigner is required for signature evidence; pass --apksigner or set APKSIGNER/ANDROID_SDK_ROOT"
        )

    if candidate.suffix.lower() in {".bat", ".cmd"}:
        jar = candidate.parent / "lib" / "apksigner.jar"
        if not jar.is_file():
            raise HarnessError(f"could not find apksigner.jar next to {candidate}")
        java_home = os.environ.get("JAVA_HOME")
        java = Path(java_home) / "bin" / "java.exe" if java_home else None
        if java is None or not java.is_file():
            java_value = shutil.which("java")
            java = Path(java_value).resolve() if java_value else None
        if java is None or not java.is_file():
            raise HarnessError("Java is required to run apksigner; set JAVA_HOME or put java on PATH")
        return [str(java), "-jar", str(jar)], str(candidate)
    return [str(candidate)], str(candidate)


def resolve_aapt(value: str | None) -> Path:
    if value:
        candidate = Path(value).expanduser().resolve()
        if not candidate.is_file():
            raise HarnessError(f"aapt does not exist or is not a file: {candidate}")
        return candidate

    tools: list[Path] = []
    for root_value in (os.environ.get("ANDROID_SDK_ROOT"), os.environ.get("ANDROID_HOME")):
        if not root_value:
            continue
        build_tools = Path(root_value).expanduser() / "build-tools"
        if build_tools.is_dir():
            tools.extend(build_tools.glob("*/aapt.exe"))
            tools.extend(build_tools.glob("*/aapt"))
    if not tools:
        raise HarnessError("aapt is required to verify APK identity; pass --aapt or set AAPT/ANDROID_SDK_ROOT")

    def version_key(item: Path) -> tuple[int, ...]:
        return tuple(int(part) for part in re.findall(r"\d+", item.parent.name))

    return sorted(tools, key=version_key, reverse=True)[0].resolve()


def parse_aapt_badging(raw: str) -> dict[str, str]:
    package_line = next(
        (line.strip() for line in raw.splitlines() if line.startswith("package: ")),
        None,
    )
    if not package_line:
        raise HarnessError("aapt did not report an APK package declaration")
    match = re.match(
        r"^package: name='([^']+)' versionCode='([^']*)' versionName='([^']*)'",
        package_line,
    )
    if not match:
        raise HarnessError(f"could not parse aapt package declaration: {package_line}")
    package = validate_package(match.group(1), "APK manifest package")
    version_code = match.group(2)
    if not version_code.isdigit():
        raise HarnessError(f"APK manifest versionCode is not a decimal integer: {version_code!r}")
    return {
        "package": package,
        "version_code": version_code,
        "version_name": match.group(3),
    }


def inspect_apk_manifest(apk: Path, aapt: Path, recorder: CommandRecorder) -> dict[str, Any]:
    result = recorder.run(
        [aapt, "dump", "badging", apk],
        "input_apk_manifest",
        timeout=120,
        sample_limit=16384,
    )
    return {"apk_sha256": sha256_file(apk), **parse_aapt_badging(result.stdout)}


def parse_apksigner(raw: str) -> list[dict[str, Any]]:
    signers: dict[int, dict[str, Any]] = {}
    for line in raw.splitlines():
        digest = re.match(r"Signer #(\d+) certificate SHA-256 digest: ([0-9a-fA-F]+)$", line.strip())
        if digest:
            index = int(digest.group(1))
            signers.setdefault(index, {"index": index})["certificate_sha256"] = digest.group(2).lower()
            continue
        dn = re.match(r"Signer #(\d+) certificate DN: (.+)$", line.strip())
        if dn:
            index = int(dn.group(1))
            signers.setdefault(index, {"index": index})["certificate_dn"] = dn.group(2)
    values = [signers[index] for index in sorted(signers)]
    if not values or any("certificate_sha256" not in item for item in values):
        raise HarnessError("apksigner did not report a SHA-256 certificate digest")
    return values


def inspect_apk_signature(
    apk: Path,
    apksigner_prefix: Sequence[str],
    recorder: CommandRecorder,
    label: str,
) -> dict[str, Any]:
    result = recorder.run(
        [*apksigner_prefix, "verify", "--print-certs", apk],
        label,
        timeout=120,
        sample_limit=16384,
    )
    return {
        "apk_sha256": sha256_file(apk),
        "signers": parse_apksigner(result.stdout),
        "verification_output_sha256": sha256_bytes(result.stdout.encode("utf-8")),
    }


def collect_package(
    adb: Adb,
    package: str,
    apksigner_prefix: Sequence[str],
    recorder: CommandRecorder,
    *,
    input_apk: Path | None = None,
    input_manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    package = validate_package(package)
    paths_result = adb.run(["shell", "pm", "path", package], f"package_paths:{package}")
    paths = [line.removeprefix("package:").strip() for line in paths_result.stdout.splitlines() if line.startswith("package:")]
    if not paths:
        raise HarnessError(f"package is not installed or has no APK path: {package}")
    base_paths = [path for path in paths if path.endswith("/base.apk")]
    installed_base = base_paths[0] if base_paths else paths[0]

    dumpsys = adb.run(["shell", "dumpsys", "package", package], f"package_dumpsys:{package}", sample_limit=16384)
    uid_output = adb.run(
        ["shell", "cmd", "package", "list", "packages", "-U", package],
        f"package_uid:{package}",
    )
    uid = parse_uid(uid_output.stdout, dumpsys.stdout, package)
    if uid is None:
        raise HarnessError(f"could not determine UID for installed package {package}")

    with tempfile.TemporaryDirectory(prefix="ykaphone-mumu-apk-") as temp_dir:
        pulled_apk = Path(temp_dir) / "installed-base.apk"
        adb.run(["pull", installed_base, pulled_apk], f"package_pull_base:{package}", timeout=180)
        installed_signature = inspect_apk_signature(
            pulled_apk, apksigner_prefix, recorder, f"package_signature_installed:{package}"
        )

    result: dict[str, Any] = {
        "apk_paths": paths,
        "first_install_time": first_match(r"\bfirstInstallTime=(.+)$", dumpsys.stdout),
        "installed_base_sha256": installed_signature["apk_sha256"],
        "installed_signers": installed_signature["signers"],
        "last_update_time": first_match(r"\blastUpdateTime=(.+)$", dumpsys.stdout),
        "package": package,
        "target_sdk": first_match(r"\btargetSdk=(\d+)", dumpsys.stdout),
        "uid": uid,
        "version_code": first_match(r"\bversionCode=(\d+)", dumpsys.stdout),
        "version_name": parse_dumpsys_version_name(dumpsys.stdout),
    }
    if input_apk is not None:
        input_signature = inspect_apk_signature(
            input_apk, apksigner_prefix, recorder, f"package_signature_input:{package}"
        )
        installed_digests = sorted(item["certificate_sha256"] for item in installed_signature["signers"])
        input_digests = sorted(item["certificate_sha256"] for item in input_signature["signers"])
        result.update(
            {
                "installed_apk_matches_input": installed_signature["apk_sha256"]
                == input_signature["apk_sha256"],
                "input_apk_sha256": input_signature["apk_sha256"],
                "input_signers": input_signature["signers"],
                "signature_match": installed_digests == input_digests,
            }
        )
        if input_manifest is not None:
            result.update(
                {
                    "manifest_package_match": input_manifest["package"] == package,
                    "manifest_version_code_match": input_manifest["version_code"]
                    == result["version_code"],
                    "manifest_version_name_match": input_manifest["version_name"]
                    == result["version_name"],
                }
            )
    return result


def install_apk(adb: Adb, apk: Path, allow_downgrade: bool) -> dict[str, Any]:
    args: list[str | Path] = ["install", "-r", "-t"]
    if allow_downgrade:
        args.append("-d")
    args.append(apk)
    result = adb.run(args, "install_apk", timeout=300, sample_limit=16384)
    if "Success" not in result.stdout:
        raise HarnessError("adb install returned success exit status without a Success marker")
    return {
        "allow_downgrade": allow_downgrade,
        "apk": str(apk),
        "apk_sha256": sha256_file(apk),
        "output": result.stdout.strip(),
    }


def require_activity_status_ok(result: CommandResult, label: str) -> None:
    if not re.search(r"(?m)^Status:\s+ok\s*$", result.stdout):
        raise HarnessError(f"{label} did not report Android activity Status: ok")


def resolve_launcher(adb: Adb, package: str) -> str:
    result = adb.run(
        [
            "shell",
            "cmd",
            "package",
            "resolve-activity",
            "--brief",
            "-a",
            "android.intent.action.MAIN",
            "-c",
            "android.intent.category.LAUNCHER",
            package,
        ],
        f"resolve_launcher:{package}",
    )
    components = [line.strip() for line in result.stdout.splitlines() if COMPONENT_RE.fullmatch(line.strip())]
    if len(components) != 1:
        raise HarnessError(f"expected exactly one launcher activity for {package}, got {components or 'none'}")
    return components[0]


def launch_ui(adb: Adb, package: str, activity: str | None, force_stop: bool) -> dict[str, Any]:
    component = normalize_component(package, activity) if activity else resolve_launcher(adb, package)
    if component_package(component) != package:
        raise HarnessError(f"launcher component {component!r} does not belong to package {package!r}")
    if force_stop:
        adb.run(["shell", "am", "force-stop", package], f"force_stop:{package}")
    launch = adb.run(["shell", "am", "start", "-W", "-n", component], f"launch_ui:{package}", timeout=60)
    require_activity_status_ok(launch, f"UI launch for {package}")
    deadline = time.monotonic() + 15
    pid = ""
    while time.monotonic() < deadline:
        pid_result = adb.run(["shell", "pidof", package], f"pidof:{package}", check=False)
        pid = pid_result.stdout.strip().split()[0] if pid_result.stdout.strip() else ""
        if pid:
            break
        time.sleep(1)
    if not pid:
        raise HarnessError(f"package process did not start after launching UI: {package}")
    focus = adb.run(["shell", "dumpsys", "window", "windows"], f"window_focus:{package}", sample_limit=8192)
    return {
        "component": component,
        "force_stop": force_stop,
        "launch_output": launch.stdout.strip(),
        "package": package,
        "pid": int(pid),
        "window_dump_sha256": sha256_bytes(focus.stdout.encode("utf-8")),
        "window_mentions_package": package in focus.stdout,
    }


def service_is_running(adb: Adb, package: str, service_pattern: str) -> tuple[bool, str]:
    if not service_pattern.strip():
        raise HarnessError("capture service pattern must not be empty")
    result = adb.run(
        ["shell", "dumpsys", "activity", "services", package],
        f"capture_services:{package}",
        sample_limit=12288,
    )
    running = any(
        "ServiceRecord{" in line and package in line and service_pattern in line
        for line in result.stdout.splitlines()
    )
    return running, result.stdout


def wait_for_service(
    adb: Adb,
    package: str,
    service_pattern: str,
    expected_running: bool,
    timeout_seconds: int,
) -> str:
    deadline = time.monotonic() + timeout_seconds
    last = ""
    while True:
        running, last = service_is_running(adb, package, service_pattern)
        if running == expected_running:
            return last
        if time.monotonic() >= deadline:
            state = "start" if expected_running else "stop"
            raise HarnessError(
                f"capture service pattern {service_pattern!r} did not {state} within {timeout_seconds} seconds"
            )
        time.sleep(1)


def parse_capture_file(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < 24:
        raise HarnessError(f"capture file is too small to be PCAP/PCAPNG: {len(data)} bytes")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        return parse_pcapng(data)
    return parse_pcap(data)


def parse_pcap(data: bytes) -> dict[str, Any]:
    magic = data[:4]
    endian_map = {
        b"\xd4\xc3\xb2\xa1": "<",
        b"\xa1\xb2\xc3\xd4": ">",
        b"\x4d\x3c\xb2\xa1": "<",
        b"\xa1\xb2\x3c\x4d": ">",
    }
    endian = endian_map.get(magic)
    if endian is None:
        raise HarnessError(f"unknown capture file magic: {magic.hex()}")
    major, minor, _, _, snaplen, link_type = struct.unpack_from(endian + "HHiIII", data, 4)
    if (major, minor) != (2, 4):
        raise HarnessError(f"unsupported PCAP version {major}.{minor}")
    if snaplen == 0:
        raise HarnessError("invalid PCAP snaplen 0")
    offset = 24
    packets = 0
    captured_bytes = 0
    while offset < len(data):
        if offset + 16 > len(data):
            raise HarnessError("truncated PCAP packet header")
        _, _, captured_length, original_length = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        if captured_length > original_length:
            raise HarnessError("PCAP captured length exceeds original packet length")
        if captured_length > snaplen:
            raise HarnessError("PCAP captured length exceeds global snaplen")
        if offset + captured_length > len(data):
            raise HarnessError("truncated PCAP packet data")
        offset += captured_length
        packets += 1
        captured_bytes += captured_length
    return {
        "captured_packet_bytes": captured_bytes,
        "file_bytes": len(data),
        "format": "pcap",
        "link_types": [link_type],
        "packet_count": packets,
        "valid": True,
    }


def parse_pcapng(data: bytes) -> dict[str, Any]:
    offset = 0
    endian: str | None = None
    packets = 0
    captured_bytes = 0
    blocks = 0
    sections = 0
    interfaces: list[int] = []
    link_types: list[int] = []
    while offset < len(data):
        if offset + 12 > len(data):
            raise HarnessError("truncated PCAPNG block header")
        raw_type = data[offset : offset + 4]
        if raw_type == b"\x0a\x0d\x0d\x0a":
            if offset + 16 > len(data):
                raise HarnessError("truncated PCAPNG section header")
            bom = data[offset + 8 : offset + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise HarnessError(f"invalid PCAPNG byte-order magic: {bom.hex()}")
            major, minor = struct.unpack_from(endian + "HH", data, offset + 12)
            if (major, minor) != (1, 0):
                raise HarnessError(f"unsupported PCAPNG version {major}.{minor}")
            sections += 1
            interfaces = []
        if endian is None:
            raise HarnessError("PCAPNG does not start with a section header block")
        block_type, block_length = struct.unpack_from(endian + "II", data, offset)
        if block_length < 12 or block_length % 4 != 0 or offset + block_length > len(data):
            raise HarnessError(f"invalid PCAPNG block length {block_length} at offset {offset}")
        if block_type == 0x0A0D0D0A and block_length < 28:
            raise HarnessError("invalid PCAPNG section header block length")
        trailing_length = struct.unpack_from(endian + "I", data, offset + block_length - 4)[0]
        if trailing_length != block_length:
            raise HarnessError(f"PCAPNG block length mismatch at offset {offset}")
        if block_type == 0x00000001:
            if block_length < 20:
                raise HarnessError("invalid PCAPNG interface description block")
            link_type = struct.unpack_from(endian + "H", data, offset + 8)[0]
            interfaces.append(link_type)
            link_types.append(link_type)
        elif block_type == 0x00000006:
            if block_length < 32:
                raise HarnessError("invalid PCAPNG enhanced packet block")
            interface_id = struct.unpack_from(endian + "I", data, offset + 8)[0]
            if interface_id >= len(interfaces):
                raise HarnessError("PCAPNG enhanced packet references an unknown interface")
            captured_length = struct.unpack_from(endian + "I", data, offset + 20)[0]
            original_length = struct.unpack_from(endian + "I", data, offset + 24)[0]
            padded_length = (captured_length + 3) & ~3
            if captured_length > original_length:
                raise HarnessError("PCAPNG captured length exceeds original packet length")
            if 28 + padded_length + 4 > block_length:
                raise HarnessError("PCAPNG enhanced packet data exceeds its block")
            packets += 1
            captured_bytes += captured_length
        elif block_type == 0x00000003:
            if block_length < 16:
                raise HarnessError("invalid PCAPNG simple packet block")
            if not interfaces:
                raise HarnessError("PCAPNG simple packet has no interface description")
            original_length = struct.unpack_from(endian + "I", data, offset + 8)[0]
            payload_area = block_length - 16
            captured_length = min(original_length, payload_area)
            if payload_area - captured_length > 3:
                raise HarnessError("invalid PCAPNG simple packet padding")
            packets += 1
            captured_bytes += captured_length
        elif block_type == 0x00000002:
            if block_length < 32:
                raise HarnessError("invalid PCAPNG packet block")
            interface_id = struct.unpack_from(endian + "H", data, offset + 8)[0]
            if interface_id >= len(interfaces):
                raise HarnessError("PCAPNG packet references an unknown interface")
            captured_length = struct.unpack_from(endian + "I", data, offset + 20)[0]
            original_length = struct.unpack_from(endian + "I", data, offset + 24)[0]
            padded_length = (captured_length + 3) & ~3
            if captured_length > original_length:
                raise HarnessError("PCAPNG captured length exceeds original packet length")
            if 28 + padded_length + 4 > block_length:
                raise HarnessError("PCAPNG packet data exceeds its block")
            packets += 1
            captured_bytes += captured_length
        offset += block_length
        blocks += 1
    return {
        "block_count": blocks,
        "captured_packet_bytes": captured_bytes,
        "file_bytes": len(data),
        "format": "pcapng",
        "link_types": sorted(set(link_types)),
        "packet_count": packets,
        "section_count": sections,
        "valid": True,
    }


def launch_capture_target(
    adb: Adb,
    package: str,
    activity: str | None,
    traffic_url: str | None,
) -> dict[str, Any]:
    if traffic_url:
        parsed = urllib.parse.urlsplit(traffic_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise HarnessError("--traffic-url must be an absolute http(s) URL")
        if parsed.username or parsed.password:
            raise HarnessError("--traffic-url must not contain embedded credentials")
        result = adb.run(
            [
                "shell",
                "am",
                "start",
                "-W",
                "-a",
                "android.intent.action.VIEW",
                "-d",
                traffic_url,
                "-p",
                package,
            ],
            f"capture_target_url:{package}",
            secrets=[traffic_url],
            timeout=60,
        )
        require_activity_status_ok(result, f"traffic URL launch for {package}")
        return {
            "mode": "url",
            "origin": f"{parsed.scheme}://{parsed.netloc}",
            "output": result.stdout.strip(),
            "package": package,
        }
    component = normalize_component(package, activity) if activity else resolve_launcher(adb, package)
    if component_package(component) != package:
        raise HarnessError(f"traffic component {component!r} does not belong to package {package!r}")
    result = adb.run(
        ["shell", "am", "start", "-W", "-n", component],
        f"capture_target_launch:{package}",
        timeout=60,
    )
    require_activity_status_ok(result, f"traffic activity launch for {package}")
    return {"component": component, "mode": "launcher", "output": result.stdout.strip(), "package": package}


def capture_ctrl_command(
    adb: Adb,
    component: str,
    action: str,
    api_key: str,
    extras: Sequence[str] = (),
) -> CommandResult:
    args = [
        "shell",
        "am",
        "start",
        "-W",
        "-n",
        component,
        "--es",
        "action",
        action,
        "--es",
        "api_key",
        api_key,
        *extras,
    ]
    result = adb.run(
        args,
        f"capture_ctrl_{action}",
        secrets=[api_key],
        timeout=90,
        sample_limit=16384,
    )
    require_activity_status_ok(result, f"CaptureCtrl {action}")
    return result


def run_capture_smoke(
    adb: Adb,
    evidence_dir: Path,
    capture_component: str,
    capture_filter_package: str,
    api_key: str,
    remote_pcap_dir: str,
    service_pattern: str,
    vpn_ready_timeout: int,
    stop_timeout: int,
    capture_seconds: int,
    min_packets: int,
    max_dump_size: int,
    expected_format: str,
    expected_linktype: int,
    traffic_activity: str | None,
    traffic_url: str | None,
) -> dict[str, Any]:
    capture_package = component_package(capture_component)
    target_package = validate_package(capture_filter_package, "capture filter package")
    if capture_package == target_package:
        raise HarnessError("capture filter package must differ from the VPN capture app package")
    if not api_key:
        raise HarnessError("CaptureCtrl API key is required for a repeatable adb-driven capture smoke test")
    if not service_pattern.strip():
        raise HarnessError("capture service pattern must not be empty")
    if not remote_pcap_dir.startswith("/sdcard/") or ".." in remote_pcap_dir.split("/"):
        raise HarnessError("--remote-pcap-dir must be an absolute safe path below /sdcard")

    target_paths = adb.run(
        ["shell", "pm", "path", target_package], f"capture_target_paths:{target_package}"
    ).stdout
    if not any(line.startswith("package:") for line in target_paths.splitlines()):
        raise HarnessError(f"capture filter package is not installed: {target_package}")
    target_uid_raw = adb.run(
        ["shell", "cmd", "package", "list", "packages", "-U", target_package],
        f"capture_target_uid:{target_package}",
    ).stdout
    target_uid = parse_uid(target_uid_raw, "", target_package)
    if target_uid is None:
        raise HarnessError(f"could not determine capture target UID: {target_package}")

    pcap_name = f"ykaphone-mumu-{run_id()}.pcapng"
    remote_path = remote_pcap_dir.rstrip("/") + "/" + pcap_name
    local_path = evidence_dir / "capture.pcapng"
    start_attempted = False
    start_output = ""
    active_status_output = ""
    start_service_dump = ""
    target_launch: dict[str, Any] | None = None
    stop_output = ""
    stopped_status_output = ""
    stop_service_dump = ""
    started_utc = utc_now()
    cleanup_errors: list[str] = []
    force_stop_used = False
    session: dict[str, Any] = {
        "capture_component": capture_component,
        "capture_package": capture_package,
        "capture_target": {"package": target_package, "uid": target_uid},
        "file": {"local_name": local_path.name, "remote_path": remote_path},
        "maximum_dump_bytes": max_dump_size,
        "minimum_packet_count": min_packets,
        "expected_capture_format": expected_format,
        "expected_linktype": expected_linktype,
        "started_utc": started_utc,
        "status": "running",
        "traffic_wait_seconds": capture_seconds,
    }
    write_json(evidence_dir / "mumu_capture_session.json", session)

    extras = [
        "--es",
        "pcap_dump_mode",
        "pcap_file",
        "--es",
        "pcap_name",
        pcap_name,
        "--ez",
        "pcapng_format",
        "true",
        "--es",
        "app_filter",
        target_package,
        "--ez",
        "root_capture",
        "false",
        "--ez",
        "full_payload",
        "true",
        "--ei",
        "max_dump_size",
        str(max_dump_size),
    ]
    primary_error: Exception | None = None
    try:
        start_attempted = True
        start = capture_ctrl_command(adb, capture_component, "start", api_key, extras)
        start_output = start.stdout.strip()
        start_service_dump = wait_for_service(
            adb, capture_package, service_pattern, True, vpn_ready_timeout
        )
        active_status_output = capture_ctrl_command(
            adb, capture_component, "get_status", api_key
        ).stdout.strip()
        target_launch = launch_capture_target(adb, target_package, traffic_activity, traffic_url)
        session.update({"start_output": start_output, "target_launch": target_launch})
        write_json(evidence_dir / "mumu_capture_session.json", session)
        time.sleep(capture_seconds)
    except Exception as exc:
        primary_error = exc
    finally:
        if start_attempted:
            try:
                stop = capture_ctrl_command(adb, capture_component, "stop", api_key)
                stop_output = stop.stdout.strip()
            except Exception as exc:
                cleanup_errors.append(f"CaptureCtrl stop failed: {exc}")
            try:
                stop_service_dump = wait_for_service(
                    adb, capture_package, service_pattern, False, stop_timeout
                )
            except Exception as exc:
                cleanup_errors.append(f"capture service did not stop: {exc}")
                force_stop_used = True
                forced = adb.run(
                    ["shell", "am", "force-stop", capture_package],
                    f"capture_force_stop:{capture_package}",
                    check=False,
                )
                if forced.returncode != 0:
                    cleanup_errors.append(
                        f"force-stop fallback failed with exit code {forced.returncode}"
                    )
                else:
                    try:
                        stop_service_dump = wait_for_service(
                            adb, capture_package, service_pattern, False, stop_timeout
                        )
                    except Exception as fallback_exc:
                        cleanup_errors.append(
                            f"capture service remained active after force-stop: {fallback_exc}"
                        )
            try:
                stopped_status_output = capture_ctrl_command(
                    adb, capture_component, "get_status", api_key
                ).stdout.strip()
            except Exception as exc:
                cleanup_errors.append(f"CaptureCtrl stopped-status query failed: {exc}")

        try:
            pid_result = adb.run(
                ["shell", "pidof", capture_package], "capture_app_pid", check=False
            )
            pid = pid_result.stdout.strip().split()[0] if pid_result.stdout.strip() else ""
            log_args: list[str] = ["logcat", "-d", "-v", "threadtime"]
            if pid:
                log_args.extend(["--pid", pid])
            else:
                log_args.extend(
                    [
                        "-s",
                        "CaptureCtrl:V",
                        "CaptureService:V",
                        "PCAPdroid:V",
                        "AndroidRuntime:E",
                        "*:S",
                    ]
                )
            logcat = adb.run(
                log_args, "capture_logcat", check=False, timeout=60, sample_limit=4096
            )
            write_text(evidence_dir / "adb.logcat.txt", logcat.stdout)
            if logcat.returncode != 0:
                cleanup_errors.append(f"logcat collection failed with exit code {logcat.returncode}")
        except Exception as exc:
            cleanup_errors.append(f"logcat collection failed: {exc}")

    session.update(
        {
            "cleanup": {
                "errors": cleanup_errors,
                "force_stop_used": force_stop_used,
            },
            "service": {
                "active_status_output": active_status_output,
                "pattern": service_pattern,
                "start_dump_sha256": sha256_bytes(start_service_dump.encode("utf-8")),
                "stopped_status_output": stopped_status_output,
                "stop_dump_sha256": sha256_bytes(stop_service_dump.encode("utf-8")),
            },
            "start_output": start_output,
            "stop_output": stop_output,
            "target_launch": target_launch,
        }
    )
    if primary_error is not None or cleanup_errors:
        errors = ([str(primary_error)] if primary_error is not None else []) + cleanup_errors
        session.update({"completed_utc": utc_now(), "errors": errors, "status": "failed"})
        write_json(evidence_dir / "mumu_capture_session.json", session)
        raise HarnessError("capture smoke failed: " + " | ".join(errors)) from primary_error

    try:
        remote_stat = adb.run(
            ["shell", "ls", "-ln", remote_path], "capture_remote_stat", timeout=30
        ).stdout.strip()
        adb.run(["pull", remote_path, local_path], "capture_pull", timeout=180)
        if not local_path.is_file():
            raise HarnessError("adb pull completed but capture file is missing from evidence directory")
        parsed_capture = parse_capture_file(local_path)
        if parsed_capture["format"] != expected_format:
            raise HarnessError(
                f"capture format is {parsed_capture['format']}, expected {expected_format}"
            )
        if parsed_capture["link_types"] != [expected_linktype]:
            raise HarnessError(
                f"capture link types are {parsed_capture['link_types']}, expected [{expected_linktype}]"
            )
        if parsed_capture["packet_count"] < min_packets:
            raise HarnessError(
                f"capture contains {parsed_capture['packet_count']} packets, required at least {min_packets}"
            )
        session.update(
            {
                "completed_utc": utc_now(),
                "file": {
                    **parsed_capture,
                    "local_name": local_path.name,
                    "remote_path": remote_path,
                    "remote_stat": remote_stat,
                    "sha256": sha256_file(local_path),
                },
                "status": "passed",
            }
        )
        write_json(evidence_dir / "mumu_capture_session.json", session)
        return session
    except Exception as exc:
        session.update(
            {"completed_utc": utc_now(), "errors": [str(exc)], "status": "failed"}
        )
        write_json(evidence_dir / "mumu_capture_session.json", session)
        raise


def write_hash_manifest(evidence_dir: Path) -> None:
    manifest = evidence_dir / "sha256sums.txt"
    lines: list[str] = []
    for path in sorted(item for item in evidence_dir.rglob("*") if item.is_file() and item != manifest):
        relative = path.relative_to(evidence_dir).as_posix()
        lines.append(f"{sha256_file(path)}  {relative}")
    write_text(manifest, "\n".join(lines) + "\n")


def add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--mumu-manager", default=os.environ.get("MUMU_MANAGER"))
    parser.add_argument("--mumu-adb", default=os.environ.get("MUMU_ADB"))
    parser.add_argument("--vm-index", default=os.environ.get("VM_INDEX"))
    parser.add_argument(
        "--serial",
        default=os.environ.get("MUMU_SERIAL") or os.environ.get("ANDROID_SERIAL"),
    )
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--device-timeout", type=int, default=60)
    parser.add_argument("--vm-timeout", type=int, default=180)
    parser.add_argument("--command-timeout", type=int, default=60)
    parser.add_argument("--launch-vm", action=argparse.BooleanOptionalAction, default=None)


def add_package_options(parser: argparse.ArgumentParser, *, require_apk: bool) -> None:
    parser.add_argument("--package", required=True)
    parser.add_argument("--apk", required=require_apk)
    parser.add_argument("--activity")
    parser.add_argument("--apksigner", default=os.environ.get("APKSIGNER"))
    parser.add_argument("--aapt", default=os.environ.get("AAPT"))
    parser.add_argument("--allow-downgrade", action="store_true")
    parser.add_argument("--force-stop", action=argparse.BooleanOptionalAction, default=True)


def add_capture_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--capture-component", required=True)
    parser.add_argument("--capture-filter-package", required=True)
    parser.add_argument("--api-key", default=os.environ.get("PCAPDROID_API_KEY"))
    parser.add_argument("--remote-pcap-dir", default="/sdcard/Download/PCAPdroid")
    parser.add_argument("--capture-service-pattern", default="CaptureService")
    parser.add_argument("--vpn-ready-timeout", type=int, default=120)
    parser.add_argument("--capture-stop-timeout", type=int, default=60)
    parser.add_argument("--capture-seconds", type=int, default=15)
    parser.add_argument("--min-packets", type=int, default=1)
    parser.add_argument("--max-dump-size", type=int, default=64 * 1024 * 1024)
    parser.add_argument("--expected-format", choices=("pcapng", "pcap"), default="pcapng")
    parser.add_argument("--expected-linktype", type=int, default=101)
    parser.add_argument("--traffic-activity")
    parser.add_argument("--traffic-url")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="mode", required=True)

    preflight = subparsers.add_parser("preflight", help="read-only MuMu/device evidence")
    add_common_options(preflight)

    install = subparsers.add_parser("install-smoke", help="install APK, verify identity, and launch UI")
    add_common_options(install)
    add_package_options(install, require_apk=True)

    capture = subparsers.add_parser("capture-smoke", help="run CaptureCtrl against an installed app")
    add_common_options(capture)
    add_package_options(capture, require_apk=False)
    add_capture_options(capture)

    full = subparsers.add_parser("full", help="install, launch, and prove a non-empty VPN capture")
    add_common_options(full)
    add_package_options(full, require_apk=True)
    add_capture_options(full)
    return parser


def validate_positive(value: int, label: str, *, allow_zero: bool = False) -> None:
    minimum = 0 if allow_zero else 1
    if value < minimum:
        raise HarnessError(f"{label} must be >= {minimum}")


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    evidence_dir = Path(args.evidence_dir).expanduser().resolve()
    evidence_dir.mkdir(parents=True, exist_ok=True)
    if any(evidence_dir.iterdir()):
        raise HarnessError(f"evidence directory must be empty: {evidence_dir}")
    recorder = CommandRecorder(evidence_dir, args.command_timeout)
    result: dict[str, Any] = {
        "completed_utc": None,
        "harness_sha256": sha256_file(Path(__file__).resolve()),
        "mode": args.mode,
        "python_version": sys.version.split()[0],
        "started_utc": utc_now(),
        "status": "running",
        "tool": "YKAPhone MuMu acceptance harness",
        "tool_version": 1,
    }
    exit_code = 1
    try:
        validate_positive(args.device_timeout, "--device-timeout")
        validate_positive(args.vm_timeout, "--vm-timeout")
        validate_positive(args.command_timeout, "--command-timeout")
        if not args.vm_index or not re.fullmatch(r"\d+", str(args.vm_index)):
            raise HarnessError("VM index is required and must be a non-negative integer")
        vm_index = str(args.vm_index)
        manager = resolve_executable(args.mumu_manager, "MuMuManager")
        adb_executable = resolve_executable(args.mumu_adb, "MuMu adb")

        info = get_mumu_info(manager, vm_index, recorder)
        launch_vm = args.launch_vm if args.launch_vm is not None else args.mode != "preflight"
        if not info["is_android_started"]:
            if not launch_vm:
                raise HarnessError(f"MuMu VM {vm_index} is not Android-ready and --launch-vm was not enabled")
            if not info["is_process_started"]:
                recorder.run(
                    [manager, "control", "--vmindex", vm_index, "launch"],
                    "mumu_launch",
                    timeout=args.vm_timeout,
                )
            deadline = time.monotonic() + args.vm_timeout
            while True:
                info = get_mumu_info(manager, vm_index, recorder)
                if info["is_android_started"]:
                    break
                if time.monotonic() >= deadline:
                    raise HarnessError(f"MuMu VM {vm_index} did not become Android-ready")
                time.sleep(2)

        manager_serial = expected_serial(info)
        serial = args.serial or manager_serial
        if serial != manager_serial:
            raise HarnessError(
                f"explicit serial {serial!r} does not match MuMuManager VM {vm_index} serial {manager_serial!r}"
            )
        devices = wait_for_unique_device(adb_executable, serial, recorder, args.device_timeout)
        adb = Adb(adb_executable, serial, recorder)
        device = collect_device(adb, info, devices)
        write_json(evidence_dir / "mumu_device.json", device)
        result.update({"serial": serial, "vm_index": vm_index})

        if args.mode in {"capture-smoke", "full"}:
            require_private_capture_control_access(adb)

        if args.mode in {"install-smoke", "capture-smoke", "full"}:
            package = validate_package(args.package)
            apksigner_prefix, apksigner_display = resolve_apksigner(args.apksigner)
            result["package"] = package
            result["apksigner"] = apksigner_display
            apk: Path | None = None
            input_manifest: dict[str, Any] | None = None
            if args.mode in {"install-smoke", "full"}:
                apk = Path(args.apk).expanduser().resolve()
                if not apk.is_file():
                    raise HarnessError(f"APK does not exist or is not a file: {apk}")
                aapt = resolve_aapt(args.aapt)
                result["aapt"] = str(aapt)
                input_manifest = inspect_apk_manifest(apk, aapt, recorder)
                write_json(evidence_dir / "mumu_input_apk.json", input_manifest)
                if input_manifest["package"] != package:
                    raise HarnessError(
                        f"input APK package {input_manifest['package']!r} does not match --package {package!r}"
                    )
                install_evidence = install_apk(adb, apk, args.allow_downgrade)
                write_json(evidence_dir / "mumu_install.json", install_evidence)

            package_evidence = collect_package(
                adb,
                package,
                apksigner_prefix,
                recorder,
                input_apk=apk,
                input_manifest=input_manifest,
            )
            write_json(evidence_dir / "mumu_package.json", package_evidence)
            if apk is not None:
                required_identity_checks = (
                    "installed_apk_matches_input",
                    "manifest_package_match",
                    "manifest_version_code_match",
                    "manifest_version_name_match",
                    "signature_match",
                )
                failed_checks = [
                    name for name in required_identity_checks if package_evidence.get(name) is not True
                ]
                if failed_checks:
                    raise HarnessError(
                        "installed APK identity verification failed: " + ", ".join(failed_checks)
                    )
            launch_evidence = launch_ui(adb, package, args.activity, args.force_stop)
            write_json(evidence_dir / "mumu_ui_launch.json", launch_evidence)

        if args.mode in {"capture-smoke", "full"}:
            validate_positive(args.vpn_ready_timeout, "--vpn-ready-timeout")
            validate_positive(args.capture_stop_timeout, "--capture-stop-timeout")
            validate_positive(args.capture_seconds, "--capture-seconds")
            validate_positive(args.min_packets, "--min-packets")
            validate_positive(args.max_dump_size, "--max-dump-size")
            if args.max_dump_size > 2_147_483_647:
                raise HarnessError("--max-dump-size exceeds Android Intent int range")
            if not (0 <= args.expected_linktype <= 65535):
                raise HarnessError("--expected-linktype must fit an unsigned 16-bit value")
            capture_component = normalize_component(
                component_package(args.capture_component), args.capture_component
            )
            if component_package(capture_component) != args.package:
                raise HarnessError("--capture-component must belong to --package")
            capture_evidence = run_capture_smoke(
                adb,
                evidence_dir,
                capture_component,
                args.capture_filter_package,
                args.api_key or "",
                args.remote_pcap_dir,
                args.capture_service_pattern,
                args.vpn_ready_timeout,
                args.capture_stop_timeout,
                args.capture_seconds,
                args.min_packets,
                args.max_dump_size,
                args.expected_format,
                args.expected_linktype,
                args.traffic_activity,
                args.traffic_url,
            )
            write_json(evidence_dir / "mumu_capture_session.json", capture_evidence)

        result["status"] = "passed"
        exit_code = 0
    except Exception as exc:  # Evidence must survive every failure path.
        result["status"] = "failed"
        result["error_type"] = type(exc).__name__
        result["error"] = str(exc)
        write_text(evidence_dir / "failure.txt", traceback.format_exc())
        print(f"ERROR: {exc}", file=sys.stderr)
    finally:
        result["completed_utc"] = utc_now()
        write_json(evidence_dir / "run.json", result)
        write_hash_manifest(evidence_dir)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
