from __future__ import annotations

import argparse
import hashlib
import io
import json
import secrets
import ssl
import urllib.error
import urllib.request
import urllib.parse
import zipfile


MAX_RESPONSE_BYTES = 1024 * 1024


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_bundle(session_id: str, analysis_status: str) -> tuple[bytes, str]:
    pcapng = bytes.fromhex(
        "0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000"
        "0100000014000000650000000000000014000000"
    )
    encode = lambda value: json.dumps(value, separators=(",", ":")).encode()
    analysis_succeeded = analysis_status == "success"
    files = {
        "capture.pcapng": pcapng,
        "device.json": encode({
            "manufacturer": "e2e", "brand": "e2e", "model": "e2e", "device": "e2e",
            "product": "e2e", "hardware": "e2e", "board": "e2e", "display": "e2e",
            "fingerprint": "e2e/fingerprint", "build_id": "E2E", "build_incremental": "1",
            "security_patch": "2026-01-01", "sdk_int": 35, "release": "15",
            "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384,
            "android_id": "unredacted-e2e-id", "locale": "zh-CN",
            "time_zone": "Asia/Shanghai", "heap_max_bytes": 1, "heap_total_bytes": 1,
            "heap_free_bytes": 1, "private_storage_available_bytes": 1,
            "background_restricted": False, "battery_optimization_ignored": True,
            "notifications_enabled": True,
        }),
        "app.json": encode({
            "package_name": "cn.yka.phone.preview",
            "version_name": "Ver1.3-rc1-Geschlossenheit",
            "version_code": 10302, "build_type": "release", "debug": False,
            "dump_mode": "TCP_EXPORTER", "capture_interface": "@inet", "ip_mode": "BOTH",
            "pcapng": True, "full_payload": True, "dump_extensions": False,
            "max_dump_size": 268435456, "collector_host": "m5.ctymc.cn",
            "collector_port": 23406, "selected_packages": ["com.zulong.yslzm"],
        }),
        "game.json": encode({"installed_targets": [{
            "package_name": "com.zulong.yslzm", "version_name": "2.4.8",
            "version_code": 1072, "first_install_time": 1, "last_update_time": 2,
            "label": "Life Makeover", "source_dir": "/data/app/game/base.apk",
            "target_sdk": 35, "min_sdk": 23, "installer_package": "e2e",
            "signatures": [{"certificate_base64": "AA==", "sha256": "A" * 64}],
        }]}),
        "config/effective.json": encode({
            "schema_version": 1, "config_id": "e2e_config_12345678", "config_version": 2,
            "issued_at_millis": 1, "expires_at_millis": 2, "min_shell_version": 1,
            "target_package": "com.zulong.yslzm", "minimum_game_version": 1049,
            "maximum_game_version": 2147483647, "signed_payload_sha256": "B" * 64,
            "compatibility_profiles": {"profiles": []}, "compact_catalog": {"entries": []},
            "compact_registry": {"entries": []}, "pool_catalog": {"pools": []},
            "dictionary_id": "e2e_dictionary_12345678",
            "dictionary_version": 2, "dictionary_payload_sha256": "C" * 64,
        }),
        "streams/index.json": b"{}",
        "frames.ndjson": b"",
        "analysis-report.json": encode(
            {"analysis_status": "readable", "export_allowed": True}
            if analysis_succeeded else
            {"analysis_status": "failed", "failure_reason": "synthetic e2e analysis failure"}
        ),
        # The collector permits 1 MiB chunks; keep the incompressible archive above
        # two chunks so this test proves both DNS routes actually carry payload.
        "runtime.log": secrets.token_bytes(2304 * 1024),
        "exceptions.log": b"",
        "consent.json": encode({
            "consent_scope": "complete_unredacted_yka_diagnostic_upload_v4",
            "accepted": True, "accepted_at_epoch_ms": 1, "disclosure_version": 4,
            "consented_primary_host": "m5.ctymc.cn", "consented_primary_port": 23406,
            "consented_fallback_host": "by.ctymc.cn", "consented_fallback_port": 23406,
            "capture_scope": {"scope": "selected_android_uid",
                              "selected_packages": ["com.zulong.yslzm"]},
            "unrelated_device_data_collection_possible": True,
            "includes_full_raw_pcapng": True,
            "includes_device_app_game_config_metadata": True,
            "includes_protocol_analysis_and_import_code": analysis_succeeded,
            "analysis_succeeded": analysis_succeeded,
            "includes_runtime_logs_and_exceptions": True,
            "redacted": False,
            "raw_part_retention_policy": "no_time_based_expiry",
            "completed_bundle_retention_policy": "no_time_based_expiry",
            "user_deletion_supported": False,
        }),
    }
    if analysis_status == "success":
        files["canonical.json"] = b"{}"
        files["import-code.json"] = b"{}"
    manifest = {
        "schemaVersion": 1,
        "sessionId": session_id,
        "createdAtEpochMillis": 1,
        "analysis_status": analysis_status,
        "files": [
            {"path": path, "sizeBytes": len(value), "sha256": sha256(value)}
            for path, value in files.items()
        ],
    }
    if analysis_status == "failed":
        manifest["failure_reason"] = "synthetic e2e analysis failure"
    manifest_raw = json.dumps(manifest, separators=(",", ":")).encode()
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
        for path, value in files.items():
            output.writestr(path, value)
        output.writestr("manifest.json", manifest_raw)
    return archive.getvalue(), sha256(manifest_raw)


def request_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    token: str,
    method: str,
    body: bytes,
    headers: dict[str, str] | None = None,
) -> dict:
    request_headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-YKA-Install-Token": token,
    }
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(
        url, data=body, headers=request_headers, method=method
    )
    with opener.open(request, timeout=30) as response:
        payload = response.read(MAX_RESPONSE_BYTES + 1)
        if len(payload) > MAX_RESPONSE_BYTES:
            raise RuntimeError("collector response exceeded 1 MiB")
        if response.status < 200 or response.status >= 300:
            raise RuntimeError(f"collector returned HTTP {response.status}")
    parsed = json.loads(payload)
    if not isinstance(parsed, dict):
        raise RuntimeError("collector response was not a JSON object")
    return parsed


def put_chunk(
    opener: urllib.request.OpenerDirector,
    url: str,
    token: str,
    index: int,
    offset: int,
    chunk: bytes,
) -> None:
    request = urllib.request.Request(
        f"{url}/chunks/{index}",
        data=chunk,
        method="PUT",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/octet-stream",
            "X-YKA-Install-Token": token,
            "X-YKA-Chunk-SHA256": sha256(chunk),
            "X-YKA-Chunk-Offset": str(offset),
        },
    )
    with opener.open(request, timeout=30) as response:
        payload = response.read(MAX_RESPONSE_BYTES + 1)
        if response.status < 200 or response.status >= 300:
            raise RuntimeError(f"chunk upload returned HTTP {response.status}")
        if len(payload) > MAX_RESPONSE_BYTES:
            raise RuntimeError("chunk response exceeded 1 MiB")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--primary", required=True)
    parser.add_argument("--backup", required=True)
    parser.add_argument("--ca", required=True)
    parser.add_argument(
        "--analysis-status", choices=("success", "failed"), default="success"
    )
    args = parser.parse_args()

    context = ssl.create_default_context(cafile=args.ca)
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context)
    )
    token = secrets.token_urlsafe(32)
    session_id = "e2e_" + secrets.token_hex(12)
    idempotency_key = "idem_" + secrets.token_hex(16)
    archive, manifest_sha = make_bundle(session_id, args.analysis_status)
    archive_sha = sha256(archive)
    init_body = json.dumps(
        {
            "idempotency_key": idempotency_key,
            "session_id": session_id,
            "archive_size_bytes": len(archive),
            "archive_sha256": archive_sha,
            "manifest_sha256": manifest_sha,
        },
        separators=(",", ":"),
    ).encode()
    init_headers = {"Idempotency-Key": idempotency_key}
    primary = args.primary.rstrip("/")
    backup = args.backup.rstrip("/")
    if urllib.parse.urlparse(primary).scheme != "https" or urllib.parse.urlparse(backup).scheme != "https":
        raise RuntimeError("E2E collector URLs must use HTTPS")
    if primary == backup:
        raise RuntimeError("E2E primary and backup URLs must differ")
    initialized = request_json(
        opener, primary + "/v1/uploads/init", token, "POST", init_body, init_headers
    )
    upload_id = initialized["upload_id"]
    chunk_size = int(initialized["chunk_size_bytes"])
    used_routes: list[str] = []
    for index, offset in enumerate(range(0, len(archive), chunk_size)):
        route = primary if index % 2 == 0 else backup
        used_routes.append(route)
        put_chunk(
            opener,
            f"{route}/v1/uploads/{upload_id}",
            token,
            index,
            offset,
            archive[offset : offset + chunk_size],
        )
    if len(used_routes) < 2:
        raise RuntimeError("E2E archive must exercise at least two chunks")
    if primary not in used_routes or backup not in used_routes:
        raise RuntimeError("E2E must exercise both primary and backup chunk routes")
    finalize_body = json.dumps(
        {"archive_sha256": archive_sha, "manifest_sha256": manifest_sha},
        separators=(",", ":"),
    ).encode()
    committed = request_json(
        opener,
        f"{primary}/v1/uploads/{upload_id}/finalize",
        token,
        "POST",
        finalize_body,
    )
    replay = request_json(
        opener, backup + "/v1/uploads/init", token, "POST", init_body, init_headers
    )
    replay_ack = request_json(
        opener,
        f"{backup}/v1/uploads/{upload_id}/finalize",
        token,
        "POST",
        finalize_body,
    )
    if replay.get("upload_id") != upload_id:
        raise RuntimeError("backup route returned a different upload id")
    if committed != replay_ack:
        raise RuntimeError("finalize ACK changed across the backup route")
    if committed.get("archive_sha256") != archive_sha:
        raise RuntimeError("collector ACK archive hash mismatch")
    if committed.get("manifest_sha256") != manifest_sha or not committed.get("case_code"):
        raise RuntimeError("collector ACK is incomplete")
    expires = committed.get("expires_at_epoch_ms")
    if expires != 0:
        raise RuntimeError("collector ACK must declare no automatic expiry")
    if replay_ack.get("expires_at_epoch_ms") != expires:
        raise RuntimeError("collector ACK expiry changed across the backup route")
    print(
        json.dumps(
            {
                "status": "ok",
                "upload_id": upload_id,
                "case_code": committed.get("case_code"),
                "archive_sha256": archive_sha,
                "analysis_status": args.analysis_status,
                "primary": primary,
                "backup": backup,
                "idempotent_replay": True,
                "chunk_routes": used_routes,
            },
            ensure_ascii=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
