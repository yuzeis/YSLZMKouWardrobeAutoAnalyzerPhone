from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import secrets
import ssl
import urllib.parse
import urllib.request
import zipfile


MAX_RESPONSE_BYTES = 1024 * 1024


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl) -> None:
        return None


def parse_endpoint(value: str) -> tuple[str, str, int]:
    invalid = argparse.ArgumentTypeError("expected an HTTPS origin such as https://collector.example:443")
    try:
        endpoint = urllib.parse.urlsplit(value)
        host, port = endpoint.hostname, endpoint.port
    except ValueError as error:
        raise invalid from error
    if (endpoint.scheme != "https" or not host or endpoint.username is not None
            or endpoint.path not in {"", "/"} or endpoint.netloc.endswith(":") or port == 0
            or any(character in value for character in "?#\\")
            or any(character.isspace() or ord(character) < 32 or ord(character) == 127
                   for character in value)):
        raise invalid
    return f"https://{endpoint.netloc}", host, 443 if port is None else port


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_bundle(session_id: str, analysis_status: str, host: str, port: int) -> tuple[bytes, str]:
    pcapng = bytes.fromhex(
        "0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000"
        "0100000014000000650000000000000014000000"
    )
    encode = lambda value: json.dumps(value, separators=(",", ":")).encode()
    analysis_succeeded = analysis_status == "success"
    collector_metadata = {"collector_host": host, "collector_port": port}
    files = {
        "capture.pcapng": pcapng,
        "device.json": encode({
            **collector_metadata,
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
            **collector_metadata,
            "package_name": "cn.yka.phone.preview",
            "version_name": "Ver1.3-rc1-Geschlossenheit",
            "version_code": 10302, "build_type": "release", "debug": False,
            "dump_mode": "TCP_EXPORTER", "capture_interface": "@inet", "ip_mode": "BOTH",
            "pcapng": True, "full_payload": True, "dump_extensions": False,
            "max_dump_size": 268435456, "selected_packages": ["com.zulong.yslzm"],
        }),
        "game.json": encode({"installed_targets": [{
            "package_name": "com.zulong.yslzm", "version_name": "2.4.8",
            "version_code": 1072, "first_install_time": 1, "last_update_time": 2,
            "label": "Life Makeover", "source_dir": "/data/app/game/base.apk",
            "target_sdk": 35, "min_sdk": 23, "installer_package": "e2e",
            "signatures": [{"certificate_base64": "AA==", "sha256": "A" * 64}],
        }]}),
        "config/effective.json": encode({
            **collector_metadata,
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
        # Keep the archive above the collector's maximum chunk size to exercise
        # more than one chunk even when the server allows 1 MiB chunks.
        "runtime.log": secrets.token_bytes(2304 * 1024),
        "exceptions.log": b"",
        "consent.json": encode({
            "consent_scope": "complete_unredacted_yka_diagnostic_upload_v4",
            "accepted": True, "accepted_at_epoch_ms": 1, "disclosure_version": 4,
            "consented_primary_host": host, "consented_primary_port": port,
            "consented_fallback_host": "", "consented_fallback_port": 0,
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
    parser = argparse.ArgumentParser(description="Verify upload and replay on one HTTPS collector")
    parser.add_argument("--endpoint", required=True, type=parse_endpoint, metavar="HTTPS_ORIGIN")
    parser.add_argument("--ca", required=True)
    parser.add_argument(
        "--analysis-status", choices=("success", "failed"), default="success"
    )
    args = parser.parse_args()
    endpoint, host, port = args.endpoint

    context = ssl.create_default_context(cafile=args.ca)
    opener = urllib.request.build_opener(
        NoRedirects(), urllib.request.HTTPSHandler(context=context)
    )
    token = secrets.token_urlsafe(32)
    session_id = "e2e_" + secrets.token_hex(12)
    idempotency_key = "idem_" + secrets.token_hex(16)
    archive, manifest_sha = make_bundle(session_id, args.analysis_status, host, port)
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
    uploads_url = endpoint + "/v1/uploads"
    init_url = uploads_url + "/init"
    initialized = request_json(
        opener, init_url, token, "POST", init_body, init_headers
    )
    upload_id = initialized.get("upload_id")
    if not isinstance(upload_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", upload_id):
        raise RuntimeError("collector returned an invalid upload id")
    upload_url = f"{uploads_url}/{upload_id}"
    chunk_size = int(initialized["chunk_size_bytes"])
    if not 0 < chunk_size < len(archive):
        raise RuntimeError("E2E archive must exercise at least two chunks")
    chunk_count = (len(archive) + chunk_size - 1) // chunk_size
    for index, offset in enumerate(range(0, len(archive), chunk_size)):
        put_chunk(
            opener,
            upload_url,
            token,
            index,
            offset,
            archive[offset : offset + chunk_size],
        )
    finalize_url = f"{upload_url}/finalize"
    finalize_body = json.dumps(
        {"archive_sha256": archive_sha, "manifest_sha256": manifest_sha},
        separators=(",", ":"),
    ).encode()
    committed = request_json(opener, finalize_url, token, "POST", finalize_body)
    replay = request_json(
        opener, init_url, token, "POST", init_body, init_headers
    )
    if replay.get("upload_id") != upload_id:
        raise RuntimeError("init replay returned a different upload id")
    if replay.get("commit_ack") != committed:
        raise RuntimeError("init replay returned a different commit ACK")
    replay_ack = request_json(opener, finalize_url, token, "POST", finalize_body)
    if replay_ack != committed:
        raise RuntimeError("finalize replay returned a different commit ACK")
    if committed.get("archive_sha256") != archive_sha:
        raise RuntimeError("collector ACK archive hash mismatch")
    if committed.get("manifest_sha256") != manifest_sha or not committed.get("case_code"):
        raise RuntimeError("collector ACK is incomplete")
    if committed.get("expires_at_epoch_ms") != 0:
        raise RuntimeError("collector ACK must declare no automatic expiry")
    print(
        json.dumps(
            {
                "status": "ok",
                "upload_id": upload_id,
                "case_code": committed.get("case_code"),
                "archive_sha256": archive_sha,
                "analysis_status": args.analysis_status,
                "endpoint": endpoint,
                "idempotent_replay": True,
                "chunk_count": chunk_count,
            },
            ensure_ascii=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
