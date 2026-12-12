# YKAPhone HTTPS Collector v1

Production collector for user-approved full diagnostic archives. It is HTTPS-only
and implements the Android transport exactly:

- `POST /v1/uploads/init`
- `PUT /v1/uploads/{upload_id}/chunks/{part}`
- `POST /v1/uploads/{upload_id}/finalize`

`init` requires `Idempotency-Key` plus matching JSON `idempotency_key`,
`session_id`, `archive_size_bytes`, `archive_sha256`, and `manifest_sha256`.
An incomplete response includes both `received_bytes` and `next_part`. A new
upload starts at zero for both fields. A retry with the same installation token,
idempotency key, and bundle returns the committed byte offset and the next chunk
index for that upload ID. Use both values to resume. When all bytes are present,
proceed to `finalize`. A completed upload replays `commit_ack`.
The negotiated chunk size stays fixed for the lifetime of the upload. A change
to the default applies to new uploads. Daily limits reset at midnight UTC.
Quota responses report the seconds remaining until that reset.

An expired ID no longer accepts writes. Within `YKAPCAP_METADATA_RETENTION_SECONDS`
(seven days by default, measured from the last update), an identical retry can
receive a new ID and the verified prefix of the old upload. The collector checks
the original installation, request, manifest, and ordered chunk digests before
copying the prefix. Files in `retained` remain unchanged. Only a continuation
with new acknowledged bytes on the same UTC day and source IP can reuse its
original session slot. The new archive still reserves its full byte budget.
Missing or damaged evidence gives no offset credit.

Each chunk requires `X-YKA-Chunk-SHA256` and `X-YKA-Chunk-Offset`. `finalize`
returns `case_code`, acknowledged `archive_sha256`, `manifest_sha256`, and
`expires_at_epoch_ms=0` (no automatic expiry) only
after the complete ZIP, manifest, required raw files, and embedded PCAPNG pass
validation. EOF or a partial upload is never success.

The installation token scopes every idempotency key and retains the documented
per-installation daily quota. It is not hardware attestation: an unauthenticated
client can mint another token, so the collector also enforces independent daily
session/byte ceilings for the observed source IP and globally. Caddy replaces
`X-Real-IP` with its connection peer's address. The collector accepts that single
IP only in explicit proxy mode and only from a loopback peer. Missing, duplicate,
and invalid values cause HTTP 400. Direct mode uses the socket peer and ignores
forwarded headers. NAT users share the same IP quota. A completed mapping and its
commit ACK remain durable after the temporary upload directory is removed, so a
client retry after a lost HTTP response receives the same upload ID, case code,
and hashes without consuming quota or publishing a second case. Incomplete
reservations are reconciled against session state at startup; missing or corrupt
session state is discarded without aborting collector startup and its reservation
is released.

Every archive includes the PCAPNG, device/app/game/config metadata, reconstructed
stream and frame indexes, analysis report, runtime log, exceptions, and consent
record. A manifest with `analysis_status=success` additionally requires the raw
`canonical.json` and `import-code.json`. A failed-analysis manifest omits those
nonexistent exports and instead requires a nonempty `failure_reason`; all other
raw evidence remains mandatory.

The current archive authorization contract is disclosure v4 with consent scope
`complete_unredacted_yka_diagnostic_upload_v4`. Deploy this collector revision
before distributing a v4 client. An older collector accepts `init` and chunks
because the consent document is inside the ZIP, but correctly rejects `finalize`;
that leaves no completed case for the dashboard to display.

The server writes only generated UUID and case-code paths, rejects ZIP traversal,
duplicate entries, symlinks, bad CRC, malformed PCAP/PCAPNG, hash mismatch,
oversize archives, wrong offsets, slow requests, expired sessions, low disk, and
excess concurrent clients. TLS handshakes run after TCP accept only after a connection
slot is reserved; handshake, first-request, body-idle, and total-request deadlines are
independent hard limits. Bodies and ZIP entries are read incrementally, with manifest,
entry-count, single-file, expansion-ratio, and total-expansion limits. The production
budget is 128 MiB per ZIP and per expanded archive: `capture.pcapng` may use at most
112 MiB while every other file, including the manifest, shares a 16 MiB budget.
Metadata JSON has its own 16 MiB ceiling, so a current effective configuration is not
incorrectly constrained by the manifest's separate 1 MiB limit. Completed cases and
idempotency receipts do not expire by age. An expired or invalid incomplete upload is
moved into the maintainer-only `retained` tree instead of being deleted; active upload
timeouts and daily quotas still protect the service. At startup, interrupted final case
publication artifacts are moved into that same retained tree and their associated sessions
are reopened for an idempotent finalize retry subject to the normal active-session timeout.
The same rollback runs immediately if a live finalize operation fails before publishing a
case. Finalization checks the free-space floor on the collector and case volumes. If a
hard link cannot be created, the copy also needs room for a second archive on the case
volume and in the total storage budget, including space reserved by other uploads.
Insufficient space returns HTTP 507. The uploaded archive can be finalized again within
its active-session timeout. Completed receipts are replayed even when space is low.
Users have no read or delete API, and maintainers remain responsible for capacity and
compliance handling. Final cases are atomically published.

## TLS and deployment

Provision `/etc/ykaphone-pcap/tls/server.crt`, `server.key`, and public `ca.crt`
out-of-band. Set `YKAPCAP_TLS_SERVER_NAME` in the private
`/etc/ykaphone-pcap/collector.env` to the DNS hostname configured in the Android
client's HTTPS endpoint. Use a fully qualified ASCII DNS hostname without a trailing
dot. The preflight requires an exact DNS SAN match, ignoring case, and verifies
that the certificate and key match. The collector requires TLS 1.2 or later.
Private keys must never enter this repository. `install.sh` refuses to enable the
service without both files and masks the prior unauthenticated raw TCP socket.
During an in-place deployment the installer renames any old receiver unit to a
timestamped `*.legacy-disabled.*` file on that server; those rollback copies are
deployment-local and are not part of the release source archive.
The installer never removes `/var/lib/ykaphone-pcap`: that state tree remains
owned by `ykapcap`, while application code and configuration/TLS directories are
root-owned and not writable by the service account. If `ca.key` is present in
the collector TLS directory, the installer refuses deployment; the CA signing
key belongs only in offline custody.

When using the bundled OpenSSL templates, create the root with `root-ca.cnf` and
copy `server-cert.cnf` into private deployment configuration. Replace the
`collector.example.invalid` values in `CN` and `DNS.1` with the configured
hostname, then sign the leaf CSR with the `server_ext` section. Deploy the
leaf certificate, leaf private key, and public root certificate. The root
must carry critical `CA:TRUE` and `keyCertSign,cRLSign` extensions; a bare
`openssl req -x509` certificate without those extensions is rejected by strict
OpenSSL/Android trust validation. Only the public `ca.crt` is embedded in the
client. Keep `ca.key` offline; only the leaf `server.key` belongs on the
collector host.

The Android client uses HTTPS on port 443. Copy `Caddyfile.example` into the
private Caddy configuration and replace the example hostname in both the site
address and `tls_server_name` with the configured name before importing it in
the main Caddyfile. Caddy presents the provisioned private-CA leaf and proxies
the three upload routes to the HTTPS collector at `127.0.0.1:23406`.
The upstream TLS connection verifies the leaf against `ca.crt` and checks the
configured hostname. Other requests receive HTTP
404. Grant the Caddy service identity execute (traverse) access to
`/etc/ykaphone-pcap` and `/etc/ykaphone-pcap/tls` and read access to `server.crt`,
`server.key`, and `ca.crt` using file ACLs. Check those ACLs again after rotation
before reloading Caddy.

Use the bind and proxy settings in `collector.env.example` for
`/etc/ykaphone-pcap/collector.env`. Provision the TLS hostname there before
running `install.sh`. On upgrade the installer preserves the existing file,
so add the setting to older installations before restarting the collector.
`YKAPCAP_TRUST_LOOPBACK_PROXY=1` requires a numeric
loopback bind address. The collector code defaults to direct mode
(`YKAPCAP_TRUST_LOOPBACK_PROXY=0`).
`X-YKA-Install-Token` is required on init, chunk, and finalize. It must be a
stable 32-256 character random installation token; the server stores only its
SHA-256 hash and rejects requests whose token does not own the upload.

## Verification

Run `python -m unittest discover -s tests -v`. On the Linux host, the collector
service runs `--check-config` with its service environment before listening.
After TLS provisioning, validate the Caddy configuration with `caddy validate
--config /etc/caddy/Caddyfile --adapter caddyfile` and perform an Android HTTPS
upload to verify the full path.
