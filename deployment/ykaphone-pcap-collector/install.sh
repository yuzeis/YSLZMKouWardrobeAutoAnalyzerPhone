#!/usr/bin/env bash
set -euo pipefail

# Run as root on the collector host. TLS private key provisioning is deliberately
# separate: this installer refuses to enable the service without it.
SOURCE_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
APP_DIR=/usr/local/lib/ykaphone-pcap
CONFIG_DIR=/etc/ykaphone-pcap
STATE_DIR=/var/lib/ykaphone-pcap
USER_NAME=ykapcap
CASE_GROUP=ykapcap-cases

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root" >&2
  exit 2
fi
if ! id -u "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$USER_NAME"
fi
if ! getent group "$CASE_GROUP" >/dev/null; then
  groupadd --system "$CASE_GROUP"
fi
install -d -m 0755 -o root -g root "$APP_DIR"
install -d -m 0750 -o "$USER_NAME" -g "$USER_NAME" "$STATE_DIR"
install -d -m 0750 -o root -g "$USER_NAME" "$CONFIG_DIR" "$CONFIG_DIR/tls"
install -m 0755 -o root -g root "$SOURCE_DIR/collector.py" "$APP_DIR/collector.py"
install -m 0644 -o root -g root "$SOURCE_DIR/ykaphone-pcap-tls.service" /etc/systemd/system/ykaphone-pcap-tls.service
install -m 0644 -o root -g root "$SOURCE_DIR/ykaphone-pcap.tmpfiles" /etc/tmpfiles.d/ykaphone-pcap.conf
if [ ! -f "$CONFIG_DIR/collector.env" ]; then
  install -m 0640 -o root -g "$USER_NAME" "$SOURCE_DIR/collector.env.example" "$CONFIG_DIR/collector.env"
fi
chown root:"$USER_NAME" "$CONFIG_DIR/collector.env"
chmod 0640 "$CONFIG_DIR/collector.env"

# Prevent a previously installed legacy raw-TCP socket from remaining active.
systemctl disable --now ykaphone-pcap.socket ykaphone-pcap@.service 2>/dev/null || true
systemctl stop 'ykaphone-pcap@*.service' 2>/dev/null || true
for unit in ykaphone-pcap.socket ykaphone-pcap@.service; do
  unit_path="/etc/systemd/system/$unit"
  if [ -e "$unit_path" ] && [ ! -L "$unit_path" ]; then
    mv -- "$unit_path" "$unit_path.legacy-disabled.$(date -u +%Y%m%dT%H%M%SZ)"
  fi
  ln -sfn /dev/null "$unit_path"
done
systemctl daemon-reload
systemctl stop ykaphone-pcap.socket 'ykaphone-pcap@*.service' 2>/dev/null || true
if [ ! -s "$CONFIG_DIR/tls/server.crt" ] || [ ! -s "$CONFIG_DIR/tls/server.key" ]; then
  echo "TLS certificate/key missing at $CONFIG_DIR/tls; service not enabled" >&2
  systemctl daemon-reload
  exit 3
fi
chown root:"$USER_NAME" "$CONFIG_DIR/tls/server.key"
chmod 0640 "$CONFIG_DIR/tls/server.key"
chown root:root "$CONFIG_DIR/tls/server.crt"
chmod 0644 "$CONFIG_DIR/tls/server.crt"
if [ -e "$CONFIG_DIR/tls/ca.key" ]; then
  echo "refusing to deploy an offline root CA private key to the collector" >&2
  exit 1
fi
if [ -e "$CONFIG_DIR/tls/ca.crt" ]; then
  chown root:root "$CONFIG_DIR/tls/ca.crt"
  chmod 0644 "$CONFIG_DIR/tls/ca.crt"
fi
systemctl daemon-reload
systemd-tmpfiles --create /etc/tmpfiles.d/ykaphone-pcap.conf
# ExecStartPre runs the non-listening preflight as the service user with the
# exact EnvironmentFile used by the collector. Restart also guarantees that a
# previously active service loads the newly installed code.
if ! systemctl restart ykaphone-pcap-tls.service; then
  systemctl disable ykaphone-pcap-tls.service 2>/dev/null || true
  echo "collector TLS/endpoint preflight failed; service not enabled" >&2
  exit 4
fi
# Existing completed cases predate the separate read-only viewer. Leave private
# upload directories, dot-prefixed publication work, and other files untouched.
# Migrate after restart so no old collector can publish another private case.
for case_dir in "$STATE_DIR/cases"/YKA-*; do
  if [[ ! -d "$case_dir" || -L "$case_dir" || ! "${case_dir##*/}" =~ ^YKA-[A-Za-z0-9-]+$ ]]; then
    continue
  fi
  if [[ ! -f "$case_dir/bundle.zip" || -L "$case_dir/bundle.zip" ||
        ! -f "$case_dir/manifest.json" || -L "$case_dir/manifest.json" ]]; then
    continue
  fi
  chgrp -- "$CASE_GROUP" "$case_dir" "$case_dir/bundle.zip" "$case_dir/manifest.json"
  chmod 0640 -- "$case_dir/bundle.zip" "$case_dir/manifest.json"
  chmod 00750 -- "$case_dir"
done
systemctl enable ykaphone-pcap-tls.service
systemctl --no-pager --full status ykaphone-pcap-tls.service
