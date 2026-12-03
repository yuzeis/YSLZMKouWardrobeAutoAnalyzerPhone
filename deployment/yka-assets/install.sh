#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
set -eu

# Run from a checkout, or from a release bundle containing static/, reference/ and data/.
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
dist=/opt/yka-assets
units=/etc/systemd/system
env_file=/etc/yka-assets.env
if [ "$(id -u)" != 0 ]; then echo "Run as root." >&2; exit 1; fi
if [ -d "$here/static" ]; then
    static=$here/static
    source_root=$here
else
    source_root=$(CDPATH='' cd "$here/../.." && pwd)
    static=$source_root/app/src/main/assets/yka/assets
fi
if [ ! -e "$env_file" ]; then
    : "${YKA_ASSETS_PUBLIC_BASE_URL:?Set the public HTTPS endpoint ending in /yka/}"
    python3 - "$YKA_ASSETS_PUBLIC_BASE_URL" <<'PY'
import re, sys
from urllib.parse import urlsplit
url = urlsplit(sys.argv[1])
if not (url.scheme == 'https' and url.netloc == url.hostname and
        re.fullmatch(r'[A-Za-z0-9.-]+', url.hostname or '') and
        url.path == '/yka/' and not url.query and not url.fragment and
        url.geturl() == sys.argv[1]):
    raise SystemExit('Expected https://hostname/yka/')
PY
fi

install -d -m 0755 "$dist" "$dist/releases"
stage=$(mktemp -d "$dist/releases/.incoming.XXXXXXXX")
clean_stage() {
    case "$stage" in "$dist"/releases/.incoming.*) [ ! -d "$stage" ] || rm -r -- "$stage";; esac
}
trap clean_stage EXIT
chmod 0755 "$stage"
install -d -m 0755 "$stage/static" "$stage/reference" "$stage/data"
for name in app.py yka-assets.service yka-assets-backup.service yka-assets-backup.timer; do
    install -m 0644 "$here/$name" "$stage/$name"
done
for name in index.html style.css app.js catalog.json; do
    install -m 0644 "$static/$name" "$stage/static/$name"
done
for name in yka_c2.py yka_c2_codec.py yka_c2_f2.py yka_c2_rc.py; do
    install -m 0644 "$source_root/reference/$name" "$stage/reference/$name"
done
for file in "$source_root"/data/YKACompactCatalog*.json; do
    install -m 0644 "$file" "$stage/data/"
done
install -d -m 0755 "$stage/LICENSES"
install -m 0644 "$source_root/COPYING" "$source_root/LICENSE_SCOPE.md" "$stage/"
install -m 0644 "$source_root/LICENSES/AGPL-3.0-only.txt" "$stage/LICENSES/"
install -m 0755 "$here/install.sh" "$stage/"
install -m 0644 "$here/README.md" "$here/Caddyfile.example" "$stage/"
# Export precisely the installed service sources. State, site configuration and secrets live elsewhere.
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$stage/static/source.tar.gz" \
    -C "$stage" app.py install.sh yka-assets.service yka-assets-backup.service yka-assets-backup.timer \
    README.md Caddyfile.example COPYING LICENSE_SCOPE.md LICENSES reference data \
    static/index.html static/style.css static/app.js static/catalog.json
digest=$(cd "$stage" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)
release=$dist/releases/$digest
if [ ! -d "$release" ]; then mv -T -- "$stage" "$release"; fi

previous=$(readlink "$dist/current" || true)
for name in yka-assets.service yka-assets-backup.service yka-assets-backup.timer; do
    if [ -e "$units/$name" ] || [ -L "$units/$name" ]; then
        if [ "$(readlink "$units/$name" || true)" != "$dist/current/$name" ]; then
            echo "An independently installed unit already owns $name." >&2
            exit 1
        fi
    fi
done
if [ -e "$dist/current" ] && [ ! -L "$dist/current" ]; then
    echo "$dist/current must be a managed symlink." >&2; exit 1
fi
if [ ! -e "$env_file" ]; then
    ( umask 077
      set -C
      printf '%s\n' "YKA_ASSETS_PUBLIC_BASE_URL=$YKA_ASSETS_PUBLIC_BASE_URL" \
          "YKA_ASSETS_TRUST_PROXY=1" "YKA_ASSETS_C2_CATALOG_DIR=$dist/current/data" > "$env_file" )
fi
switch_to() {
    ln -s "$1" "$dist/.current.$$"
    mv -Tf -- "$dist/.current.$$" "$dist/current"
}
switch_to "$release"
for name in yka-assets.service yka-assets-backup.service yka-assets-backup.timer; do
    if [ ! -L "$units/$name" ]; then ln -s "$dist/current/$name" "$units/$name"; fi
done
systemctl daemon-reload
started=1
if [ "$previous" != "$release" ] || ! systemctl is-active --quiet yka-assets.service; then
    systemctl restart yka-assets.service || started=0
fi
port=$(sed -nE 's/^YKA_ASSETS_PORT=([0-9]{1,5})$/\1/p' "$env_file" | tail -1)
port=${port:-23140}
ready=0
for attempt in 1 2 3 4 5; do
    [ "$started" = 1 ] || break
    if curl -fsS --max-time 2 "http://127.0.0.1:$port/yka/healthz" > /dev/null 2>&1; then
        ready=1; break
    fi
    sleep 1
done
if [ "$ready" != 1 ]; then
    if [ -n "$previous" ] && [ "$previous" != "$release" ]; then
        switch_to "$previous"
        systemctl daemon-reload
        systemctl restart yka-assets.service
    fi
    echo "Asset service health check failed." >&2
    exit 1
fi
systemctl enable yka-assets.service
systemctl enable --now yka-assets-backup.timer
printf 'Installed YKA asset service %s\n' "$digest"
