#!/bin/sh
# Build both WeChat SDK files with Terser 5.39.0.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
SDK="$ROOT/sdk/miniprogram"

build() {
  source_file="$SDK/dev/$1.src.js"
  output_file="$SDK/$1.js"
  if [ -n "${2:-}" ]; then
    node "$2" "$source_file" --compress --mangle --output "$output_file"
  else
    npx --yes --package=terser@5.39.0 terser "$source_file" --compress --mangle --output "$output_file"
  fi
}

build yka-c2 "${1:-}"
build catalog-store "${1:-}"
wc -c "$SDK/yka-c2.js" "$SDK/catalog-store.js"
