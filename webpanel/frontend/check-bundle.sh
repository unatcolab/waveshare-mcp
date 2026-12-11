#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT

node ./node_modules/vite/bin/vite.js build --outDir "$out"
if ! diff -qr -- ../backend/src/bench_panel/static "$out"; then
  echo 'Packaged panel assets differ from a clean build. Run npm run build in frontend/ and include the regenerated assets.' >&2
  exit 1
fi
