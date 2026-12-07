#!/usr/bin/env bash
# Run the registry server interop scenario for one SDK checkout.
# Needs Docker, host port 443 and pull access to the v2 server image.
#
# Usage: registry-one.sh <go|ts|py> <sdk_dir> <out.md>
set -euo pipefail

sdk=$1; dir=$2; out=$3
cd "$(dirname "$0")/.."   # repo root

venv=$(mktemp -d)/venv
uv venv -q "$venv"
if [ "$sdk" = py ]; then
  uv pip install -q -p "$venv" -e "$dir"
fi

case "$sdk" in
  go) (cd shims/go && rm -f go.work go.work.sum && go work init . "$dir" && go build -o registry-interop ./registryinterop) ;;
  ts) (cd "$dir" && npm ci --silent && npm run build --silent) ;;
esac

DNSID_TS_DIR="$dir" "$venv/bin/python" harness/registry_interop.py --sdks "$sdk" --out "$out" --verbose
