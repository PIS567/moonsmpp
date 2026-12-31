#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

moon build --target wasm-gc --release

WASM_SRC="_build/wasm-gc/release/build/cmd/wasm/wasm.wasm"
WASM_DST="web/moonsmpp.wasm"

if [[ ! -f "$WASM_SRC" ]]; then
  echo "error: expected built wasm at $WASM_SRC" >&2
  exit 1
fi

mkdir -p web
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt --all-features -Oz "$WASM_SRC" -o "$WASM_DST"
else
  cp "$WASM_SRC" "$WASM_DST"
fi

echo "Built $WASM_DST ($(wc -c < "$WASM_DST") bytes)"
