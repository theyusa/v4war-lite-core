#!/bin/bash
set -euo pipefail

TAGS="with_lite_protocols,with_gvisor,with_quic,with_wireguard,with_awg,with_utls,with_xhttp,with_clash_api,badlinkname,tfogo_checklinkname0,with_purego"
OUT=${1:-$PWD/dist/sing-box.json}

mkdir -p "$(dirname "$OUT")"

pushd core
CGO_ENABLED=0 go run -trimpath -ldflags=-checklinkname=0 -tags "$TAGS" ./cmd/schemagen -o "$OUT"
popd

echo "wrote $OUT"
