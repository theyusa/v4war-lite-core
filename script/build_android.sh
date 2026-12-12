#!/bin/bash
set -euo pipefail

TAGS="with_lite_protocols,with_gvisor,with_quic,with_wireguard,with_awg,with_utls,with_xhttp,with_clash_api,badlinkname,tfogo_checklinkname0"
TARGET="android/arm64,android/arm,android/amd64"
DEST=${DEST:-$PWD/dist}

mkdir -p "$DEST"

pushd core
VERSION_SINGBOX=$(go list -m -f '{{.Version}}' github.com/sagernet/sing-box)
export CGO_LDFLAGS="${CGO_LDFLAGS:-} -Wl,-z,max-page-size=16384"
gomobile bind -v -o "$DEST/V4WarLiteCore.aar" -target "$TARGET" -androidapi 24 -javapkg=io.v4war -libname=v4war -trimpath \
  -ldflags "-s -w -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=${VERSION_SINGBOX} -X runtime.godebugDefault=multipathtcp=0,tlsdemote256ecc=0 -extldflags=-Wl,-z,max-page-size=16384" \
  -tags "$TAGS" ./mobile
popd
