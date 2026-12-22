#!/usr/bin/env bash
# Builds clean-install.exe for Windows (64-bit Intel/AMD and ARM) into ./dist.
# Needs Go (the version in go.mod) on any operating system.
# -buildvcs=false: the program is the same whether or not it is built in a
# git checkout, so its SHA-256 can be compared with a release.
set -euo pipefail
cd "$(dirname "$0")"
export CGO_ENABLED=0
# The website Clean Install talks to, and the pin of its certificate.
URL="${OM_CI_URL-https://cleaninstall.com}"
PIN="${OM_CLOUD_PIN-y7jASFb89ZlxKQNCK3I4DhhS3k__9OVH35oD83Unhx4}"
# The public half of the key that signs DiskImager releases: the program
# downloads DiskImager to copy the PC's Windows onto the stick, and runs it
# only if its signed manifest checks out against this key.
KEY="${OM_RELEASE_KEY-8GQI5mirw63X0JmwMnyBMA5IZnEDM3nMI4Aux3txM0Q=}"
mkdir -p dist
for arch in amd64 arm64; do
  GOOS=windows GOARCH=$arch go build -trimpath -buildvcs=false \
    -ldflags "-s -w -H windowsgui -X main.cloudURL=$URL -X main.cloudPin=$PIN -X main.releaseKey=$KEY" \
    -o "dist/clean-install-$arch.exe" ./cmd/cleaninstall
done
(cd dist && sha256sum clean-install-*.exe > SHA256SUMS && cat SHA256SUMS)
