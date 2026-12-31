#!/usr/bin/env bash
set -euo pipefail
version=${1:?supply a version such as v0.1.0}
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
mkdir -p dist
stage=$(mktemp -d)
cp LICENSE README.md "$stage/"
files=()
for platform in darwin linux windows; do
  for arch in amd64 arm64; do
    name="iam-detective_${version}_${platform}_${arch}.zip"
    binary=iam-detective
    if [[ $platform == windows ]]; then binary+=.exe; fi
    echo "Building $name"
    CGO_ENABLED=0 GOOS=$platform GOARCH=$arch go build -mod=readonly -trimpath -buildvcs=false \
      -ldflags="-s -w -X main.version=$version" -o "$stage/$binary" .
    (cd "$stage" && zip -q -X - "$binary" LICENSE README.md) > "dist/$name"
    unzip -tq "dist/$name"
    files+=("$name")
  done
done
(cd dist && shasum -a 256 "${files[@]}" > SHA256SUMS && shasum -a 256 -c SHA256SUMS)
