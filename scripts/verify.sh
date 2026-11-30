#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

test -z "$(gofmt -l .)"
go build ./...
go vet ./...
go run ./cmd/setelemetryvm-demo -engine cs >/dev/null
go run ./cmd/setelemetryvm-demo -engine oaics >/dev/null

if [ -f SOURCE_MANIFEST.sha256 ]; then
  shasum -a 256 -c SOURCE_MANIFEST.sha256
fi
