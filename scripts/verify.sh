#!/bin/sh
set -eu

gofmt -w .
go test ./...
go test -race ./...
go vet ./...
go build ./...

lines=$(find . -type f -name '*.go' ! -name '*_test.go' -exec wc -l {} + | awk 'END {print $1}')
files=$(find . -type f -name '*.go' ! -name '*_test.go' | wc -l | tr -d ' ')

test "$lines" -ge 2000
test "$files" -ge 35

printf 'non-test Go source: %s lines across %s files\n' "$lines" "$files"

