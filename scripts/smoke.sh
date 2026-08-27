#!/bin/sh
set -eu

base_url=${NIDS_BASE_URL:-http://127.0.0.1:18334}
api_key=${NIDS_API_KEY:-development-key}

curl -fsS "$base_url/healthz"
curl -fsS "$base_url/readyz"
curl -fsS "$base_url/metrics"
go run ./cmd/packet-simulator -base "$base_url" -api-key "$api_key"
curl -fsS -H "X-API-Key: $api_key" "$base_url/v1/flows"
curl -fsS -H "X-API-Key: $api_key" "$base_url/v1/findings"

