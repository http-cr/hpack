#!/bin/sh
# Exchanges HTTP/2 requests with nghttp2, over connections on which both sides
# keep changing the table size.
#
#     crystal build tools/h2c_server.cr -o bin/h2c_server
#     tools/h2c_interop.sh bin/h2c_server [PORT]
#
# Requires `nghttp` (Debian and Ubuntu: nghttp2-client).
set -eu

server=$1
port=${2:-18080}
requests=50
output=$(mktemp)

"$server" "$port" >"$output" &
pid=$!
trap 'kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true; rm -f "$output"' EXIT

tries=0
until grep -q Listening "$output"; do
  tries=$((tries + 1))
  [ $tries -lt 100 ] && kill -0 $pid || { echo "The server did not start"; exit 1; }
  sleep 0.1
done

total=0
for options in "" "--header-table-size=0" "--header-table-size=100 --header-table-size=8192" \
  "--encoder-header-table-size=65536" "--encoder-header-table-size=0"; do
  # shellcheck disable=SC2086
  body=$(nghttp $options -m $requests -H "x-custom: some value" -H "cookie: a=1" -H "x-binary: ÿé" \
    "http://127.0.0.1:$port/some/path?query")
  for line in ":path: /some/path?query" "x-custom: some value" "cookie: a=1" "x-binary: ÿé"; do
    count=$(printf '%s\n' "$body" | grep -cxF -- "$line" || true)
    if [ "$count" -ne $requests ]; then
      echo "Options '$options': expected $requests times '$line', got $count"
      exit 1
    fi
  done
  # Responses are only printed if nghttp could decode their header blocks.
  headers=$(nghttp -nv $options -m $requests "http://127.0.0.1:$port/" | grep -c "x-repeated: the same in every response" || true)
  if [ "$headers" -ne $requests ]; then
    echo "Options '$options': expected $requests response headers, got $headers"
    exit 1
  fi
  total=$((total + 2 * requests))
done
kill -0 $pid || { echo "The server failed"; exit 1; }
echo "nghttp2: $total requests"
