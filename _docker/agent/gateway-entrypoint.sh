#!/bin/sh
# Run nginx and reload it when the builder re-issues the gateway certificate (a new LAN
# hostname), so the change applies without anyone restarting the container.
set -eu
CERT=/pki/gateway.crt

i=0
until [ -s "$CERT" ] && [ -s /pki/gateway.key ]; do
  i=$((i + 1))
  [ "$i" -gt 60 ] && { echo "gateway: no certificate in /pki after 5 minutes" >&2; exit 1; }
  sleep 5
done

nginx -g 'daemon off;' &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null; wait "$pid"; exit 0' TERM INT

last=$(stat -c %Y "$CERT")
while kill -0 "$pid" 2>/dev/null; do
  sleep 10
  now=$(stat -c %Y "$CERT" 2>/dev/null || echo "$last")
  if [ "$now" != "$last" ]; then
    if nginx -t -q; then
      nginx -s reload && echo "gateway: certificate changed, reloaded"
    else
      echo "gateway: new certificate rejected by nginx -t; still serving the old one" >&2
    fi
    last=$now
  fi
done
wait "$pid"
