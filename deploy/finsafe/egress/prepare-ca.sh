#!/bin/sh
# Run once on the Docker host. Creates the egress inspection CA used by
# finsafe-egress-proxy. Usage: prepare-ca.sh <public-dir> <secret-dir>
# <public-dir>: egress-ca.crt and ca-bundle.pem, mounted read-only into the sandbox.
# <secret-dir>: egress-ca.key. Only the proxy reads it; OpenCode's Landlock policy does not grant it.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 <public-dir> <secret-dir>" >&2; exit 2; }
public=$1
secret=$2
system_bundle=/etc/ssl/certs/ca-certificates.crt
[ -f "$system_bundle" ] || { echo "missing $system_bundle" >&2; exit 1; }
mkdir -p "$public" "$secret"
chmod 700 "$secret"
if [ ! -f "$secret/egress-ca.key" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -subj "/CN=FinShield Wanwu Egress Inspection CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$secret/egress-ca.key" -out "$public/egress-ca.crt"
  chmod 600 "$secret/egress-ca.key"
fi
cat "$system_bundle" "$public/egress-ca.crt" > "$public/ca-bundle.pem"
chmod 644 "$public/egress-ca.crt" "$public/ca-bundle.pem"
