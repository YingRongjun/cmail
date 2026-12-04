#!/usr/bin/env bash
# gen_cert.sh - generate a self-signed certificate for cmail TLS (lab use).
# usage: scripts/gen_cert.sh [cert_dir] [common_name]
set -e

DIR="${1:-certs}"
CN="${2:-$(hostname 2>/dev/null || echo cmail)}"

mkdir -p "$DIR"
if [ -f "$DIR/server.crt" ] && [ -f "$DIR/server.key" ]; then
    echo "certificate already exists in $DIR"
    exit 0
fi

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout "$DIR/server.key" -out "$DIR/server.crt" \
    -subj "/CN=$CN" \
    -addext "subjectAltName=DNS:$CN,DNS:localhost,IP:127.0.0.1" 2>/dev/null
chmod 600 "$DIR/server.key"
echo "generated $DIR/server.crt + $DIR/server.key (CN=$CN, 10 years, self-signed)"
