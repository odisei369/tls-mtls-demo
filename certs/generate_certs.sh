#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="$SCRIPT_DIR/out"

# Parse optional extra IP for real-device testing
EXTRA_IP=""
while [[ $# -gt 0 ]]; do
    case $1 in
        --extra-ip) EXTRA_IP="$2"; shift 2 ;;
        *) echo "Usage: $0 [--extra-ip <ip>]"; exit 1 ;;
    esac
done

echo "==> Generating certificates in $OUT"
rm -rf "$OUT"
mkdir -p "$OUT"

# Build SAN for server cert
SAN="DNS:localhost,IP:127.0.0.1"
if [[ -n "$EXTRA_IP" ]]; then
    SAN="$SAN,IP:$EXTRA_IP"
    echo "    Including extra IP in server SAN: $EXTRA_IP"
fi

# --- 1. Certificate Authority ---
echo "==> Creating CA..."
openssl ecparam -genkey -name prime256v1 -noout -out "$OUT/ca.key" 2>/dev/null
openssl req -new -x509 -key "$OUT/ca.key" -out "$OUT/ca.pem" -days 365 \
    -subj "/CN=TLSDemo CA/O=Demo" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

# --- 2. Server certificate ---
echo "==> Creating server certificate (SAN: $SAN)..."
openssl ecparam -genkey -name prime256v1 -noout -out "$OUT/server.key" 2>/dev/null
openssl req -new -key "$OUT/server.key" -out "$OUT/server.csr" \
    -subj "/CN=localhost/O=Demo" 2>/dev/null
openssl x509 -req -in "$OUT/server.csr" -CA "$OUT/ca.pem" -CAkey "$OUT/ca.key" \
    -CAcreateserial -out "$OUT/server.pem" -days 365 \
    -extfile <(printf "subjectAltName=$SAN\nextendedKeyUsage=serverAuth") 2>/dev/null

# --- 3. Client certificate ---
echo "==> Creating client certificate..."
openssl ecparam -genkey -name prime256v1 -noout -out "$OUT/client.key" 2>/dev/null
openssl req -new -key "$OUT/client.key" -out "$OUT/client.csr" \
    -subj "/CN=demo-iphone/O=Demo" 2>/dev/null
openssl x509 -req -in "$OUT/client.csr" -CA "$OUT/ca.pem" -CAkey "$OUT/ca.key" \
    -CAcreateserial -out "$OUT/client.pem" -days 365 2>/dev/null

# --- 4. P12 bundle for iOS ---
echo "==> Creating client P12 bundle (password: demo)..."
openssl pkcs12 -export -out "$OUT/client.p12" \
    -inkey "$OUT/client.key" -in "$OUT/client.pem" -certfile "$OUT/ca.pem" \
    -passout pass:demo -legacy 2>/dev/null

# --- 5. DER-encoded CA cert for iOS bundle ---
echo "==> Creating DER-encoded CA cert..."
openssl x509 -in "$OUT/ca.pem" -outform DER -out "$OUT/ca.der"

echo ""
echo "==> Done! Generated files:"
ls -la "$OUT"
echo ""
echo "==> Verify server cert SAN:"
openssl x509 -in "$OUT/server.pem" -noout -ext subjectAltName
