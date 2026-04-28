#!/bin/bash
# Signs a PEM-encoded CSR with the demo CA.
# Usage: ./sign_csr.sh <csr-file> [output-cert-file]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CA_KEY="$SCRIPT_DIR/out/ca.key"
CA_CERT="$SCRIPT_DIR/out/ca.pem"

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <csr.pem> [output.pem]"
    exit 1
fi

CSR_FILE="$1"
OUT_FILE="${2:-/dev/stdout}"

if [[ ! -f "$CA_KEY" || ! -f "$CA_CERT" ]]; then
    echo "Error: CA files not found. Run generate_certs.sh first."
    exit 1
fi

openssl x509 -req -in "$CSR_FILE" \
    -CA "$CA_CERT" -CAkey "$CA_KEY" -CAcreateserial \
    -out "$OUT_FILE" -days 365 2>/dev/null

if [[ "$OUT_FILE" != "/dev/stdout" ]]; then
    echo "Signed certificate written to: $OUT_FILE"
fi
