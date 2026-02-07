#!/bin/bash
set -e

KEYS_DIR="/app/keys"

# Generate keys if they don't exist
if [ ! -f "$KEYS_DIR/as_private_key.pem" ]; then
    echo "Generating ES256 key pair..."
    mkdir -p "$KEYS_DIR"
    openssl ecparam -genkey -name prime256v1 -noout -out "$KEYS_DIR/as_private_key.pem"
    openssl ec -in "$KEYS_DIR/as_private_key.pem" -pubout -out "$KEYS_DIR/as_public_key.pem"
    echo "Keys generated at $KEYS_DIR/"
fi

exec "$@"
