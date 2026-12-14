#!/bin/bash
# Generate self-signed TLS certificate for development
# For production, use Let's Encrypt or a proper CA

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout "$SCRIPT_DIR/key.pem" \
  -out "$SCRIPT_DIR/cert.pem" \
  -subj "/C=US/ST=State/L=City/O=ClinicDev/CN=localhost"

echo "Self-signed certificate generated:"
echo "  Certificate: $SCRIPT_DIR/cert.pem"
echo "  Private Key: $SCRIPT_DIR/key.pem"
echo ""
echo "WARNING: This is for development only. Use a proper CA certificate in production."
