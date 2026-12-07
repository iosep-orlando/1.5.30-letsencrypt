#!/usr/bin/env bash
# Descarga la CA raíz (y el intermedio) con la que Pebble firma los certificados.
#
# Ojo: Pebble genera una raíz NUEVA cada vez que arranca. Los certificados
# emitidos antes de un reinicio dejan de validar con la raíz nueva.
#
# No confundir con pebble-ca/pebble.minica.pem: esa es la CA del certificado
# TLS de la API de Pebble (para hablarle por HTTPS), no la que emite.
set -euo pipefail
cd "$(dirname "$0")/.."
MGMT="${PEBBLE_MGMT:-https://localhost:15000}"
curl -fsS --cacert pebble-ca/pebble.minica.pem "$MGMT/roots/0" -o pebble-ca/root.pem
curl -fsS --cacert pebble-ca/pebble.minica.pem "$MGMT/intermediates/0" -o pebble-ca/intermediate.pem
echo "CA raíz de Pebble guardada en pebble-ca/root.pem"
openssl x509 -in pebble-ca/root.pem -noout -subject -enddate 2>/dev/null || true
