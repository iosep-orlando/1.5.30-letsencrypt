#!/usr/bin/env bash
# Prueba los certificados emitidos contra la app Express, igual que un navegador:
# curl confía SOLO en la raíz de Pebble y valida cadena y nombre.
# Antes: scripts/get-pebble-ca.sh y `node express-app/server.js` corriendo.
set -uo pipefail
cd "$(dirname "$0")/.."
PORT="${HTTPS_PORT:-8443}"
NAMES=(test1.example.com test2.example.com test3.example.com www.test3.example.com)
fails=0

resolve=()
if ! getent hosts test1.example.com | grep -q '^127\.0\.0\.1'; then
  echo "(los dominios no están en /etc/hosts: uso curl --resolve; corré scripts/setup-hosts.sh para el navegador)"
  for n in "${NAMES[@]}"; do resolve+=(--resolve "$n:$PORT:127.0.0.1"); done
fi

for n in "${NAMES[@]}"; do
  if out=$(curl -fsS --noproxy "*" --cacert pebble-ca/root.pem "${resolve[@]}" "https://$n:$PORT/api/cert"); then
    echo "OK    https://$n:$PORT  → $(echo "$out" | grep -o '"issuer":"[^"]*"')"
  else
    echo "FALLA https://$n:$PORT"; fails=$((fails + 1))
  fi
done

# Control negativo: sin --cacert, curl solo confía en las CAs del sistema y debe rechazarlo.
if curl -fsS --noproxy "*" "${resolve[@]}" "https://test1.example.com:$PORT/" > /dev/null 2>&1; then
  echo "FALLA el certificado no debería ser de confianza sin la raíz de Pebble"; fails=$((fails + 1))
else
  echo "OK    sin --cacert la conexión se rechaza: la raíz de Pebble no es pública"
fi

[ "$fails" -eq 0 ] && echo "Todo bien." || { echo "$fails prueba(s) fallaron."; exit 1; }
