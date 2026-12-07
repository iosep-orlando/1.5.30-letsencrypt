#!/usr/bin/env bash
# Apunta los dominios de prueba a esta máquina, para que curl y el navegador
# lleguen a la app Express. (Pebble no usa /etc/hosts: le pregunta al DNS de
# challtestsrv.) Es idempotente: si las líneas ya están, no hace nada.
set -euo pipefail
HOSTS_FILE="${HOSTS_FILE:-/etc/hosts}"
LINE="127.0.0.1 test1.example.com test2.example.com test3.example.com www.test3.example.com # acme-pebble"
if grep -q "# acme-pebble" "$HOSTS_FILE"; then
  echo "$HOSTS_FILE ya tiene los dominios de prueba"
else
  echo "$LINE" | sudo tee -a "$HOSTS_FILE" > /dev/null
  echo "Agregado a $HOSTS_FILE: $LINE"
fi
