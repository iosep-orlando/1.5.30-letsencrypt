#!/bin/sh
# Todo en un contenedor (el plan gratuito de Render corre uno solo):
#   challtestsrv  DNS :8053 y HTTP-01 :5002 de los dominios de prueba, API :8055
#   pebble        la CA, ACME en :14000 y administración en :15000 (solo localhost)
#   node demo.js  la página pública en $PORT y la app HTTPS interna en :9443
set -eu
export PEBBLE_VA_NOSLEEP=1
pebble-challtestsrv -defaultIPv6 "" -defaultIPv4 127.0.0.1 \
  -http01 127.0.0.1:5002 -dns01 127.0.0.1:8053 -management 127.0.0.1:8055 \
  -https01 "" -tlsalpn01 "" -doh "" &
pebble -config /opt/pebble/pebble-config.json -strict -dnsserver 127.0.0.1:8053 &

# Esperar a que la CA responda (como mucho 15 s) antes de abrir la página.
i=0
until node -e "require('https').get('https://localhost:14000/dir',{ca:require('fs').readFileSync('$TLS_CA')},r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"; do
  i=$((i + 1)); [ "$i" -ge 30 ] && { echo "Pebble no arrancó" >&2; exit 1; }
  sleep 0.5
done
echo "Pebble listo"
exec node /app/express-app/demo.js
