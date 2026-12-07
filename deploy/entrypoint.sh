#!/bin/sh
# Todo en un contenedor (el plan gratuito de Render corre uno solo):
#   challtestsrv  DNS :8053 y HTTP-01 :5002 de los dominios de prueba, API :8055
#   pebble        la CA, ACME en :14000 y administración en :15000
#   node demo.js  la página pública en $PORT y la app HTTPS interna en :9443
# Todo lo interno usa 127.0.0.1 (no "localhost", que en un contenedor puede ser ::1);
# el certificado TLS de Pebble incluye esa IP.
set -eu
export PEBBLE_VA_NOSLEEP=1

# La opción del DNS se llama -dnsserver desde Pebble 2.10 (antes, -dns01).
if pebble-challtestsrv -h 2>&1 | grep -q -- '-dnsserver'; then DNS_FLAG=-dnsserver; else DNS_FLAG=-dns01; fi
pebble-challtestsrv -defaultIPv6 "" -defaultIPv4 127.0.0.1 \
  -http01 127.0.0.1:5002 "$DNS_FLAG" 127.0.0.1:8053 -management 127.0.0.1:8055 \
  -https01 "" -tlsalpn01 "" -doh "" &
pebble -config /opt/pebble/pebble-config.json -strict -dnsserver 127.0.0.1:8053 &

# Esperar a que la CA responda (como mucho 30 s) antes de abrir la página.
# Pebble 2.10 rechaza toda petición sin User-Agent (RFC 8555 §6.1): hay que mandarlo.
i=0
until err=$(node -e "require('https').get('https://127.0.0.1:14000/dir',{ca:require('fs').readFileSync(process.env.TLS_CA),headers:{'User-Agent':'sello-entrypoint'}},r=>{if(r.statusCode!==200)console.log('HTTP '+r.statusCode);process.exit(r.statusCode===200?0:1)}).on('error',e=>{console.log(e.message);process.exit(1)})" 2>&1); do
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then echo "Pebble no respondió en 30 s: $err" >&2; exit 1; fi
  sleep 0.5
done
echo "Pebble listo"
exec node /app/express-app/demo.js
