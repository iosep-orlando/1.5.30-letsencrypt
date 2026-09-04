# 🔐 Cliente ACME en Rust — Let's Encrypt + Pebble

## 🎯 Objetivo del proyecto

Implementar desde cero un **cliente ACME (RFC 8555)** en Rust — el protocolo que usa Let's Encrypt para emitir certificados TLS — y probarlo localmente contra **Pebble**, el servidor ACME de pruebas oficial de Let's Encrypt.

Con este proyecto el alumno aprende:

- Cómo funciona **por dentro** la emisión automática de certificados que herramientas como Certbot esconden: cuenta, orden, challenge, CSR, certificado.
- Criptografía aplicada: **JWS/JWK**, claves ECDSA P-256 y generación de **CSR**.
- El challenge **HTTP-01**: demostrar que controlas un dominio sirviendo un token.
- A montar una infraestructura de pruebas con Docker (Pebble + challtestsrv) sin tocar Let's Encrypt real.

## 🏗️ Arquitectura

```
┌──────────────────┐   ACME (HTTPS :14000)   ┌─────────────┐
│  acme-client     │ ──────────────────────► │   Pebble    │  (CA de pruebas)
│  (Rust)          │                         │ 10.30.50.2  │
│                  │   mgmt API :8055        └──────┬──────┘
│                  │ ────────────┐                  │ valida challenge
└──────────────────┘             ▼                  ▼ (HTTP :5002 / DNS :8053)
                          ┌────────────────────────────┐
                          │  pebble-challtestsrv       │
                          │  10.30.50.3                │
                          └────────────────────────────┘
        Red Docker privada 10.30.50.0/24 (docker-compose.yml)
```

### Estructura del proyecto

```
acme-client/src/
  main.rs                  # Runner: emite certs para 3 dominios (incl. multi-SAN)
  acme/
    client.rs              # Máquina de estados RFC 8555
    crypto.rs              # JWS, JWK, CSR, claves ECDSA P-256
    http.rs                # Transporte HTTPS con tracking de nonces
    challenge.rs           # Solver HTTP-01
  challtestsrv/api.rs      # Wrapper del API de pebble-challtestsrv
pebble-ca/                 # CA raíz y claves de cuenta
certs/                     # Certificados emitidos (por dominio)
express-app/server.js      # App HTTPS Node.js que usa un cert emitido
scripts/                   # setup-hosts.sh, get-pebble-ca.sh, test-curl.sh
docker-compose.yml         # Pebble + challtestsrv
```

## ⚙️ Funcionalidades

- Alta de **cuenta ACME** (clave ECDSA P-256, firma JWS).
- Creación de **órdenes** para uno o varios dominios (certificado **multi-SAN** incluido).
- Resolución del challenge **HTTP-01** publicando el token en challtestsrv.
- Generación de **CSR** y descarga del certificado emitido.
- Demostración final: una app **Express HTTPS** usando el certificado, verificada con `curl --cacert`.

## 💡 Solución

1. **El flujo RFC 8555 completo**: `GET /dir` (descubrimiento) → `newAccount` (JWK) → `newOrder` → obtener el challenge HTTP-01 → publicar `/.well-known/acme-challenge/<token>` → Pebble lo valida → enviar CSR (`finalize`) → descargar el certificado. Cada petición va firmada como **JWS** con un **nonce** antireplay que el cliente debe rastrear.
2. **Pebble en vez de Let's Encrypt real**: misma API ACME pero local, sin rate limits y sin necesitar un dominio público. `challtestsrv` actúa como DNS y servidor HTTP del "dominio" a validar.
3. **Dos CAs distintas que no hay que confundir**: la CA TLS de Pebble (para conectarse a su API por HTTPS) y la CA raíz emisora (para validar los certificados que emite).
4. **Prueba de extremo a extremo**: el certificado emitido se monta en una app Express y `curl --cacert root.pem https://test1.example.com` valida la cadena completa.

## 🚀 Cómo ejecutar

```bash
# 1. Levantar la infraestructura ACME de pruebas
docker compose up -d

# 2. Dar de alta los dominios de prueba en /etc/hosts
./scripts/setup-hosts.sh

# 3. Descargar la CA raíz de Pebble
./scripts/get-pebble-ca.sh

# 4. Emitir los certificados
cd acme-client && cargo run

# 5. Probar el certificado con la app Express
node express-app/server.js &
./scripts/test-curl.sh
```

## 📚 Referencias

- [RFC 8555 — ACME](https://datatracker.ietf.org/doc/html/rfc8555)
- [Pebble](https://github.com/letsencrypt/pebble) y [pebble-challtestsrv](https://github.com/letsencrypt/pebble/blob/main/cmd/pebble-challtestsrv/README.md)

<!-- BEGIN cc:que-se-valora -->
¡Hola! Para que tengas claro qué busco cuando corrija tu proyecto de Let's Encrypt, te dejo aquí una pequeña guía:

## 📋 Qué se valora

Mira, lo que más pesa es que tu solución funcione y que cumpla con todo lo que se pedía en el enunciado. También es importante que tu código esté bien organizado y sea fácil de entender, eso se valora un montón. La documentación que incluyas y las decisiones que hayas tomado y explicado también las miro, aunque no es lo principal. Y, por supuesto, el vídeo demo es una parte importante, me ayuda mucho a ver cómo funciona todo.

Recuerda que el enunciado es la guía principal, y no te preocupes, no voy a penalizarte por cosas que no se pidieron explícitamente.
<!-- END cc:que-se-valora -->
