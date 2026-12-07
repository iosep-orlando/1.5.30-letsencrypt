# Demo pública: Pebble + challtestsrv + cliente ACME en Rust + Express, en un contenedor.

# 1. Pebble y challtestsrv, compilados desde la versión etiquetada.
FROM golang:1.25-bookworm AS pebble
ARG PEBBLE_VERSION=v2.10.3
RUN git clone --depth 1 --branch "$PEBBLE_VERSION" https://github.com/letsencrypt/pebble.git /src
WORKDIR /src
RUN CGO_ENABLED=0 go build -mod=vendor -o /out/pebble ./cmd/pebble \
 && CGO_ENABLED=0 go build -mod=vendor -o /out/pebble-challtestsrv ./cmd/pebble-challtestsrv

# 2. El cliente ACME.
FROM rust:1.91-slim-bookworm AS rust
WORKDIR /src/acme-client
COPY acme-client/Cargo.toml acme-client/Cargo.lock ./
COPY acme-client/src ./src
COPY pebble-ca/pebble.minica.pem /src/pebble-ca/pebble.minica.pem
RUN cargo build --release --locked --bin acme-client

# 3. Dependencias de Node (solo producción).
FROM node:22-bookworm-slim AS node
WORKDIR /app/express-app
COPY express-app/package.json express-app/package-lock.json ./
RUN npm ci --omit=dev

# 4. Imagen final.
FROM node:22-bookworm-slim
RUN useradd --system --create-home sello
COPY --from=pebble /out/pebble /out/pebble-challtestsrv /usr/local/bin/
COPY --from=pebble /src/test/certs /opt/pebble/test/certs
COPY deploy/pebble-config.json /opt/pebble/pebble-config.json
COPY pebble-ca/pebble.minica.pem /opt/pebble/pebble.minica.pem
COPY --from=rust /src/acme-client/target/release/acme-client /usr/local/bin/acme-client
COPY --from=node /app/express-app/node_modules /app/express-app/node_modules
COPY express-app /app/express-app
COPY deploy/entrypoint.sh /usr/local/bin/entrypoint.sh
ENV PORT=10000 \
    HTTPS_PORT=9443 \
    ACME_BIN=/usr/local/bin/acme-client \
    ACME_DIRECTORY=https://127.0.0.1:14000/dir \
    PEBBLE_MGMT=https://127.0.0.1:15000 \
    CHALLTESTSRV=http://127.0.0.1:8055 \
    TLS_CA=/opt/pebble/pebble.minica.pem \
    ACCOUNT_KEY=/tmp/account-key.pem \
    CERTS_DIR=/tmp/certs
USER sello
EXPOSE 10000
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
