# Cliente ACME en Rust: Let's Encrypt + Pebble

[![CI](https://github.com/iosep-orlando/1.5.30-letsencrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/iosep-orlando/1.5.30-letsencrypt/actions/workflows/ci.yml)

Cliente **ACME (RFC 8555)** escrito desde cero en Rust: el protocolo con el que Let's Encrypt emite certificados TLS. Se prueba contra **Pebble**, la CA de pruebas oficial de Let's Encrypt, y el certificado emitido termina sirviendo HTTPS en una app Express, verificado con `curl --cacert`.

- **Funciona de punta a punta:** 3 certificados (test1, test2 y un multi-SAN test3 + www.test3) en unos 3 s, con la cadena validada por OpenSSL hasta la raíz de Pebble.
- **Robusto frente a una CA que "molesta" a propósito:** Pebble rechaza el 5 % de los nonces y elige perfil al azar; el cliente reintenta y pide su perfil.
- **Probado:** 32 tests en Rust (unitarios, CA simulada en memoria, binario real e integración contra Pebble) y 16 en Node. Cobertura de líneas: **90,3 %** en Rust y **96,9 %** en Node.
- **Demo pública:** https://sello-acme.onrender.com. Elegís un nombre, el cliente Rust emite el certificado en vivo y la página muestra cada paso con su sección del RFC. Plan gratuito de Render: la primera visita tarda ~50 s en despertar.

> El enunciado original está en [README-enunciado.md](README-enunciado.md). "Sello" es el nombre ficticio de la demo; es un sitio de práctica del curso de CodeCrypto Academy.

## Arquitectura

![Arquitectura del cliente ACME contra Pebble](docs/arquitectura.png)

```
┌──────────────────┐  ① JWS firmados :14000  ┌─────────────┐  ③ DNS :8053   ┌──────────────────────┐
│  acme-client     │ ──────────────────────► │   Pebble    │ ─────────────► │ pebble-challtestsrv  │
│  (Rust)          │                         │ 10.30.50.2  │  ④ GET :5002   │ 10.30.50.3           │
│                  │  ② publica el token :8055                └─────────────┘ ─────────────► │                      │
│                  │ ────────────────────────────────────────────────────────────────────► │                      │
└────────┬─────────┘                                                                       └──────────────────────┘
         │ ⑤ certs/<dominio>/{fullchain,cert,privkey}.pem
         ▼
  express-app (HTTPS :8443, SNI) ◄── ⑥ curl --cacert pebble-ca/root.pem https://test1.example.com:8443
```

### El flujo RFC 8555, paso a paso

| # | Paso | Mensaje | RFC 8555 |
|---|---|---|---|
| 1 | Descubrimiento | `GET /dir`: las URLs de cada operación | §7.1.1 |
| 2 | Nonce | `HEAD newNonce` solo si no queda ninguno guardado | §7.2 |
| 3 | Cuenta | `POST newAccount` firmado con la clave pública en el header (`jwk`); la URL devuelta (`kid`) firma todo lo demás | §7.3 |
| 4 | Orden | `POST newOrder` con los dominios y el perfil | §7.4 |
| 5 | Autorización | POST-as-GET de cada autorización: trae el challenge `http-01` y su token | §7.5 |
| 6 | Challenge | Publicar `token.thumbprint` en `/.well-known/acme-challenge/<token>` y avisar con `POST {}` | §8.3, §7.5.1 |
| 7 | Espera | Consultar la autorización respetando `Retry-After` hasta `valid` o `invalid` | §7.5.1 |
| 8 | Finalize | CSR con una clave nueva, distinta de la de la cuenta | §7.4 |
| 9 | Certificado | POST-as-GET con `Accept: application/pem-certificate-chain` | §7.4.2 |

Cada POST va firmado como **JWS** (ES256 sobre P-256) y lleva un **nonce** de un solo uso contra repeticiones (§6.5).

### Estructura

```
acme-client/src/
  main.rs                  Runner: 3 certificados por defecto (incl. multi-SAN); --json para la demo
  acme/
    client.rs              Máquina de estados RFC 8555
    crypto.rs              JWS, JWK, thumbprint, CSR, claves ECDSA P-256
    http.rs                Transporte HTTPS con pool de nonces y reintento por badNonce
    challenge.rs           Solver HTTP-01 (challtestsrv y en memoria para tests)
    mod.rs                 Errores, problemas RFC 7807 y eventos de progreso
  challtestsrv/api.rs      Wrapper del API de pebble-challtestsrv
acme-client/tests/         Integración contra Pebble y pruebas del binario
pebble-ca/                 pebble.minica.pem (CA TLS de la API) · root.pem · account-key.pem
certs/                     Certificados emitidos, uno por carpeta
express-app/
  server.js                App HTTPS con los certificados emitidos (SNI)
  demo.js + public/        Demo pública: emite en vivo y verifica la cadena
  lib/                     Carga de certificados, app HTTPS, verificación TLS
scripts/                   setup-hosts.sh · get-pebble-ca.sh · test-curl.sh
docker-compose.yml         Pebble 2.10.3 + challtestsrv en la red 10.30.50.0/24
Dockerfile, render.yaml    Imagen de la demo pública y Blueprint de Render
```

### Dos CAs que no hay que confundir

| Archivo | Qué firma | Quién la usa | ¿Cambia? |
|---|---|---|---|
| `pebble-ca/pebble.minica.pem` | El certificado TLS de la **API** de Pebble (:14000 y :15000) | El cliente, para hablarle a Pebble por HTTPS | No, viene con Pebble |
| `pebble-ca/root.pem` | Vía un intermedio, los **certificados emitidos** | curl, el navegador, la verificación | Sí, Pebble crea una raíz nueva en cada arranque |

Si reiniciás Pebble, volvé a correr `scripts/get-pebble-ca.sh` y a emitir: los certificados viejos no validan contra la raíz nueva.

### Qué queda guardado

| Dato | Dónde | Después de reiniciar |
|---|---|---|
| Clave de la cuenta ACME | `pebble-ca/account-key.pem` (0600) | El cliente la reusa: "Cuenta existente recuperada", sin crear otra |
| Certificados y claves | `certs/<dominio>/` | La app Express los vuelve a cargar al arrancar (o con `SIGHUP`) |
| Raíz de Pebble | `pebble-ca/root.pem` | Sirve mientras Pebble no se reinicie |
| Cuentas y órdenes en la CA | Memoria de Pebble | Se pierden: Pebble es una CA de pruebas sin base de datos, a propósito |

## Cómo ejecutarlo

Requisitos: Docker, Rust ≥ 1.88 (`rustup`), Node ≥ 20 (probado con 22), OpenSSL y curl. En Windows, todo desde WSL.

```bash
# 1. Levantar la infraestructura ACME de pruebas
docker compose up -d

# 2. Dar de alta los dominios de prueba en /etc/hosts (pide la contraseña de sudo)
./scripts/setup-hosts.sh

# 3. Descargar la CA raíz de Pebble
./scripts/get-pebble-ca.sh

# 4. Emitir los certificados
cd acme-client && cargo run && cd ..

# 5. Probar el certificado con la app Express
(cd express-app && npm ci)
node express-app/server.js &
./scripts/test-curl.sh
```

`test-curl.sh` prueba los 4 nombres confiando solo en la raíz de Pebble y hace un control negativo: sin `--cacert` la conexión tiene que fallar.

Otras formas de usar el cliente:

```bash
cargo run -- mi.example.com otro.example.com,www.otro.example.com   # cada argumento es un certificado
cargo run -- --profile shortlived test1.example.com                 # perfil de 6 días de Pebble
cargo run -- --json test1.example.com                               # un evento JSON por línea
cargo run -- --help
```

La demo web en tu máquina (con Pebble del paso 1 corriendo y el cliente compilado):

```bash
cd express-app && npm run demo     # http://localhost:10000
```

## Tests y CI

```bash
cd acme-client && cargo test                                         # unitarios + CA simulada + binario
PEBBLE_DIRECTORY=https://localhost:14000/dir cargo test              # + integración contra Pebble
cd express-app && npm test                                           # Node, sin Pebble
```

| Suite | Tests | Qué cubre |
|---|---|---|
| `crypto` | 6 | base64url, JWK, PEM, **thumbprint contra un vector calculado aparte con OpenSSL**, firma JWS verificable, CSR con todos los SAN |
| `http` | 5 | Pool de nonces, reintento por `badNonce` con límite, errores que no se reintentan, `Retry-After` |
| `client` | 7 | Flujo completo contra una **CA simulada en memoria**: esperas, challenge inválido (y el token se retira igual), `badNonce`, cuenta existente, tope de consultas, perfil |
| `challenge`, `challtestsrv`, `main` | 8 | Solver, API de challtestsrv, validación de dominios, archivos y permisos 0600 |
| `tests/cli.rs` | 4 | El binario real: códigos de salida, errores, emisión de 2 certificados, reuso de cuenta y salida a un pipe cerrado |
| `tests/pebble.rs` | 2 | Contra Pebble real: multi-SAN con **cada firma de la cadena verificada** hasta la raíz, y una respuesta equivocada al challenge que Pebble rechaza con `unauthorized` |
| Node (`express-app/test`) | 16 | Carga por SAN, SNI, verificación TLS con la raíz correcta y una ajena, API de la demo con un cliente falso, y la demo de punta a punta contra Pebble |

Los tests de Node generan su propia mini-PKI con OpenSSL en cada corrida, así no dependen de certificados que vencen.

**CI** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

- `rust`: `cargo fmt --check`, `clippy -D warnings` y tests.
- `e2e`: levanta `docker compose`, ejecuta **los 5 pasos del enunciado tal cual**, verifica las cadenas con `openssl verify` y mide cobertura (falla por debajo del 85 % en Rust y en Node).
- `docker`: construye la imagen de la demo y emite un certificado dentro del contenedor.

[`.gitlab-ci.yml`](.gitlab-ci.yml) replica los trabajos de Rust y Node; el GitLab del curso no tiene runners.

## Decisiones de arquitectura (ADR)

### ADR-01 · JWS a mano, CSR con una librería
- **Contexto:** el enunciado pide entender ACME por dentro. Las dos piezas criptográficas son la firma JWS de cada petición y el CSR del final.
- **Decisión:** el JWS se arma a mano sobre `p256` (≈40 líneas en `crypto.rs`: header protegido, base64url, firma). El CSR (PKCS#10 en DER/ASN.1) lo genera `rcgen`.
- **Consecuencias:** lo que es propio de ACME (`jwk` contra `kid`, POST-as-GET con payload vacío, thumbprint RFC 7638) queda a la vista y testeado contra un vector calculado aparte con OpenSSL. Codificar ASN.1 a mano habría sumado cientos de líneas sin enseñar nada de ACME.

### ADR-02 · ES256 (ECDSA P-256) para la cuenta y los certificados
- **Contexto:** ACME acepta RSA y ECDSA.
- **Decisión:** P-256 en las dos claves.
- **Consecuencias:** la firma JWS ocupa 64 bytes (contra 256 de RSA-2048), la clave pública son dos coordenadas de 32 bytes y generarla es instantáneo. JWS exige la firma como `r||s` y no en DER: un test lo verifica.

### ADR-03 · HTTP detrás de un trait y una CA simulada
- **Contexto:** probar la máquina de estados contra una CA real es lento y no permite forzar errores.
- **Decisión:** el cliente usa el trait `Transport`; en producción lo implementa reqwest y en los tests una CA en memoria que implementa lo justo de RFC 8555, verifica que ningún nonce se repita y puede demorar o fallar a pedido.
- **Consecuencias:** 7 escenarios del flujo completo corren en 0,1 s sin red. La integración contra Pebble real queda para lo que una simulación no prueba, como la verificación de la cadena.

### ADR-04 · Pool de nonces
- **Contexto:** cada POST necesita un nonce nuevo, y la CA entrega uno en `Replay-Nonce` de **cada** respuesta.
- **Decisión:** guardar todos y pedir a `newNonce` solo cuando no queda ninguno.
- **Consecuencias:** medido en 5 corridas de los 3 certificados: **144 POST con solo 5 `HEAD newNonce`**, uno por corrida en vez de uno por petición. Ahorra un 48 % de las idas y vueltas.

### ADR-05 · Reintento por `badNonce`, con tope
- **Contexto:** Pebble rechaza a propósito el 5 % de los nonces válidos para obligar a los clientes a manejarlo.
- **Decisión:** ante `badNonce` se firma de nuevo con el nonce que trajo el error, hasta 5 veces; cualquier otro error se devuelve sin reintentar.
- **Consecuencias:** en esas 5 corridas hubo entre 0 y 2 rechazos por corrida (8 en total) y ninguno llegó al usuario. Que 6 seguidos fallen al 5 % tiene probabilidad de 1,6 × 10⁻⁸.

### ADR-06 · Esperar lo que pide la CA, con límites
- **Contexto:** autorizaciones y órdenes pasan por estados intermedios (`pending`, `processing`).
- **Decisión:** consultar hasta 30 veces, esperando el `Retry-After` de la CA (500 ms si no lo manda) con un tope de 10 s.
- **Consecuencias:** con el `retryAfter` de 3 s de Pebble, los 3 certificados tardan ~3,3 s; en la demo (1 s) unos 2 s. Una CA que nunca termina produce un error `Timeout` claro, no un cuelgue.

### ADR-07 · Pedir el perfil, solo si la CA lo ofrece
- **Contexto:** Pebble implementa el borrador IETF de perfiles de certificado y, si la orden no pide uno, **elige al azar**: 90 días o 6 días. Lo detecté porque la demo mostró un certificado que vencía en 6 días.
- **Decisión:** el cliente lee `meta.profiles` del directorio y manda `"profile": "default"` (configurable con `--profile`) solo si la CA lo anuncia.
- **Consecuencias:** vigencia predecible de 90 días con Pebble y Let's Encrypt; contra una CA sin perfiles no se agrega un campo desconocido. Un test cubre los tres casos.

### ADR-08 · Cliente bloqueante, no async
- **Contexto:** el flujo es secuencial: cada paso depende del anterior.
- **Decisión:** `reqwest::blocking` en vez de tokio.
- **Consecuencias:** código lineal, más fácil de leer y depurar. El tiempo lo marca el `Retry-After` de la CA, no la red: emitir en paralelo no ganaría nada con un solo certificado por orden.

### ADR-09 · El solver es un trait y el token se retira siempre
- **Contexto:** quién publica el token depende del entorno: challtestsrv acá, un servidor web en producción.
- **Decisión:** el trait `Http01Solver` (`present` y `cleanup`); `cleanup` se llama también cuando el challenge falla o la espera se agota.
- **Consecuencias:** el mismo cliente sirve con challtestsrv, en memoria y con un solver "tramposo" que publica una respuesta equivocada (test de integración). No quedan tokens huérfanos.

### ADR-10 · Una clave por certificado y archivos privados
- **Contexto:** reusar la clave de la cuenta en el certificado mezcla dos identidades.
- **Decisión:** cada CSR lleva una clave P-256 nueva. `privkey.pem` y la clave de cuenta se escriben con permisos `0600`.
- **Consecuencias:** filtrar un certificado no compromete la cuenta ni a los demás certificados. La demo pública nunca expone la clave privada; solo ofrece descargar `fullchain.pem`.

### ADR-11 · Express elige el certificado por SNI, indexado por SAN
- **Contexto:** los 3 certificados se sirven desde un mismo puerto.
- **Decisión:** `SNICallback` busca el nombre pedido entre los SAN de cada certificado (no por nombre de carpeta).
- **Consecuencias:** el multi-SAN responde a `test3` y a `www.test3` sin configuración extra. Un certificado roto se informa y no tumba a los demás; `SIGHUP` recarga sin reiniciar.

### ADR-12 · Demo pública en un solo contenedor
- **Contexto:** el plan gratuito de Render corre un contenedor y Pebble necesita a challtestsrv al lado.
- **Decisión:** la imagen trae Pebble, challtestsrv, el binario Rust y Node, todos en `127.0.0.1`. Una emisión a la vez, quedan los últimos 30 certificados, y si la CA deja de responder `/health` da 503 para que Render reinicie.
- **Consecuencias:** cualquiera puede ver el protocolo funcionando sin instalar nada. Los certificados no valen fuera de la demo, y la página lo dice.

## Uso de IA

Usé Claude (Anthropic) como par de programación: para discutir el diseño, escribir borradores de módulos y tests, y revisar fallos. Todo se compiló sin advertencias (`clippy -D warnings`), se probó contra Pebble real y se revisó a mano. Errores reales que aparecieron en el camino:

- **Un vector de prueba inventado:** el primer borrador del test del thumbprint traía una clave y un resultado puestos a ojo. Lo reemplacé por una clave real y un valor calculado **fuera del código**, con OpenSSL y un JSON armado a mano; así el test compara contra algo independiente.
- **Certificados de 6 días:** la demo mostró una vigencia de 6 días. Leyendo el código de Pebble apareció que elige perfil al azar → ADR-07.
- **Sujeto vacío según la versión de Node:** con certificados de Pebble 2.10, `X509Certificate.subject` vale `""` en Node 22.23 (el de mis pruebas) pero `undefined` en otras versiones, y la app Express descartaba los 3 certificados. Apareció al correrlo en otra máquina; ahora se lee con una función que acepta los dos casos, con su test.
- **Pánico con un pipe cerrado:** `acme-client | head -3` terminaba con *panicked: failed printing to stdout*, porque `println!` no tolera que el lector cierre la salida. Apareció preparando los comandos del video; ahora la salida usa un macro que lo ignora, con su test.
- **Hoja sin CN:** Pebble deja vacío el sujeto (los nombres van en el SAN) y la página mostraba `null` como primer eslabón de la cadena. Ahora se usa el primer SAN.
- **Versión de Pebble equivocada:** fijé 2.9.0 porque al listar las etiquetas de git ordené alfabéticamente y `v2.10.x` quedó antes que `v2.9.0`. La última es 2.10.3.
- **Una opción que cambió de nombre:** en Pebble 2.10, la opción `-dns01` de challtestsrv pasó a llamarse `-dnsserver`. Yo había probado con la 2.9 y la imagen de la demo falló en el CI con *flag provided but not defined*. El entrypoint ahora detecta cuál acepta, y dentro del contenedor todo usa `127.0.0.1` en vez de `localhost`.
- **User-Agent obligatorio:** Pebble 2.10 rechaza cualquier petición sin `User-Agent`, como pide RFC 8555 §6.1. El cliente Rust ya lo mandaba, pero `https.get` de Node no manda ninguno: la comprobación de arranque del contenedor recibía un error y la demo no arrancaba. Lo encontré leyendo el código de Pebble, porque el síntoma era solo "no respondió".
- **Pebble que dejó de responder:** una vez, una instancia de Pebble 2.9.0 se quedó con los POST colgados y el cliente solo decía "error sending request". Ahora el error muestra la cadena completa de causas, y la demo se reinicia sola si pasa (ADR-12). No se repitió en 45 corridas seguidas (135 certificados) sobre una instancia nueva.
- **curl por el proxy:** en un entorno con proxy, `curl` mandaba `example.com` afuera; `test-curl.sh` usa `--noproxy '*'`.
- **Choque de puertos:** challtestsrv abre DoH en el 8443 por defecto, el mismo de Express. En el contenedor se desactiva y la app interna usa el 9443.
- **Detalles de herramientas:** `node --test test/` no acepta carpetas en Node 22 (hace falta un patrón), `x509-parser` necesita la feature `verify` para validar firmas, y la detección de "programa principal" fallaba con enlaces simbólicos.

## Despliegue

La demo pública corre en **Render** con Docker:

- [`Dockerfile`](Dockerfile): compila Pebble 2.10.3 (Go 1.25), el cliente (Rust 1.91) e instala las dependencias de Node en etapas separadas; la imagen final corre como usuario sin privilegios.
- [`deploy/entrypoint.sh`](deploy/entrypoint.sh): arranca challtestsrv y Pebble, espera a que la CA responda y deja a Node como proceso principal.
- [`deploy/pebble-config.json`](deploy/pebble-config.json): Pebble escuchando solo en `127.0.0.1`, con `Retry-After` de 1 s para que la demo sea ágil.
- [`render.yaml`](render.yaml): *Blueprint*. En Render: **New → Blueprint**, elegir este repo y confirmar.

Probar la imagen localmente:

```bash
docker build -t sello-acme .
docker run --rm -p 10000:10000 sello-acme      # http://localhost:10000
```

## Posibles mejoras

- **DNS-01**, para certificados comodín (`*.example.com`); challtestsrv ya lo soporta.
- **Renovación con ARI** (`renewalInfo`, que Pebble ya anuncia en el directorio): que la CA diga cuándo renovar.
- Revocación (`revokeCert`) y cambio de clave de cuenta (`keyChange`).
- Probar contra el entorno *staging* real de Let's Encrypt con un dominio propio.

## Licencia

MIT. Pebble y challtestsrv son de Let's Encrypt (MPL-2.0); se usan sin modificar.
