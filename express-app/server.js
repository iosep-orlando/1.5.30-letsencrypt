// App Express HTTPS que usa los certificados emitidos por el cliente ACME.
//
//   node express-app/server.js            (desde la raíz del repo)
//   curl --cacert pebble-ca/root.pem https://test1.example.com:8443/
//
// Elige el certificado por SNI: test1, test2 y el multi-SAN test3/www.test3.

import path from "node:path";
import { fileURLToPath } from "node:url";

import { CertStore } from "./lib/certs.js";
import { createHttpsServer } from "./lib/https-app.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const certsDir = process.env.CERTS_DIR || path.join(here, "..", "certs");
const port = Number(process.env.HTTPS_PORT || 8443);

const store = new CertStore(certsDir);
const { count, errors } = store.reload();
for (const e of errors) console.warn(`certificado ignorado: ${e}`);
if (count === 0) {
  console.error(`No hay certificados en ${certsDir}. Emitilos primero: cd acme-client && cargo run`);
  process.exit(1);
}

createHttpsServer(store).listen(port, () => {
  console.log(`HTTPS en https://localhost:${port} con ${count} certificado(s):`);
  for (const e of store.entries) console.log(`  ${e.info.sans.join(", ")}  (vence ${e.info.validTo.slice(0, 10)})`);
});

// SIGHUP: releer los certificados sin reiniciar (después de renovarlos).
process.on("SIGHUP", () => console.log(`certificados recargados: ${store.reload().count}`));
