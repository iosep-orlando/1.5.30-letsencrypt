import assert from "node:assert/strict";
import { after, before, test } from "node:test";

import { CertStore } from "../lib/certs.js";
import { createHttpsServer } from "../lib/https-app.js";
import { getWithCa, verifyTls } from "../lib/verify.js";
import { makePki } from "./helpers.js";

const pki = makePki([["uno.example.com"], ["multi.example.com", "www.multi.example.com"], ["localhost"]]);
let server;
let port;

before(async () => {
  server = createHttpsServer(new CertStore(pki.certsDir));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  port = server.address().port;
});
after(() => {
  server.close();
  pki.cleanup();
});

test("SNI elige el certificado y la cadena valida con la raíz", async () => {
  for (const name of ["uno.example.com", "www.multi.example.com"]) {
    const r = await verifyTls({ host: "127.0.0.1", port, servername: name, ca: pki.rootPem });
    assert.equal(r.ok, true, `${name}: ${r.error}`);
    assert.equal(r.chain[0], name === "uno.example.com" ? "uno.example.com" : "multi.example.com");
    assert.equal(r.chain.at(-1), "Raiz de prueba");
  }
});

test("sin la raíz correcta la conexión no se considera válida", async () => {
  const otra = makePki([["x.example.com"]]);
  const r = await verifyTls({ host: "127.0.0.1", port, servername: "uno.example.com", ca: otra.rootPem });
  otra.cleanup();
  assert.equal(r.ok, false);
  assert.equal(r.authorized, false);
});

test("un nombre sin certificado corta el handshake", async () => {
  const r = await verifyTls({ host: "127.0.0.1", port, servername: "nadie.example.com", ca: pki.rootPem });
  assert.equal(r.ok, false);
  assert.ok(r.error);
});

test("las páginas muestran el certificado del nombre pedido", async () => {
  const json = JSON.parse(await getWithCa(`https://localhost:${port}/api/cert`, pki.rootPem));
  assert.equal(json.servername, "localhost");
  assert.deepEqual(json.certificate.sans, ["localhost"]);
  const html = await getWithCa(`https://localhost:${port}/`, pki.rootPem);
  assert.match(html, /Conexión HTTPS a localhost/);
  assert.match(html, /Raiz de prueba/);
});

test("getWithCa rechaza: CA equivocada, 404 y servidor caído", async () => {
  const otra = makePki([["y.example.com"]]);
  await assert.rejects(getWithCa(`https://localhost:${port}/`, otra.rootPem));
  otra.cleanup();
  await assert.rejects(getWithCa(`https://localhost:${port}/no-existe`, pki.rootPem), /404/);
  await assert.rejects(getWithCa("https://127.0.0.1:9/", pki.rootPem));
});
