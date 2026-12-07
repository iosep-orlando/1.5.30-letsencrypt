import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, test } from "node:test";

import { CertStore, commonName, describeCertificate } from "../lib/certs.js";
import { makePki } from "./helpers.js";

const pki = makePki([["uno.example.com"], ["multi.example.com", "www.multi.example.com"]]);
after(() => pki.cleanup());

test("describe una hoja sin CN usando el primer SAN", () => {
  const chain = fs.readFileSync(path.join(pki.certsDir, "multi.example.com", "fullchain.pem"), "utf8");
  const info = describeCertificate(chain);
  assert.deepEqual(info.sans, ["multi.example.com", "www.multi.example.com"]);
  assert.equal(info.subject, "multi.example.com");
  assert.equal(info.issuer, "Raiz de prueba");
  assert.deepEqual(info.chain, ["multi.example.com", "Raiz de prueba"]);
  assert.match(info.fingerprint256, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  assert.throws(() => describeCertificate("no hay nada"), /no hay certificados/);
});

test("indexa cada certificado por todos sus SAN, sin distinguir mayúsculas", () => {
  const store = new CertStore(pki.certsDir);
  assert.equal(store.entries.length, 2);
  assert.equal(store.lookup("www.multi.example.com").name, "multi.example.com");
  assert.equal(store.lookup("UNO.example.com").name, "uno.example.com");
  assert.equal(store.lookup("otro.example.com"), null);
  assert.equal(store.lookup(undefined), null);
});

test("un certificado roto se informa y no tumba a los demás", () => {
  const roto = path.join(pki.certsDir, "roto.example.com");
  fs.mkdirSync(roto);
  fs.writeFileSync(path.join(roto, "fullchain.pem"), "basura");
  fs.writeFileSync(path.join(roto, "privkey.pem"), "basura");
  const store = new CertStore(pki.certsDir);
  const { count, errors } = store.reload();
  assert.equal(count, 2);
  assert.equal(errors.length, 1);
  assert.match(errors[0], /^roto\.example\.com:/);
  fs.rmSync(roto, { recursive: true });
});

test("sin carpeta de certificados no hay error, solo cero", () => {
  assert.equal(new CertStore(path.join(pki.dir, "no-existe")).entries.length, 0);
});

test("un sujeto vacío o ausente no rompe la lectura (Node lo da como \"\" o undefined)", () => {
  assert.equal(commonName("CN=Pebble Root CA 1a2b"), "Pebble Root CA 1a2b");
  assert.equal(commonName(""), "");
  assert.equal(commonName(undefined), "");
  assert.equal(commonName(null), "");
});
