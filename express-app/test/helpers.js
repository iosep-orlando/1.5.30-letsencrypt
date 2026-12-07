// Arma una mini PKI con OpenSSL en una carpeta temporal: raíz + hojas con SAN.
// Así los tests no dependen de Pebble ni de certificados que vencen.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ossl = (args, cwd) => execFileSync("openssl", args, { cwd, stdio: ["ignore", "pipe", "pipe"] });

export function makePki(leaves) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pki-"));
  ossl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "root.key"], dir);
  ossl(["req", "-x509", "-new", "-key", "root.key", "-subj", "/CN=Raiz de prueba", "-days", "2", "-out", "root.pem"], dir);
  const certsDir = path.join(dir, "certs");
  for (const sans of leaves) {
    const d = path.join(certsDir, sans[0]);
    fs.mkdirSync(d, { recursive: true });
    ossl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", path.join(d, "ec.key")], dir);
    ossl(["pkcs8", "-topk8", "-nocrypt", "-in", path.join(d, "ec.key"), "-out", path.join(d, "privkey.pem")], dir);
    ossl(["req", "-new", "-key", path.join(d, "privkey.pem"), "-subj", "/", "-out", path.join(d, "req.csr")], dir);
    fs.writeFileSync(path.join(d, "ext.cnf"), `subjectAltName=${sans.map((s) => `DNS:${s}`).join(",")}\n`);
    ossl(["x509", "-req", "-in", path.join(d, "req.csr"), "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial",
      "-days", "1", "-extfile", path.join(d, "ext.cnf"), "-out", path.join(d, "cert.pem")], dir);
    // fullchain = hoja + raíz (en Pebble sería hoja + intermedio)
    fs.writeFileSync(path.join(d, "fullchain.pem"), fs.readFileSync(path.join(d, "cert.pem"), "utf8") + fs.readFileSync(path.join(dir, "root.pem"), "utf8"));
  }
  return { dir, certsDir, rootPem: fs.readFileSync(path.join(dir, "root.pem"), "utf8"), cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
