// Certificados emitidos por el cliente ACME, indexados por nombre (SNI).
//
// Lee certs/<dominio>/{fullchain.pem,privkey.pem}. Cada certificado se registra
// con TODOS sus SAN, así un multi-SAN (test3 + www.test3) responde a los dos nombres.

import { X509Certificate } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import tls from "node:tls";

/**
 * "CN=algo" → "algo". El sujeto puede venir vacío: según la versión de Node,
 * `X509Certificate.subject` es "" o `undefined` (Pebble 2.10 emite hojas sin sujeto).
 */
export function commonName(subject) {
  return String(subject ?? "").replace(/^CN=/, "");
}

/** Datos legibles de un certificado PEM (la hoja, el primero de la cadena). */
export function describeCertificate(chainPem) {
  const blocks = chainPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  if (blocks.length === 0) throw new Error("no hay certificados en el PEM");
  const certs = blocks.map((b) => new X509Certificate(b));
  const leaf = certs[0];
  const sans = (leaf.subjectAltName || "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.startsWith("DNS:"))
    .map((s) => s.slice(4));
  // Pebble (como Let's Encrypt desde 2025) puede dejar el sujeto vacío: los nombres van en el SAN.
  const name = (c) => commonName(c.subject) || sans[0] || "(sin nombre)";
  return {
    subject: name(leaf),
    sans,
    issuer: commonName(leaf.issuer),
    validFrom: new Date(leaf.validFrom).toISOString(),
    validTo: new Date(leaf.validTo).toISOString(),
    serialNumber: leaf.serialNumber,
    fingerprint256: leaf.fingerprint256,
    chain: certs.map((c, i) => (i === 0 ? name(c) : commonName(c.subject))),
  };
}

export class CertStore {
  constructor(certsDir) {
    this.certsDir = certsDir;
    this.byName = new Map();
    this.entries = [];
    this.reload();
  }

  /** Vuelve a leer la carpeta. Un certificado roto se informa y se saltea. */
  reload() {
    const byName = new Map();
    const entries = [];
    const errors = [];
    let dirs = [];
    try {
      dirs = fs.readdirSync(this.certsDir, { withFileTypes: true }).filter((d) => d.isDirectory());
    } catch {
      // la carpeta todavía no existe: no hay certificados
    }
    for (const d of dirs.sort((a, b) => a.name.localeCompare(b.name))) {
      const dir = path.join(this.certsDir, d.name);
      try {
        const cert = fs.readFileSync(path.join(dir, "fullchain.pem"), "utf8");
        const key = fs.readFileSync(path.join(dir, "privkey.pem"), "utf8");
        const info = describeCertificate(cert);
        const entry = { name: d.name, dir, info, context: tls.createSecureContext({ cert, key }) };
        entries.push(entry);
        for (const san of info.sans) byName.set(san.toLowerCase(), entry);
      } catch (err) {
        errors.push(`${d.name}: ${err.message}`);
      }
    }
    this.byName = byName;
    this.entries = entries;
    return { count: entries.length, errors };
  }

  lookup(servername) {
    return this.byName.get(String(servername || "").toLowerCase()) || null;
  }

  /** Para `https.createServer({ SNICallback })`: elige el certificado según el nombre pedido. */
  sniCallback() {
    return (servername, cb) => {
      const entry = this.lookup(servername);
      if (!entry) return cb(new Error(`sin certificado para ${servername}`));
      cb(null, entry.context);
    };
  }
}
