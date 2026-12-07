// Lo mismo que `curl --cacert root.pem https://dominio`, pero desde Node:
// conectar por TLS confiando SOLO en la raíz de Pebble y validar nombre y cadena.

import https from "node:https";
import tls from "node:tls";

/**
 * @param {object} o
 * @param {string} o.host      a dónde conectar (127.0.0.1 en la demo)
 * @param {number} o.port
 * @param {string} o.servername el dominio: va en el SNI y se compara con el certificado
 * @param {string} o.ca        raíz de Pebble en PEM (la única CA de confianza)
 */
export function verifyTls({ host, port, servername, ca, timeoutMs = 5000 }) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port, servername, ca, rejectUnauthorized: false }, () => {
      const peer = socket.getPeerCertificate(true);
      const chain = [];
      for (let c = peer, seen = new Set(); c && c.fingerprint256 && !seen.has(c.fingerprint256); c = c.issuerCertificate) {
        seen.add(c.fingerprint256);
        const san = (c.subjectaltname || "").split(",")[0].trim().replace(/^DNS:/, "");
        chain.push(c.subject?.CN || san || "(sin nombre)"); // la hoja puede no tener sujeto
      }
      // checkServerIdentity: que el nombre pedido esté entre los SAN del certificado.
      const identityError = tls.checkServerIdentity(servername, peer);
      resolve({
        ok: socket.authorized && !identityError,
        authorized: socket.authorized,
        error: socket.authorizationError ? String(socket.authorizationError) : identityError ? identityError.message : null,
        protocol: socket.getProtocol(),
        chain,
      });
      socket.end();
    });
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve({ ok: false, authorized: false, error: "tiempo de espera agotado", chain: [] });
    });
    socket.on("error", (err) => resolve({ ok: false, authorized: false, error: err.message, chain: [] }));
  });
}

/** GET por HTTPS confiando solo en `ca` (para la API de administración de Pebble). */
export function getWithCa(url, ca) {
  return new Promise((resolve, reject) => {
    https
      // RFC 8555 §6.1: todo pedido a una CA ACME lleva User-Agent (Pebble 2.10 lo exige).
      .get(url, { ca, timeout: 5000, headers: { "User-Agent": "sello-demo" } }, (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (d) => (body += d));
        res.on("end", () => (res.statusCode === 200 ? resolve(body) : reject(new Error(`${url}: ${res.statusCode}`))));
      })
      .on("timeout", function () {
        this.destroy(new Error(`${url}: tiempo de espera agotado`));
      })
      .on("error", reject);
  });
}
