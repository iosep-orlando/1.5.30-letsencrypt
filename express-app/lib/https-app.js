// La app HTTPS que usa los certificados emitidos. La comparten server.js
// (lo que pide el enunciado) y demo.js (la demo pública).

import express from "express";
import https from "node:https";

const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

export function createHttpsServer(store) {
  const app = express();
  app.disable("x-powered-by");

  app.get("/api/cert", (req, res) => {
    const entry = store.lookup(req.socket.servername);
    res.json({ servername: req.socket.servername || null, certificate: entry ? entry.info : null });
  });

  app.get("/", (req, res) => {
    const name = req.socket.servername || "(sin SNI)";
    const entry = store.lookup(req.socket.servername);
    const info = entry ? entry.info : null;
    res.type("html").send(`<!doctype html><html lang="es"><meta charset="utf-8">
<title>${esc(name)}</title>
<body style="font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#14213d">
<h1 style="font-size:1.6rem">Conexión HTTPS a ${esc(name)}</h1>
<p>Esta página la sirve una app Express con un certificado que emitió el cliente ACME en Rust,
firmado por la CA de pruebas Pebble.</p>
${
  info
    ? `<table style="border-collapse:collapse">
${[
  ["Sujeto", info.subject],
  ["Nombres (SAN)", info.sans.join(", ")],
  ["Emisor", info.issuer],
  ["Cadena", info.chain.join(" → ")],
  ["Válido hasta", info.validTo],
  ["SHA-256", info.fingerprint256],
]
  .map(([k, v]) => `<tr><th style="text-align:left;padding:.3rem 1rem .3rem 0">${k}</th><td style="font-family:monospace">${esc(v)}</td></tr>`)
  .join("\n")}
</table>`
    : "<p>No hay certificado para este nombre.</p>"
}
<p style="color:#555;font-size:.9rem">Sitio de práctica: los certificados de Pebble no son de confianza fuera de esta demo.</p>
</body></html>`);
  });

  return https.createServer({ SNICallback: store.sniCallback(), minVersion: "TLSv1.2" }, app);
}
