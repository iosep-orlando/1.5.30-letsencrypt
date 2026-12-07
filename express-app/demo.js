// Demo pública: emitir un certificado en vivo desde el navegador.
//
// POST /api/issue {name, www} → corre el cliente Rust con --json y reenvía cada
// evento (NDJSON) al navegador. Al terminar recarga los certificados de la app
// HTTPS interna (:8443) y se conecta a ella confiando solo en la raíz de Pebble,
// como haría `curl --cacert root.pem https://<nombre>.example.com`.

import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import express from "express";

import { CertStore } from "./lib/certs.js";
import { createHttpsServer } from "./lib/https-app.js";
import { getWithCa, verifyTls } from "./lib/verify.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const env = (k, d) => process.env[k] || d;
const cfg = {
  port: Number(env("PORT", 10000)),
  httpsPort: Number(env("HTTPS_PORT", 8443)),
  acmeBin: env("ACME_BIN", path.join(here, "..", "acme-client", "target", "debug", "acme-client")),
  directory: env("ACME_DIRECTORY", "https://localhost:14000/dir"),
  pebbleMgmt: env("PEBBLE_MGMT", "https://localhost:15000"),
  challtestsrv: env("CHALLTESTSRV", "http://localhost:8055"),
  tlsCa: env("TLS_CA", path.join(here, "..", "pebble-ca", "pebble.minica.pem")),
  accountKey: env("ACCOUNT_KEY", path.join(here, "..", "pebble-ca", "account-key.pem")),
  certsDir: env("CERTS_DIR", path.join(here, "..", "certs")),
  keep: Number(env("KEEP_CERTS", 30)),
};

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
export const domainsFor = (name, www) => {
  const label = String(name || "").trim().toLowerCase();
  if (!LABEL.test(label)) return null;
  const base = `${label}.example.com`;
  return www ? [base, `www.${base}`] : [base];
};

const store = new CertStore(cfg.certsDir);
const minica = fs.readFileSync(cfg.tlsCa);
let busy = false;
// Si la CA deja de responder (se vio una vez con Pebble 2.9.0: los POST quedaban
// colgados), /health devuelve 503 y Render reinicia el contenedor.
let caStuck = false;

/** Deja solo los `keep` certificados más nuevos: la demo es pública. */
function prune() {
  let dirs = [];
  try {
    dirs = fs.readdirSync(cfg.certsDir, { withFileTypes: true }).filter((d) => d.isDirectory());
  } catch {
    return;
  }
  const withTime = dirs
    .map((d) => ({ dir: path.join(cfg.certsDir, d.name), t: fs.statSync(path.join(cfg.certsDir, d.name)).mtimeMs }))
    .sort((a, b) => b.t - a.t);
  for (const old of withTime.slice(cfg.keep)) fs.rmSync(old.dir, { recursive: true, force: true });
}

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "1kb" }));
app.use("/fonts", express.static(path.join(here, "node_modules", "@fontsource"), { maxAge: "30d", fallthrough: false }));
app.use(express.static(path.join(here, "public"), { maxAge: "5m" }));

app.get("/health", (_req, res) => (caStuck ? res.status(503).send("la CA no responde") : res.send("ok")));

app.get("/api/certs", (_req, res) => {
  const list = store.entries
    .map((e) => ({ name: e.name, sans: e.info.sans, validFrom: e.info.validFrom, issuer: e.info.issuer }))
    .sort((a, b) => b.validFrom.localeCompare(a.validFrom))
    .slice(0, 8);
  res.json(list);
});

app.get("/api/certs/:name/fullchain.pem", (req, res) => {
  const entry = store.entries.find((e) => e.name === req.params.name);
  if (!entry) return res.status(404).send("no existe");
  res.type("application/pem-certificate-chain").download(path.join(entry.dir, "fullchain.pem"), `${entry.name}-fullchain.pem`);
});

app.post("/api/issue", async (req, res) => {
  const domains = domainsFor(req.body?.name, Boolean(req.body?.www));
  if (!domains) {
    return res.status(400).json({ error: "Usá de 1 a 32 letras, números o guiones (sin guion al principio ni al final)." });
  }
  if (busy) return res.status(429).json({ error: "Hay otra emisión en curso. Probá de nuevo en unos segundos." });
  busy = true;

  res.type("application/x-ndjson");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Accel-Buffering", "no");
  const started = Date.now();
  const send = (obj) => res.write(JSON.stringify({ ...obj, t: Date.now() - started }) + "\n");

  try {
    send({ event: "start", domains });
    const args = [
      "--json",
      "--directory", cfg.directory,
      "--tls-ca", cfg.tlsCa,
      "--challtestsrv", cfg.challtestsrv,
      "--account-key", cfg.accountKey,
      "--out", cfg.certsDir,
      domains.join(","),
    ];
    const child = spawn(cfg.acmeBin, args, { stdio: ["ignore", "pipe", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (d) => (stderr += d));
    for await (const line of readline.createInterface({ input: child.stdout })) {
      let ev;
      try {
        ev = JSON.parse(line);
      } catch {
        continue; // línea que no es JSON: se ignora
      }
      if (ev.event === "error" && /error de red/.test(ev.message || "")) caStuck = true;
      send(ev);
    }
    const code = await new Promise((r) => child.on("close", r));
    if (code !== 0) {
      if (stderr.trim()) send({ event: "error", message: stderr.trim().split("\n").pop() });
      return;
    }

    prune();
    store.reload();
    const ca = await getWithCa(`${cfg.pebbleMgmt}/roots/0`, minica);
    const port = Number(process.env.HTTPS_PORT || cfg.httpsPort);
    const result = await verifyTls({ host: "127.0.0.1", port, servername: domains[0], ca });
    caStuck = false;
    const entry = store.lookup(domains[0]);
    send({ event: "verified", ...result, certificate: entry ? entry.info : null, name: entry ? entry.name : null });
  } catch (err) {
    send({ event: "error", message: err.message });
  } finally {
    busy = false;
    res.end();
  }
});

/** La app HTTPS interna, con los mismos certificados que la demo va emitiendo. */
function startHttps(port = cfg.httpsPort) {
  const server = createHttpsServer(store);
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve(server)));
}

// ¿Se ejecutó este archivo (y no se importó desde un test)? Rutas reales: sobrevive a enlaces simbólicos.
const isMain = process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
if (isMain) {
  await startHttps();
  console.log(`app HTTPS interna en 127.0.0.1:${cfg.httpsPort}`);
  app.listen(cfg.port, () => console.log(`demo en http://localhost:${cfg.port}`));
}

export { app, startHttps };
