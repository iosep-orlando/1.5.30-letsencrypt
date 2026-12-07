// La demo de punta a punta contra Pebble real y el binario Rust.
// Solo corre si están PEBBLE_DIRECTORY y ACME_BIN (lo hace el CI); si no, se omite.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";

const ready = process.env.PEBBLE_DIRECTORY && process.env.ACME_BIN;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "demo-pebble-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

test("emite y verifica un certificado multi-SAN desde la API de la demo", { skip: !ready && "sin Pebble" }, async () => {
  Object.assign(process.env, {
    ACME_DIRECTORY: process.env.PEBBLE_DIRECTORY,
    CERTS_DIR: path.join(tmp, "certs"),
    ACCOUNT_KEY: path.join(tmp, "account.pem"),
    KEEP_CERTS: "1",
  });
  const { app, startHttps } = await import("../demo.js");
  const https = await startHttps(0);
  process.env.HTTPS_PORT = String(https.address().port);
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.on("listening", r));
  try {
    const issue = async (name) => {
      const r = await fetch(`http://127.0.0.1:${server.address().port}/api/issue`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name, www: true }),
      });
      return (await r.text()).trim().split("\n").map((l) => JSON.parse(l));
    };
    const events = await issue("demo-ci");
    const last = events.at(-1);
    assert.equal(last.event, "verified", JSON.stringify(last));
    assert.equal(last.ok, true, last.error);
    assert.deepEqual(last.certificate.sans, ["demo-ci.example.com", "www.demo-ci.example.com"]);
    assert.equal(last.chain.length, 3, "hoja, intermedio y raíz");
    assert.ok(events.some((e) => e.event === "order_created" && e.profile === "default"));

    await issue("demo-ci-2");
    assert.equal(fs.readdirSync(path.join(tmp, "certs")).length, 1, "KEEP_CERTS=1 deja solo el último");
  } finally {
    server.close();
    https.close();
  }
});
