import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";

// La demo lee su configuración al importarse: un "cliente ACME" falso que
// emite eventos NDJSON y termina con error, sin Pebble.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "demo-"));
const fakeBin = path.join(tmp, "acme-falso.js");
fs.writeFileSync(fakeBin, `#!/usr/bin/env node
console.log(JSON.stringify({ event: "directory", url: "https://ca/dir" }));
console.log("esto no es json");
console.log(JSON.stringify({ event: "error", message: process.env.FAKE_ERROR || "el challenge de x no pasó" }));
process.exit(1);
`, { mode: 0o755 });
fs.writeFileSync(path.join(tmp, "minica.pem"), "no se usa en este test");
Object.assign(process.env, { ACME_BIN: fakeBin, TLS_CA: path.join(tmp, "minica.pem"), CERTS_DIR: path.join(tmp, "certs") });
const { app, domainsFor } = await import("../demo.js");

let server;
let base;
before(async () => {
  server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.on("listening", r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => {
  server.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("el nombre se valida antes de llamar al cliente", () => {
  assert.deepEqual(domainsFor("Mi-Sitio", false), ["mi-sitio.example.com"]);
  assert.deepEqual(domainsFor("a", true), ["a.example.com", "www.a.example.com"]);
  for (const mal of ["", "-a", "a-", "a.b", "a_b", "x".repeat(33), null]) assert.equal(domainsFor(mal, false), null, String(mal));
});

test("nombre inválido: 400 con mensaje", async () => {
  const r = await fetch(`${base}/api/issue`, { method: "POST", headers: { "content-type": "application/json" }, body: '{"name":"-mal"}' });
  assert.equal(r.status, 400);
  assert.match((await r.json()).error, /letras, números o guiones/);
});

test("reenvía los eventos del cliente como NDJSON y termina con el error", async () => {
  const r = await fetch(`${base}/api/issue`, { method: "POST", headers: { "content-type": "application/json" }, body: '{"name":"prueba"}' });
  assert.equal(r.status, 200);
  assert.match(r.headers.get("content-type"), /ndjson/);
  const events = (await r.text()).trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(events.map((e) => e.event), ["start", "directory", "error"]);
  assert.deepEqual(events[0].domains, ["prueba.example.com"]);
  assert.ok(events.every((e) => typeof e.t === "number"));
});

test("salud, lista vacía y descarga inexistente", async () => {
  assert.equal(await (await fetch(`${base}/health`)).text(), "ok");
  assert.deepEqual(await (await fetch(`${base}/api/certs`)).json(), []);
  assert.equal((await fetch(`${base}/api/certs/nada/fullchain.pem`)).status, 404);
});

test("un error de red con la CA pone /health en 503 para que Render reinicie", async () => {
  process.env.FAKE_ERROR = "error de red con https://localhost:14000/sign-me-up: operation timed out";
  try {
    await (await fetch(`${base}/api/issue`, { method: "POST", headers: { "content-type": "application/json" }, body: '{"name":"colgada"}' })).text();
    const r = await fetch(`${base}/health`);
    assert.equal(r.status, 503);
  } finally {
    delete process.env.FAKE_ERROR;
  }
});
