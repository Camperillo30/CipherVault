// Prueba local del Worker con Node (sin Cloudflare): node servidor_licencias/prueba_worker.mjs <PRIVATE_KEY_B64>
import worker, { canonical } from "./worker.js";

const env = { PRIVATE_KEY: process.argv[2], MAKE_SECRET: "secreto-make-prueba" };
const body = {
  code_hash: "a".repeat(64), machine: "b".repeat(32), nonce: "c".repeat(16), plan: "premium",
  reference: "REF-ñ-1", meses: 1, created_at: "2026-12-04T10:00:00",
};
const call = (headers, data) => worker.fetch(new Request("https://x/", {
  method: "POST", headers, body: JSON.stringify(data) }), env).then(async r => [r.status, await r.json()]);
const results = {
  ok: await call({ authorization: "Bearer secreto-make-prueba" }, body),
  sinAuth: await call({}, body),
  authMala: await call({ authorization: "Bearer otra" }, body),
  planMalo: await call({ authorization: "Bearer secreto-make-prueba" }, { ...body, plan: "gratis-pro" }),
  get: [ (await worker.fetch(new Request("https://x/"), env)).status ],
};
console.log(JSON.stringify(results));
