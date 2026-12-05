/**
 * Servidor de firma de licencias de CipherVault (Cloudflare Workers, plan GRATUITO).
 *
 * Lo llama SOLO el escenario de Make "CipherVault - Canje de codigo", después de comprobar
 * el código y el equipo como hasta ahora. Firma los datos de la activación con una clave
 * privada Ed25519 que solo vive aquí (variable secreta PRIVATE_KEY). La app trae la clave
 * pública y comprueba la firma: así nadie puede fabricar una licencia, aunque desensamble
 * el .exe o edite la base de datos.
 *
 * Costo: $0. El plan Free de Workers no pide tarjeta; si algún día se superan sus límites
 * (100.000 solicitudes al día) las solicitudes fallan, NO se cobra nada. No hay forma de que
 * genere cargos sin que tú cambies a un plan pago a propósito.
 *
 * Variables (Settings → Variables and Secrets, ambas de tipo "Secret"):
 *   PRIVATE_KEY  clave privada Ed25519 en PKCS#8, base64 (la genera generar_claves.py)
 *   MAKE_SECRET  texto largo al azar; Make lo envía en la cabecera Authorization
 *
 * © 2026 S.C.A - CipherVault. Todos los derechos reservados.
 */
const PLANS = new Set(["basic", "premium", "equipo", "developer"]);
const FIELDS = ["code_hash", "created_at", "issued_at", "machine", "meses", "nonce", "plan", "reference", "v"];

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
}

function b64(bytes) {
  let text = "";
  for (const byte of new Uint8Array(bytes)) text += String.fromCharCode(byte);
  return btoa(text);
}

function unb64(text) {
  const raw = atob(String(text).trim());
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function sameText(a, b) {          // comparación en tiempo constante
  const x = new TextEncoder().encode(String(a));
  const y = new TextEncoder().encode(String(b));
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0;
}

/** Mismo texto que cv_licencia.canonical() en Python: claves ordenadas, sin espacios. */
export function canonical(fields) {
  const ordered = {};
  for (const key of FIELDS) ordered[key] = fields[key];
  return JSON.stringify(ordered);
}

export function validate(body) {
  const text = (v, max) => typeof v === "string" && v.length > 0 && v.length <= max;
  if (!body || typeof body !== "object") return "body";
  if (!/^[0-9a-f]{64}$/.test(String(body.code_hash))) return "code_hash";
  if (!/^[0-9a-f]{8,64}$/.test(String(body.machine))) return "machine";
  if (!/^[0-9a-f]{8,64}$/.test(String(body.nonce))) return "nonce";
  if (!PLANS.has(String(body.plan).toLowerCase())) return "plan";
  if (!text(String(body.reference ?? ""), 120)) return "reference";
  if (!/^\d{1,4}$/.test(String(body.meses))) return "meses";
  if (!text(String(body.created_at ?? ""), 40)) return "created_at";
  return "";
}

async function importKey(pkcs8) {
  try {
    return await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  } catch (e) {                    // nombre antiguo que también acepta Cloudflare
    return await crypto.subtle.importKey("pkcs8", pkcs8, { name: "NODE-ED25519", namedCurve: "NODE-ED25519" },
                                         false, ["sign"]);
  }
}

export async function signFields(fields, privateKeyB64) {
  const key = await importKey(unb64(privateKeyB64));
  const payload = new TextEncoder().encode(canonical(fields));
  let signature;
  try {
    signature = await crypto.subtle.sign({ name: "Ed25519" }, key, payload);
  } catch (e) {
    signature = await crypto.subtle.sign({ name: "NODE-ED25519" }, key, payload);
  }
  return { token: b64(payload), tsig: b64(signature) };
}

export default {
  async fetch(request, env) {
    if (request.method !== "POST") return json({ ok: false, error: "method" }, 405);
    if (!env.PRIVATE_KEY || !env.MAKE_SECRET) return json({ ok: false, error: "config" }, 500);
    if (!sameText(request.headers.get("authorization") || "", "Bearer " + env.MAKE_SECRET)) {
      return json({ ok: false, error: "auth" }, 401);
    }
    const raw = await request.text();
    if (raw.length > 4000) return json({ ok: false, error: "size" }, 413);
    let body;
    try { body = JSON.parse(raw); } catch (e) { return json({ ok: false, error: "json" }, 400); }
    const bad = validate(body);
    if (bad) return json({ ok: false, error: "invalid:" + bad }, 400);
    const fields = {
      v: 1,
      code_hash: String(body.code_hash),
      machine: String(body.machine),
      nonce: String(body.nonce),
      plan: String(body.plan).toLowerCase(),
      reference: String(body.reference),
      meses: String(body.meses),
      created_at: String(body.created_at),
      issued_at: new Date().toISOString().slice(0, 19) + "Z",   // hora del servidor (UTC)
    };
    return json({ ok: true, ...(await signFields(fields, env.PRIVATE_KEY)) });
  },
};
