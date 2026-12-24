"""
cv_licencia.py – Licencias firmadas con Ed25519 (no se pueden fabricar).

Problema que resuelve (auditoría N1): antes el plan guardado en el equipo se protegía con un
HMAC cuyo secreto viajaba dentro del .exe. Quien lo extrajera podía fabricar un plan Premium
para cualquier cuenta sin pagar.

Ahora el servidor de firma (servidor_licencias/worker.js, en el plan GRATUITO de Cloudflare
Workers) firma cada activación con una clave PRIVADA que nunca sale de ahí. La app solo trae
la clave PÚBLICA: puede comprobar una licencia pero no puede crear una. Editar la base de
datos, copiarla a otro PC o desensamblar el .exe ya no sirve para obtener un plan.

Formato de una licencia (lo que se guarda en users.license_token, una lista JSON):
    {"t": base64(JSON canónico de los campos), "s": base64(firma Ed25519 de esos bytes)}
Campos: v, code_hash, machine, nonce, plan, reference, meses, created_at, issued_at.

© 2026 S.C.A Solutions - CipherVault. Todos los derechos reservados.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from datetime import datetime, timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TOKEN_VERSION = 1
DAYS_PER_MONTH = 30
MAX_MESES = 1200
FIELDS = ("v", "code_hash", "machine", "nonce", "plan", "reference", "meses", "created_at", "issued_at")
VALID_PLANS = frozenset({"basic", "premium", "equipo", "developer"})


class LicenseTokenError(ValueError):
    """La licencia no es válida (firma, formato o datos)."""


def canonical(fields: dict) -> bytes:
    """JSON con las claves ordenadas y sin espacios: el mismo texto en la app y en el servidor."""
    data = {k: fields[k] for k in FIELDS}
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64decode(text: str) -> bytes:
    text = (text or "").strip()
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=False)
    except (binascii.Error, ValueError) as exc:
        raise LicenseTokenError("base64 inválido") from exc


_PREFIJO_NOMBRE = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?=\S)")


def normalize_public_key(text: str) -> str:
    """Limpia la clave pública tal como llega de .env o de un secreto de GitHub.

    Tolera errores de copiado frecuentes: el nombre pegado adelante
    ("CIPHERVAULT_LICENSE_PUBKEY=..."), comillas alrededor y espacios o saltos de línea.
    No inventa nada: si después de limpiar no es una clave válida, load_public_key la rechaza.
    """
    t = (text or "").strip()
    m = _PREFIJO_NOMBRE.match(t)
    if m and not t[m.end():].strip().startswith("="):
        t = t[m.end():]
    t = t.strip().strip("\"'").strip()
    return "".join(t.split())


def is_valid_public_key(text: str) -> bool:
    try:
        load_public_key(text)
        return True
    except LicenseTokenError:
        return False


def load_public_key(public_b64: str) -> Ed25519PublicKey:
    raw = _b64decode(normalize_public_key(public_b64))
    if len(raw) != 32:
        raise LicenseTokenError("La clave pública de licencias debe tener 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def parse_datetime(text: str) -> datetime | None:
    """Fecha local sin zona. Si trae zona ("Z" del servidor de firma, que usa UTC) se convierte
    a la hora local del equipo."""
    text = (text or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        parsed = None
        for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if parsed is not None and parsed.tzinfo is not None:
        parsed = parsed.astimezone().replace(tzinfo=None)
    return parsed


def verify_token(public_b64: str, token: dict) -> dict:
    """Comprueba la firma y devuelve los campos. Lanza LicenseTokenError si algo no cuadra."""
    if not isinstance(token, dict) or not token.get("t") or not token.get("s"):
        raise LicenseTokenError("Licencia incompleta")
    payload, signature = _b64decode(token["t"]), _b64decode(token["s"])
    try:
        load_public_key(public_b64).verify(signature, payload)
    except InvalidSignature as exc:
        raise LicenseTokenError("Firma de licencia inválida") from exc
    try:
        fields = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise LicenseTokenError("Licencia ilegible") from exc
    if not isinstance(fields, dict) or any(k not in fields for k in FIELDS):
        raise LicenseTokenError("Licencia con campos faltantes")
    if payload != canonical(fields):          # la firma debe cubrir exactamente el texto canónico
        raise LicenseTokenError("Licencia no canónica")
    if int(fields["v"]) != TOKEN_VERSION:
        raise LicenseTokenError("Versión de licencia no soportada")
    if str(fields["plan"]).lower() not in VALID_PLANS or not str(fields["reference"]):
        raise LicenseTokenError("Plan o referencia inválidos")
    if parse_datetime(str(fields["created_at"])) is None:
        raise LicenseTokenError("Fecha de pago inválida")
    return fields


def license_days(meses: int) -> int:
    """Días que dura una licencia: 30 por mes y 365 por cada 12 meses (un plan anual es un año completo)."""
    years, rest = divmod(meses, 12)
    return 365 * years + DAYS_PER_MONTH * rest


def meses_of(fields: dict) -> int:
    raw = str(fields.get("meses", ""))
    meses = int(raw) if raw.isdigit() else 1
    return max(1, min(meses, MAX_MESES))


def valid_tokens(public_b64: str, tokens: list, machine: str, code_hashes: set[str] | None = None) -> list[dict]:
    """Licencias de la lista que son auténticas y pertenecen a ESTE equipo (y, si se da, a
    uno de los code_hash de la cuenta). Sin duplicados por referencia de pago."""
    seen, result = set(), []
    for token in tokens or []:
        try:
            fields = verify_token(public_b64, token)
        except LicenseTokenError:
            continue
        if fields["machine"] != machine:
            continue
        if code_hashes is not None and fields["code_hash"] not in code_hashes:
            continue
        if fields["reference"] in seen:
            continue
        seen.add(fields["reference"])
        result.append(fields)
    return sorted(result, key=lambda f: (parse_datetime(str(f["created_at"])), f["reference"]))


def effective_plan(fields_list: list[dict]) -> tuple[str | None, datetime | None, datetime | None]:
    """(plan, vencimiento, emitida_más_reciente) a partir de las licencias válidas. Si una compra
    llega cuando la anterior aún está vigente, su tiempo se SUMA (igual que antes)."""
    plan, expiry, issued = None, None, None
    for fields in fields_list:
        created = parse_datetime(str(fields["created_at"]))
        start = expiry if expiry and expiry > created else created
        expiry = start + timedelta(days=license_days(meses_of(fields)))
        plan = str(fields["plan"]).lower()
        when = parse_datetime(str(fields.get("issued_at", "")))
        if when and (issued is None or when > issued):
            issued = when
    return plan, expiry, issued


def load_list(text) -> list:
    if not text:
        return []
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return []
    return data if isinstance(data, list) else []


def add_token(text, token: dict) -> str:
    """Agrega una licencia a la lista guardada (sin repetir) y devuelve el JSON nuevo."""
    tokens = [t for t in load_list(text) if t != token]
    tokens.append({"t": token["t"], "s": token["s"]})
    return json.dumps(tokens, separators=(",", ":"))
