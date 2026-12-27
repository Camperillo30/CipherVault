"""
CipherVault – Gestor de Contraseñas Seguras
Integración: Wompi (pagos) + Make (códigos de activación de un solo uso)

Flujo de licencias (v3, código de un solo uso por equipo):
  1. Usuario hace clic "Comprar" → la app abre el Payment Link fijo de Wompi
  2. Usuario paga → Wompi envía el webhook a Make
  3. Make filtra pagos APPROVED, genera un CÓDIGO ALEATORIO, lo envía por correo
     al customer_email y guarda en un Data Store SOLO el hash del código
     (nunca el email ni el código en claro). Ver GUIA_ACTIVACION_MAKE.md
  4. El usuario abre la app, inicia sesión y pega el código en "Activar licencia"
  5. La app envía a Make el hash (código + email) y el identificador del equipo.
     Make marca el código como USADO por ese equipo y devuelve el plan firmado;
     el mismo código en otro equipo se rechaza. La vigencia cuenta desde la
     FECHA DEL PAGO.

Configuración: toda la configuración sensible (links de Wompi, URL y secreto
de activación, precios) se carga en tiempo de ejecución desde `desktop_runtime_config.json`
(embebido en el .exe por build.ps1) o, solo en desarrollo, desde un `.env`.
En el .exe compilado NO se lee nada del disco ni del entorno, y el modo
desarrollador está desactivado por completo.

© 2026 S.C.A Solutions - CipherVault. Todos los derechos reservados.
Software con licencia comercial: queda prohibida su copia, distribución
o modificación sin autorización expresa del autor.
"""

import base64
import contextlib
import csv  # noqa: F401  (lo usan los módulos ui_* como g.<nombre>)
import getpass
import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import platform
import re
import secrets
import sqlite3
import string  # noqa: F401  (lo usan los módulos ui_* como g.<nombre>)
import sys
import threading
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import date, datetime, timedelta
from pathlib import Path

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog

from cryptography.fernet import Fernet, InvalidToken

import cv_actualizador as cva
import cv_extras as cvx
import cv_sync as cvs  # noqa: F401  (lo usa ui_sync_equipo como g.cvs)
import cv_portapapeles as cvp  # noqa: F401  (lo usan los módulos ui_* como g.<nombre>)
import cv_licencia as cvl
import cv_frases as cvf  # noqa: F401  (lo usan los módulos ui_* como g.<nombre>)

# True dentro del .exe de PyInstaller. En ese caso la app NO confía en nada
# que el usuario pueda poner en disco o en el entorno (ver _lock_embedded_config).
IS_FROZEN = bool(getattr(sys, "frozen", False) or getattr(sys, "_MEIPASS", None))
IS_WINDOWS = os.name == "nt"

# ══════════════════════════════════════════════
#  CARGA DE CONFIGURACIÓN EN TIEMPO DE EJECUCIÓN
#  (mismo patrón que FileSync Pro / Organizador.py)
# ══════════════════════════════════════════════
DESKTOP_RUNTIME_CONFIG_NAME = "desktop_runtime_config.json"
DESKTOP_RUNTIME_CONFIG_OVERRIDE_NAME = "desktop_runtime_config.local.json"


def load_dotenv_file(path: str = ".env"):
    """Carga variables desde un .env local (solo relevante en modo desarrollo,
    ejecutando con `python main.py`). En el .exe compilado no se usa."""
    env_path = Path(path)
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def load_runtime_config_file(path: Path, override_existing: bool = False):
    """Lee un JSON de configuración y lo vuelca a variables de entorno."""
    if not path.exists():
        return
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(payload, dict):
        return

    for key, value in payload.items():
        normalized_key = str(key).strip()
        if not normalized_key:
            continue
        if isinstance(value, dict):
            serialized = json.dumps(value, ensure_ascii=False)
        elif value is not None:
            serialized = str(value).strip()
        else:
            continue
        if override_existing:
            os.environ[normalized_key] = serialized
        else:
            os.environ.setdefault(normalized_key, serialized)


# Variables del modo desarrollador. Solo existen en ejecución desde código
# fuente (python main.py); jamás se leen dentro del .exe.
_DEV_GATE_KEYS = (
    "CIPHERVAULT_ENABLE_DEV_TOOLS",
    "CIPHERVAULT_DEV_HOSTNAMES",
    "CIPHERVAULT_DEV_USERNAME",
    "CIPHERVAULT_DEV_PASSWORD",
)


def _read_embedded_config() -> dict:
    """Devuelve el contenido del desktop_runtime_config.json embebido en el .exe."""
    base = getattr(sys, "_MEIPASS", None)
    if not base:
        return {}
    embedded_path = Path(base) / DESKTOP_RUNTIME_CONFIG_NAME
    try:
        payload = json.loads(embedded_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _lock_embedded_config():
    """
    BLINDAJE DE CONFIGURACIÓN (solo dentro del .exe).

    Quien tenga el .exe puede definir variables de entorno, un .env o un JSON
    junto al ejecutable antes de abrirlo. Para que eso no sirva de nada:

      1. Se borran TODAS las variables CIPHERVAULT_* que traiga el proceso.
      2. Se cargan únicamente las del desktop_runtime_config.json embebido.
      3. Las variables del modo desarrollador nunca se cargan (aunque alguien
         las haya metido por error en el JSON de un build).

    Así nadie puede apuntar la app a otro servidor de activación, otros links de pago
    ni activar herramientas de desarrollador.
    """
    for key in [k for k in os.environ if k.upper().startswith("CIPHERVAULT_")]:
        os.environ.pop(key, None)
    for key, value in _read_embedded_config().items():
        name = str(key).strip()
        if not name or name in _DEV_GATE_KEYS or value is None:
            continue
        if isinstance(value, dict):
            os.environ[name] = json.dumps(value, ensure_ascii=False)
        else:
            os.environ[name] = str(value).strip()


def load_runtime_config():
    """
    En el .exe: solo el JSON embebido (ver _lock_embedded_config).
    En desarrollo (python main.py), en este orden y sin pisar lo ya cargado:
      1. desktop_runtime_config.json en la carpeta actual / junto al script
      2. desktop_runtime_config.local.json (override manual, no se distribuye)
      3. .env local
    """
    if IS_FROZEN:
        _lock_embedded_config()
        return

    for candidate in (
        Path.cwd() / DESKTOP_RUNTIME_CONFIG_NAME,
        Path(__file__).resolve().with_name(DESKTOP_RUNTIME_CONFIG_NAME),
    ):
        load_runtime_config_file(candidate, override_existing=False)
    load_runtime_config_file(
        Path(__file__).resolve().with_name(DESKTOP_RUNTIME_CONFIG_OVERRIDE_NAME),
        override_existing=True,
    )
    load_dotenv_file(".env")


load_runtime_config()


def get_asset_path(filename: str) -> str:
    """
    Resuelve la ruta de un archivo en assets/ (o Assets/), tanto si la app corre
    como script (python main.py) como si corre compilada (.exe con PyInstaller).
    Retorna "" si no se encuentra (el llamador debe manejar ese caso).
    """
    candidates = []
    base = getattr(sys, "_MEIPASS", None)
    if base:
        candidates.append(Path(base) / "assets" / filename)

    here = Path(__file__).resolve().parent
    for folder in ("assets", "Assets"):
        candidates.append(here / folder / filename)
        candidates.append(Path.cwd() / folder / filename)

    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return ""


def _env_str(key: str, default: str = "") -> str:
    """Lee una variable de entorno como texto; si está vacía o no existe, devuelve `default`."""
    val = os.environ.get(key, "")
    return val.strip() if val.strip() else default


def _env_int(key: str, default: int) -> int:
    """Lee una variable de entorno como entero; si falta o no es numérica, devuelve `default`."""
    val = os.environ.get(key, "")
    try:
        return int(val.strip())
    except (ValueError, AttributeError):
        return default


def _env_list(key: str) -> list:
    """Lee una variable de entorno con valores separados por comas y los devuelve como lista (sin espacios ni vacíos)."""
    val = os.environ.get(key, "")
    return [item.strip() for item in val.split(",") if item.strip()]


# ──────────────────────────────────────────────
#  CONFIGURACIÓN WOMPI  ← viene de .env / desktop_runtime_config.json
#  Variables esperadas:
#    CIPHERVAULT_WOMPI_LINK_MAP              (JSON: {"premium_mensual": "https://checkout.wompi.co/l/XXXX",
#                                             "premium_anual": "...", "premium_vida": "..."})
#    CIPHERVAULT_ACTIVATION_URL             (webhook de Make que canjea los códigos)
#    CIPHERVAULT_ACTIVATION_SECRET          (secreto compartido con Make para firmar las respuestas)
#    CIPHERVAULT_PRICE_PREMIUM_MENSUAL_COP   (pesos, solo para MOSTRAR en la UI — no afecta el cobro real)
#    CIPHERVAULT_PRICE_PREMIUM_ANUAL_COP     (ídem)
#    CIPHERVAULT_PRICE_PREMIUM_VIDA_COP      (ídem)
#
#  IMPORTANTE: el precio REAL cobrado es el que configuraste en el Payment
#  Link de Wompi (dashboard.wompi.co → Links de pago). Los precios de aquí
#  son solo texto informativo en la pantalla de planes.
# ──────────────────────────────────────────────

def _env_json_map(key: str) -> dict:
    """Lee un valor que puede venir como dict nativo (ya vuelto string JSON
    por load_runtime_config_file) o directamente como string JSON desde .env."""
    raw = os.environ.get(key, "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


# Links de pago reales (no son secretos). El .env / la config embebida solo los reemplaza
# si trae un link distinto para el mismo plan.
DEFAULT_WOMPI_LINKS = {
    "premium_mensual":  "https://checkout.wompi.co/l/KepI4g",
    "premium_anual":    "https://checkout.wompi.co/l/I75Zba",
    "premium_vida":     "https://checkout.wompi.co/l/f8mX1I",   # solo se muestra durante la oferta
    "equipo_3":         "https://checkout.wompi.co/l/eBC1hf",
    "equipo_5":         "https://checkout.wompi.co/l/5znGkS",
    "equipo_10":        "https://checkout.wompi.co/l/wnQAUN",
    "equipo_ilimitado": "https://checkout.wompi.co/l/bwpwwK",
    "equipo_3_anual":         "https://checkout.wompi.co/l/L2tYvn",
    "equipo_5_anual":         "https://checkout.wompi.co/l/1GHEO4",
    "equipo_10_anual":        "https://checkout.wompi.co/l/KlxLJz",
    "equipo_ilimitado_anual": "https://checkout.wompi.co/l/UUX2Tt",
}
# Links viejos que ya no se usan (precios anteriores de Equipo y del plan de por vida): si un .env antiguo
# todavía los trae, se usan los de DEFAULT_WOMPI_LINKS.
RETIRED_WOMPI_LINKS = {
    "https://checkout.wompi.co/l/5fZGtj",
    "https://checkout.wompi.co/l/1TY6Z1",
    "https://checkout.wompi.co/l/KUzO5b",
    "https://checkout.wompi.co/l/nfKj8q",
}
WOMPI_LINK_MAP = {**DEFAULT_WOMPI_LINKS,
                  **{k: v for k, v in _env_json_map("CIPHERVAULT_WOMPI_LINK_MAP").items()
                     if v and v.strip() not in RETIRED_WOMPI_LINKS}}

_PREMIUM_FEATURES = [
    "Todo lo del plan gratis",
    "Sincronización entre tus equipos",
    "Análisis de seguridad y filtraciones",
    "Categorías para organizar tus claves",
    "Copia de seguridad automática",
    "Códigos 2FA (TOTP)",
    "Verificación en dos pasos al entrar",
    "Soporte prioritario",
]


def _lifetime_price() -> int:
    """Precio del plan de por vida; ignora el anterior (149.900) si un .env viejo lo trae."""
    price = _env_int("CIPHERVAULT_PRICE_PREMIUM_VIDA_COP", 199900)
    return 199900 if price == 149900 else price


# Precios solo informativos (texto en pantalla). El cobro real lo define el Payment
# Link de Wompi correspondiente en WOMPI_LINK_MAP. Las tres opciones activan el mismo
# plan "premium"; solo cambia la duración (meses) que Make guarda con el código.
PLANES = {
    "premium_mensual": {
        "nombre":      "Mensual",
        "plan":        "premium",
        "precio_cop":  _env_int("CIPHERVAULT_PRICE_PREMIUM_MENSUAL_COP", 9900),
        "periodo":     "/mes",
        "descripcion": "Premium completo, pagas mes a mes.",
        "color":       "#00cec9",
        "meses":       1,
        "badge":       "",
        "features":    _PREMIUM_FEATURES,
    },
    "premium_anual": {
        "nombre":      "Anual",
        "plan":        "premium",
        "precio_cop":  _env_int("CIPHERVAULT_PRICE_PREMIUM_ANUAL_COP", 89900),
        "periodo":     "/año",
        "descripcion": "Premium por 12 meses. Ahorras un 24 % frente al mensual.",
        "color":       "#fd79a8",
        "meses":       12,
        "badge":       "MÁS ELEGIDO",
        "features":    _PREMIUM_FEATURES,
    },
    "premium_vida": {
        "nombre":      "De por vida",
        "plan":        "premium",
        "precio_cop":  _lifetime_price(),
        "periodo":     " pago único",
        "descripcion": "Un solo pago, sin suscripción ni renovaciones.",
        "color":       "#fdcb6e",
        "meses":       1200,
        "badge":       "SIN SUSCRIPCIÓN",
        "features":    _PREMIUM_FEATURES,
    },
}

# El plan de por vida no se vende siempre: es una oferta que se saca cada cierto tiempo.
# Para sacarla, pon las dos fechas (AAAA-MM-DD, ambas incluidas), publica una versión y activa
# el link en Wompi; al terminar, desactiva el link. Vacías = sin oferta. Quien ya lo compró
# lo conserva: esto solo decide si aparece en la pantalla de planes.
OFERTA_VIDA_DESDE = ""
OFERTA_VIDA_HASTA = ""


def oferta_vida_hasta(hoy: date | None = None) -> date | None:
    """Último día de la oferta del plan de por vida si está vigente; si no, None."""
    try:
        desde, hasta = date.fromisoformat(OFERTA_VIDA_DESDE), date.fromisoformat(OFERTA_VIDA_HASTA)
    except ValueError:
        return None
    return hasta if desde <= (hoy or date.today()) <= hasta else None


def planes_en_venta(hoy: date | None = None) -> dict:
    """Opciones de Premium que se muestran hoy (la de por vida, solo durante la oferta)."""
    hasta = oferta_vida_hasta(hoy)
    planes = {k: v for k, v in PLANES.items() if k != "premium_vida"}
    if hasta:
        planes["premium_vida"] = {**PLANES["premium_vida"],
                                  "badge": f"OFERTA HASTA EL {hasta.strftime('%d/%m/%Y')}"}
    return planes

_TEAM_FEATURES = [
    "Premium completo para cada persona",
    "Bóveda compartida con roles (admin, editor, lector)",
    "Registro de actividad: quién creó, editó o copió cada clave",
    "Informe de seguridad del equipo",
]


# Precios anteriores del plan Equipo (3, 5 y 10 usuarios): si un .env viejo los trae, se ignoran.
_RETIRED_TEAM_PRICES = {39900, 59900, 99900}


def _team_plan(key: str, users: int | None, default_price: int, anual: bool = False) -> dict:
    """Paquete del plan Equipo. users=None → usuarios ilimitados (un código de empresa).
    `ahorro_pct` compara con comprar un Premium de la misma duración para cada persona."""
    label = f"{users} usuarios" if users else "Hasta 100 usuarios"
    price = _env_int(f"CIPHERVAULT_PRICE_{key.upper()}_COP", default_price)
    if price in _RETIRED_TEAM_PRICES:          # precio viejo de un .env antiguo
        price = default_price
    premium = PLANES["premium_anual" if anual else "premium_mensual"]["precio_cop"]
    saving = round(100 * (1 - price / (premium * users))) if users and premium else 0
    return {
        "nombre":      f"Equipo · {label}" + (" · Anual" if anual else ""),
        "plan":        "equipo",
        "usuarios":    users,
        "precio_cop":  price,
        "periodo":     "/año" if anual else "/mes",
        "ahorro_pct":  saving,
        "descripcion": (f"{users} códigos de activación, uno por persona." if users else
                        "Un código de empresa para todo tu equipo: máximo 100 usuarios."),
        "color":       "#74b9ff",
        "meses":       12 if anual else 1,
        "badge":       "EMPRESAS",
        "features":    _TEAM_FEATURES,
    }


# Plan para empresas. Un solo pago (mensual o anual) de la empresa y le llegan por correo los códigos
# (o un código de empresa, en el paquete ilimitado) para repartir: estos códigos NO están
# atados al correo de quien paga. Cada persona sale más barata que un Premium individual
# (9.900/mes) y el plan suma funciones de administración que Premium no tiene.
TEAM_PLANES = {
    "equipo_3":         _team_plan("equipo_3", 3, 24900),      # 8.300 por persona (-16 %)
    "equipo_5":         _team_plan("equipo_5", 5, 37900),      # 7.580 por persona (-23 %)
    "equipo_10":        _team_plan("equipo_10", 10, 64900),    # 6.490 por persona (-34 %)
    "equipo_ilimitado": _team_plan("equipo_ilimitado", None, 199900),
}
# Los mismos paquetes pagados por 12 meses: 24 % menos que doce pagos mensuales (igual que
# Premium anual) y la empresa reparte los códigos una sola vez al año.
TEAM_PLANES_ANUAL = {
    "equipo_3_anual":         _team_plan("equipo_3_anual", 3, 226900, anual=True),
    "equipo_5_anual":         _team_plan("equipo_5_anual", 5, 344900, anual=True),
    "equipo_10_anual":        _team_plan("equipo_10_anual", 10, 589900, anual=True),
    "equipo_ilimitado_anual": _team_plan("equipo_ilimitado_anual", None, 1819900, anual=True),
}
ALL_PLANES = {**PLANES, **TEAM_PLANES, **TEAM_PLANES_ANUAL}


def equipo_anual_disponible() -> bool:
    """True si los cuatro paquetes anuales tienen link de pago."""
    return all(WompiHelper.has_link(key) for key in TEAM_PLANES_ANUAL)


def ahorro_equipo_anual() -> int:
    """Porcentaje que se ahorra con el pago anual frente a doce mensuales (el menor de los paquetes)."""
    return min(int(100 * (1 - TEAM_PLANES_ANUAL[f"{key}_anual"]["precio_cop"] / (12 * plan["precio_cop"])))
               for key, plan in TEAM_PLANES.items())

# Planes que un código de activación firmado puede otorgar. "basic" ya no se vende,
# pero se sigue aceptando para los códigos emitidos antes. "developer" no se vende:
# solo lo concede un registro que tú creas en Make para tu correo.
REDEEMABLE_PLANS = frozenset({"basic", "premium", "equipo", "developer"})

# ──────────────────────────────────────────────
#  SERVICIO DE ACTIVACIÓN — escenario de Make (webhook con respuesta)
#  La app envía el hash del código + el identificador del equipo; Make registra ese
#  equipo en el código (un código sirve en hasta MAX_DEVICES equipos) y responde el plan
#  firmado con el secreto compartido. Sin URL configurada la activación queda
#  deshabilitada (no hay valor por defecto).
# ──────────────────────────────────────────────
ACTIVATION_URL = _env_str("CIPHERVAULT_ACTIVATION_URL", "")
ACTIVATION_SECRET = _env_str("CIPHERVAULT_ACTIVATION_SECRET", "")
# Clave PÚBLICA Ed25519 del servidor de firma (servidor_licencias/). Si está configurada, las
# licencias son tokens firmados que nadie puede fabricar y el .exe ya no necesita el secreto
# compartido. Sin ella se usa el sistema anterior (sello HMAC), para no romper nada mientras
# se publica el servidor de firma.
# normalize_public_key tolera el nombre pegado adelante, comillas o espacios (error de copiado
# en .env o en el secreto de GitHub); si aun así no es válida, se avisa en el registro.
LICENSE_PUBKEY = cvl.normalize_public_key(_env_str("CIPHERVAULT_LICENSE_PUBKEY", ""))
if LICENSE_PUBKEY and not cvl.is_valid_public_key(LICENSE_PUBKEY):
    logging.getLogger("ciphervault").error("CIPHERVAULT_LICENSE_PUBKEY no es una clave Ed25519 válida")
ACTIVATION_TIMEOUT = 12   # segundos
# Equipos (PC) en los que se puede activar un mismo código. El límite real lo aplica el
# escenario de canje de Make; este valor solo se usa en los textos de la app.
MAX_DEVICES = 3

# ──────────────────────────────────────────────
#  RUTAS DE ARCHIVOS LOCALES
# ──────────────────────────────────────────────
BASE_PATH = os.path.dirname(os.path.abspath(__file__))


def _get_data_path() -> Path:
    """Ubicación escribible por usuario, separada del ejecutable instalado:
    %LOCALAPPDATA%\\CipherVault en Windows, ~/Library/Application Support/CipherVault en macOS."""
    if os.environ.get("LOCALAPPDATA"):
        root = Path(os.environ["LOCALAPPDATA"]) / "CipherVault"
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support" / "CipherVault"
    else:
        root = Path.home() / "CipherVault"
    root.mkdir(parents=True, exist_ok=True)
    # Conserva datos existentes de instalaciones antiguas sin sobrescribirlos.
    for filename in ("passwords.db", "app_config.json"):
        old, new = Path(BASE_PATH) / filename, root / filename
        if old.exists() and not new.exists():
            try:
                old.replace(new)
            except OSError:
                pass
    return root


DATA_PATH = _get_data_path()
DB_FILE = str(DATA_PATH / "passwords.db")
CONFIG_FILE = str(DATA_PATH / "app_config.json")
LICENSE_FILE = str(DATA_PATH / "developer.license")
LOG_FILE = str(DATA_PATH / "ciphervault.log")
# Credenciales de developer configuradas desde la propia app (Dev Panel).
# Vive junto a la DB del usuario, nunca se versiona ni se distribuye.
DEV_CREDENTIALS_FILE = str(DATA_PATH / "dev_credentials.json")

# 600.000 iteraciones: recomendación OWASP para PBKDF2-HMAC-SHA256.
PASSWORD_HASH_ITERATIONS = 600_000   # (heredado) hash de login de cuentas antiguas
VAULT_KDF_ITERATIONS = 600_000       # clave de la bóveda y de los respaldos .cvault


# ══════════════════════════════════════════════
#  LOG A ARCHIVO (el .exe no tiene consola)
# ══════════════════════════════════════════════
log = logging.getLogger("ciphervault")


def _setup_logging():
    """Registra eventos y errores en %LOCALAPPDATA%\\CipherVault\\ciphervault.log.
    Nunca se escriben contraseñas, códigos ni claves."""
    if log.handlers:
        return
    log.setLevel(logging.INFO)
    try:
        handler = logging.handlers.RotatingFileHandler(
            LOG_FILE, maxBytes=256 * 1024, backupCount=3, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(handler)
    except OSError:
        log.addHandler(logging.NullHandler())


_setup_logging()


# ══════════════════════════════════════════════
#  MIGRACIONES NUMERADAS DE LA BASE DE DATOS
# ══════════════════════════════════════════════
# La versión del esquema se guarda en PRAGMA user_version. La versión 1 es todo lo que crea
# _ensure_db (tablas y columnas idempotentes de siempre). Cada cambio nuevo es una función
# numerada que se aplica una sola vez, en orden, dentro de la misma transacción.
def _migration_2(conn: sqlite3.Connection):
    """Licencia firmada (token Ed25519), confianza del equipo e historial de contraseñas."""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
    for col in ("license_token", "team_trust"):
        if col not in cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} TEXT DEFAULT NULL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS password_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            password_uid TEXT NOT NULL,
            password_encrypted TEXT NOT NULL,
            changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_history_uid ON password_history(user_id, password_uid)")


MIGRATIONS = {2: _migration_2}
SCHEMA_VERSION = max(MIGRATIONS)


def apply_migrations(conn: sqlite3.Connection) -> int:
    """Lleva la base a SCHEMA_VERSION. Devuelve la versión final. Una base creada por una
    versión MÁS NUEVA de la app no se toca (no se deshacen cambios)."""
    current = conn.execute("PRAGMA user_version").fetchone()[0] or 1
    if current > SCHEMA_VERSION:
        log.warning("La base de datos es de una versión más nueva (esquema %s); no se migra.", current)
        return current
    for version in sorted(MIGRATIONS):
        if version > current:
            MIGRATIONS[version](conn)
            conn.execute(f"PRAGMA user_version = {int(version)}")
            log.info("Base de datos migrada al esquema %s", version)
            current = version
    if conn.execute("PRAGMA user_version").fetchone()[0] != current:
        conn.execute(f"PRAGMA user_version = {int(current)}")
    return current


# ══════════════════════════════════════════════
#  RESPALDOS DE LA BÓVEDA LOCAL
# ══════════════════════════════════════════════
# Antes: un respaldo después de CADA cambio y solo los 5 últimos, así que cinco ediciones
# seguidas borraban toda la historia útil (p. ej. tras un borrado masivo por error).
BACKUP_MIN_INTERVAL = 3600          # respaldos automáticos: como máximo uno por hora
BACKUP_KEEP_HOURLY = 24             # los 24 más recientes
BACKUP_KEEP_DAILY = 7               # + el último de cada uno de los 7 días más recientes
BACKUP_KEEP_SAFETY = 5              # copias previas a operaciones destructivas
_BACKUP_RE = re.compile(r"^vault_(\d{8})_(\d{6})(?:_(auto|seguro))?\.db$")


def _backup_files(backup_dir: Path) -> list[tuple[datetime, str, Path]]:
    """(fecha, tipo, ruta) de los respaldos de la carpeta. Los antiguos sin tipo son "auto"."""
    found = []
    if not Path(backup_dir).is_dir():
        return found
    for path in Path(backup_dir).iterdir():
        match = _BACKUP_RE.match(path.name)
        if not match:
            continue
        try:
            when = datetime.strptime(match.group(1) + match.group(2), "%Y%m%d%H%M%S")
        except ValueError:
            continue
        found.append((when, match.group(3) or "auto", path))
    return sorted(found)


def backups_to_keep(backups: list[tuple[datetime, str, Path]]) -> set[Path]:
    """Política de retención (función pura, se prueba sin archivos)."""
    autos = [b for b in backups if b[1] == "auto"]
    keep = {p for _, _, p in autos[-BACKUP_KEEP_HOURLY:]}
    by_day: dict[str, Path] = {}
    for when, _, path in autos:
        by_day[when.strftime("%Y%m%d")] = path          # queda el último de cada día
    for day in sorted(by_day)[-BACKUP_KEEP_DAILY:]:
        keep.add(by_day[day])
    keep.update(p for _, _, p in [b for b in backups if b[1] == "seguro"][-BACKUP_KEEP_SAFETY:])
    return keep


def seconds_since_last_backup(backup_dir: Path, kind: str) -> float:
    same = [when for when, k, _ in _backup_files(backup_dir) if k == kind]
    return (datetime.now() - same[-1]).total_seconds() if same else float("inf")


def make_backup(backup_dir: Path, kind: str) -> Path | None:
    """Copia consistente de la base (API de respaldo de SQLite) y aplica la retención."""
    backup_dir = Path(backup_dir)
    try:
        backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = backup_dir / f"vault_{stamp}_{kind}.db"
        with contextlib.closing(sqlite3.connect(DB_FILE)) as source, \
                contextlib.closing(sqlite3.connect(str(target))) as destination:
            source.backup(destination)
        keep = backups_to_keep(_backup_files(backup_dir))
        for _, _, path in _backup_files(backup_dir):
            if path not in keep:
                path.unlink(missing_ok=True)
        return target
    except (sqlite3.Error, OSError) as exc:
        log.warning("No se pudo crear el respaldo (%s): %s", kind, exc)
        return None


# ══════════════════════════════════════════════
#  ACCESO A LA BASE DE DATOS
# ══════════════════════════════════════════════
@contextlib.contextmanager
def db():
    """Conexión SQLite con commit/rollback automático y cierre garantizado.
    Lee DB_FILE en cada uso (así las pruebas pueden apuntar a otra base)."""
    conn = sqlite3.connect(DB_FILE, timeout=15)
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def _row_dict(cursor: sqlite3.Cursor, row) -> dict | None:
    """Convierte una fila de `SELECT *` en diccionario usando los nombres de columna."""
    if row is None:
        return None
    return dict(zip([d[0] for d in cursor.description], row))


def get_user_by_name(conn: sqlite3.Connection, username: str) -> dict | None:
    """Devuelve la fila completa de `users` para ese nombre de usuario (o None)."""
    cur = conn.execute("SELECT * FROM users WHERE username = ?", (username,))
    return _row_dict(cur, cur.fetchone())


def get_user_by_id(conn: sqlite3.Connection, user_id: int) -> dict | None:
    """Devuelve la fila completa de `users` para ese id (o None)."""
    cur = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return _row_dict(cur, cur.fetchone())


# ══════════════════════════════════════════════
#  CRIPTOGRAFÍA: contraseña maestra → clave de bóveda
# ══════════════════════════════════════════════
def _b64(value: bytes) -> str:
    """Codifica bytes en base64 URL-safe, devolviendo texto ASCII listo para guardar en la base de datos."""
    return base64.urlsafe_b64encode(value).decode("ascii")


def _derive_vault_key(password: str, vault_salt: str) -> bytes:
    """PBKDF2-HMAC-SHA256 (600.000 iteraciones) → 32 bytes. Es la única derivación
    costosa del login: la clave sirve para descifrar la bóveda y, mediante un
    HMAC, también para verificar la contraseña maestra (formato "v3$")."""
    salt = base64.urlsafe_b64decode(vault_salt.encode("ascii"))
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                               VAULT_KDF_ITERATIONS, dklen=32)


def _fernet_from_key(key: bytes) -> Fernet:
    """Construye el Fernet de la bóveda a partir de la clave derivada."""
    return Fernet(base64.urlsafe_b64encode(key))


def _vault_from_password(password: str, vault_salt: str) -> Fernet:
    """Deriva la clave simétrica (Fernet) de la bóveda a partir de la contraseña maestra y el salt propio del usuario. Nunca se guarda: se recalcula en cada login."""
    return _fernet_from_key(_derive_vault_key(password, vault_salt))


AUTH_PREFIX = "v3$"
_DUMMY_SALT = base64.urlsafe_b64encode(b"ciphervault-dummy").decode("ascii")


def _make_login_hash(key: bytes) -> str:
    """Verificador de la contraseña maestra: HMAC(clave_de_bóveda, etiqueta). No permite
    recuperar la clave, y comprobarlo cuesta lo mismo que descifrar la bóveda."""
    tag = hmac.new(key, b"ciphervault/auth/v3", hashlib.sha256).digest()
    return AUTH_PREFIX + _b64(tag)


def _hash_login_password(password: str, vault_salt: str) -> str:
    """Hash de login formato v3 para una contraseña maestra y su vault_salt."""
    return _make_login_hash(_derive_vault_key(password, vault_salt))


class AuthResult:
    """Resultado de verificar la contraseña maestra de un usuario."""
    __slots__ = ("ok", "key", "vault_salt", "needs_upgrade")

    def __init__(self, ok: bool, key: bytes | None = None, vault_salt: str | None = None,
                 needs_upgrade: bool = False):
        self.ok = ok
        self.key = key
        self.vault_salt = vault_salt
        self.needs_upgrade = needs_upgrade


def authenticate(password: str, user: dict) -> AuthResult:
    """
    Verifica la contraseña maestra contra la cuenta `user` (fila de `users`).
    Soporta tres formatos y marca `needs_upgrade` cuando hay que guardar el v3:
      · v3$…               HMAC de la clave de bóveda (1 sola derivación)
      · pbkdf2_sha256$…    formato anterior (hash de login + bóveda por separado)
      · SHA-256 hexadecimal  cuentas muy antiguas
    """
    stored = str(user.get("password_hash") or "")
    vault_salt = user.get("vault_salt") or ""
    try:
        if stored.startswith(AUTH_PREFIX) and vault_salt:
            key = _derive_vault_key(password, vault_salt)
            ok = hmac.compare_digest(_make_login_hash(key), stored)
            return AuthResult(ok, key if ok else None, vault_salt, False)

        if stored.startswith("pbkdf2_sha256$"):
            _, iterations, salt_b64, hash_b64 = stored.split("$", 3)
            actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                         base64.urlsafe_b64decode(salt_b64), int(iterations))
            ok = hmac.compare_digest(_b64(actual), hash_b64)
        else:
            ok = hmac.compare_digest(hashlib.sha256(password.encode()).hexdigest(), stored)
    except (ValueError, TypeError):
        return AuthResult(False)

    if not ok:
        return AuthResult(False)
    vault_salt = vault_salt or _b64(os.urandom(16))
    return AuthResult(True, _derive_vault_key(password, vault_salt), vault_salt, True)


def authenticate_with_key(key: bytes, user: dict) -> AuthResult:
    """Verifica una clave de bóveda ya derivada (la que entrega Windows Hello) contra la cuenta."""
    stored = str(user.get("password_hash") or "")
    vault_salt = user.get("vault_salt") or ""
    if not (key and stored.startswith(AUTH_PREFIX) and vault_salt):
        return AuthResult(False)
    ok = hmac.compare_digest(_make_login_hash(key), stored)
    return AuthResult(ok, key if ok else None, vault_salt, False)


# ── Cifrado de metadatos (servicio, usuario, notas) ───────────────
ENC_PREFIX = "enc1:"


def enc_text(vault: Fernet, text: str) -> str:
    """Cifra un texto con la bóveda y le antepone un prefijo para reconocerlo."""
    return ENC_PREFIX + vault.encrypt((text or "").encode("utf-8")).decode("ascii")


def dec_text(vault: Fernet, value) -> str:
    """Descifra un campo cifrado con enc_text. Si el valor viene sin cifrar
    (datos anteriores a la migración) lo devuelve tal cual."""
    if value is None:
        return ""
    value = str(value)
    if not value.startswith(ENC_PREFIX):
        return value
    try:
        return vault.decrypt(value[len(ENC_PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeDecodeError):
        return "⚠ ilegible"


# ── Sello de la licencia guardada en la base de datos local ───────
# Evita el "editar una celda": cambiar plan/vencimiento con un editor de SQLite
# invalida el sello y la cuenta vuelve a gratis. La clave del sello se deriva del
# secreto de activación (CIPHERVAULT_ACTIVATION_SECRET), que va embebido en el .exe
# y NUNCA está en el repositorio: como el código es público, una clave fija escrita
# aquí permitiría a cualquiera fabricar un sello válido con un script. Sigue siendo
# un freno (quien desensamble el .exe podría sacar el secreto); la protección real
# es que el plan solo se otorga canjeando un código de un solo uso, atado al equipo.
# Los sellos hechos con la clave fija anterior dejan de valer: la app los trata como
# "tampered" y la auto-reparación los vuelve a pedir a Make (necesita activation_hash).
_SEAL_LABEL = b"ciphervault/license-seal/v2"
_SEAL_KEY_SIN_SECRETO = b"CipherVault/license-seal/v1/S.C.A/2026"   # valor fijo: NO cambiarlo con la marca (invalidaría los sellos)


def _seal_base_key() -> bytes:
    """Clave base del sello: HMAC del secreto de activación. Sin secreto configurado (ejecución
    desde código fuente sin .env, donde además no se puede canjear nada) usa la clave fija antigua."""
    secret = ACTIVATION_SECRET or ""
    if not secret:
        return _SEAL_KEY_SIN_SECRETO
    return hmac.new(secret.encode("utf-8"), _SEAL_LABEL, hashlib.sha256).digest()


_MACHINE_ID_CACHE: str | None = None


def machine_id() -> str:
    """Identificador estable de este equipo (hash del MachineGuid de Windows; en otros
    sistemas, machine-id o la MAC). No se envía en claro: solo su hash."""
    global _MACHINE_ID_CACHE
    if _MACHINE_ID_CACHE:
        return _MACHINE_ID_CACHE
    raw = ""
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography",
                                0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                raw = str(winreg.QueryValueEx(key, "MachineGuid")[0])
        except (OSError, ImportError):
            raw = ""
    if not raw and sys.platform == "darwin":
        try:   # identificador del hardware del Mac (no cambia al reinstalar macOS)
            import subprocess
            out = subprocess.run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], capture_output=True,
                                 text=True, timeout=5).stdout
            match = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
            raw = match.group(1) if match else ""
        except (OSError, ValueError, subprocess.SubprocessError):
            raw = ""
    if not raw:
        for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                raw = Path(candidate).read_text(encoding="ascii").strip()
                break
            except OSError:
                continue
    if not raw:
        raw = f"{uuid.getnode()}|{platform.node()}"
    _MACHINE_ID_CACHE = hashlib.sha256(("ciphervault/machine/v1|" + raw).encode("utf-8")).hexdigest()[:32]
    return _MACHINE_ID_CACHE


def license_seal(user_id, version, expiry, vault_salt, machine: str | None = None) -> str:
    """HMAC que liga plan + vencimiento a esta cuenta (id + vault_salt) Y a este equipo:
    copiar passwords.db a otra PC invalida la licencia."""
    machine = machine if machine is not None else machine_id()
    msg = f"{user_id}|{version or ''}|{expiry or ''}|{machine}".encode("utf-8")
    key = _seal_base_key() + (vault_salt or "").encode("ascii", "ignore")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


# ── Fortaleza, generación y reutilización: viven en cv_fortaleza (sin interfaz) ──
from cv_fortaleza import (  # noqa: E402,F401  (reexportadas: el resto del código las usa con estos nombres)
    _COMMON_PASSWORDS, _is_sequence, evaluate_strength, generate_password, reused_groups)


# ══════════════════════════════════════════════
#  HELPERS DE WOMPI — links de pago fijos por plan
# ══════════════════════════════════════════════
class WompiHelper:
    """
    Abre el Payment Link fijo de Wompi correspondiente al plan.
    Los links se crean una vez en el dashboard de Wompi (Links de pago)
    y viven en CIPHERVAULT_WOMPI_LINK_MAP (.env / desktop_runtime_config.json).

    A diferencia del checkout dinámico, estos links NO llevan usuario
    incrustado. La identificación del comprador se hace por el email que
    la persona escribe en el checkout de Wompi (customer_email en el
    webhook), por eso es crítico que el usuario pague con el MISMO email
    que registró en la app.
    """

    @staticmethod
    def get_plan_link(plan_key: str) -> str:
        """Devuelve el Payment Link de Wompi configurado para ese plan, o cadena vacía si no existe."""
        return WOMPI_LINK_MAP.get(plan_key, "")

    @staticmethod
    def has_link(plan_key: str) -> bool:
        """Indica si hay un link de pago configurado para el plan dado."""
        return bool(WompiHelper.get_plan_link(plan_key))

    @staticmethod
    def open_checkout(plan_key: str) -> bool:
        """Abre el link de pago del plan en el navegador predeterminado. Devuelve False si el plan no tiene link configurado."""
        link = WompiHelper.get_plan_link(plan_key)
        if not link:
            return False
        webbrowser.open(link)
        return True


# ══════════════════════════════════════════════
#  ACTIVACIÓN DE LICENCIAS (Wompi → Make → código de un solo uso → App)
# ══════════════════════════════════════════════
class ActivationError(Exception):
    """Error de activación con un mensaje listo para mostrarse al usuario. `reason` es el
    motivo que devolvió el servidor ("invalid", "used", "expired"…), si lo hubo."""

    def __init__(self, message: str, reason: str = ""):
        super().__init__(message)
        self.reason = reason


def _parse_datetime(text: str) -> datetime | None:
    """Interpreta las fechas que escribe Make (ISO con T, con espacio, con Z/offset
    o dd/mm/aaaa). Devuelve una fecha local sin zona horaria, o None si no se entiende."""
    text = (text or "").strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M",
                "%Y-%m-%d", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%d/%m/%Y"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone().replace(tzinfo=None)
    return parsed


SQL_DATETIME = "%Y-%m-%d %H:%M:%S"


def set_user_license(conn: sqlite3.Connection, username: str, plan: str,
                     expiry: datetime, reference: str, method: str,
                     activated_by: str, duration_label: str,
                     activation_hash: str | None = None) -> bool:
    """Guarda en `users` el plan, el vencimiento y el sello de integridad, y deja
    constancia en el historial. Devuelve False si el usuario no existe."""
    user = get_user_by_name(conn, username)
    if not user:
        return False
    expiry_str = expiry.strftime(SQL_DATETIME)
    vault_salt = user.get("vault_salt")
    if not vault_salt:
        # Cuenta anterior que aún no inició sesión: se le asigna su vault_salt ahora
        # (el login la usará al migrarla) para poder sellar la licencia.
        vault_salt = _b64(os.urandom(16))
        conn.execute("UPDATE users SET vault_salt=? WHERE id=?", (vault_salt, user["id"]))
    seal = license_seal(user["id"], plan, expiry_str, vault_salt)
    conn.execute(
        """UPDATE users SET version=?, license_expiry=?, license_type=?,
               payment_reference=?, payment_method=?, payment_date=CURRENT_TIMESTAMP,
               license_seal=?, activation_hash=COALESCE(?, activation_hash) WHERE id=?""",
        (plan, expiry_str, plan, reference, method, seal, activation_hash, user["id"]))
    conn.execute(
        """INSERT INTO license_activations
               (username, license_type, duration, expiry_date,
                payment_method, payment_reference, activated_by)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (username, plan, duration_label, expiry_str, method, reference, activated_by))
    return True


class LicenseActivationManager:
    """
    Canje de códigos de activación, atados a los equipos (PC) del comprador: un código sirve
    en hasta MAX_DEVICES equipos.

    Make guarda por cada código (Data Store): code_hash | plan | reference | meses |
    created_at | machine | used_at, donde `machine` es la lista de equipos separados por coma y
      code_hash = SHA-256( CODIGO_SIN_GUIONES_EN_MAYUSCULAS + "|" + email_en_minusculas )

    La app NO envía el código ni el email: solo code_hash + el identificador del equipo
    + un nonce. Make responde {"ok": true, plan, reference, meses, created_at, sig}; la
    firma `sig` (SHA-256 con el secreto compartido) liga la respuesta a ese code_hash,
    equipo y nonce, así que no se puede reutilizar una respuesta en otro equipo ni
    falsificarla sin conocer el secreto.
      · equipo nuevo con cupo  → se agrega a la lista del código (máx. MAX_DEVICES)
      · equipo ya registrado   → se permite repetir (reinstalar la app) sin extender la vigencia
      · equipo nuevo sin cupo  → {"ok": false, "error": "used"}
    Ver GUIA_ACTIVACION_MAKE.md para configurar Make.
    """

    # Tope de meses por código. Las compras normales traen 1; el código de dueño (licencia
    # de por vida, emitido por ti en Make) usa 1200 meses (100 años).
    MAX_MESES = 1200
    MIN_CODE_LENGTH = 12

    @staticmethod
    def normalize_code(code: str) -> str:
        """Quita espacios/guiones y pasa a mayúsculas: 'ab12-cd34 ef56' → 'AB12CD34EF56'."""
        return re.sub(r"[^A-Z0-9]", "", (code or "").upper())

    @staticmethod
    def code_hash(code: str, email: str) -> str:
        """Hash que Make guarda para ese código y email."""
        payload = f"{LicenseActivationManager.normalize_code(code)}|{(email or '').strip().lower()}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @staticmethod
    def response_signature(code_hash: str, machine: str, nonce: str, plan: str,
                           reference: str, meses: str, created_at: str, secret: str) -> str:
        """Firma que Make debe calcular: SHA-256 hex de los campos unidos por '|' + '|' + secreto."""
        text = "|".join((code_hash, machine, nonce, plan, reference, meses, created_at, secret))
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    ERROR_MESSAGES = {
        "used": f"Este código ya está activado en {MAX_DEVICES} equipos, que es el máximo por licencia. "
                "Si cambiaste de computador, escribe a soporte para liberar uno de los anteriores; "
                "para más equipos necesitas otra licencia.",
        "invalid": "Ese código no es válido para esta cuenta. Revisa que lo copiaste completo y que "
                   "tu cuenta usa el mismo email con el que pagaste. Si pagaste hace pocos minutos, "
                   "espera un momento y vuelve a intentar.",
        "expired": "Este código corresponde a un pago cuya vigencia ya terminó. Compra un plan para activar uno nuevo.",
    }

    @staticmethod
    def _call_server(payload: dict) -> dict:
        """POST JSON al webhook de activación de Make. Lanza ActivationError con un mensaje
        claro si no hay configuración, red o una respuesta válida."""
        url = ACTIVATION_URL
        if not url or not (ACTIVATION_SECRET or LICENSE_PUBKEY):
            raise ActivationError("La activación de licencias no está configurada en esta versión de CipherVault.")
        if not url.lower().startswith("https://"):
            raise ActivationError("La dirección de activación no es segura (debe empezar por https).")
        req = urllib.request.Request(  # noqa: S310 - solo https (se valida arriba)  # nosec B310
            url, data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "User-Agent": f"CipherVault/{APP_VERSION}"})
        try:
            with urllib.request.urlopen(req, timeout=ACTIVATION_TIMEOUT) as resp:  # noqa: S310  # nosec B310
                raw = resp.read(100_000).decode("utf-8")
        except urllib.error.HTTPError as exc:
            log.warning("Activación: el servicio respondió HTTP %s", exc.code)
            raise ActivationError(f"El servicio de activación no está disponible (error {exc.code}). "
                                  "Inténtalo más tarde o escribe a soporte.") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            log.warning("Activación: no se pudo conectar (%s)", type(exc).__name__)
            raise ActivationError("No se pudo conectar para verificar el código. Revisa tu conexión a "
                                  "internet e inténtalo de nuevo.") from exc
        try:
            body = json.loads(raw)
        except ValueError:
            body = None
        if not isinstance(body, dict):
            log.warning("Activación: respuesta que no es JSON")
            raise ActivationError("El servicio de activación respondió algo inesperado. Escribe a soporte.")
        return body

    @staticmethod
    def _verify(wanted: str) -> dict:
        """Pregunta a Make por ese code_hash en ESTE equipo y valida la respuesta firmada.
        Devuelve {"plan", "reference", "created", "meses"} o lanza ActivationError."""
        machine, nonce = machine_id(), secrets.token_hex(8)
        body = LicenseActivationManager._call_server(
            {"v": 3, "code_hash": wanted, "machine": machine, "nonce": nonce})

        if body.get("ok") is not True:
            reason = str(body.get("error", "")).lower()
            log.info("Activación rechazada por el servidor: %s", reason or "sin motivo")
            raise ActivationError(LicenseActivationManager.ERROR_MESSAGES.get(
                reason, "El servicio de activación rechazó el código. Escribe a soporte."), reason)

        if LICENSE_PUBKEY:
            return LicenseActivationManager._verify_token_response(body, wanted, machine, nonce)
        fields = {k: str(body.get(k, "")) for k in ("plan", "reference", "meses", "created_at")}
        expected = LicenseActivationManager.response_signature(
            wanted, machine, nonce, fields["plan"], fields["reference"], fields["meses"],
            fields["created_at"], ACTIVATION_SECRET)
        if not hmac.compare_digest(str(body.get("sig", "")).lower(), expected):
            log.warning("Activación: firma de la respuesta inválida")
            raise ActivationError("La respuesta del servicio de activación no es válida. Escribe a soporte.")

        plan = fields["plan"].lower()
        reference = fields["reference"]
        if plan not in REDEEMABLE_PLANS or not reference:
            log.warning("Activación: respuesta incompleta (plan=%r, reference vacía=%s)", plan, not reference)
            raise ActivationError("El registro de tu pago está incompleto. Escribe a soporte con tu referencia de pago.")
        created = _parse_datetime(fields["created_at"])
        if created is None:
            raise ActivationError("El registro de tu pago no tiene una fecha válida. Escribe a soporte.")
        meses = int(fields["meses"]) if fields["meses"].isdigit() else 1
        meses = max(1, min(meses, LicenseActivationManager.MAX_MESES))
        return {"plan": plan, "reference": reference, "created": created, "meses": meses}

    @staticmethod
    def _verify_token_response(body: dict, wanted: str, machine: str, nonce: str) -> dict:
        """Modo de licencias firmadas: la respuesta trae un token Ed25519 hecho por el servidor de
        firma. Se comprueba la firma con la clave pública y que sea para ESTE código, equipo y nonce."""
        token = {"t": str(body.get("token", "")), "s": str(body.get("tsig", ""))}
        try:
            fields = cvl.verify_token(LICENSE_PUBKEY, token)
        except cvl.LicenseTokenError as exc:
            log.warning("Activación: licencia firmada inválida (%s)", exc)
            raise ActivationError("La respuesta del servicio de activación no es válida. Escribe a soporte.") from exc
        if (fields["code_hash"], fields["machine"], fields["nonce"]) != (wanted, machine, nonce):
            log.warning("Activación: la licencia firmada es de otro código, equipo o solicitud")
            raise ActivationError("La respuesta del servicio de activación no es válida. Escribe a soporte.")
        return {"plan": str(fields["plan"]).lower(), "reference": str(fields["reference"]),
                "created": cvl.parse_datetime(str(fields["created_at"])), "meses": cvl.meses_of(fields),
                "token": token, "issued": cvl.parse_datetime(str(fields["issued_at"]))}

    @staticmethod
    def _store_token(conn: sqlite3.Connection, user: dict, info: dict, wanted: str,
                     record: bool) -> datetime:
        """Modo firmado: agrega la licencia a la cuenta y recalcula plan y vencimiento SOLO a
        partir de licencias auténticas de este equipo. `record` deja constancia en el historial."""
        new_text = cvl.add_token(user.get("license_token"), info["token"])
        fields = cvl.valid_tokens(LICENSE_PUBKEY, cvl.load_list(new_text), machine_id())
        plan, expiry, issued = cvl.effective_plan(fields)
        if not plan or expiry is None:
            raise ActivationError("No se pudo validar la licencia. Escribe a soporte.")
        now = remember_now(conn, floor=issued)
        if expiry <= now:
            raise ActivationError("La licencia de este código ya venció. Compra un plan para activar uno nuevo.")
        expiry_str = expiry.strftime(SQL_DATETIME)
        conn.execute("UPDATE users SET license_token=?, version=?, license_type=?, license_expiry=?, "
                     "payment_reference=?, payment_method='Wompi', activation_hash=? WHERE id=?",
                     (new_text, plan, plan, expiry_str, info["reference"], wanted, user["id"]))
        if record:
            conn.execute(
                """INSERT INTO license_activations (username, license_type, duration, expiry_date,
                       payment_method, payment_reference, activated_by) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (user["username"], info["plan"], f"{info['meses']} mes(es)", expiry_str, "Wompi",
                 info["reference"], "codigo_activacion"))
        return expiry

    @staticmethod
    def _reseal(conn: sqlite3.Connection, user: dict, info: dict, wanted: str) -> datetime:
        """Vuelve a sellar la licencia con los datos confirmados por el servidor
        (vencimiento = fecha del pago + meses). No crea una activación nueva."""
        if info.get("token"):
            return LicenseActivationManager._store_token(conn, user, info, wanted, record=False)
        expiry = info["created"] + timedelta(days=cvl.license_days(info["meses"]))
        if expiry <= datetime.now():
            raise ActivationError("La licencia de este código ya venció. Compra un plan para activar uno nuevo.")
        vault_salt = user.get("vault_salt")
        if not vault_salt:
            vault_salt = _b64(os.urandom(16))
            conn.execute("UPDATE users SET vault_salt=? WHERE id=?", (vault_salt, user["id"]))
        expiry_str = expiry.strftime(SQL_DATETIME)
        seal = license_seal(user["id"], info["plan"], expiry_str, vault_salt)
        conn.execute("UPDATE users SET version=?, license_type=?, license_expiry=?, license_seal=?, "
                     "activation_hash=? WHERE id=?",
                     (info["plan"], info["plan"], expiry_str, seal, wanted, user["id"]))
        return expiry

    @staticmethod
    def repair(user_id: int) -> dict | None:
        """Auto-reparación al iniciar sesión: si la licencia local no se puede validar
        pero la cuenta tiene un código canjeado, se vuelve a verificar con Make en este
        equipo (Make solo responde OK si el código está ligado a ESTE equipo) y se re-sella.
        Devuelve {"plan", "expiry"} si se reparó, None si no aplica. Lanza ActivationError
        si el servidor la rechaza."""
        with db() as conn:
            user = get_user_by_id(conn, user_id)
        if not user or not user.get("activation_hash"):
            return None
        if compute_effective_version(user)[2] in ("ok", "grace"):
            return None
        wanted = str(user["activation_hash"])
        info = LicenseActivationManager._verify(wanted)
        with db() as conn:
            user = get_user_by_id(conn, user_id)
            expiry = LicenseActivationManager._reseal(conn, user, info, wanted)
        log.info("Licencia %s reparada automáticamente para %s", info["plan"], user.get("username"))
        return {"plan": info["plan"], "expiry": expiry}

    @staticmethod
    def redeem(code: str, username: str, email: str) -> dict:
        """
        Canjea un código para la cuenta `username` (con el email `email`) en ESTE equipo.
        Devuelve {"plan", "expiry", "reference", "meses", "already"}.
        Lanza ActivationError con el motivo si no se puede activar.
        """
        norm = LicenseActivationManager.normalize_code(code)
        if len(norm) < LicenseActivationManager.MIN_CODE_LENGTH:
            raise ActivationError("El código no tiene el formato correcto. Cópialo completo del correo.")
        email = (email or "").strip().lower()
        if not email:
            raise ActivationError("Tu cuenta no tiene email registrado, así que no se puede validar el código.")

        wanted = LicenseActivationManager.code_hash(norm, email)
        try:
            info = LicenseActivationManager._verify(wanted)
        except ActivationError as exc:
            if exc.reason != "invalid":
                raise
            # Códigos del plan Equipo: los compra la empresa y los reparte, así que no
            # están atados al correo de nadie (su hash usa un email vacío).
            wanted = LicenseActivationManager.code_hash(norm, "")
            info = LicenseActivationManager._verify(wanted)
        plan, reference, created, meses = info["plan"], info["reference"], info["created"], info["meses"]

        with db() as conn:
            user = get_user_by_name(conn, username)
            if not user:
                raise ActivationError("No se encontró tu cuenta.")
            applied = conn.execute(
                "SELECT 1 FROM license_activations WHERE username=? AND payment_reference=? LIMIT 1",
                (username, reference)).fetchone()
            if applied:
                # Ya canjeado en esta cuenta. Si el sello local se dañó (base movida, migración,
                # cambio del equipo…) se vuelve a sellar con lo que confirma el servidor, en vez
                # de dejar al usuario atascado en el plan gratuito.
                if compute_effective_version(user)[2] != "ok":
                    expiry = LicenseActivationManager._reseal(conn, user, info, wanted)
                    log.info("Licencia %s re-sellada para %s (código ya canjeado)", plan, username)
                    return {"plan": plan, "expiry": expiry, "reference": reference,
                            "meses": meses, "already": True, "repaired": True}
                conn.execute("UPDATE users SET activation_hash=COALESCE(activation_hash, ?) WHERE id=?",
                             (wanted, user["id"]))
                current = _parse_datetime(user.get("license_expiry") or "")
                return {"plan": user.get("version") or plan, "expiry": current,
                        "reference": reference, "meses": meses, "already": True}

            if info.get("token"):           # modo firmado: el vencimiento sale de las licencias
                expiry = LicenseActivationManager._store_token(conn, user, info, wanted, record=True)
                log.info("Licencia %s (firmada) activada para %s hasta %s", plan, username, expiry.date())
                return {"plan": plan, "expiry": expiry, "reference": reference, "meses": meses, "already": False}
            # Si ya tiene una licencia vigente al momento del pago, el nuevo período se suma.
            start = created
            current = _parse_datetime(user.get("license_expiry") or "")
            if current and current > created and compute_effective_version(user)[2] in ("ok", "grace"):
                start = current
            expiry = start + timedelta(days=cvl.license_days(meses))
            if expiry <= datetime.now():
                raise ActivationError(
                    f"Este código corresponde a un pago del {created:%d/%m/%Y} cuya vigencia "
                    f"terminó el {expiry:%d/%m/%Y}. Compra un plan para activar uno nuevo.")
            set_user_license(conn, username, plan, expiry, reference, "Wompi",
                             "codigo_activacion", f"{meses} mes(es)", activation_hash=wanted)
        log.info("Licencia %s activada para %s hasta %s", plan, username, expiry.date())
        return {"plan": plan, "expiry": expiry, "reference": reference,
                "meses": meses, "already": False}


# ══════════════════════════════════════════════
#  ¿CONTRASEÑA FILTRADA? (Have I Been Pwned, k-anonimato)
# ══════════════════════════════════════════════
class PwnedPasswords:
    """Consulta el servicio de rangos de Have I Been Pwned: solo se envían los
    primeros 5 caracteres del SHA-1 de la contraseña, nunca la contraseña."""
    API = "https://api.pwnedpasswords.com/range/"

    @staticmethod
    def count(password: str, timeout: int = 8) -> int:
        """Cantidad de filtraciones conocidas donde aparece la contraseña (0 = ninguna).
        Lanza OSError si no hay conexión."""
        digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]
        req = urllib.request.Request(  # noqa: S310 - URL fija https de HIBP  # nosec B310
            PwnedPasswords.API + prefix,
            headers={"User-Agent": "CipherVault/2.0", "Add-Padding": "true"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  # nosec B310
            body = resp.read().decode("utf-8", "replace")
        for line in body.splitlines():
            tail, _, num = line.partition(":")
            if tail.strip().upper() == suffix:
                return int(num.strip() or 0)
        return 0


# Días de gracia después del vencimiento: el plan sigue activo con un aviso, para quien
# simplemente olvidó renovar. Pasados estos días la cuenta vuelve al plan gratis.
GRACE_DAYS = 5
# Con cuántos días de anticipación se avisa que el plan está por vencer.
RENEW_NOTICE_DAYS = 7


# ── Reloj de confianza ────────────────────────────────────────────
# Atrasar el reloj del PC no debe "estirar" un plan vencido. Se recuerda la fecha más
# reciente vista (app_meta.last_seen, y la fecha de emisión de la licencia firmada) y nunca
# se usa una fecha anterior a esa.
_LAST_SEEN: datetime | None = None


def trusted_now() -> datetime:
    now = datetime.now()
    return max(now, _LAST_SEEN) if _LAST_SEEN else now


def remember_now(conn: sqlite3.Connection, floor: datetime | None = None) -> datetime:
    """Actualiza la fecha más reciente vista (en memoria y en app_meta) y la devuelve."""
    global _LAST_SEEN
    stored = None
    row = conn.execute("SELECT value FROM app_meta WHERE key='last_seen'").fetchone()
    if row:
        stored = _parse_datetime(row[0])
    candidates = [d for d in (datetime.now(), stored, floor, _LAST_SEEN) if d]
    latest = max(candidates)
    if stored and datetime.now() < stored - timedelta(hours=6):
        log.warning("El reloj del equipo está atrasado respecto a la última fecha vista")
    _LAST_SEEN = latest
    conn.execute("INSERT INTO app_meta(key, value) VALUES('last_seen', ?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (latest.strftime(SQL_DATETIME),))
    return latest


def compute_effective_version(user: dict) -> tuple[str, str | None, str]:
    """
    Plan que realmente corresponde a una cuenta AHORA. Devuelve (plan, vencimiento, estado).
    La base de datos es editable por el usuario, así que no se fía de ella:
      · developer: solo en una máquina de desarrollo autorizada (nunca en el .exe)
      · basic/premium/developer(código firmado): requiere sello válido (lo pone el canje de un código) y vencimiento futuro
    Estado: "ok" | "grace" (venció hace menos de GRACE_DAYS días: el plan sigue activo) |
    "expired" | "tampered" (plan sin sello válido, es decir, editado a mano).
    Al vencer nunca se borra ni se bloquea nada: solo cambian las funciones disponibles.
    """
    plan = str(user.get("version") or "free").strip().lower()
    expiry_str = user.get("license_expiry") or None
    is_dev_flag = str(user.get("is_developer") or "0").strip().lower() in ("1", "true", "yes")

    if is_dev_flag and DeveloperLicenseManager.is_developer_machine():
        return "developer", None, "ok"

    if LICENSE_PUBKEY:
        return _effective_from_tokens(user, plan, expiry_str)

    if plan in REDEEMABLE_PLANS:
        seal = user.get("license_seal")
        expected = license_seal(user.get("id"), plan, expiry_str, user.get("vault_salt"))
        if not seal or not hmac.compare_digest(str(seal).encode("utf-8"), expected.encode("utf-8")):
            return "free", expiry_str, "tampered"
        expiry = _parse_datetime(expiry_str or "")
        if expiry is None:
            return "free", expiry_str, "expired"
        now = trusted_now()
        if expiry <= now:
            if now < expiry + timedelta(days=GRACE_DAYS):
                return plan, expiry_str, "grace"
            return "free", expiry_str, "expired"
        return plan, expiry_str, "ok"

    # Cualquier otro valor (incluida la antigua prueba de 30 días) es el plan gratis.
    return "free", None, "ok"


def _effective_from_tokens(user: dict, stored_plan: str, stored_expiry: str | None) -> tuple[str, str | None, str]:
    """Plan efectivo en el modo de licencias firmadas: solo cuentan tokens con firma válida del
    servidor y emitidos para ESTE equipo. Las columnas version/license_expiry son solo informativas."""
    fields = cvl.valid_tokens(LICENSE_PUBKEY, cvl.load_list(user.get("license_token")), machine_id())
    if not fields:
        if stored_plan in REDEEMABLE_PLANS:
            return "free", stored_expiry, "tampered"     # plan sin licencia firmada (o de otro PC)
        return "free", None, "ok"
    plan, expiry, issued = cvl.effective_plan(fields)
    expiry_str = expiry.strftime(SQL_DATETIME)
    now = max(trusted_now(), issued) if issued else trusted_now()
    if expiry <= now:
        if now < expiry + timedelta(days=GRACE_DAYS):
            return plan, expiry_str, "grace"
        return "free", expiry_str, "expired"
    return plan, expiry_str, "ok"


def grace_days_left(expiry_str: str | None) -> int:
    """Días que le quedan al período de gracia de un plan vencido (mínimo 1 mientras dure)."""
    expiry = _parse_datetime(expiry_str or "")
    if expiry is None:
        return 0
    left = (expiry + timedelta(days=GRACE_DAYS)) - trusted_now()
    return max(0, left.days + (1 if left.seconds else 0))


def days_until_expiry(expiry_str: str | None) -> int | None:
    """Días completos que faltan para el vencimiento (None si no hay fecha). Negativo si ya venció."""
    expiry = _parse_datetime(expiry_str or "")
    if expiry is None:
        return None
    return (expiry - trusted_now()).days


# ══════════════════════════════════════════════
#  LICENCIA DE DESARROLLADOR
# ══════════════════════════════════════════════
class DeveloperLicenseManager:
    """Gestiona el modo desarrollador: solo se activa ejecutando desde código fuente (python main.py)
    en equipos explícitamente autorizados (por hostname). Dentro del .exe está desactivado siempre,
    sin importar qué haya en el entorno, en archivos o en la configuración embebida."""
    # IS_FROZEN → nunca. Además hace falta CIPHERVAULT_ENABLE_DEV_TOOLS=1 explícito.
    # OJO: _env_str siempre devuelve un string; por eso se compara con "1".
    ENABLED = (not IS_FROZEN) and _env_str("CIPHERVAULT_ENABLE_DEV_TOOLS", "0") == "1"
    _CONFIGURED_MACHINES = _env_list("CIPHERVAULT_DEV_HOSTNAMES")
    MY_MACHINES = _CONFIGURED_MACHINES

    # Usuario/contraseña de la cuenta de desarrollador local (solo desarrollo).
    # Sin valores por defecto: si no se configuran en .env o en el Dev Panel,
    # el login rápido de developer queda deshabilitado.
    DEV_USERNAME = _env_str("CIPHERVAULT_DEV_USERNAME", "")
    DEV_PASSWORD = _env_str("CIPHERVAULT_DEV_PASSWORD", "")

    @staticmethod
    def generate_key() -> str:
        """Genera una clave de licencia de desarrollador derivada del equipo y usuario actuales (no es secreta, solo identifica la instalación)."""
        info = f"{platform.node()}-{getpass.getuser()}-{platform.system()}"
        h    = hashlib.sha256(info.encode()).hexdigest()[:16].upper()
        return f"DEV-{h}"

    @staticmethod
    def get_dev_credentials() -> tuple[str, str]:
        """Usuario/contraseña de developer a usar. Prioridad:
        1) lo guardado desde el Dev Panel (dev_credentials.json, local, no versionado)
        2) .env (CIPHERVAULT_DEV_USERNAME/PASSWORD), solo en desarrollo
        Sin ninguno de los dos devuelve ("", "") y el login rápido queda deshabilitado.
        """
        try:
            if os.path.exists(DEV_CREDENTIALS_FILE):
                with open(DEV_CREDENTIALS_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                u = (data.get("username") or "").strip()
                p = (data.get("password") or "").strip()
                if data.get("password_dpapi"):      # formato protegido por la cuenta de Windows
                    p = cvx.dpapi_unprotect(base64.b64decode(data["password_dpapi"])).decode("utf-8")
                if u and p:
                    return u, p
        except Exception:
            pass
        return DeveloperLicenseManager.DEV_USERNAME, DeveloperLicenseManager.DEV_PASSWORD

    @staticmethod
    def save_dev_credentials(username: str, password: str):
        """Guarda usuario/contraseña de developer elegidos desde la app."""
        # En Windows la contraseña queda cifrada con DPAPI (solo esta cuenta de Windows la abre);
        # en otros sistemas el archivo queda legible solo por el usuario (permisos 600).
        data = {"username": username.strip()}
        if os.name == "nt":
            data["password_dpapi"] = base64.b64encode(cvx.dpapi_protect(password.encode("utf-8"))).decode("ascii")
        else:
            data["password"] = password
        with open(DEV_CREDENTIALS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f)
        with contextlib.suppress(OSError):
            os.chmod(DEV_CREDENTIALS_FILE, 0o600)

    @staticmethod
    def is_developer_machine() -> bool:
        """Determina si el equipo actual está autorizado como máquina de desarrollador:
        ejecución desde código fuente + CIPHERVAULT_ENABLE_DEV_TOOLS=1 + hostname listado
        en CIPHERVAULT_DEV_HOSTNAMES."""
        if not DeveloperLicenseManager.ENABLED:
            return False
        return platform.node() in DeveloperLicenseManager.MY_MACHINES

    @staticmethod
    def create_license() -> str:
        """Genera y guarda en disco el archivo de licencia de desarrollador."""
        key = DeveloperLicenseManager.generate_key()
        with open(LICENSE_FILE, "w") as f:
            f.write(key)
        return key


# ══════════════════════════════════════════════
#  VERSIONES Y LÍMITES
# ══════════════════════════════════════════════
# El plan gratis guarda contraseñas ilimitadas (50 hasta la v3.4.5); lo que se paga son las funciones.
# -1 = sin límite. Con un número, toda la app vuelve a aplicar ese tope.
# No incluye análisis de seguridad, categorías, 2FA, sincronización ni respaldo automático (Premium).
# Exportar sí está en todos los planes: las contraseñas son del usuario, y quien deja de pagar
# siempre debe poder llevárselas.
FREE_MAX_PASSWORDS = -1

VERSIONS = {

    "free": {
        "name": "Gratis", "max_passwords": FREE_MAX_PASSWORDS,
        "security_analysis": False, "password_length_max": 16,
        "categories": False, "export": True, "backup": False, "totp": False,
        "sync": False, "team": False, "login_2fa": False,
        "notes_max_length": 100, "price": 0, "color": "#b2bec3",
    },
    "basic": {
        "name": "Básico", "max_passwords": -1,
        "security_analysis": True, "password_length_max": 32,
        "categories": True, "export": True, "backup": False, "totp": True,
        "sync": False, "team": False, "login_2fa": False,
        "notes_max_length": 500, "price": 0, "color": "#00cec9",
    },
    "premium": {
        "name": "Premium", "max_passwords": -1,
        "security_analysis": True, "password_length_max": 64,
        "categories": True, "export": True, "backup": True, "totp": True,
        "sync": True, "team": False, "login_2fa": True,
        "notes_max_length": 2000, "price": PLANES["premium_mensual"]["precio_cop"], "color": "#fd79a8",
    },
    "equipo": {
        "name": "Equipo", "max_passwords": -1,
        "security_analysis": True, "password_length_max": 64,
        "categories": True, "export": True, "backup": True, "totp": True,
        "sync": True, "team": True, "login_2fa": True,
        "notes_max_length": 2000, "price": TEAM_PLANES["equipo_3"]["precio_cop"], "color": "#74b9ff",
    },
    "developer": {
        "name": "Desarrollador", "max_passwords": -1,
        "security_analysis": True, "password_length_max": 128,
        "categories": True, "export": True, "backup": True, "totp": True,
        "sync": True, "team": True, "login_2fa": True,
        "notes_max_length": 500000, "price": 0, "color": "#6c5ce7",
    },
}


def get_features(version: str) -> dict:
    """Devuelve el diccionario de límites y funciones del plan indicado (o los de 'free' si el plan no existe)."""
    return VERSIONS.get(version, VERSIONS["free"])


# ══════════════════════════════════════════════
#  MARCA / COPYRIGHT
# ══════════════════════════════════════════════
APP_NAME = "CipherVault"
APP_VERSION = "3.5.0"   # build.ps1 la usa para nombrar el instalador
SUPPORT_EMAIL = "ciphervaultpass@gmail.com"
APP_AUTHOR = "S.C.A Solutions"
APP_COPYRIGHT_YEAR = "2026"
APP_COPYRIGHT_TEXT = (
    f"© {APP_COPYRIGHT_YEAR} {APP_AUTHOR} - {APP_NAME}. Todos los derechos "
    "reservados. Software con licencia comercial: queda prohibida su copia, "
    "distribución o modificación sin autorización expresa del autor."
)


# ══════════════════════════════════════════════
#  PALETA DE COLORES
# ══════════════════════════════════════════════
C = {
    "bg":        "#0f0f13",
    "card":      "#1a1a24",
    "card2":     "#22222f",
    "border":    "#2e2e40",
    "primary":   "#6c5ce7",
    "secondary": "#00cec9",
    "accent":    "#fd79a8",
    "success":   "#00b894",
    "warning":   "#fdcb6e",
    "danger":    "#e17055",
    "text":      "#f0f0f5",
    "muted":     "#8888aa",
    "wompi":     "#ff6b35",   # naranja Wompi
    "make":      "#6366f1",   # índigo Make
}


# Tema claro (mismos nombres de color). Todos los textos cumplen contraste WCAG AA (≥ 4,5:1)
# sobre su fondo; lo comprueba tests/test_funciones_nuevas.py.
THEMES = {
    "dark": dict(C),
    "light": {
        **C,
        "bg":        "#f4f5fa",
        "card":      "#ffffff",
        "card2":     "#eceef5",
        "border":    "#d3d6e2",
        "primary":   "#5a4bd6",
        "secondary": "#00796b",
        "accent":    "#c2185b",
        "success":   "#17784b",
        "warning":   "#8a5d00",
        "danger":    "#b83224",
        "text":      "#1c1c2b",
        "muted":     "#565a72",
    },
}
FONT_SCALES = {"Normal": 1.0, "Grande": 1.15, "Muy grande": 1.3}
UPDATE_REPO = "Camperillo30/CipherVault"
# Instalador que descarga el botón «Actualizar ahora» (nombre fijo, ver release.yml).
WINDOWS_INSTALLER = "CipherVault-Setup.exe"
# Página web de CipherVault (sección Descargas): la abre el botón «Descargar» del aviso de versión nueva.
DOWNLOAD_PAGE_URL = "https://claude.ai/artifact/CE3mjxkr9kbVoju1Jr2SFo#gratis"


def apply_theme(name: str) -> str:
    """Cambia la paleta C en el lugar (todas las pantallas la leen al dibujarse)."""
    name = name if name in THEMES else "dark"
    C.update(THEMES[name])
    return name


# ══════════════════════════════════════════════
#  APLICACIÓN PRINCIPAL
# ══════════════════════════════════════════════
class InlinePage(tk.Frame):
    """Pantalla dentro de la ventana principal que reemplaza a las antiguas ventanas
    flotantes (planes, licencia, detalles, editar, equipo...). Se dibuja encima del área de
    contenido con una barra «← Volver» y desplazamiento vertical, y acepta las mismas
    llamadas que un Toplevel (title, transient, grab_set... no hacen nada) para que el
    código que la llena no cambie. `destroy()` la cierra y deja ver lo que había debajo."""

    def __init__(self, app: "CipherVaultApp", host: tk.Misc):
        self._app = app
        self._closing = False
        self._on_close = None
        outer = tk.Frame(host, bg=C["bg"])
        outer.place(relx=0, rely=0, relwidth=1, relheight=1)
        outer.lift()
        self._outer = outer
        bar = tk.Frame(outer, bg=C["bg"])
        bar.pack(fill="x", pady=(0, 6))
        app._btn(bar, "← Volver", self._back).pack(side="left")
        self._title_lbl = tk.Label(bar, text="", bg=C["bg"], fg=C["muted"], font=("Segoe UI", 11, "bold"))
        self._title_lbl.pack(side="left", padx=12)
        self._canvas = tk.Canvas(outer, bg=C["bg"], highlightthickness=0, bd=0)
        self._scroll = ttk.Scrollbar(outer, orient="vertical", command=self._canvas.yview)
        self._canvas.configure(yscrollcommand=self._scroll.set)
        self._canvas.pack(side="left", fill="both", expand=True)
        super().__init__(self._canvas, bg=C["bg"])
        self._item = self._canvas.create_window(0, 0, window=self, anchor="nw")
        self._canvas.bind("<Configure>", self._fit, "+")
        tk.Frame.bind(self, "<Configure>", self._fit, "+")
        outer.bind("<Enter>", lambda _e: self._wheel(True))
        outer.bind("<Leave>", lambda _e: self._wheel(False))

    def _fit(self, _event=None):
        """Ajusta el ancho al área visible y muestra la barra solo si el contenido no cabe."""
        try:
            self._canvas.itemconfigure(self._item, width=self._canvas.winfo_width())
            self._canvas.configure(scrollregion=self._canvas.bbox("all"))
            needs = self.winfo_reqheight() > self._canvas.winfo_height() > 1
            if needs and not self._scroll.winfo_ismapped():
                self._scroll.pack(side="right", fill="y", before=self._canvas)
            elif not needs and self._scroll.winfo_ismapped():
                self._scroll.pack_forget()
                self._canvas.yview_moveto(0)
        except tk.TclError:
            pass

    # ── desplazamiento con la rueda (Windows, macOS y Linux) ──
    def _wheel(self, on: bool):
        try:
            if on:
                self.bind_all("<MouseWheel>", self._on_wheel)
                self.bind_all("<Button-4>", lambda _e: self._canvas.yview_scroll(-1, "units"))
                self.bind_all("<Button-5>", lambda _e: self._canvas.yview_scroll(1, "units"))
            else:
                for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                    self.unbind_all(seq)
        except tk.TclError:
            pass

    def _on_wheel(self, event):
        if self._canvas.winfo_height() >= self.winfo_reqheight():
            return
        delta = event.delta if sys.platform == "darwin" else event.delta / 120
        self._canvas.yview_scroll(int(-delta) or (-1 if event.delta > 0 else 1), "units")

    def _back(self):
        if self._on_close:
            self._on_close()
        else:
            self.destroy()

    # ── API compatible con Toplevel ──
    def title(self, text: str = ""):
        self._title_lbl.config(text=text)

    def protocol(self, name=None, func=None):
        if name == "WM_DELETE_WINDOW" and func:
            self._on_close = func

    def transient(self, *_a, **_k):
        pass

    def grab_set(self, *_a, **_k):
        pass

    def attributes(self, *_a, **_k):
        pass

    def resizable(self, *_a, **_k):
        pass

    def geometry(self, *_a, **_k):
        pass

    def minsize(self, *_a, **_k):
        pass

    def destroy(self):
        if self._closing:
            return tk.Frame.destroy(self)
        self._closing = True
        self._wheel(False)
        try:
            self._outer.destroy()          # destruye también esta página (es hija del lienzo)
        except tk.TclError:
            pass


# Partes de la interfaz que viven en su propio archivo (ver docs/ARQUITECTURA.md).
from ui_autoescritura import AutoescrituraHelloMixin  # noqa: E402
from ui_configuracion import ConfiguracionMixin  # noqa: E402
from ui_contrasenas import ContrasenasMixin  # noqa: E402
from ui_desarrollador import DesarrolladorMixin  # noqa: E402
from ui_desarrollador_login import DesarrolladorLoginMixin  # noqa: E402
from ui_dos_pasos import DosPasosMixin  # noqa: E402
from ui_generador import GeneradorMixin  # noqa: E402
from ui_planes import PlanesMixin  # noqa: E402
from ui_seguridad import SeguridadMixin  # noqa: E402
from ui_sync_equipo import SyncEquipoMixin  # noqa: E402


class CipherVaultApp(GeneradorMixin, ContrasenasMixin, SeguridadMixin, PlanesMixin, ConfiguracionMixin,
                     DesarrolladorMixin, DosPasosMixin, DesarrolladorLoginMixin, AutoescrituraHelloMixin,
                     SyncEquipoMixin):
    """
    Aplicación de escritorio (Tkinter) de CipherVault.

    Controla todo el ciclo de vida de la interfaz: pantalla de login/registro,
    panel principal con pestañas (dashboard, generador, lista de contraseñas,
    análisis de seguridad, configuración, herramientas de desarrollador),
    compra de planes vía Wompi y activación automática de licencias vía
    Make (códigos de un solo uso). Cada contraseña guardada se cifra con Fernet usando una
    clave derivada de la contraseña maestra del usuario (ver `_vault_from_password`).
    """
    def __init__(self, root: tk.Tk):
        """Inicializa la ventana principal: variables de estado, escalado responsivo, base de datos local, detección de modo desarrollador, versión inicial, bloqueo por inactividad y pantalla de login."""
        self.root = root
        self.root.title("🔒 CipherVault – Gestor de Contraseñas")
        self._set_window_icon()
        self.current_user: dict | None = None
        self.selected_password_id: int | None = None
        self.password_sort_order = "service"
        self._tutorial_active = False
        self._tutorial_step = 0
        self._tutorial_windows: list[tk.Toplevel] = []
        self._last_activity = time.monotonic()
        # Un tutorial nunca debe permanecer sobre el escritorio al minimizar.
        self.root.bind("<Unmap>", self._on_root_unmap, add="+")
        # Los errores inesperados de la interfaz van al log y se muestran sin cerrar la app.
        self.root.report_callback_exception = self._report_callback_exception
        self._configure_responsive_ui()

        # La base de datos se prepara primero.
        self._ensure_db()
        self.is_developer = DeveloperLicenseManager.is_developer_machine()
        self.user_version = self._initial_version()

        # Pantalla completa
        try:
            self.root.state("zoomed")
        except Exception:
            self.root.geometry("{0}x{1}+0+0".format(
                self.root.winfo_screenwidth(),
                self.root.winfo_screenheight(),
            ))

        self._ensure_dev_license()
        self._load_config()
        self._setup_styles()
        self._arm_idle_lock()
        self._start_autotype()
        self._sync_status = ""
        self.root.after(self.SYNC_INTERVAL_MS, self._sync_loop)
        self.show_login()

    # ── errores y bloqueo por inactividad ─────

    def _report_callback_exception(self, exc_type, exc, tb):
        """Registra en el log cualquier excepción de un callback de Tk y avisa al usuario
        sin cerrar la aplicación."""
        log.error("Error inesperado en la interfaz", exc_info=(exc_type, exc, tb))
        try:
            messagebox.showerror(
                "Error inesperado",
                "Ocurrió un error inesperado. Tus datos no se modificaron.\n\n"
                f"Detalle técnico guardado en:\n{LOG_FILE}")
        except Exception:
            pass

    def _touch_activity(self, _event=None):
        """Marca actividad del usuario (teclado/ratón) para el bloqueo por inactividad."""
        self._last_activity = time.monotonic()

    def _arm_idle_lock(self):
        """Activa la vigilancia de inactividad: cualquier tecla, clic o movimiento
        reinicia el contador; cada 10 s se comprueba si ya pasó el tiempo configurado."""
        for sequence in ("<Any-KeyPress>", "<Any-Button>", "<Motion>"):
            self.root.bind_all(sequence, self._touch_activity, add="+")
        self.root.after(10_000, self._check_idle)

    def _lock_timeout_seconds(self) -> int:
        """Segundos de inactividad antes de bloquear (0 = desactivado)."""
        try:
            return max(0, int(self.config.get("lock_timeout", 300)))
        except (TypeError, ValueError):
            return 300

    def _check_idle(self):
        """Cierra la sesión si el usuario lleva más del tiempo configurado sin actividad."""
        try:
            timeout = self._lock_timeout_seconds()
            idle = time.monotonic() - self._last_activity
            if self.current_user and timeout and idle >= timeout:
                self._lock_session("Sesión bloqueada por inactividad. Vuelve a iniciar sesión.")
        finally:
            self.root.after(10_000, self._check_idle)

    def _lock_session(self, message: str):
        """Cierra ventanas emergentes, olvida la clave de la bóveda y vuelve al login."""
        for child in list(self.root.winfo_children()):
            if isinstance(child, tk.Toplevel):
                try:
                    child.destroy()
                except tk.TclError:
                    pass
        self._close_tutorial()
        self._logout()
        try:
            messagebox.showinfo("Bloqueado", message)
        except tk.TclError:
            pass

    # ── init helpers ──────────────────────────

    def _configure_responsive_ui(self):
        """Define una escala cómoda según la resolución del equipo.

        La escala se limita para mantener la interfaz legible tanto en
        portátiles pequeños como en pantallas de alta resolución.
        """
        self.screen_width = self.root.winfo_screenwidth()
        self.screen_height = self.root.winfo_screenheight()
        self.ui_scale = max(0.78, min(1.45,
            min(self.screen_width / 1600, self.screen_height / 900)))
        # Tk aplica esta escala a todas las fuentes (incluidas las creadas
        # directamente con font=("Segoe UI", ...)).
        self.root.tk.call("tk", "scaling", 1.3333 * self.ui_scale)

    def _s(self, value: int | float) -> int:
        """Convierte una medida diseñada para 1600×900 a la pantalla actual."""
        return max(1, round(value * self.ui_scale))

    def _inline_page(self) -> "InlinePage":
        """Pantalla dentro de la app (en lugar de una ventana flotante): sobre el área de
        contenido si la sesión está abierta, o sobre toda la ventana (inicio de sesión)."""
        host = getattr(self, "content_frame", None)
        try:
            if not (host is not None and self.current_user and host.winfo_exists()):
                host = self.root
        except tk.TclError:
            host = self.root
        return InlinePage(self, host)

    def _set_popup_geometry(self, window: tk.Toplevel, width: int, height: int):
        """Centra una ventana flotante sin que exceda la pantalla disponible."""
        if isinstance(window, InlinePage):
            return
        margin = self._s(32)
        popup_w = min(self._s(width), self.screen_width - margin * 2)
        popup_h = min(self._s(height), self.screen_height - margin * 2)
        x = max(margin, (self.screen_width - popup_w) // 2)
        y = max(margin, (self.screen_height - popup_h) // 2)
        window.geometry(f"{popup_w}x{popup_h}+{x}+{y}")
        window.minsize(min(popup_w, self._s(320)), min(popup_h, self._s(260)))

    def _set_window_icon(self):
        """Aplica el logo real como ícono de ventana/taskbar. Si falla
        (p.ej. plataforma sin soporte para .ico), no rompe la app."""
        ico_path = get_asset_path("icono.ico")
        if ico_path:
            try:
                self.root.iconbitmap(ico_path)
                return
            except Exception:
                pass
        # Fallback multiplataforma vía PNG si .ico no fue aplicable
        png_path = get_asset_path("icono_login.png")
        if png_path:
            try:
                self._window_icon_img = tk.PhotoImage(file=png_path)
                self.root.iconphoto(True, self._window_icon_img)
            except Exception:
                pass

    def _initial_version(self) -> str:
        """Determina la versión inicial antes de iniciar sesión: 'developer' en máquinas autorizadas o 'free'."""
        return "developer" if self.is_developer else "free"

    def _ensure_dev_license(self):
        """Crea el archivo de licencia de desarrollador la primera vez que se detecta una máquina autorizada."""
        if self.is_developer and not os.path.exists(LICENSE_FILE):
            DeveloperLicenseManager.create_license()
            log.info("Licencia de desarrollador creada")

    def _load_config(self):
        """Carga la configuración local del usuario (config.json), completando con valores por defecto las claves faltantes."""
        default = {
            "password_length": 16,
            "require_uppercase": True, "require_lowercase": True,
            "require_numbers": True, "require_symbols": True,
            "theme": "dark", "backup_enabled": True,
            "user_version": self.user_version,
            "password_sort_order": "service",
            "lock_timeout": 300,
            "autotype_enabled": True,
            "autotype_enter": False,
            "font_scale": "Normal",
            "check_updates": True,
            "update_dismissed": "",
        }
        try:
            if os.path.exists(CONFIG_FILE):
                with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                    self.config = {**default, **json.load(f)}
            else:
                self.config = default
        except Exception:
            self.config = default
        self.password_sort_order = self.config.get("password_sort_order", "service")
        self._apply_appearance()

    def _apply_appearance(self):
        """Tema (oscuro/claro) y tamaño de letra guardados en la configuración."""
        apply_theme(self.config.get("theme", "dark"))
        factor = FONT_SCALES.get(self.config.get("font_scale", "Normal"), 1.0)
        base = getattr(self, "_base_ui_scale", None)
        if base is None:
            base = self._base_ui_scale = getattr(self, "ui_scale", 1.0)
        self.ui_scale = base * factor
        try:
            self.root.tk.call("tk", "scaling", 1.3333 * self.ui_scale)
            self.root.configure(bg=C["bg"])
        except (tk.TclError, AttributeError):
            pass

    def _save_config(self):
        """Guarda en disco la configuración actual (orden de la lista, versión del usuario, etc.)."""
        self.config["password_sort_order"] = self.password_sort_order
        self.config["user_version"] = self.user_version
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(self.config, f, indent=2)

    def _auto_backup(self):
        """Respaldo automático (plan con respaldos) después de un cambio: como máximo uno por
        hora, y se conservan 24 por hora más uno por día de los últimos 7 (ver prune_backups).
        También programa una sincronización, porque se llama después de cada cambio."""
        if self.current_user:
            self._schedule_sync()
        if not self.current_user or not get_features(self.user_version).get("backup"):
            return
        backup_dir = DATA_PATH / "backups"
        if seconds_since_last_backup(backup_dir, "auto") < BACKUP_MIN_INTERVAL:
            return
        make_backup(backup_dir, "auto")

    def _safety_backup(self, reason: str):
        """Copia de la bóveda ANTES de una operación que borra o reescribe muchos datos
        (importar, cambiar la contraseña maestra, borrar, sincronizar con borrados). Se hace en
        todos los planes: es protección de los datos del usuario, no una función de pago."""
        backup_dir = DATA_PATH / "backups"
        if reason == "borrar" and seconds_since_last_backup(backup_dir, "seguro") < 600:
            return            # varios borrados seguidos: basta una copia cada 10 minutos
        make_backup(backup_dir, "seguro")
        log.info("Copia de seguridad previa: %s", reason)

    # ── base de datos ──────────────────────────

    def _ensure_db(self):
        """
        Crea las tablas de la base de datos SQLite si no existen y aplica las migraciones
        de columnas e índices. Tablas: users, passwords, license_activations,
        login_attempts (bloqueo por intentos, persistente) y app_meta.
        """
        with db() as conn:
            try:
                conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.Error:
                pass
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    master_key TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS passwords (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    service TEXT NOT NULL,
                    username TEXT NOT NULL,
                    password_encrypted TEXT NOT NULL,
                    strength TEXT NOT NULL,
                    category TEXT DEFAULT 'General',
                    notes TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            """)
            existing = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
            for col, defval in [
                ("email",             "NULL"),
                ("version",           "'free'"),
                ("is_developer",      "0"),
                ("license_key",       "NULL"),
                ("license_expiry",    "NULL"),
                ("license_type",      "NULL"),
                ("payment_method",    "NULL"),
                ("payment_reference", "NULL"),
                ("payment_date",      "NULL"),
                ("vault_salt",        "NULL"),
                ("license_seal",      "NULL"),
                ("activation_hash",   "NULL"),   # hash del código canjeado: permite re-verificar la licencia
                ("hello_challenge",   "NULL"),   # reto aleatorio que firma Windows Hello
                ("hello_wrapped",     "NULL"),   # clave de la bóveda cifrada con la firma de Windows Hello
                ("sync_path",         "NULL"),   # archivo .cvsync (cifrado con la bóveda)
                ("sync_key",          "NULL"),   # clave del archivo de sincronización (cifrada con la bóveda)
                ("sync_salt",         "NULL"),
                ("sync_iterations",   "NULL"),
                ("team_priv",         "NULL"),   # clave privada X25519 del miembro (cifrada con la bóveda)
                ("team_pub",          "NULL"),   # clave pública (base64), de ella sale el código de miembro
                ("team_path",         "NULL"),   # archivo .cvteam del equipo (cifrado con la bóveda)
                ("login_totp",        "NULL"),   # clave 2FA del inicio de sesión (cifrada con la bóveda)
                ("login_totp_last",   "NULL"),   # último intervalo de 30 s usado (no se acepta dos veces)
                ("login_totp_backup", "NULL"),   # JSON con el hash de los códigos de respaldo sin usar
            ]:
                if col not in existing:
                    conn.execute(f"ALTER TABLE users ADD COLUMN {col} TEXT DEFAULT {defval}")

            pwd_cols = {row[1] for row in conn.execute("PRAGMA table_info(passwords)")}
            for col in ("url", "totp", "uid"):   # url y totp van cifrados (enc1:); uid identifica la entrada al sincronizar
                if col not in pwd_cols:
                    conn.execute(f"ALTER TABLE passwords ADD COLUMN {col} TEXT DEFAULT NULL")
            conn.execute("UPDATE passwords SET uid=lower(hex(randomblob(16))) WHERE uid IS NULL OR uid=''")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sync_tombstones (
                    user_id INTEGER NOT NULL,
                    uid TEXT NOT NULL,
                    deleted_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, uid)
                )
            """)
            # Toda entrada nueva recibe un uid; todo borrado deja una "lápida" para que la
            # sincronización lo propague a los otros equipos.
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS trg_passwords_uid AFTER INSERT ON passwords
                WHEN NEW.uid IS NULL OR NEW.uid = ''
                BEGIN
                    UPDATE passwords SET uid = lower(hex(randomblob(16))) WHERE id = NEW.id;
                END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS trg_passwords_tombstone AFTER DELETE ON passwords
                WHEN OLD.uid IS NOT NULL
                BEGIN
                    INSERT OR REPLACE INTO sync_tombstones(user_id, uid, deleted_at)
                    VALUES (OLD.user_id, OLD.uid, CURRENT_TIMESTAMP);
                END
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS license_activations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    license_type TEXT NOT NULL,
                    duration TEXT,
                    expiry_date TIMESTAMP,
                    payment_method TEXT DEFAULT 'Wompi',
                    payment_reference TEXT,
                    notes TEXT,
                    activated_by TEXT DEFAULT 'codigo_activacion',
                    activation_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS login_attempts (
                    username TEXT PRIMARY KEY,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL NOT NULL DEFAULT 0
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS app_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_passwords_user ON passwords(user_id)")
            try:
                # Un email = una cuenta, garantizado por la base de datos (no solo por la interfaz).
                conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email "
                             "ON users(email) WHERE email IS NOT NULL AND email <> ''")
            except sqlite3.IntegrityError:
                log.warning("Hay emails duplicados en users; no se pudo crear el índice único.")
            apply_migrations(conn)

    # ── bloqueo por intentos fallidos (persistente) ─────

    LOCK_AFTER_ATTEMPTS = 5

    def _lock_remaining(self, username: str) -> int:
        """Segundos que faltan para poder reintentar el login de ese usuario (0 = no bloqueado)."""
        with db() as conn:
            row = conn.execute("SELECT locked_until FROM login_attempts WHERE username=?",
                               (username.lower(),)).fetchone()
        if row and row[0] > time.time():
            return int(row[0] - time.time()) + 1
        return 0

    def _register_failure(self, username: str):
        """Cuenta un intento fallido; desde el quinto bloquea 30 s, 60 s, 2 min… (máx. 15 min).
        Se guarda en la base de datos, así que cerrar y abrir la app no lo reinicia."""
        key = username.lower()
        with db() as conn:
            row = conn.execute("SELECT attempts FROM login_attempts WHERE username=?", (key,)).fetchone()
            attempts = (row[0] if row else 0) + 1
            extra = attempts - self.LOCK_AFTER_ATTEMPTS
            locked_until = time.time() + min(900, 30 * (2 ** extra)) if extra >= 0 else 0
            conn.execute("INSERT INTO login_attempts(username, attempts, locked_until) VALUES(?,?,?) "
                         "ON CONFLICT(username) DO UPDATE SET attempts=excluded.attempts, "
                         "locked_until=excluded.locked_until", (key, attempts, locked_until))

    def _clear_failures(self, username: str):
        """Borra el contador de intentos fallidos tras un login correcto."""
        with db() as conn:
            conn.execute("DELETE FROM login_attempts WHERE username=?", (username.lower(),))

    def _migrate_security_material(self, user: dict, auth: "AuthResult", vault: Fernet) -> tuple[bool, int]:
        """
        Tras un login correcto: pasa la cuenta al formato v3 si hacía falta, cifra los datos
        guardados sin cifrar (versiones anteriores) y devuelve (hubo_cambios, ilegibles).

        IMPORTANTE: solo se cifra lo que NO parece un token Fernet. Un valor que empieza por
        'gAAAAA' y no se puede abrir con esta clave se deja intacto y se cuenta como ilegible:
        volver a cifrarlo lo dejaría inaccesible con la clave correcta.
        """
        changed = False
        unreadable = 0
        with db() as conn:
            if auth.needs_upgrade or not user.get("vault_salt"):
                conn.execute("UPDATE users SET password_hash=?, vault_salt=?, master_key='v3' WHERE id=?",
                             (_make_login_hash(auth.key), auth.vault_salt, user["id"]))
                changed = True
            rows = conn.execute(
                "SELECT id, service, username, password_encrypted, notes, category, strength "
                "FROM passwords WHERE user_id=?",
                (user["id"],)).fetchall()
            for pid, service, username, value, notes, category, strength in rows:
                updates = {}
                value = value if isinstance(value, str) else str(value or "")
                try:
                    vault.decrypt(value.encode("utf-8"))
                except (InvalidToken, ValueError):
                    if value.startswith("gAAAAA"):
                        unreadable += 1
                    else:   # texto plano heredado
                        updates["password_encrypted"] = vault.encrypt(value.encode("utf-8")).decode("ascii")
                for column, current in (("service", service), ("username", username), ("notes", notes),
                                        ("category", category), ("strength", strength)):
                    if current is not None and not str(current).startswith(ENC_PREFIX):
                        updates[column] = enc_text(vault, str(current))
                if updates:
                    assignments = ", ".join(f"{column}=?" for column in updates)
                    conn.execute(f"UPDATE passwords SET {assignments} WHERE id=?",
                                 (*updates.values(), pid))
                    changed = True
        return changed, unreadable

    # ── estilos ttk ───────────────────────────

    def _setup_styles(self):
        """Configura los estilos ttk (colores, fuentes, botones) según la paleta de la app y el color asociado al plan del usuario."""
        self.style = ttk.Style()
        self.style.theme_use("clam")

        ver_color = get_features(self.user_version).get("color", C["primary"])

        self.style.configure("TFrame",    background=C["bg"])
        self.style.configure("TLabel",    background=C["bg"], foreground=C["text"], font=("Segoe UI", 11))
        self.style.configure("Title.TLabel", font=("Segoe UI", 20, "bold"), foreground=C["primary"], background=C["bg"])

        for name, bg, fg in [
            ("Primary",   ver_color,    "#000000"),
            ("Secondary", C["card2"],   C["text"]),
            ("Danger",    C["danger"],  C["text"]),
            ("Wompi",     C["wompi"],   "#ffffff"),
            ("Make",      C["make"],    "#ffffff"),
            ("Nav",       C["card"],    C["text"]),
            ("Dev",       C["primary"], "#ffffff"),
        ]:
            self.style.configure(f"{name}.TButton",
                background=bg, foreground=fg,
                font=("Segoe UI", 11, "bold"),
                padding=(self._s(16), self._s(10)), borderwidth=0, relief="flat", focuscolor="none")
            self.style.map(f"{name}.TButton",
                background=[("active", self._brighten(bg, 20))])

        self.style.configure("Nav.TButton",
            font=("Segoe UI", 11), padding=(self._s(14), self._s(10)), anchor="w")

        self.style.configure("TEntry",
            font=("Segoe UI", 11),
            fieldbackground=C["card2"],
            foreground=C["text"],
            borderwidth=1, relief="flat", padding=(self._s(10), self._s(8)))

        self.style.configure("TCombobox",
            font=("Segoe UI", 11),
            fieldbackground=C["card2"],
            foreground=C["text"])

        self.style.configure("Treeview",
            background=C["card"], fieldbackground=C["card"],
            foreground=C["text"], rowheight=self._s(28), font=("Segoe UI", 10))
        self.style.configure("Treeview.Heading",
            background=C["card2"], foreground=C["muted"],
            font=("Segoe UI", 10, "bold"))

    @staticmethod
    def _brighten(hex_color: str, amount: int) -> str:
        """Aclara un color hexadecimal sumando `amount` a cada canal RGB; se usa para el estado hover/activo de los botones."""
        try:
            h = hex_color.lstrip("#")
            r, g, b = int(h[0:2],16), int(h[2:4],16), int(h[4:6],16)
            r = min(255, r + amount)
            g = min(255, g + amount)
            b = min(255, b + amount)
            return f"#{r:02x}{g:02x}{b:02x}"
        except Exception:
            return hex_color

    # ── utilidades de UI ──────────────────────

    def _clear(self):
        """Elimina todos los widgets hijos directos de la ventana principal, para cambiar de pantalla por completo (p. ej. login ↔ app)."""
        for w in self.root.winfo_children():
            w.destroy()

    def _clear_content(self):
        """Elimina el contenido de la pestaña actual (content_frame) para dibujar una nueva pestaña encima."""
        if hasattr(self, "content_frame"):
            for w in self.content_frame.winfo_children():
                w.destroy()

    def _card(self, parent, **kwargs) -> tk.Frame:
        """Crea un Frame con el estilo de 'tarjeta' (fondo y relleno) usado en toda la interfaz."""
        defaults = dict(bg=C["card"], padx=20, pady=16)
        defaults.update(kwargs)
        return tk.Frame(parent, **defaults)

    def _label(self, parent, text, font_size=11, bold=False, color=None, **kwargs):
        """Crea una etiqueta (Label) con la tipografía y color estándar de la app."""
        font = ("Segoe UI", font_size, "bold" if bold else "normal")
        fg   = color or C["text"]
        return tk.Label(parent, text=text, font=font, bg=parent.cget("bg"),
                        fg=fg, **kwargs)

    def _btn(self, parent, text, command, style="Secondary.TButton", **kwargs):
        """Crea un botón ttk con el estilo indicado (por defecto, el estilo secundario)."""
        return ttk.Button(parent, text=text, command=command, style=style, **kwargs)

    # ── tutorial guiado ──────────────────────

    def _start_tutorial(self):
        """Inicia un recorrido visual de las funciones principales.

        El tutorial se muestra encima de la aplicación para que el usuario no
        pierda de vista el control que se está describiendo.
        """
        self._close_tutorial()
        self._tutorial_active = True
        self._tutorial_step = 0
        self._tutorial_steps = [
            {
                "target": "tutorial_nav_button",
                "title": "Bienvenido a CipherVault",
                "text": "Este recorrido te enseña a crear, guardar y encontrar tus contraseñas. Puedes abrirlo de nuevo cuando quieras desde este botón.",
            },
            {
                "target": "dashboard_stats",
                "action": self._tab_dashboard,
                "title": "1. Revisa el estado de tu bóveda",
                "text": "El panel muestra cuántas contraseñas tienes guardadas, el límite de tu plan, cuántas son fuertes y tu puntuación general de seguridad.",
            },
            {
                "target": "nav_generator",
                "title": "2. Genera una contraseña segura",
                "text": "Abre el generador para crear una contraseña aleatoria y robusta. No necesitas inventarla tú mismo.",
            },
            {
                "target": "gen_config_card",
                "action": self._tab_generator,
                "title": "3. Ajusta las reglas",
                "text": "Elige la longitud y los tipos de caracteres. Una mayor longitud y la combinación de letras, números y símbolos mejora la seguridad.",
            },
            {
                "target": "gen_actions_row",
                "title": "4. Genera, copia o guarda",
                "text": "Pulsa «Generar» hasta obtener una clave nueva. Puedes copiarla temporalmente o elegir «Guardar» para llevarla al formulario de la bóveda.",
            },
            {
                "target": "nav_passwords",
                "action": self._tab_list,
                "title": "5. Consulta tu bóveda",
                "text": "Aquí están todas tus credenciales cifradas. Desde esta sección también puedes buscar, ordenar, ver detalles, editar o eliminar un registro.",
            },
            {
                "target": "list_add_button",
                "title": "6. Añade una credencial",
                "text": "Usa «Agregar nueva» para guardar una cuenta manualmente. Completa servicio, usuario o email y contraseña; añade categoría y notas si están disponibles en tu plan.",
            },
            {
                "target": "list_search_entry",
                "title": "7. Encuentra una cuenta rápidamente",
                "text": "Escribe parte del servicio o del usuario en este buscador. La tabla se filtra al instante. Selecciona una fila para abrir sus detalles, editarla o eliminarla.",
            },
            {
                "target": "nav_settings",
                "action": self._tab_settings,
                "title": "8. Personaliza la aplicación",
                "text": "En Configuración defines la longitud predeterminada que utilizará el generador. También puedes consultar las funciones incluidas en tu plan.",
            },
        ]
        self._show_tutorial_step()

    def _close_tutorial(self):
        """Cierra el tutorial guiado y destruye sus ventanas flotantes (sombra, marco y globo de texto)."""
        self._tutorial_active = False
        for window in getattr(self, "_tutorial_windows", []):
            try:
                window.destroy()
            except tk.TclError:
                pass
        self._tutorial_windows = []

    def _on_root_unmap(self, event):
        """Cierra el tutorial únicamente al minimizar la ventana principal."""
        if event.widget is self.root and self._tutorial_active:
            # Algunos cambios de foco de ventanas transitorias generan Unmap
            # momentáneamente. Comprobamos el estado real en el siguiente ciclo
            # para no cerrar el tutorial justo al abrirlo.
            self.root.after_idle(self._close_tutorial_if_minimized)

    def _close_tutorial_if_minimized(self):
        """Verifica si la ventana principal quedó minimizada y, en ese caso, cierra el tutorial para que no quede flotando sobre el escritorio."""
        if self._tutorial_active and self.root.state() == "iconic":
            self._close_tutorial()

    def _show_tutorial_step(self):
        """Muestra el paso actual del tutorial: ejecuta la acción asociada (p. ej. cambiar de pestaña) y programa el dibujo del resaltado."""
        if not self._tutorial_active:
            return
        for window in self._tutorial_windows:
            try:
                window.destroy()
            except tk.TclError:
                pass
        self._tutorial_windows = []

        step = self._tutorial_steps[self._tutorial_step]
        if step.get("action"):
            step["action"]()
        self.root.update_idletasks()
        # Esperar a que Tk calcule la geometría tras cambiar de sección.
        self.root.after(80, self._draw_tutorial_step)

    def _draw_tutorial_step(self):
        """
        Dibuja el resaltado visual del paso actual del tutorial: una sombra semitransparente
        sobre toda la app, un marco luminoso alrededor del widget señalado y un globo de
        texto con la explicación y los botones de navegación (anterior/siguiente/salir).
        """
        if not self._tutorial_active:
            return
        step = self._tutorial_steps[self._tutorial_step]
        target = getattr(self, step["target"], None)
        if not target or not target.winfo_exists():
            self._close_tutorial()
            return
        self.root.update_idletasks()
        x, y = target.winfo_rootx(), target.winfo_rooty()
        w, h = max(target.winfo_width(), 1), max(target.winfo_height(), 1)

        # Sombra ligada a CipherVault, no "siempre encima". Así se oscurece la
        # aplicación sin quedar sobre otras ventanas cuando se minimiza.
        shade = tk.Toplevel(self.root)
        shade.overrideredirect(True)
        shade.transient(self.root)
        shade.configure(bg="#000000")
        try:
            shade.attributes("-alpha", 0.42)
        except tk.TclError:
            pass
        shade.geometry(
            f"{self.root.winfo_width()}x{self.root.winfo_height()}+"
            f"{self.root.winfo_rootx()}+{self.root.winfo_rooty()}"
        )
        shade.lift(self.root)

        # Marco grueso y luminoso para que el elemento explicado se distinga
        # claramente sobre el fondo atenuado.
        pad, glow_width = self._s(7), self._s(4)
        border_parts = []
        for part_w, part_h, part_x, part_y in [
            (w + pad * 2, glow_width, x - pad, y - pad),
            (w + pad * 2, glow_width, x - pad, y + h + pad - glow_width),
            (glow_width, h + pad * 2, x - pad, y - pad),
            (glow_width, h + pad * 2, x + w + pad - glow_width, y - pad),
        ]:
            border = tk.Toplevel(self.root)
            border.overrideredirect(True)
            border.transient(self.root)
            border.configure(bg=C["warning"])
            border.geometry(f"{part_w}x{part_h}+{part_x}+{part_y}")
            border.lift(shade)
            border_parts.append(border)

        bubble = tk.Toplevel(self.root)
        bubble.overrideredirect(True)
        bubble.transient(self.root)
        bubble.configure(bg=C["primary"])
        bubble_width, bubble_height = self._s(440), self._s(255)
        root_x, root_y = self.root.winfo_rootx(), self.root.winfo_rooty()
        max_x = root_x + self.root.winfo_width() - bubble_width - 16
        bubble_x = min(max(x + w + 20, root_x + 16), max_x)
        bubble_y = y if y + bubble_height <= root_y + self.root.winfo_height() - 16 else max(root_y + 16, y - bubble_height - 18)
        bubble.geometry(f"{bubble_width}x{bubble_height}+{bubble_x}+{bubble_y}")

        card = tk.Frame(bubble, bg=C["card"], padx=20, pady=16)
        edge = self._s(3)
        card.place(x=edge, y=edge, width=bubble_width - edge * 2, height=bubble_height - edge * 2)
        self._label(card, f"Paso {self._tutorial_step + 1} de {len(self._tutorial_steps)}", font_size=9,
                    bold=True, color=C["primary"]).pack(anchor="w")
        self._label(card, step["title"], font_size=14, bold=True).pack(anchor="w", pady=(5, 8))
        self._label(card, step["text"], font_size=11, color=C["text"], justify="left",
                    wraplength=self._s(390)).pack(anchor="w", fill="x")
        buttons = tk.Frame(card, bg=C["card"])
        buttons.pack(side="bottom", fill="x", pady=(16, 0))
        self._btn(buttons, "Salir", self._close_tutorial, "Danger.TButton", width=11).pack(side="left")
        if self._tutorial_step:
            self._btn(buttons, "← Anterior", self._tutorial_previous, width=12).pack(side="right", padx=(8, 0))
        next_text = "Finalizar ✓" if self._tutorial_step == len(self._tutorial_steps) - 1 else "Siguiente →"
        self._btn(buttons, next_text, self._tutorial_next, "Primary.TButton", width=13).pack(side="right")
        # El globo se eleva sobre la sombra y el marco, sin atributo topmost.
        bubble.lift(shade)
        bubble.focus_set()

        self._tutorial_windows = [shade, *border_parts, bubble]

    def _tutorial_next(self):
        """Avanza al siguiente paso del tutorial, o lo cierra si ya estaba en el último."""
        if self._tutorial_step >= len(self._tutorial_steps) - 1:
            self._close_tutorial()
            return
        self._tutorial_step += 1
        self._show_tutorial_step()

    def _tutorial_previous(self):
        """Retrocede al paso anterior del tutorial."""
        if self._tutorial_step:
            self._tutorial_step -= 1
            self._show_tutorial_step()

    # ─────────────────────────────────────────
    #  PANTALLA DE LOGIN — limpia y simple
    # ─────────────────────────────────────────
    def show_login(self):
        """Dibuja la pantalla de inicio de sesión / registro: logo, formulario de usuario, email y contraseña maestra, botón de compra de plan y accesos secundarios (licencia, dev panel, salir).

        La pantalla se adapta al alto real de la ventana: el pie con el copyright va en su
        propia franja abajo (el formulario nunca lo tapa), y si el contenido no cabe se
        compacta en dos pasos (menos espacios, luego sin el candado ni el subtítulo). Si aun
        así no cabe, aparece una barra de desplazamiento."""
        self._clear()
        self._setup_styles()

        outer = tk.Frame(self.root, bg=C["bg"])
        outer.pack(expand=True, fill="both")

        # ── pie de pantalla: logo + copyright, en su propia franja abajo ──
        footer = tk.Frame(outer, bg=C["bg"])
        footer.pack(side="bottom", fill="x", pady=(self._s(4), self._s(10)))
        footer_inner = tk.Frame(footer, bg=C["bg"])
        footer_inner.pack()

        footer_logo_w = 0
        footer_logo_path = get_asset_path("icono_footer.png")
        if footer_logo_path:
            try:
                self._login_footer_logo_img = tk.PhotoImage(file=footer_logo_path)
                footer_logo_w = self._login_footer_logo_img.width() + 6
                tk.Label(footer_inner, image=self._login_footer_logo_img,
                         bg=C["bg"]).pack(side="left", padx=(0, 6))
            except Exception:
                pass
        copyright_lbl = tk.Label(footer_inner, text=APP_COPYRIGHT_TEXT, font=("Segoe UI", 8),
                                 bg=C["bg"], fg=C["muted"], justify="left",
                                 wraplength=max(200, self.screen_width - 100 - footer_logo_w))
        copyright_lbl.pack(side="left")

        def _wrap_footer(event):
            # El texto se parte según el ancho real de la ventana, no el de la pantalla.
            wrap = max(200, min(event.width - footer_logo_w - self._s(40), self._s(1100)))
            if int(copyright_lbl.cget("wraplength")) != wrap:
                copyright_lbl.config(wraplength=wrap)
        footer.bind("<Configure>", _wrap_footer, "+")

        # ── zona del formulario: ocupa el resto, centrada, con desplazamiento si hace falta ──
        body = tk.Frame(outer, bg=C["bg"])
        body.pack(side="top", fill="both", expand=True)
        canvas = tk.Canvas(body, bg=C["bg"], highlightthickness=0, bd=0)
        vbar = ttk.Scrollbar(body, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        col = tk.Frame(canvas, bg=C["bg"])
        col_item = canvas.create_window(0, 0, window=col, anchor="n")
        self._login_canvas = canvas
        self._login_col = col

        # Espacios que cambian según el alto disponible: (normal, compacto, mínimo)
        spaced: list[tuple[tk.Misc, tuple]] = []

        def gap(widget, normal, compact, tight):
            spaced.append((widget, (normal, compact, tight)))

        # icono + titulo
        logo_frame = tk.Frame(col, bg=C["bg"])
        logo_frame.pack()

        lock_lbl = self._label(logo_frame, "\U0001F512", font_size=56)
        lock_lbl.pack()
        title_lbl = self._label(logo_frame, "CipherVault", font_size=28, bold=True,
                                color=C["primary"])
        title_lbl.pack(pady=(4, 0))
        subtitle_lbl = self._label(logo_frame, "Gestor de contraseñas seguras", color=C["muted"])
        subtitle_lbl.pack(pady=(0, 8))

        # badge de estado (solo si aplica)
        if self.is_developer:
            self._badge(logo_frame, "MODO DESARROLLADOR", C["primary"])

        # formulario
        form = self._card(col, padx=32, pady=28)
        form.pack(pady=20, ipadx=10)
        gap(form, 20, 10, 6)

        self._label(form, "Usuario", bold=True, color=C["muted"]).pack(anchor="w", pady=(0, 4))
        self.entry_user = ttk.Entry(form, width=28, font=("Segoe UI", 12))
        self.entry_user.pack(fill="x", pady=(0, 14))
        gap(self.entry_user, (0, 14), (0, 8), (0, 4))

        self._label(form, "Email (para crear cuenta y activar tu plan)",
                    bold=True, color=C["muted"]).pack(anchor="w", pady=(0, 4))
        self.entry_email = ttk.Entry(form, width=28, font=("Segoe UI", 12))
        self.entry_email.pack(fill="x", pady=(0, 14))
        gap(self.entry_email, (0, 14), (0, 8), (0, 4))

        self._label(form, "Contraseña maestra", bold=True, color=C["muted"]).pack(anchor="w", pady=(0, 4))

        pwd_row = tk.Frame(form, bg=C["card"])
        pwd_row.pack(fill="x", pady=(0, 22))
        gap(pwd_row, (0, 22), (0, 12), (0, 8))
        self.entry_pass = ttk.Entry(pwd_row, show="•", font=("Segoe UI", 12))
        self.entry_pass.pack(side="left", fill="x", expand=True)
        self._vis_btn = tk.Button(pwd_row, text="\U0001F441",
                                  command=self._toggle_login_pass,
                                  bg=C["card2"], fg=C["muted"],
                                  font=("Segoe UI", 10), relief="flat",
                                  padx=6, cursor="hand2")
        self._vis_btn.pack(side="right", padx=(4, 0))

        # botones principales
        row = tk.Frame(form, bg=C["card"])
        row.pack()
        self._btn(row, "Iniciar sesión", self._login, "Primary.TButton").pack(side="left", padx=4)
        self._btn(row, "Crear cuenta",   self._register).pack(side="left", padx=4)
        if self._hello_users():
            hello_btn = self._btn(form, "🪟 Entrar con Windows Hello", self._login_hello)
            hello_btn.pack(fill="x", pady=(12, 0))
            gap(hello_btn, (12, 0), (8, 0), (6, 0))

        # ── Un unico boton de planes, claro y directo ──
        plan_btn_row = tk.Frame(col, bg=C["bg"])
        plan_btn_row.pack(pady=(4, 12))
        gap(plan_btn_row, (4, 12), (0, 8), (0, 6))

        plan_btn = None
        if not self.is_developer:
            plan_btn = tk.Button(plan_btn_row,
                                 text="\U0001F48E  Comprar plan",
                                 command=self._show_plans_screen,
                                 bg=C["wompi"], fg="#ffffff",
                                 font=("Segoe UI", 12, "bold"),
                                 relief="flat", padx=24, pady=10,
                                 cursor="hand2")
            plan_btn.pack()

        # botones secundarios, discretos
        row2 = tk.Frame(col, bg=C["bg"])
        row2.pack(pady=(0, 4))
        if self.is_developer:
            self._btn(row2, "Dev Panel", self._show_dev_panel, "Dev.TButton").pack(side="left", padx=4)
        self._btn(row2, "Mi licencia", self._show_license_info).pack(side="left", padx=4)
        self._btn(row2, "Salir", self.root.quit, "Danger.TButton").pack(side="left", padx=4)

        def apply_density(level: int):
            """0 = normal, 1 = compacto, 2 = mínimo (sin candado ni subtítulo)."""
            def px(value):
                return tuple(self._s(v) for v in value) if isinstance(value, tuple) else self._s(value)
            if level < 2:
                if not lock_lbl.winfo_manager():
                    lock_lbl.pack(before=title_lbl)
                if not subtitle_lbl.winfo_manager():
                    subtitle_lbl.pack(after=title_lbl, pady=(0, 8))
                lock_lbl.config(font=("Segoe UI", 56 if level == 0 else 36))
                subtitle_lbl.pack_configure(pady=(0, 8 if level == 0 else 4))
            else:
                lock_lbl.pack_forget()
                subtitle_lbl.pack_forget()
            title_lbl.config(font=("Segoe UI", 28 if level == 0 else 22, "bold"))
            form.config(padx=self._s((32, 26, 20)[level]), pady=self._s((28, 18, 12)[level]))
            if plan_btn is not None:
                plan_btn.config(pady=(10, 7, 5)[level])
            for widget, values in spaced:
                widget.pack_configure(pady=px(values[level]))

        state = {"height": None, "busy": False}

        def relayout(_event=None):
            """Elige la densidad que cabe en el alto visible y centra el formulario;
            si ni la más compacta cabe, deja el formulario arriba y muestra la barra."""
            if state["busy"]:
                return
            state["busy"] = True
            try:
                ch, cw = canvas.winfo_height(), canvas.winfo_width()
                if ch <= 1:
                    return
                if ch != state["height"]:
                    state["height"] = ch
                    for level in range(3):
                        apply_density(level)
                        col.update_idletasks()
                        if col.winfo_reqheight() <= ch:
                            break
                rh = col.winfo_reqheight()
                fits = rh <= ch
                canvas.coords(col_item, cw // 2, (ch - rh) // 2 if fits else 0)
                canvas.configure(scrollregion=(0, 0, cw, max(rh, ch)))
                if fits and vbar.winfo_ismapped():
                    vbar.pack_forget()
                    canvas.yview_moveto(0)
                elif not fits and not vbar.winfo_ismapped():
                    vbar.pack(side="right", fill="y", before=canvas)
            except tk.TclError:
                pass
            finally:
                state["busy"] = False

        canvas.bind("<Configure>", relayout, "+")
        col.bind("<Configure>", relayout, "+")

        # rueda del ratón solo cuando hay barra (Windows, macOS y Linux)
        def on_wheel(event):
            try:
                if not canvas.winfo_exists() or not vbar.winfo_ismapped():
                    return
            except tk.TclError:
                return
            if getattr(event, "num", None) in (4, 5):
                canvas.yview_scroll(-1 if event.num == 4 else 1, "units")
                return
            delta = event.delta if sys.platform == "darwin" else event.delta / 120
            canvas.yview_scroll(int(-delta) or (-1 if event.delta > 0 else 1), "units")

        def wheel(on: bool):
            try:
                if on:
                    for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                        body.bind_all(seq, on_wheel)
                else:
                    for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                        body.unbind_all(seq)
            except tk.TclError:
                pass

        def on_leave(_event):
            # Al pasar a un widget hijo (un campo, un botón) Tk también avisa «salida»:
            # solo se suelta la rueda si el puntero de verdad salió de la zona.
            try:
                x, y = body.winfo_pointerxy()
                inside = body.winfo_containing(x, y)
                if inside is not None and str(inside).startswith(str(body)):
                    return
            except (tk.TclError, KeyError):
                pass
            wheel(False)

        body.bind("<Enter>", lambda _e: wheel(True))
        body.bind("<Leave>", on_leave)

        self.entry_pass.bind("<Return>", lambda _: self._login())
        if self.is_developer:
            dev_user, _ = DeveloperLicenseManager.get_dev_credentials()
            self.entry_user.insert(0, dev_user or "admin")
            self.entry_pass.focus()
        else:
            self.entry_user.focus()

    def _toggle_login_pass(self):
        """Alterna visibilidad de la contraseña en el login."""
        if self.entry_pass.cget("show") == "\u2022":
            self.entry_pass.config(show="")
            self._vis_btn.config(text="\U0001F648")
        else:
            self.entry_pass.config(show="\u2022")
            self._vis_btn.config(text="\U0001F441")

    def _badge(self, parent, text, color):
        """Muestra una pequeña insignia de color con texto (p. ej. "MODO DESARROLLADOR")."""
        f = tk.Frame(parent, bg=color, padx=10, pady=4)
        f.pack(pady=4)
        tk.Label(f, text=text, font=("Segoe UI", 9, "bold"), bg=color, fg="#000000").pack()


    # ─────────────────────────────────────────
    #  AUTENTICACIÓN
    # ─────────────────────────────────────────
    def _login(self):
        """
        Valida usuario y contraseña maestra. Tras 5 fallos seguidos bloquea ese usuario un
        tiempo creciente (persistente). Con la clave correcta abre la bóveda, migra datos
        antiguos y calcula el plan REAL (sello de licencia y vencimiento).
        """
        uname = self.entry_user.get().strip()
        pwd   = self.entry_pass.get()
        if not uname or not pwd:
            messagebox.showerror("Error", "Completa usuario y contraseña.")
            return
        try:
            remaining = self._lock_remaining(uname)
            if remaining:
                messagebox.showerror("Espera un momento",
                                     f"Demasiados intentos. Intenta de nuevo en {remaining} segundos.")
                return
            with db() as conn:
                user = get_user_by_name(conn, uname)
        except sqlite3.Error:
            log.exception("Error de base de datos en el login")
            messagebox.showerror("Error", "No se pudo leer la base de datos local. Revisa el archivo de registro.")
            return

        # Mismo mensaje para "no existe" y "clave incorrecta": no revela qué usuarios hay.
        if user:
            auth = authenticate(pwd, user)
        else:
            # Mismo costo que una contraseña errada: el tiempo de respuesta no revela si el usuario existe.
            _derive_vault_key(pwd, _DUMMY_SALT)
            auth = AuthResult(False)
        if not auth.ok:
            self._register_failure(uname)
            messagebox.showerror("Error", "Usuario o contraseña incorrectos.")
            return
        if user.get("login_totp") and not self._check_login_2fa(user, auth):
            return
        self._clear_failures(uname)
        self._open_session(user, auth)

    def _check_login_2fa(self, user: dict, auth: "AuthResult") -> bool:
        """Segundo paso del inicio de sesión: pide el código de 6 dígitos de la app de
        autenticación (o un código de respaldo). Un código errado cuenta como intento fallido."""
        try:
            secret = dec_text(_fernet_from_key(auth.key), user["login_totp"])
        except Exception:  # noqa: BLE001
            log.exception("No se pudo leer la clave 2FA del inicio de sesión")
            secret = ""
        if not secret:
            messagebox.showerror("Verificación en dos pasos",
                                 "No se pudo leer la configuración de verificación en dos pasos. "
                                 "Entra con un código de respaldo o revisa el archivo de registro.")
        code = simpledialog.askstring(
            "Verificación en dos pasos",
            "Escribe el código de 6 dígitos de tu app de autenticación\n"
            "(o uno de tus códigos de respaldo):", parent=self.root)
        if code is None:
            return False
        if self._consume_login_code(user, secret, code):
            return True
        self._register_failure(user["username"])
        messagebox.showerror("Error", "El código no es correcto o ya se usó. Revisa que la hora de tu "
                                      "celular y de este computador estén bien.")
        return False

    def _consume_login_code(self, user: dict, secret: str, code: str) -> bool:
        """Valida un código TOTP (sin repetir) o un código de respaldo (y lo gasta)."""
        last = user.get("login_totp_last")
        last = int(last) if str(last or "").isdigit() else None
        counter = cvx.verify_login_totp(secret, code, last) if secret else None
        with db() as conn:
            if counter is not None:
                conn.execute("UPDATE users SET login_totp_last=? WHERE id=?", (str(counter), user["id"]))
                return True
            try:
                backups = json.loads(user.get("login_totp_backup") or "[]")
            except ValueError:
                backups = []
            digest = cvx.hash_backup_code(user["id"], code)
            if len(cvx.normalize_backup_code(code)) == 8 and digest in backups:
                backups.remove(digest)
                conn.execute("UPDATE users SET login_totp_backup=? WHERE id=?", (json.dumps(backups), user["id"]))
                log.info("Inicio de sesión con código de respaldo (%d restantes)", len(backups))
                if len(backups) <= 2:
                    self.root.after(1500, lambda: messagebox.showwarning(
                        "Códigos de respaldo",
                        f"Te quedan {len(backups)} código(s) de respaldo. Genera nuevos en Configuración."))
                return True
        return False

    def _open_session(self, user: dict, auth: "AuthResult"):
        """Abre la sesión de un usuario ya autenticado: prepara la bóveda, migra datos
        anteriores, calcula el plan efectivo y muestra el panel principal."""
        vault = _fernet_from_key(auth.key)
        migrated, unreadable = self._migrate_security_material(user, auth, vault)

        with db() as conn:
            remember_now(conn)
            user = get_user_by_id(conn, user["id"])
            version, expiry_str, status = compute_effective_version(user)
        if status == "tampered":
            log.warning("Licencia alterada en la base de datos del usuario %s; se aplica plan gratuito", user["username"])
        is_dev = version == "developer"

        self.user_version = version
        self.current_user = {
            "id":          user["id"],
            "username":    user["username"],
            "email":       (user.get("email") or "").strip(),
            "master_key":  user.get("master_key", ""),
            "vault":       vault,
            "vault_key":   auth.key,          # para activar Windows Hello sin volver a derivarla
            "version":     version,
            "is_developer": is_dev,
            "license_expiry": expiry_str,
            "license_status": status,
            "stored_plan": str(user.get("version") or "free").strip().lower(),
        }
        self._touch_activity()
        self._setup_styles()
        self._save_config()
        self._show_main()
        self._schedule_sync(500)
        self.root.after(4000, self._check_updates)
        threading.Thread(target=cva.limpiar_restos, daemon=True).start()
        if status == "tampered" and user.get("activation_hash"):
            self._try_license_repair(user["id"])
        elif status == "tampered":
            messagebox.showwarning(
                "Licencia no válida",
                "No se pudo validar la licencia guardada en este equipo y se aplicó el plan gratuito. "
                "Si pagaste, vuelve a introducir tu código en «Activar licencia».")
        else:
            notice = self._license_notice()
            if notice:
                messagebox.showinfo(notice[0], notice[1])
        if migrated:
            messagebox.showinfo("Seguridad actualizada",
                                "Tus datos locales fueron migrados al formato cifrado más reciente.")
        if unreadable:
            messagebox.showwarning(
                "Entradas ilegibles",
                f"{unreadable} contraseña(s) no se pueden descifrar con esta contraseña maestra "
                "(probablemente se guardaron con otra). No se modificaron ni se borraron.")

    def _check_updates(self, force: bool = False):
        """Como mucho una vez al día (y solo si el usuario lo permite) pregunta a GitHub si hay
        una versión nueva. Si la hay, deja una franja arriba de la app con el botón «Descargar»
        hasta que el usuario la cierre. La versión encontrada se guarda, así que la franja vuelve
        a salir al abrir la app aunque ese día ya se haya consultado o no haya internet.
        Sin conexión, no pasa nada."""
        if not force and not self.config.get("check_updates", True):
            return
        self._show_update_banner()
        today = datetime.now().strftime("%Y-%m-%d")
        try:
            with db() as conn:
                row = conn.execute("SELECT value FROM app_meta WHERE key='last_update_check'").fetchone()
                if row and row[0] == today and not force:
                    return
                conn.execute("INSERT INTO app_meta(key, value) VALUES('last_update_check', ?) "
                             "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (today,))
        except sqlite3.Error:
            return

        def done(info, error):
            if error or not info or info.get("prerelease"):
                return
            version = str(info.get("version") or "")
            known = version if cvx.is_newer(version, APP_VERSION) else ""
            try:
                with db() as conn:
                    conn.execute("INSERT INTO app_meta(key, value) VALUES('update_available', ?) "
                                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (known,))
            except sqlite3.Error:
                return
            if known:
                log.info("Versión nueva disponible: %s", known)
                self._show_update_banner()
        self._run_background(lambda: cvx.latest_release(UPDATE_REPO), done)

    def _pending_update(self) -> str:
        """Versión nueva conocida que el usuario aún no ha cerrado, o "" si no hay ninguna."""
        if not self.config.get("check_updates", True):
            return ""
        try:
            with db() as conn:
                row = conn.execute("SELECT value FROM app_meta WHERE key='update_available'").fetchone()
        except sqlite3.Error:
            return ""
        version = str(row[0] if row and row[0] else "")
        if not version or not cvx.is_newer(version, APP_VERSION) or self.config.get("update_dismissed") == version:
            return ""
        return version

    def _show_update_banner(self):
        """Franja fija arriba del panel principal: «Versión X disponible» + Descargar + ✕."""
        frame = getattr(self, "_main_root_frame", None)
        if not self.current_user or frame is None or not frame.winfo_exists():
            return
        current = getattr(self, "update_banner", None)
        if current is not None and current.winfo_exists():
            return
        version = self._pending_update()
        if not version:
            return
        bg, fg = C["primary"], "#ffffff"
        bar = tk.Frame(frame, bg=bg)
        bar.pack(side="top", fill="x", before=self._main_sidebar)
        tk.Label(bar, text=f"⬆  CipherVault {version} ya está disponible. "
                           "Al actualizar conservas tus contraseñas y tu plan.",
                 bg=bg, fg=fg, font=("Segoe UI", 10, "bold"), anchor="w", justify="left",
                 wraplength=self._s(700)).pack(side="left", fill="x", expand=True, padx=12, pady=7)
        tk.Button(bar, text="✕", command=lambda: self._dismiss_update_banner(version),
                  relief="flat", bd=0, bg=bg, fg=fg, activebackground=bg, activeforeground=fg,
                  font=("Segoe UI", 11, "bold"), cursor="hand2", padx=8).pack(side="right", padx=(0, 6))
        # Con la app instalada en Windows se actualiza sola; en los demás casos abre la web.
        auto = cva.puede_actualizarse()
        button = tk.Button(bar, text="Actualizar ahora" if auto else "Descargar",
                           command=self._update_now if auto else self._open_download_page,
                           relief="flat", bd=0, bg="#ffffff", fg="#3d2fb0", activebackground="#ecebff",
                           activeforeground="#3d2fb0", disabledforeground="#3d2fb0",
                           font=("Segoe UI", 10, "bold"), cursor="hand2", padx=14, pady=3)
        button.pack(side="right", padx=6, pady=6)
        self.update_banner, self._update_button = bar, button
        if auto:
            self._refresh_update_button()

    # ── «Actualizar ahora» (Windows, ver cv_actualizador.py) ──
    def _refresh_update_button(self):
        """Pone en el botón el estado de la descarga (la franja se vuelve a crear al cambiar de
        pantalla o al bloquear la sesión, así que el estado no vive en el botón)."""
        button = getattr(self, "_update_button", None)
        if button is None or not button.winfo_exists():
            return
        progress = getattr(self, "_update_progress", None)
        if progress is not None:
            button.config(text=f"Descargando… {progress} %", state="disabled")
        elif getattr(self, "_update_ready", None):
            button.config(text="Instalar y reiniciar", state="normal")
        else:
            button.config(text="Actualizar ahora", state="normal")

    def _update_now(self):
        """Descarga la versión nueva en segundo plano y, cuando está lista, ofrece instalarla."""
        if getattr(self, "_update_ready", None):
            self._install_update()
            return
        if getattr(self, "_update_progress", None) is not None:
            return
        self._update_progress = 0
        self._refresh_update_button()
        latest = {"percent": 0}

        def work():
            inst = cva.buscar_instalador(UPDATE_REPO, WINDOWS_INSTALLER, APP_VERSION)
            return inst, cva.descargar(inst, WINDOWS_INSTALLER, lambda p: latest.update(percent=p))

        def tick():
            if self._update_progress is not None:
                self._update_progress = latest["percent"]
                self._refresh_update_button()
                self.root.after(200, tick)

        def done(result, error):
            self._update_progress = None
            if error:
                self._update_failed(error)
                return
            self._update_ready = result
            self._refresh_update_button()
            # Si la sesión se bloqueó durante la descarga, no se interrumpe la pantalla de
            # entrada: el botón «Instalar y reiniciar» queda en la franja al volver a entrar.
            if self.current_user:
                self._install_update()
        self.root.after(200, tick)
        self._run_background(work, done)

    def _update_failed(self, error: Exception):
        log.warning("No se pudo actualizar: %s", error)
        self._update_ready = None
        self._refresh_update_button()
        reason = str(error) if isinstance(error, cva.ErrorActualizacion) else (
            "No se pudo descargar la actualización. Revisa tu conexión a internet.")
        if messagebox.askyesno("Actualizar", f"{reason}\n\n¿Quieres abrir la página de descargas?"):
            self._open_download_page()

    def _install_update(self):
        """Pregunta, lanza el instalador y cierra la app (el instalador la vuelve a abrir)."""
        inst, path = self._update_ready
        if not messagebox.askyesno(
                "Actualizar",
                f"CipherVault {inst.version} está lista. La app se cerrará, se actualizará y volverá a "
                "abrirse sola en unos segundos.\n\nSi estás escribiendo una contraseña, guárdala "
                "antes.\n\n¿Actualizar ahora?"):
            return
        try:
            cva.lanzar_instalador(path, inst.sha256)
        except cva.ErrorActualizacion as exc:
            self._update_failed(exc)
            return
        except OSError:
            log.exception("No se pudo abrir el instalador de la actualización")
            self._update_failed(cva.ErrorActualizacion("No se pudo abrir el instalador de la actualización."))
            return
        log.info("Actualizando a la versión %s", inst.version)
        self.root.destroy()

    def _dismiss_update_banner(self, version: str):
        """Cierra la franja; no vuelve a salir para esta versión (sí para la siguiente)."""
        self.config["update_dismissed"] = version
        with contextlib.suppress(OSError):
            self._save_config()
        bar = getattr(self, "update_banner", None)
        if bar is not None and bar.winfo_exists():
            bar.destroy()
        self.update_banner = None

    def _open_download_page(self):
        """Abre la sección de descargas de la web de CipherVault en el navegador."""
        webbrowser.open(DOWNLOAD_PAGE_URL)

    def _license_notice(self) -> tuple[str, str] | None:
        """(título, texto) del aviso sobre la vigencia del plan, o None si no hay nada que avisar:
        plan por vencer (RENEW_NOTICE_DAYS días antes), en período de gracia o ya vencido."""
        u = self.current_user or {}
        status, expiry_str = u.get("license_status"), u.get("license_expiry")
        if self.user_version == "developer" or not expiry_str:
            return None
        expiry = _parse_datetime(expiry_str)
        if expiry is None:
            return None
        fecha = f"{expiry:%d/%m/%Y}"
        if status == "grace":
            left = grace_days_left(expiry_str)
            dias = "1 día" if left == 1 else f"{left} días"
            return ("Tu plan venció",
                    f"Tu plan {get_features(self.user_version)['name']} venció el {fecha}. Te dejamos "
                    f"{dias} más con todas las funciones para que alcances a renovar. Después la cuenta "
                    "pasa al plan gratis, pero tus contraseñas siguen guardadas.")
        if status == "expired" and u.get("stored_plan") in REDEEMABLE_PLANS:
            extra = ""
            limit = get_features("free")["max_passwords"]
            try:
                total = self._count_passwords()
            except Exception:
                total = 0
            if limit != -1 and total > limit:
                extra = (f"\n\nTienes {total} contraseñas y el plan gratis guarda {limit}: puedes verlas, "
                         "copiarlas, editarlas y exportarlas todas, pero no agregar nuevas hasta renovar "
                         f"o bajar de {limit}.")
            return ("Plan vencido",
                    f"Tu plan venció el {fecha} y la cuenta volvió al plan gratis. Tus contraseñas siguen "
                    "guardadas y no se borró nada; renueva para recuperar todas las funciones." + extra)
        if status == "ok":
            days = days_until_expiry(expiry_str)
            if days is not None and days < RENEW_NOTICE_DAYS:
                cuando = "hoy" if days <= 0 else ("mañana" if days == 1 else f"en {days} días")
                return ("Tu plan vence pronto",
                        f"Tu plan {get_features(self.user_version)['name']} vence {cuando} ({fecha}). "
                        "Renueva desde «Renovar plan» con el mismo email y el tiempo nuevo se suma al que te queda.")
        return None

    def _try_license_repair(self, user_id: int):
        """Re-verifica en segundo plano una licencia cuyo sello local no cuadra
        (ver LicenseActivationManager.repair) y, si Make la confirma, la restaura."""
        def worker():
            try:
                result, error = LicenseActivationManager.repair(user_id), None
            except ActivationError as exc:
                result, error = None, str(exc)
            except Exception:
                log.exception("Fallo inesperado reparando la licencia")
                result, error = None, "Ocurrió un error inesperado. Revisa el archivo de registro."

            def finish():
                if not self.current_user or self.current_user.get("id") != user_id:
                    return
                if result:
                    self._refresh_license_state()
                    messagebox.showinfo(
                        "Licencia restaurada",
                        f"Tu plan {get_features(result['plan'])['name']} se verificó de nuevo con el "
                        "servidor y quedó activo.")
                else:
                    messagebox.showwarning(
                        "Licencia no válida",
                        "No se pudo validar la licencia guardada en este equipo y se aplicó el plan "
                        "gratuito.\n\n" + (error or "") +
                        "\n\nCuando tengas conexión, vuelve a iniciar sesión o pega tu código en «Activar licencia».")
            try:
                self.root.after(0, finish)
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True, name="license-repair").start()

    USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")

    def _register(self):
        """
        Crea una cuenta nueva: valida usuario (3-32 letras, números, _ . -), email y
        longitud mínima de la contraseña maestra (12). Un email solo puede tener una cuenta
        (lo garantiza un índice único). No activa ningún plan: eso se hace con el código
        de activación que llega por correo tras pagar.
        """
        uname = self.entry_user.get().strip()
        email = self.entry_email.get().strip().lower()
        pwd   = self.entry_pass.get()

        if not uname or not pwd:
            messagebox.showerror("Error", "Completa usuario y contraseña.")
            return
        if not self.USERNAME_RE.match(uname):
            messagebox.showerror("Error", "El usuario debe tener entre 3 y 32 caracteres: "
                                          "letras, números, punto, guion o guion bajo.")
            return
        if not email or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            messagebox.showerror("Error", "Ingresa un email válido. Lo necesitas para activar tu plan "
                                           "con el código que recibirás por correo al pagar.")
            return
        if len(pwd) < 12:
            messagebox.showerror("Error", "La contraseña maestra debe tener al menos 12 caracteres.")
            return

        vault_salt = _b64(os.urandom(16))
        key = _derive_vault_key(pwd, vault_salt)
        is_dev = uname.lower() in ["admin", "developer", "owner", "dev"] and self.is_developer
        version = "developer" if is_dev else "free"
        try:
            with db() as conn:
                conn.execute(
                    "INSERT INTO users (username,email,password_hash,master_key,vault_salt,version,is_developer) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (uname, email, _make_login_hash(key), "v3", vault_salt, version, int(is_dev)))
        except sqlite3.IntegrityError as exc:
            if "email" in str(exc).lower():
                messagebox.showerror("Error", "Ya existe una cuenta registrada con ese email.")
            else:
                messagebox.showerror("Error", "Ese usuario ya existe.")
            return
        log.info("Cuenta creada: %s", uname)
        messagebox.showinfo("Cuenta creada",
            f"✅ Cuenta '{uname}' creada. Plan inicial: {version.upper()}\n\n"
            "Cuando compres un plan, paga en Wompi con este mismo email: te llegará un código "
            "de activación por correo que pegarás en «Activar licencia».")
        if messagebox.askyesno(
                "Kit de emergencia",
                "Si olvidas tu contraseña maestra, nadie puede recuperar tus contraseñas.\n\n"
                "¿Quieres guardar ahora tu kit de emergencia (PDF para imprimir y anotar la "
                "contraseña a mano)?"):
            self._save_emergency_kit(uname, email)
        self.entry_pass.delete(0, "end")
        self.entry_user.focus()

    def _activate_license_dialog(self):
        """Ventana para pegar el código de activación recibido por correo y activar el plan."""
        if not self.current_user:
            messagebox.showinfo("Inicia sesión",
                                "Inicia sesión con tu cuenta (la del email con el que pagaste) y "
                                "luego usa «Activar licencia».")
            return
        user_email = self.current_user.get("email", "")

        win = self._inline_page()
        win.title("🔑 Activar licencia")
        self._set_popup_geometry(win, 520, 380)
        win.configure(bg=C["bg"])
        win.transient(self.root)
        win.grab_set()

        self._label(win, "🔑 Activar licencia", font_size=18, bold=True,
                    color=C["primary"]).pack(pady=(22, 4))
        self._label(win, f"Cuenta: {self.current_user['username']}  ·  Email: {user_email or '—'}",
                    color=C["muted"], font_size=9).pack()

        body = self._card(win, padx=24, pady=18)
        body.pack(fill="x", padx=24, pady=14)
        self._label(body, f"Pega el código que te enviamos por correo después de pagar (sirve hasta en {MAX_DEVICES} equipos tuyos):",
                    color=C["text"], font_size=10).pack(anchor="w", pady=(0, 8))
        code_var = tk.StringVar()
        entry = ttk.Entry(body, textvariable=code_var, font=("Consolas", 13), width=30)
        entry.pack(fill="x")
        entry.focus()
        email_var = tk.StringVar(value=user_email)
        if not user_email:
            # Cuenta sin email (p. ej. creada antes de que fuera obligatorio): se pide aquí
            # en lugar de fallar con un mensaje que no dice qué hacer.
            self._label(body, "Tu cuenta no tiene email. Escribe el email con el que pagaste "
                              "(al que te llegó el código):",
                        color=C["text"], font_size=10, wraplength=self._s(420),
                        justify="left").pack(anchor="w", pady=(10, 4))
            ttk.Entry(body, textvariable=email_var, font=("Segoe UI", 11), width=30).pack(fill="x")
        status = tk.StringVar(value="")
        self._label(body, "", color=C["warning"], font_size=9, wraplength=self._s(420),
                    justify="left", textvariable=status).pack(anchor="w", pady=(10, 0))

        busy = {"on": False}

        def activate():
            if busy["on"]:
                return
            code = code_var.get()
            email = email_var.get().strip().lower()
            if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                status.set("Escribe un email válido: el mismo al que te llegó el código.")
                return
            username = self.current_user["username"]
            if email != user_email.lower():
                try:
                    with db() as conn:
                        taken = conn.execute("SELECT 1 FROM users WHERE email=? AND id<>?",
                                             (email, self.current_user["id"])).fetchone()
                        if taken:
                            status.set("Ese email ya pertenece a otra cuenta de este equipo. "
                                       "Inicia sesión con esa cuenta para activar el código.")
                            return
                        conn.execute("UPDATE users SET email=? WHERE id=?", (email, self.current_user["id"]))
                    self.current_user["email"] = email
                except sqlite3.Error:
                    log.exception("No se pudo guardar el email de la cuenta")
                    status.set("No se pudo guardar el email. Revisa el archivo de registro.")
                    return
            busy["on"] = True
            status.set("Verificando código…")

            def worker():
                try:
                    result, error = LicenseActivationManager.redeem(code, username, email), None
                except ActivationError as exc:
                    log.info("Activación fallida para %s: %s", username, exc)
                    result, error = None, str(exc)
                    if "no es válido" in error:
                        error += f"\n(Se verificó con el email: {email})"
                except Exception:
                    log.exception("Fallo inesperado al activar la licencia")
                    result, error = None, "Ocurrió un error inesperado. Revisa el archivo de registro."

                def finish():
                    busy["on"] = False
                    if not win.winfo_exists():
                        return
                    if error:
                        status.set(error)
                        return
                    self._refresh_license_state()
                    win.destroy()
                    until = result["expiry"].strftime("%d/%m/%Y") if result.get("expiry") else "—"
                    if result.get("repaired"):
                        messagebox.showinfo("Licencia restaurada",
                                            f"Tu plan {get_features(result['plan'])['name']} quedó activo de nuevo "
                                            f"(vigente hasta {until}).")
                    elif result["already"]:
                        messagebox.showinfo("Código ya canjeado",
                                            f"Este código ya estaba activado en esta cuenta (vigente hasta {until}).")
                    else:
                        messagebox.showinfo("¡Licencia activada!",
                                            f"Plan {get_features(result['plan'])['name']} activo hasta {until}.")
                self.root.after(0, finish)

            threading.Thread(target=worker, daemon=True, name="license-activation").start()

        entry.bind("<Return>", lambda _e: activate())
        btn_r = tk.Frame(win, bg=C["bg"])
        btn_r.pack(pady=6)
        self._btn(btn_r, "✅ Activar", activate, "Primary.TButton").pack(side="left", padx=6)
        self._btn(btn_r, "↩️ Cancelar", win.destroy).pack(side="left", padx=6)

    def _refresh_license_state(self):
        """Vuelve a calcular el plan de la sesión actual desde la base de datos (tras activar un código)."""
        if not self.current_user:
            return
        with db() as conn:
            user = get_user_by_id(conn, self.current_user["id"])
        version, expiry_str, status = compute_effective_version(user)
        self.user_version = version
        self.current_user["version"] = version
        self.current_user["license_expiry"] = expiry_str
        self.current_user["license_status"] = status
        self.current_user["stored_plan"] = str(user.get("version") or "free").strip().lower()
        self._show_main()

    # ─────────────────────────────────────────
    #  DASHBOARD PRINCIPAL
    # ─────────────────────────────────────────
    def _show_main(self):
        """Dibuja el panel principal tras iniciar sesión: barra lateral con navegación (según las funciones habilitadas por el plan) y área de contenido, mostrando el dashboard por defecto."""
        self._clear()

        root_frame = tk.Frame(self.root, bg=C["bg"])
        root_frame.pack(fill="both", expand=True)

        # ── sidebar ───────────────────────────
        sidebar = tk.Frame(root_frame, bg=C["card"], width=self._s(240))
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        # La franja de «versión nueva» va arriba del panel completo (ver _show_update_banner).
        self._main_root_frame, self._main_sidebar, self.update_banner = root_frame, sidebar, None

        # header sidebar
        hdr = tk.Frame(sidebar, bg=get_features(self.user_version)["color"], height=90)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        self._label(hdr, f"👋 {self.current_user['username']}",
                    font_size=12, bold=True,
                    color="#000000").pack(expand=True)

        ver  = get_features(self.user_version)
        badge_txt = {
            "developer": "⚡ DESARROLLADOR",
            "premium":   "⭐ PREMIUM",
            "equipo":    "👥 EQUIPO",
            "basic":     "⭐ BÁSICO",
        }.get(self.user_version, "🆓 GRATIS")

        tk.Label(sidebar, text=badge_txt,
                 font=("Segoe UI", 9, "bold"),
                 bg=ver["color"], fg="#000000").pack(fill="x", ipady=3)

        # nav buttons
        nav = [
            ("🏠  Dashboard",           self._tab_dashboard, "nav_dashboard"),
            ("🔑  Generar contraseña",  self._tab_generator, "nav_generator"),
            ("📋  Mis contraseñas",     self._tab_list, "nav_passwords"),
        ]
        if get_features(self.user_version)["security_analysis"]:
            nav.append(("🛡️  Análisis de seguridad", self._tab_security, None))
        if get_features(self.user_version)["export"]:
            nav.append(("📦  Exportar bóveda", self._export_vault, None))
        nav.append(("📥  Importar bóveda", self._import_vault, None))
        nav.append(("⚙️  Configuración", self._tab_settings, "nav_settings"))
        nav.append(("❔  Tutorial guiado", self._start_tutorial, "tutorial_nav_button"))
        if self.user_version == "developer":
            nav.append(("⚡  Dev Tools", self._tab_dev_tools, None))
        if get_features(self.user_version).get("team") or self._team_path():
            nav.insert(3, ("👥  Bóveda de equipo", self._tab_team, None))
        if self.user_version not in ["premium", "equipo", "developer"]:
            nav.append(("💳  Comprar plan", self._show_plans_screen, None))
        elif self._license_notice():
            # Plan por vencer o en período de gracia: deja a mano el botón para renovar.
            nav.append(("💳  Renovar plan", self._show_plans_screen, None))
        if self.user_version != "developer":
            nav.append(("🔑  Activar licencia", self._activate_license_dialog, None))
        nav.append(("📜  Mi licencia", self._show_license_info, None))
        nav.append(("🚪  Cerrar sesión", self._logout, None))

        for text, cmd, target_name in nav:
            button = self._btn(sidebar, text, cmd, "Nav.TButton")
            button.pack(fill="x", padx=8, pady=2)
            if target_name:
                setattr(self, target_name, button)

        # pie de sidebar: logo + copyright juntos, siempre visible abajo
        sidebar_footer = tk.Frame(sidebar, bg=C["card"])
        sidebar_footer.pack(side="bottom", pady=8)

        footer_logo_path = get_asset_path("icono_footer.png")
        if footer_logo_path:
            try:
                self._sidebar_footer_logo_img = tk.PhotoImage(file=footer_logo_path)
                tk.Label(sidebar_footer, image=self._sidebar_footer_logo_img,
                         bg=C["card"]).pack(pady=(0, 4))
            except Exception:
                pass
        tk.Label(sidebar_footer, text=APP_COPYRIGHT_TEXT,
                 font=("Segoe UI", 7), bg=C["card"], fg=C["muted"],
                 justify="center", wraplength=self._s(210)).pack(padx=8)

        # ── content area ──────────────────────
        self.content_frame = tk.Frame(root_frame, bg=C["bg"])
        self.content_frame.pack(side="left", fill="both", expand=True,
                                padx=self._s(24), pady=self._s(20))

        self._tab_dashboard()
        self._show_update_banner()

    # ─────────────────────────────────────────
    #  TAB: DASHBOARD
    # ─────────────────────────────────────────
    def _tab_dashboard(self):
        """Pestaña de inicio: resumen de contraseñas guardadas, límite del plan, contraseñas fuertes y puntuación de seguridad, además de accesos rápidos y el aviso de plan gratuito."""
        self._clear_content()
        f = self.content_frame

        self._label(f, "📊 Panel principal", font_size=20, bold=True).pack(anchor="w")
        ver = get_features(self.user_version)
        self._label(f, f"Versión: {ver['name']}  ·  Usuario: {self.current_user['username']}",
                    color=C["muted"]).pack(anchor="w", pady=(0, 16))

        strengths = self._strengths()
        total = len(strengths)
        strong = sum(1 for value in strengths if value in ("FUERTE", "MUY FUERTE"))

        score = int(strong / total * 100) if total else 0
        mp    = ver["max_passwords"]
        lim   = "∞" if mp == -1 else str(mp)

        stats = tk.Frame(f, bg=C["bg"])
        stats.pack(fill="x", pady=(0, 24))
        self.dashboard_stats = stats
        for i,(val,lbl,col) in enumerate([
            (str(total),        "Contraseñas guardadas", C["primary"]),
            (f"{total}/{lim}",  "Límite del plan",        C["accent"]),
            (str(strong),       "Contraseñas fuertes",    C["success"]),
            (f"{score}%",       "Puntuación seguridad",   C["secondary"]),
        ]):
            card = self._card(stats)
            card.grid(row=0, column=i, padx=6, sticky="nsew")
            stats.columnconfigure(i, weight=1)
            self._label(card, val, font_size=22, bold=True, color=col).pack(anchor="w")
            self._label(card, lbl, color=C["muted"], font_size=9).pack(anchor="w")

        # acciones rápidas
        self._label(f, "🚀 Acciones rápidas", font_size=14, bold=True).pack(anchor="w", pady=(8, 10))
        row = tk.Frame(f, bg=C["bg"])
        row.pack(fill="x")
        for txt, cmd in [
            ("✨ Generar contraseña", self._tab_generator),
            ("📝 Agregar manualmente", self._show_add_form),
            ("🛡️ Análisis de seguridad", self._tab_security)
            if get_features(self.user_version)["security_analysis"]
            else ("🔒 Análisis de seguridad (Premium)", self._show_plans_screen),
        ]:
            card = self._card(row, padx=16, pady=14)
            card.pack(side="left", expand=True, fill="x", padx=5)
            self._label(card, txt, bold=True, color=C["secondary"]).pack(anchor="w")
            self._label(card, "Haz clic para acceder", color=C["muted"], font_size=9).pack(anchor="w")
            for w in [card] + card.winfo_children():
                w.bind("<Button-1>", lambda _, c=cmd: c())

        # banner de plan
        notice = self._license_notice()
        if notice:
            self._plan_banner(f, C["warning"], f"⏰ {notice[0]}", notice[1],
                              self._show_plans_screen, "💳 Renovar plan")
        elif self.user_version == "free":
            self._plan_banner(f, C["card"],
                "🆓 Versión gratuita",
                "Guardas contraseñas sin límite. Con Premium sumas sincronización entre tus equipos, "
                "análisis de seguridad, respaldos automáticos y códigos 2FA.",
                self._show_plans_screen, "💎 Comprar plan")

    def _plan_banner(self, parent, color, title, subtitle, cmd, btn_text):
        """Dibuja el banner inferior que invita a comprar o renovar un plan."""
        b = tk.Frame(parent, bg=color, padx=20, pady=14)
        b.pack(fill="x", pady=(20, 0))
        self._label(b, title, bold=True, font_size=12,
                    color="#000000" if color == C["warning"] else C["text"]).pack(anchor="w")
        self._label(b, subtitle,
                    color="#000000" if color == C["warning"] else C["muted"],
                    font_size=10, wraplength=self._s(820), justify="left").pack(anchor="w", pady=(2, 8))
        ttk.Button(b, text=btn_text, command=cmd, style="Wompi.TButton").pack(anchor="w")

    # ─────────────────────────────────────────
    #  LOGOUT
    # ─────────────────────────────────────────
    # ─────────────────────────────────────────
    #  TAREAS EN SEGUNDO PLANO / AVISOS
    # ─────────────────────────────────────────
    def _run_background(self, func, on_done):
        """Ejecuta func() en un hilo (para no congelar la ventana) y llama on_done(resultado,
        error) en el hilo de Tk cuando termina."""
        box: dict = {}

        def worker():
            try:
                box["result"] = func()
            except Exception as exc:          # noqa: BLE001 - se entrega a on_done
                box["error"] = exc

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()

        def check():
            if thread.is_alive():
                self.root.after(100, check)
            else:
                on_done(box.get("result"), box.get("error"))
        self.root.after(100, check)

    def _toast(self, message: str, seconds: int = 4):
        """Aviso pequeño, siempre encima, que se cierra solo (sirve aunque la app esté minimizada)."""
        try:
            win = tk.Toplevel(self.root)
            win.overrideredirect(True)
            win.attributes("-topmost", True)
            win.configure(bg=C["primary"])
            tk.Label(win, text=f"🔒 CipherVault\n{message}", bg=C["card"], fg=C["text"],
                     font=("Segoe UI", 10), justify="left", wraplength=360, padx=14, pady=10
                     ).pack(padx=2, pady=2)
            win.update_idletasks()
            x = win.winfo_screenwidth() - win.winfo_width() - 24
            y = win.winfo_screenheight() - win.winfo_height() - 72
            win.geometry(f"+{x}+{y}")
            win.after(seconds * 1000, win.destroy)
        except tk.TclError:
            pass

    # ─────────────────────────────────────────
    #  KIT DE EMERGENCIA
    # ─────────────────────────────────────────
    def _save_emergency_kit(self, username: str | None = None, email: str | None = None):
        """Guarda el PDF del kit de emergencia (sin ninguna contraseña) donde elija el usuario."""
        username = username or (self.current_user or {}).get("username", "")
        email = email if email is not None else (self.current_user or {}).get("email", "")
        documents = Path.home() / "Documents"
        path = filedialog.asksaveasfilename(
            title="Guardar kit de emergencia", defaultextension=".pdf",
            initialdir=str(documents if documents.is_dir() else DATA_PATH),
            initialfile=f"CipherVault_kit_de_emergencia_{self._safe_filename(username)}.pdf",
            filetypes=[("PDF", "*.pdf")])
        if not path:
            return
        pdf = cvx.build_emergency_kit_pdf(username, email, str(DATA_PATH), SUPPORT_EMAIL, APP_VERSION)
        try:
            Path(path).write_bytes(pdf)
        except OSError as exc:
            messagebox.showerror("No se pudo guardar", str(exc))
            return
        messagebox.showinfo("✅ Kit guardado",
                            f"Kit de emergencia guardado en:\n{path}\n\n"
                            "Imprímelo, escribe tu contraseña maestra a mano y guárdalo en un lugar seguro.")
        if os.name == "nt":
            try:
                os.startfile(path)            # abre el PDF para imprimirlo  # noqa: S606  # nosec B606
            except OSError:
                pass

    # ─────────────────────────────────────────
    #  HELPER: FORTALEZA
    # ─────────────────────────────────────────
    @staticmethod
    def _eval_strength(pwd: str) -> tuple[str, int]:
        """Fortaleza de una contraseña (ver evaluate_strength): etiqueta DÉBIL/MODERADA/FUERTE/MUY FUERTE y puntaje 1-5."""
        return evaluate_strength(pwd)

# ══════════════════════════════════════════════
#  SETUP DESARROLLADOR
# ══════════════════════════════════════════════
def setup_developer():
    """Crea la licencia de desarrollador al arrancar, solo en una máquina de desarrollo autorizada."""
    if DeveloperLicenseManager.is_developer_machine() and not os.path.exists(LICENSE_FILE):
        DeveloperLicenseManager.create_license()
        log.info("Licencia de desarrollador creada")


def show_fatal_error(message: str):
    """Muestra un error grave en una ventana (el .exe no tiene consola) sin depender de la app."""
    try:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("CipherVault", message)
        root.destroy()
    except Exception:
        pass


# ══════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════
def main():
    """Punto de entrada: crea la ventana Tkinter y lanza CipherVaultApp. Cualquier error
    de arranque queda en el log y se muestra en una ventana (no se pierde en silencio)."""
    try:
        setup_developer()
        root = tk.Tk()
        CipherVaultApp(root)
        root.mainloop()
    except Exception:
        log.exception("Error fatal al iniciar CipherVault")
        show_fatal_error("CipherVault no pudo iniciar.\n\nDetalle técnico guardado en:\n" + LOG_FILE)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
