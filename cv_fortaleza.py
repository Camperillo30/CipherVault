"""
cv_fortaleza.py – Fortaleza, generación y reutilización de contraseñas (sin interfaz).

Funciones puras extraídas de Gestor_contrasenas_secure.py (paso 1 de la separación por capas:
ver docs/ARQUITECTURA.md). Gestor_contrasenas_secure las reexporta con los mismos nombres, así
que el resto del código y las pruebas no cambian.

© 2026 S.C.A Solutions - CipherVault. Todos los derechos reservados.
"""
from __future__ import annotations

import re
import secrets
import string

_COMMON_PASSWORDS = frozenset("""
password password1 password123 passw0rd p@ssw0rd p@ssword admin admin123 admin1234
administrator root toor qwerty qwerty123 qwertyuiop asdfgh asdfghjkl zxcvbnm abc123
abcd1234 abcdefgh 123456 1234567 12345678 123456789 1234567890 111111 000000 123123
654321 iloveyou letmein welcome welcome1 monkey dragon master login football
baseball sunshine princess shadow superman trustno1 contraseña contrasena clave
clave123 colombia colombia123 bogota123 medellin123 santiago123 hola1234 hola123
cipher cipherv ciphervault changeme default guest test test123 usuario usuario123
""".split())


def evaluate_strength(pwd: str) -> tuple[str, int]:
    """Calcula la fortaleza (1-5) y su etiqueta. Suma por longitud y variedad de
    caracteres (cualquier símbolo cuenta), y baja a DÉBIL las contraseñas comunes,
    de pocos caracteres distintos o con patrones obvios (secuencias, repeticiones)."""
    pwd = pwd or ""
    score = 0
    if len(pwd) >= 12:
        score += 2
    elif len(pwd) >= 8:
        score += 1
    if re.search(r"[a-z]", pwd): score += 1
    if re.search(r"[A-Z]", pwd): score += 1
    if re.search(r"\d", pwd):    score += 1
    if re.search(r"[^A-Za-z0-9]", pwd): score += 1

    lowered = pwd.lower()
    stripped = re.sub(r"[^a-z]", "", lowered)
    weak_pattern = (
        lowered in _COMMON_PASSWORDS
        or stripped in _COMMON_PASSWORDS and len(pwd) < 16
        or len(set(pwd)) <= 3
        or bool(re.fullmatch(r"(.{1,3})\1{2,}", pwd))
        or _is_sequence(lowered)
    )
    if weak_pattern:
        score = min(score, 1)
    names = {5: "MUY FUERTE", 4: "FUERTE", 3: "MODERADA", 2: "DÉBIL", 1: "DÉBIL"}
    score = min(score, 5)
    return names.get(score, "DÉBIL"), score


def reused_groups(pairs: list[tuple[str, str]]) -> list[list[str]]:
    """[(servicio, contraseña)] → grupos de servicios que comparten la MISMA contraseña,
    del grupo más grande al más pequeño."""
    by_password: dict[str, list[str]] = {}
    for service, password in pairs:
        by_password.setdefault(password, []).append(service or "—")
    groups = [sorted(names, key=str.lower) for names in by_password.values() if len(names) > 1]
    return sorted(groups, key=lambda g: (-len(g), g[0].lower()))


def generate_password(length: int, pools: list[str]) -> str:
    """Contraseña aleatoria (azar criptográfico) que incluye AL MENOS un carácter de cada tipo
    elegido (antes podía salir, por ejemplo, sin ningún número aunque se pidieran números)."""
    pools = [p for p in pools if p] or [string.ascii_letters + string.digits]
    length = max(length, len(pools))
    alphabet = "".join(pools)
    chars = [secrets.choice(pool) for pool in pools]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    for i in range(len(chars) - 1, 0, -1):          # mezcla Fisher-Yates con azar criptográfico
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def _is_sequence(text: str) -> bool:
    """True si el texto es una secuencia ascendente o descendente (abcdef, 987654…)."""
    if len(text) < 6:
        return False
    steps = {ord(b) - ord(a) for a, b in zip(text, text[1:])}
    return steps in ({1}, {-1})
