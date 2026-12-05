"""Genera el par de claves Ed25519 de las licencias de CipherVault (una sola vez).

    python servidor_licencias/generar_claves.py

  · La clave PRIVADA se guarda en servidor_licencias/CLAVE_PRIVADA_NO_SUBIR.txt (ignorada por
    git). Pégala como secreto PRIVATE_KEY del Worker y guárdala en un lugar seguro (por
    ejemplo, dentro de CipherVault). Si se pierde, hay que generar otra y publicar una versión
    nueva de la app; si se filtra, cualquiera podría fabricar licencias.
  · La clave PÚBLICA se imprime: va en CIPHERVAULT_LICENSE_PUBKEY del .env y en el secreto de
    GitHub del mismo nombre. No es secreta.
"""
import base64
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

OUT = Path(__file__).with_name("CLAVE_PRIVADA_NO_SUBIR.txt")


def main() -> int:
    if OUT.exists() and "--forzar" not in sys.argv:
        print(f"Ya existe {OUT.name}. Si de verdad quieres otra clave: --forzar")
        return 1
    private = Ed25519PrivateKey.generate()
    pkcs8 = private.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    make_secret = secrets.token_urlsafe(36)
    OUT.write_text("PRIVATE_KEY (secreto del Worker):\n" + base64.b64encode(pkcs8).decode() +
                   "\n\nMAKE_SECRET (secreto del Worker y cabecera de Make):\n" + make_secret + "\n",
                   encoding="utf-8")
    print("CIPHERVAULT_LICENSE_PUBKEY=" + base64.b64encode(public).decode())
    print(f"Clave privada y secreto de Make guardados en {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
