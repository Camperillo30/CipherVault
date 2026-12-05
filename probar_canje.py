"""Prueba rápida del servicio de activación de Make (sin abrir la app).

Uso (en la carpeta del proyecto, con tu .env configurado):
    python probar_canje.py                      # usa el código de prueba sembrado en Make
    python probar_canje.py CODIGO email@x.com   # prueba un código real

Comprueba: 1) que Make responde y la licencia viene firmada por el servidor (o, sin licencias
firmadas, que la firma anterior es válida) y 2) cómo responde para OTRO equipo (cada código
sirve en hasta 3). Ojo: cada corrida liga un "equipo falso" al código de prueba; para
reiniciarlo, vacía el campo `machine` del código de prueba en el Data Store de Make.
"""
import secrets
import sys

import Gestor_contrasenas_secure as g

LAM = g.LicenseActivationManager
code, email = (sys.argv[1], sys.argv[2]) if len(sys.argv) > 2 else ("ZZTEST12345678AB", "prueba@example.com")
wanted = LAM.code_hash(code, email)


def call(machine):
    nonce = secrets.token_hex(8)
    body = LAM._call_server({"v": 3, "code_hash": wanted, "machine": machine, "nonce": nonce})
    return body, nonce


try:
    machine = g.machine_id()
    body, nonce = call(machine)
    print("Respuesta equipo real :", body)
    if body.get("ok") is not True:
        sys.exit("FALLO: Make no aceptó el código (¿ya usado, o no existe en el Data Store?)")
    if g.LICENSE_PUBKEY:      # licencias firmadas (servidor_licencias/): se comprueba con la clave pública
        try:
            g.LicenseActivationManager._verify_token_response(body, wanted, machine, nonce)
            firma_ok = True
        except g.ActivationError:
            firma_ok = False
        print("Licencia firmada válida:", firma_ok)
    else:
        fields = {k: str(body.get(k, "")) for k in ("plan", "reference", "meses", "created_at")}
        expected = LAM.response_signature(wanted, machine, nonce, fields["plan"], fields["reference"],
                                          fields["meses"], fields["created_at"], g.ACTIVATION_SECRET)
        firma_ok = str(body.get("sig", "")).lower() == expected
        print("Firma válida          :", firma_ok)
    # Otro equipo: cada código sirve en hasta 3 equipos de la misma persona, así que aquí puede
    # salir "ok" (aún hay cupo) o "used" (ya está en el máximo). Ambas respuestas son correctas;
    # lo que NO debe pasar es que un identificador de equipo inválido reciba una licencia firmada.
    other, _ = call("equipo-falso-" + secrets.token_hex(4))
    if other.get("error") == "used":
        print("Otro equipo           : rechazado (el código ya está en su máximo de equipos) ✔")
        other_ok = True
    elif other.get("ok") is True:
        print("Otro equipo           : aceptado (el código permite hasta 3 equipos) ✔")
        other_ok = not other.get("token")          # identificador inválido: no debe venir firmado
        print("  Sin licencia firmada para un identificador inválido:", other_ok)
    else:
        print("Otro equipo           :", other)
        other_ok = False
    ok = firma_ok and other_ok
    print("\nRESULTADO:", "TODO BIEN ✅" if ok else "REVISAR ❌")
except g.ActivationError as exc:
    sys.exit(f"FALLO: {exc}")
