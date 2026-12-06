"""M5 (N1): licencias firmadas con Ed25519. El "servidor" de prueba firma igual que
servidor_licencias/worker.js (mismo texto canónico; la compatibilidad real con el Worker se
prueba en test_worker_node)."""
import base64
import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import cv_licencia as cvl
import Gestor_contrasenas_secure as gcs
from conftest import make_user
from test_ciphervault import CODE, FakeMake



class _Lam:
    """Siempre la clase ACTUAL (otra prueba recarga el módulo con importlib.reload)."""
    def __getattr__(self, name):
        return getattr(gcs.LicenseActivationManager, name)


LAM = _Lam()
ROOT = Path(__file__).resolve().parent.parent


def _keys():
    key = Ed25519PrivateKey.generate()
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,
                                                         serialization.PublicFormat.Raw)).decode()
    return key, pub


class SignedMake(FakeMake):
    """Make + servidor de firma: agrega token/tsig a la respuesta y quita el HMAC."""

    def __init__(self, key):
        super().__init__()
        self.key = key

    def __call__(self, payload):
        out = super().__call__(payload)
        if out.get("ok"):
            fields = {"v": 1, "code_hash": payload["code_hash"], "machine": payload["machine"],
                      "nonce": payload["nonce"], "plan": out["plan"], "reference": out["reference"],
                      "meses": str(out["meses"]), "created_at": out["created_at"],
                      "issued_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            data = cvl.canonical(fields)
            out = {"ok": True, "token": base64.b64encode(data).decode(),
                   "tsig": base64.b64encode(self.key.sign(data)).decode()}
        return out


@pytest.fixture
def signed(monkeypatch):
    key, pub = _keys()
    server = SignedMake(key)
    monkeypatch.setattr(gcs.LicenseActivationManager, "_call_server", staticmethod(server))
    monkeypatch.setattr(gcs, "machine_id", lambda: "equipo-A")
    monkeypatch.setattr(gcs, "LICENSE_PUBKEY", pub)
    monkeypatch.setattr(gcs, "ACTIVATION_SECRET", "")      # el .exe ya no necesita el secreto
    return server


def _user():
    with gcs.db() as conn:
        return gcs.get_user_by_name(conn, "ana")


def test_canje_firmado_activa_el_plan(app, signed):
    signed.add(plan="premium", meses="1")
    make_user(app)
    res = LAM.redeem(CODE, "ana", "ana@example.com")
    assert res["plan"] == "premium" and not res["already"]
    plan, expiry, status = gcs.compute_effective_version(_user())
    assert (plan, status) == ("premium", "ok")
    assert len(cvl.load_list(_user()["license_token"])) == 1


def test_editar_la_base_no_da_plan(app, signed):
    make_user(app)
    far = (datetime.now() + timedelta(days=3650)).strftime(gcs.SQL_DATETIME)
    with gcs.db() as conn:   # lo que haría alguien que extrajo el secreto: plan + sello "válido"
        user = gcs.get_user_by_name(conn, "ana")
        seal = gcs.license_seal(user["id"], "premium", far, user["vault_salt"])
        conn.execute("UPDATE users SET version='premium', license_expiry=?, license_seal=? WHERE id=?",
                     (far, seal, user["id"]))
    assert gcs.compute_effective_version(_user())[:3:2] == ("free", "tampered")


def test_token_falsificado_o_de_otro_equipo_no_sirve(app, signed, monkeypatch):
    signed.add(plan="premium", meses="12")
    make_user(app)
    LAM.redeem(CODE, "ana", "ana@example.com")
    good = cvl.load_list(_user()["license_token"])
    # 1) firmado con OTRA clave (la de un falsificador)
    other, _ = _keys()
    fields = json.loads(base64.b64decode(good[0]["t"]))
    fields["meses"] = "1200"
    data = cvl.canonical(fields)
    forged = [{"t": base64.b64encode(data).decode(), "s": base64.b64encode(other.sign(data)).decode()}]
    with gcs.db() as conn:
        conn.execute("UPDATE users SET license_token=?", (json.dumps(forged),))
    assert gcs.compute_effective_version(_user())[2] == "tampered"
    # 2) token auténtico copiado a otro PC
    with gcs.db() as conn:
        conn.execute("UPDATE users SET license_token=?", (json.dumps(good),))
    assert gcs.compute_effective_version(_user())[0] == "premium"
    monkeypatch.setattr(gcs, "machine_id", lambda: "equipo-B")
    assert gcs.compute_effective_version(_user())[2] == "tampered"


def test_respuesta_repetida_o_de_otra_solicitud_se_rechaza(app, signed, monkeypatch):
    signed.add(plan="premium")
    make_user(app)
    captured = {}
    real = signed.__call__

    def replay(payload):
        if "out" not in captured:
            captured["out"] = real(payload)
        return captured["out"]                   # siempre la primera respuesta (nonce viejo)
    monkeypatch.setattr(gcs.LicenseActivationManager, "_call_server", staticmethod(replay))
    LAM.redeem(CODE, "ana", "ana@example.com")
    with pytest.raises(gcs.ActivationError):
        LAM._verify(LAM.code_hash(CODE, "ana@example.com"))


def test_compras_seguidas_suman_tiempo(app, signed):
    signed.add(plan="premium", meses="1", ref="R1")
    signed.add(plan="premium", meses="1", ref="R2", code="ZZZZ-YYYY-XXXX-WWWW")
    make_user(app)
    LAM.redeem(CODE, "ana", "ana@example.com")
    LAM.redeem("ZZZZ-YYYY-XXXX-WWWW", "ana", "ana@example.com")
    _, expiry, status = gcs.compute_effective_version(_user())
    days = (gcs._parse_datetime(expiry) - datetime.now()).days
    assert status == "ok" and 58 <= days <= 60


def test_reparacion_recupera_la_licencia(app, signed):
    signed.add(plan="premium", meses="1")
    make_user(app)
    LAM.redeem(CODE, "ana", "ana@example.com")
    with gcs.db() as conn:          # base dañada: se perdió el token pero queda el activation_hash
        conn.execute("UPDATE users SET license_token=NULL")
    assert gcs.compute_effective_version(_user())[2] == "tampered"
    assert LAM.repair(_user()["id"])["plan"] == "premium"
    assert gcs.compute_effective_version(_user())[2] == "ok"


def test_sin_clave_publica_sigue_el_sistema_anterior(app, monkeypatch):
    server = FakeMake()
    monkeypatch.setattr(gcs.LicenseActivationManager, "_call_server", staticmethod(server))
    monkeypatch.setattr(gcs, "machine_id", lambda: "equipo-A")
    server.add(plan="premium")
    make_user(app)
    assert gcs.LICENSE_PUBKEY == ""
    assert LAM.redeem(CODE, "ana", "ana@example.com")["plan"] == "premium"
    assert gcs.compute_effective_version(_user())[0] == "premium"


@pytest.mark.skipif(shutil.which("node") is None, reason="sin Node.js")
def test_worker_node_firma_compatible():
    """Ejecuta el worker.js REAL con Node y comprueba su firma con cv_licencia."""
    key, pub = _keys()
    pk8 = base64.b64encode(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption())).decode()
    out = subprocess.run(["node", str(ROOT / "servidor_licencias" / "prueba_worker.mjs"), pk8],
                         capture_output=True, text=True, timeout=60, check=True)
    result = json.loads(out.stdout)
    assert result["ok"][0] == 200 and result["sinAuth"][0] == 401 and result["authMala"][0] == 401
    assert result["planMalo"][0] == 400 and result["get"][0] == 405
    fields = cvl.verify_token(pub, {"t": result["ok"][1]["token"], "s": result["ok"][1]["tsig"]})
    assert fields["reference"] == "REF-ñ-1" and fields["meses"] == "1"
    issued = cvl.parse_datetime(fields["issued_at"])                   # UTC → hora local
    assert fields["issued_at"].endswith("Z") and abs((issued - datetime.now()).total_seconds()) < 120


def test_clave_publica_mal_copiada_se_limpia():
    """El secreto de GitHub de la v3.4.1 traía el nombre pegado adelante; eso no debe romper las licencias."""
    import cv_licencia as cvl

    buena = "Owrf543VbtYkqjOniE1MWPl/G9YT5u6L4UQ6Wadg+ow="
    variantes = [
        buena,
        f"CIPHERVAULT_LICENSE_PUBKEY={buena}",
        f"CIPHERVAULT_LICENSE_PUBKEY = {buena}",
        f'"{buena}"',
        f"  '{buena}'\n",
        f'CIPHERVAULT_LICENSE_PUBKEY="{buena}"',
        buena[:20] + "\n" + buena[20:],
    ]
    for v in variantes:
        assert cvl.normalize_public_key(v) == buena, v
        assert cvl.is_valid_public_key(v), v


def test_clave_publica_invalida_se_rechaza():
    import cv_licencia as cvl

    for mala in ["", "abc", "CIPHERVAULT_LICENSE_PUBKEY=", "Owrf543VbtYkqjOniE1MWPl/G9YT5u6L4UQ6Wadg", "x" * 60]:
        assert not cvl.is_valid_public_key(mala), mala
