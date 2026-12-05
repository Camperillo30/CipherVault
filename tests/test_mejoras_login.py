"""M4: reloj de confianza (R8), tiempo constante en el login (R11), credenciales dev (R12)."""
import json
import os
from datetime import datetime, timedelta

import Gestor_contrasenas_secure as gcs
from conftest import make_user


def test_atrasar_el_reloj_no_estira_el_plan(app, monkeypatch):
    user = make_user(app)
    expiry = (datetime.now() - timedelta(days=30)).strftime(gcs.SQL_DATETIME)   # venció hace 30 días
    with gcs.db() as conn:
        gcs.set_user_license(conn, "ana", "premium", datetime.now() - timedelta(days=30), "R1", "Wompi", "t", "1")
        gcs.remember_now(conn)                                  # la app ya vio la fecha real
        user = gcs.get_user_by_name(conn, "ana")
    assert gcs.compute_effective_version(user)[2] == "expired"

    class Pasado(datetime):                                     # el usuario atrasa el reloj 60 días
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) - timedelta(days=60)
    monkeypatch.setattr(gcs, "datetime", Pasado)
    assert gcs.compute_effective_version(user)[2] == "expired"   # sigue vencido
    with gcs.db() as conn:
        gcs.remember_now(conn)
        row = conn.execute("SELECT value FROM app_meta WHERE key='last_seen'").fetchone()
    assert row and gcs._parse_datetime(row[0]) > Pasado.now() + timedelta(days=59)
    assert expiry


def test_usuario_inexistente_cuesta_lo_mismo(app, monkeypatch):
    calls = []
    real = gcs._derive_vault_key
    monkeypatch.setattr(gcs, "_derive_vault_key", lambda p, s: calls.append(s) or real(p, s))
    app.entry_user = type("E", (), {"get": lambda self: "no-existe"})()
    app.entry_pass = type("E", (), {"get": lambda self: "cualquier-cosa-123"})()
    monkeypatch.setattr(gcs.messagebox, "showerror", lambda *a, **k: None)
    app._login()
    assert calls == [gcs._DUMMY_SALT]                            # se derivó igual que con un usuario real


def test_credenciales_dev_privadas(isolated_data, monkeypatch):
    monkeypatch.setattr(gcs, "DEV_CREDENTIALS_FILE", str(isolated_data / "dev.json"))
    gcs.DeveloperLicenseManager.save_dev_credentials("dev", "contraseña-dev-larga")
    assert gcs.DeveloperLicenseManager.get_dev_credentials() == ("dev", "contraseña-dev-larga")
    if os.name != "nt":
        assert oct(os.stat(isolated_data / "dev.json").st_mode & 0o777) == "0o600"
    # formato Windows (DPAPI simulado): se lee bien
    monkeypatch.setattr(gcs.cvx, "dpapi_unprotect", lambda b: b[::-1])
    (isolated_data / "dev.json").write_text(json.dumps(
        {"username": "dev", "password_dpapi": __import__("base64").b64encode("abc".encode()[::-1]).decode()}))
    assert gcs.DeveloperLicenseManager.get_dev_credentials() == ("dev", "abc")
