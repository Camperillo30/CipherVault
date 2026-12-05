"""M3: migraciones numeradas (R7) y respaldos con retención (R2)."""
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

import Gestor_contrasenas_secure as gcs
from test_gui_smoke import PW, add, register_and_login, ui  # noqa: F401  (fixture)


def test_migraciones_numeradas(app):
    with gcs.db() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == gcs.SCHEMA_VERSION
        cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
        assert {"license_token", "team_trust"} <= cols
        conn.execute("SELECT * FROM password_history").fetchall()
        # volver a aplicar no hace nada (idempotente)
        assert gcs.apply_migrations(conn) == gcs.SCHEMA_VERSION


def test_base_antigua_sin_version_se_migra(isolated_data):
    # base "de antes": esquema v1 sin user_version
    with sqlite3.connect(gcs.DB_FILE) as conn:
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, "
                     "password_hash TEXT NOT NULL, master_key TEXT NOT NULL)")
        conn.execute("INSERT INTO users(username,password_hash,master_key) VALUES('viejo','x','x')")
    app = gcs.CipherVaultApp.__new__(gcs.CipherVaultApp)
    app._ensure_db()
    with gcs.db() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == gcs.SCHEMA_VERSION
        assert conn.execute("SELECT username FROM users").fetchone()[0] == "viejo"   # sin perder datos


def test_base_de_version_mas_nueva_no_se_toca(isolated_data):
    with sqlite3.connect(gcs.DB_FILE) as conn:
        conn.execute("PRAGMA user_version = 99")
    app = gcs.CipherVaultApp.__new__(gcs.CipherVaultApp)
    app._ensure_db()
    with gcs.db() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 99


def test_politica_de_retencion():
    now = datetime(2026, 12, 4, 12)
    autos = [(now - timedelta(hours=h), "auto", Path(f"a{h}")) for h in range(0, 24 * 10)]
    safety = [(now - timedelta(minutes=m), "seguro", Path(f"s{m}")) for m in range(8)]
    keep = gcs.backups_to_keep(sorted(autos + safety))
    kept_autos = [p for p in keep if p.name.startswith("a")]
    assert all(Path(f"a{h}") in keep for h in range(24))           # últimas 24 horas
    days = {(now - timedelta(hours=int(p.name[1:]))).date() for p in kept_autos}
    assert len(days) >= 7                                           # y al menos 7 días distintos
    assert len(kept_autos) <= 24 + 7
    assert sum(p.name.startswith("s") for p in keep) == gcs.BACKUP_KEEP_SAFETY


def test_respaldo_por_hora_y_copia_antes_de_borrar(ui, monkeypatch):
    app = ui
    register_and_login(app)
    monkeypatch.setattr(gcs, "get_features", lambda v: dict(gcs.VERSIONS["premium"]))
    backups = Path(gcs.DATA_PATH) / "backups"
    add(app, "A", "u", "Zq9#mLp2$vXr8&Kd")
    add(app, "B", "u", "Zq9#mLp2$vXr8&Kd")
    add(app, "C", "u", "Zq9#mLp2$vXr8&Kd")
    assert len(list(backups.glob("*_auto.db"))) == 1                # uno por hora, no uno por cambio
    app.selected_password_id = 1
    app._delete_password()
    safety = list(backups.glob("*_seguro.db"))
    assert len(safety) == 1
    with sqlite3.connect(safety[0]) as conn:                        # la copia tiene la entrada borrada
        assert conn.execute("SELECT COUNT(*) FROM passwords").fetchone()[0] == 3
