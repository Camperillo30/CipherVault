"""M3: categoría y fortaleza cifradas (R6) — se guardan cifradas, se migran las antiguas al
entrar y sobreviven al cambio de contraseña maestra."""
import Gestor_contrasenas_secure as gcs
from test_gui_smoke import PW, NEW_PW, add, register_and_login, ui  # noqa: F401  (fixture)


def _raw(column):
    with gcs.db() as conn:
        return [r[0] for r in conn.execute(f"SELECT {column} FROM passwords ORDER BY id")]


def test_categoria_y_fortaleza_cifradas(ui):
    app = ui
    register_and_login(app)
    add(app, "Banco", "ana", "Zq9#mLp2$vXr8&Kd")
    assert all(v.startswith(gcs.ENC_PREFIX) for v in _raw("category") + _raw("strength"))
    app.selected_password_id = 1
    data = app._get_pwd_data()
    assert data["category"] == "General" and data["strength"] in ("FUERTE", "MUY FUERTE")
    assert app._strengths() == [data["strength"]]
    for tab in (app._tab_dashboard, app._tab_security, app._tab_list):
        tab(); app.root.update()
    values = app.tree.item(app.tree.get_children()[0])["values"]
    assert values[3] == data["strength"] and values[4] == "General"     # la tabla muestra texto, no enc1:
    # cambio de contraseña maestra: siguen legibles
    app.answers[:] = [PW, NEW_PW, NEW_PW]
    app._change_master_password()
    data = app._get_pwd_data()
    assert data["category"] == "General" and "ilegible" not in data["strength"]


def test_migra_categoria_en_claro_al_entrar(ui):
    app = ui
    register_and_login(app)
    vault = app.current_user["vault"]
    with gcs.db() as conn:   # fila con el formato anterior: categoría y fortaleza en claro
        conn.execute("INSERT INTO passwords(user_id,service,username,password_encrypted,strength,category) "
                     "VALUES(1,?,?,?,?,?)", (gcs.enc_text(vault, "Viejo"), gcs.enc_text(vault, "u"),
                                             vault.encrypt(b"clave-vieja-123").decode(), "DÉBIL", "Bancos"))
    app._logout()
    app.entry_user.delete(0, "end"); app.entry_user.insert(0, "ana")
    app.entry_pass.delete(0, "end"); app.entry_pass.insert(0, PW)
    app._login()
    assert _raw("category")[0].startswith(gcs.ENC_PREFIX) and "Bancos" not in str(_raw("category"))
    app.selected_password_id = 1
    assert app._get_pwd_data()["category"] == "Bancos"
