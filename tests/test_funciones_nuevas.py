"""M7: generador (clases garantizadas y frases), contraseñas reutilizadas, historial de
versiones, tema claro/letra grande (contraste WCAG), aviso de versión nueva y JSON de Bitwarden."""
import json
import re
import string

import cv_extras as cvx
import cv_frases as cvf
import Gestor_contrasenas_secure as gcs
from test_gui_smoke import PW, NEW_PW, add, register_and_login, ui  # noqa: F401  (fixture)


def test_generador_incluye_todos_los_tipos_pedidos():
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits, string.punctuation]
    for _ in range(300):
        pwd = gcs.generate_password(8, pools)
        assert len(pwd) == 8 and all(any(c in pool for c in pwd) for pool in pools)
    assert len({gcs.generate_password(16, pools) for _ in range(200)}) == 200   # no se repiten


def test_frases_de_contrasena():
    assert len(cvf.WORDS) >= 1300 and all(re.fullmatch(r"[a-z]{3,10}", w) for w in cvf.WORDS)
    phrase = cvf.passphrase(5)
    parts = phrase.split("-")
    assert len(parts) == 5 and any(c.isdigit() for c in phrase) and any(c.isupper() for c in phrase)
    assert cvf.entropy_bits(5) > 55 and len({cvf.passphrase(5) for _ in range(200)}) == 200


def test_grupos_de_contrasenas_reutilizadas():
    pairs = [("Gmail", "a1"), ("Banco", "a1"), ("Netflix", "b2"), ("Spotify", "a1"), ("X", "b2"), ("Y", "c")]
    assert gcs.reused_groups(pairs) == [["Banco", "Gmail", "Spotify"], ["Netflix", "X"]]


def _contrast(a, b):
    def lum(h):
        r, g, b_ = (int(h[i:i + 2], 16) / 255 for i in (1, 3, 5))
        f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4  # noqa: E731
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b_)
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_tema_claro_cumple_contraste_wcag():
    light = gcs.THEMES["light"]
    for fg in ("text", "muted", "primary", "success", "warning", "danger", "secondary"):
        for bg in ("bg", "card"):
            assert _contrast(light[fg], light[bg]) >= 4.5, (fg, bg, round(_contrast(light[fg], light[bg]), 2))
    dark = gcs.THEMES["dark"]
    for fg in ("text", "muted"):
        assert _contrast(dark[fg], dark["card"]) >= 4.5


def test_historial_de_versiones(ui):
    app = ui
    register_and_login(app)
    add(app, "Banco", "ana", "primera-clave-123!")
    with gcs.db() as conn:
        for new in ("segunda-clave-456!", "tercera-clave-789!"):
            app._remember_old_password(conn, 1, new)
            conn.execute("UPDATE passwords SET password_encrypted=? WHERE id=1",
                         (app.current_user["vault"].encrypt(new.encode()).decode(),))
    assert [p for _, p in app._password_history(1)] == ["segunda-clave-456!", "primera-clave-123!"]
    app.answers[:] = [PW, NEW_PW, NEW_PW]
    app._change_master_password()                         # sigue legible con la clave nueva
    assert [p for _, p in app._password_history(1)] == ["segunda-clave-456!", "primera-clave-123!"]
    with gcs.db() as conn:
        assert "primera" not in str(conn.execute("SELECT * FROM password_history").fetchall())
    app.selected_password_id = 1
    app._show_password_history(1, "Banco"); app.root.update()
    app._delete_password()
    with gcs.db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM password_history").fetchone()[0] == 0


def test_cambiar_tema_y_letra_redibuja(ui):
    app = ui
    register_and_login(app)
    app._tab_settings(); app.root.update()
    app.settings_theme.set("Claro"); app.settings_font.set("Grande")
    app._save_settings(); app.root.update()
    assert gcs.C["bg"] == gcs.THEMES["light"]["bg"] and app.config["font_scale"] == "Grande"
    assert abs(app.ui_scale / app._base_ui_scale - 1.15) < 1e-9
    for tab in (app._tab_dashboard, app._tab_generator, app._tab_list, app._tab_security):
        tab(); app.root.update()
    app._reset_settings()
    assert gcs.C["bg"] == gcs.THEMES["dark"]["bg"]


def test_generador_modo_frase_en_la_app(ui):
    app = ui
    register_and_login(app)
    app._tab_generator()
    app.gen_mode.set("phrase"); app.gen_words.set(9)
    app._do_generate()
    assert len(app.gen_result.get().split("-")) == 5          # plan gratis: máximo 5 palabras
    app.gen_mode.set("password"); app._do_generate()
    assert len(app.gen_result.get()) == app.gen_len.get()


def _textos(widget):
    return [w.cget("text") for w in widget.winfo_children()]


def _boton(widget, texto):
    return next(w for w in widget.winfo_children() if w.cget("text") == texto)


def test_aviso_de_version_nueva_con_franja(ui, monkeypatch):
    app = ui
    register_and_login(app)
    abiertos, consultas = [], []
    monkeypatch.setattr(app, "_run_background", lambda func, done: done(func(), None))
    monkeypatch.setattr(gcs.webbrowser, "open", lambda url, *a, **k: abiertos.append(url))

    def github(repo):
        consultas.append(repo)
        return {"version": "9.0.0", "url": "", "prerelease": False}
    monkeypatch.setattr(cvx, "latest_release", github)

    app._check_updates()
    assert app.update_banner is not None and app.update_banner.winfo_exists()
    assert any("9.0.0" in t for t in _textos(app.update_banner))
    _boton(app.update_banner, "Descargar").invoke()
    assert abiertos == [gcs.DOWNLOAD_PAGE_URL]

    # Se recuerda: al volver al panel sale otra vez, sin consultar de nuevo GitHub ese día.
    app._show_main()
    assert app.update_banner is not None and app.update_banner.winfo_exists()
    app._check_updates()
    assert len(consultas) == 1

    # Al cerrarla no vuelve para esa versión...
    _boton(app.update_banner, "✕").invoke()
    assert app.update_banner is None and app.config["update_dismissed"] == "9.0.0"
    app._show_main()
    assert app.update_banner is None

    # ...pero sí para la siguiente.
    monkeypatch.setattr(cvx, "latest_release", lambda repo: {"version": "9.1.0", "url": "", "prerelease": False})
    app._check_updates(force=True)
    assert any("9.1.0" in t for t in _textos(app.update_banner))

    # Si GitHub ya no tiene nada más nuevo, la olvida; y con la opción apagada no sale nada.
    monkeypatch.setattr(cvx, "latest_release", lambda repo: {"version": gcs.APP_VERSION, "url": "", "prerelease": False})
    app._check_updates(force=True)
    app._show_main()
    assert app.update_banner is None
    assert cvx.is_newer("3.10.0", "3.3.2") and not cvx.is_newer("3.3.2", "3.3.2")


def test_sin_internet_o_version_de_prueba_no_hay_franja(ui, monkeypatch):
    app = ui
    register_and_login(app)
    monkeypatch.setattr(app, "_run_background", lambda func, done: done(None, OSError("sin red")))
    app._check_updates(force=True)
    assert app.update_banner is None
    monkeypatch.setattr(app, "_run_background", lambda func, done: done(func(), None))
    monkeypatch.setattr(cvx, "latest_release", lambda repo: {"version": "9.0.0-beta", "url": "", "prerelease": True})
    app._check_updates(force=True)
    assert app.update_banner is None
    monkeypatch.setattr(cvx, "latest_release", lambda repo: {"version": "9.0.0", "url": "", "prerelease": False})
    app.config["check_updates"] = False
    app._check_updates(force=False)
    app._show_main()
    assert app.update_banner is None


def test_repo_invalido_no_consulta_nada():
    assert cvx.latest_release("no es un repo") is None


BITWARDEN_JSON = {
    "encrypted": False,
    "folders": [{"id": "f1", "name": "Trabajo"}],
    "items": [
        {"type": 1, "name": "Slack", "folderId": "f1", "notes": "nota",
         "login": {"username": "ana", "password": "clave-slack-1", "totp": "JBSWY3DPEHPK3PXP",
                   "uris": [{"uri": "https://slack.com"}]}},
        {"type": 2, "name": "Nota segura", "notes": "x"},
        {"type": 1, "name": "Sin clave", "login": {"username": "x"}},
    ],
}


def test_importar_json_de_bitwarden(ui, tmp_path):
    records, skipped = cvx.parse_bitwarden_json(json.dumps(BITWARDEN_JSON))
    assert skipped == 2 and records[0]["category"] == "Trabajo" and records[0]["url"] == "https://slack.com"
    try:
        cvx.parse_bitwarden_json(json.dumps({"encrypted": True, "items": []}))
        raise AssertionError("debía rechazar la exportación cifrada")
    except ValueError:
        pass
    app = ui
    register_and_login(app)
    path = tmp_path / "bitwarden.json"
    path.write_text(json.dumps(BITWARDEN_JSON), encoding="utf-8")
    app._import_vault(str(path))
    assert not path.exists()                                  # se ofreció borrarlo y se aceptó
    app.selected_password_id = 1
    data = app._get_pwd_data()
    assert data["service"] == "Slack" and data["totp"] == "JBSWY3DPEHPK3PXP"


def test_actualizar_ahora_desde_la_franja(ui, monkeypatch, tmp_path):
    app, cva = ui, gcs.cva
    register_and_login(app)
    inst = cva.Instalador("9.0.0", "https://example.invalid", "0" * 64, 10)
    lanzados, cerrada, respuestas = [], [], [False, True]
    monkeypatch.setattr(app, "_run_background", lambda func, done: done(func(), None))
    monkeypatch.setattr(cvx, "latest_release", lambda repo: {"version": "9.0.0", "url": "", "prerelease": False})
    monkeypatch.setattr(cva, "puede_actualizarse", lambda: True)
    monkeypatch.setattr(cva, "buscar_instalador", lambda *a: inst)
    monkeypatch.setattr(cva, "descargar", lambda i, nombre, avance: tmp_path / nombre)
    monkeypatch.setattr(cva, "lanzar_instalador", lambda ruta, sha: lanzados.append((ruta, sha)))
    monkeypatch.setattr(gcs.messagebox, "askyesno", lambda *a, **k: respuestas.pop(0))
    app._check_updates(force=True)
    boton = _boton(app.update_banner, "Actualizar ahora")
    with monkeypatch.context() as m:
        m.setattr(app.root, "destroy", lambda: cerrada.append(True))
        boton.invoke()                                   # descarga y pregunta: «No»
        assert not lanzados and not cerrada
        app._show_main()                                 # la franja nueva recuerda la descarga
        _boton(app.update_banner, "Instalar y reiniciar").invoke()
    assert lanzados == [(tmp_path / "CipherVault-Setup.exe", inst.sha256)] and cerrada == [True]


def test_si_la_actualizacion_falla_ofrece_la_web(ui, monkeypatch):
    app, cva = ui, gcs.cva
    register_and_login(app)
    abiertos = []
    monkeypatch.setattr(app, "_run_background", lambda func, done: done(None, OSError("sin red")))
    monkeypatch.setattr(gcs.webbrowser, "open", lambda url, *a, **k: abiertos.append(url))
    monkeypatch.setattr(gcs.messagebox, "askyesno", lambda *a, **k: True)
    monkeypatch.setattr(cva, "puede_actualizarse", lambda: True)
    app._update_now()
    assert abiertos == [gcs.DOWNLOAD_PAGE_URL] and app._update_progress is None
