"""Recorre las pantallas que ahora viven en los módulos ui_* con planes de pago (las que la
prueba de humo general no abre en plan gratis), para comprobar que se dibujan sin errores."""
import tkinter as tk

import cv_sync as cvs
import Gestor_contrasenas_secure as gcs
from test_gui_smoke import add, register_and_login, ui  # noqa: F401  (fixture)


def _close_popups(app):
    app.root.update()
    for child in app.root.winfo_children():
        if isinstance(child, tk.Toplevel):
            child.destroy()


def test_pantallas_de_pago_y_equipo(ui, monkeypatch, tmp_path):
    app = ui
    register_and_login(app)
    add(app, "Banco", "ana", "Zq9#mLp2$vXr8&Kd")
    add(app, "Correo", "ana", "Zq9#mLp2$vXr8&Kd")
    monkeypatch.setattr(gcs, "get_features", lambda v: dict(gcs.VERSIONS["equipo"]))
    app.user_version = "equipo"
    monkeypatch.setattr(gcs.PwnedPasswords, "count", staticmethod(lambda pwd, timeout=8: 0))
    app._tab_security(); app.root.update()
    assert app._security_pwds and "Banco" in str(app._security_pwds)
    for screen in (app._tab_settings, app._show_plans_screen, app._show_license_info, app._tab_generator,
                   app._tab_list, app._tab_dashboard):
        screen(); _close_popups(app)
    # equipo: crear, ver informe, actividad y miembros
    folder = tmp_path / "Compartida"
    folder.mkdir()
    monkeypatch.setattr(gcs.filedialog, "askdirectory", lambda **k: str(folder))
    app.answers[:] = ["Mi Pyme"]
    monkeypatch.setattr(gcs.simpledialog, "askstring", lambda *a, **k: "Mi Pyme")
    app._team_create(); app.root.update()
    team = app._open_team()
    assert team and team.is_admin and not team.signature_pending and team.trust
    for screen in (app._tab_team, app._team_report, app._team_activity, app._team_members):
        screen(); _close_popups(app)
    # la lista confiable quedó guardada y se usa al volver a abrir
    assert app._team_trust()["roster"]["version"] >= 1
    assert cvs.TeamVault.open(team.path, app._team_keys()[0], app._team_trust()).rejected == 0
    # panel de desarrollador: sin modo dev solo muestra el aviso
    app._auto_dev_login(); _close_popups(app)
