"""
ui_autoescritura.py – Auto-escritura con atajo de teclado y desbloqueo con Windows Hello.

Parte de la interfaz de CipherVault separada del archivo principal (paso 2 de
docs/ARQUITECTURA.md). Es un "mixin": CipherVaultApp hereda estos métodos, así que se usan
igual que antes (self._tab_team(), self._sync_now()...).

Todo lo del módulo principal se usa como g.<nombre> y se busca en el momento de usarlo, así
que la configuración, las pruebas y los cambios en tiempo de ejecución siguen funcionando igual.

© 2026 S.C.A Solutions - CipherVault. Todos los derechos reservados.
"""
from __future__ import annotations

import sys

# El módulo principal (también si se ejecuta directamente como script).
g = sys.modules.get("Gestor_contrasenas_secure") or sys.modules["__main__"]


class AutoescrituraHelloMixin:
    # ─────────────────────────────────────────
    #  AUTO-ESCRITURA (Ctrl + Alt + A en Windows, Ctrl + Option + A en Mac)
    # ─────────────────────────────────────────
    def _start_autotype(self):
        """Registra el atajo global si está activado en la configuración (solo Windows)."""
        if not hasattr(self, "_hotkey"):
            self._hotkey = g.cvx.HotkeyListener()
        if not g.cvx.autotype_supported():
            return
        if self.config.get("autotype_enabled", True):
            if not self._hotkey.start():
                g.log.warning("Auto-escritura desactivada: %s", self._hotkey.error)
        else:
            self._hotkey.stop()
        if not getattr(self, "_hotkey_polling", False):
            self._hotkey_polling = True
            self.root.after(150, self._poll_hotkey)

    def _poll_hotkey(self):
        try:
            event = self._hotkey.poll()
            if event:
                self._on_autotype(*event)
        finally:
            self.root.after(150, self._poll_hotkey)

    def _autotype_entries(self) -> list[dict]:
        vault = self.current_user["vault"]
        with g.db() as conn:
            rows = conn.execute("SELECT id, service, username, url FROM passwords WHERE user_id=?",
                                (self.current_user["id"],)).fetchall()
        entries = [{"id": pid, "service": g.dec_text(vault, svc), "username": g.dec_text(vault, uname),
                    "url": g.dec_text(vault, url)} for pid, svc, uname, url in rows]
        if self._team_path():
            team = self._open_team(quiet=True)
            if team:
                entries += [{"id": f"t:{e['uid']}", "service": f"{e['service']} (equipo)",
                             "username": e["username"], "url": e["url"]} for e in team.entries]
        return entries

    def _credentials_for(self, entry_id) -> tuple[str, str, str] | None:
        """(usuario, contraseña, clave 2FA) de una entrada personal (id numérico) o del
        equipo ("t:<uid>")."""
        if isinstance(entry_id, str) and entry_id.startswith("t:"):
            team = getattr(self, "_team", None) or self._open_team(quiet=True)
            entry = next((e for e in (team.entries if team else []) if e["uid"] == entry_id[2:]), None)
            return (entry["username"], entry["password"], entry["totp"]) if entry else None
        vault = self.current_user["vault"]
        with g.db() as conn:
            row = conn.execute("SELECT username, password_encrypted, totp FROM passwords WHERE id=? AND user_id=?",
                               (int(entry_id), self.current_user["id"])).fetchone()
        if not row:
            return None
        try:
            return (g.dec_text(vault, row[0]), vault.decrypt(row[1].encode("utf-8")).decode("utf-8"),
                    g.dec_text(vault, row[2]))
        except (g.InvalidToken, UnicodeDecodeError):
            return None

    def _on_autotype(self, hwnd: int, title: str):
        """Se pulsó el atajo (Ctrl+Alt+A / Ctrl+Option+A) sobre la ventana `title`: busca la
        contraseña que corresponde y la escribe. Si hay varias, deja elegir; si la sesión está bloqueada, solo avisa."""
        if title.startswith("🔒 CipherVault"):
            return
        if not self.current_user:
            self._toast("CipherVault está bloqueado. Inicia sesión y vuelve a pulsar "
                        f"{g.cvx.AUTOTYPE_HOTKEY_LABEL}.")
            return
        entries = self._autotype_entries()
        is_browser = g.cvx.is_browser_window(hwnd) or g.cvx.title_looks_like_browser(title)
        if is_browser:
            # Navegador: SOLO cuenta la dirección real de la pestaña. El título lo escribe la
            # página, así que una página falsa puede copiarlo; si no se puede leer la dirección
            # no se escribe nada (antes se caía al título y se podía escribir en una página falsa).
            page_url = g.cvx.browser_url(hwnd)
            if not (page_url and g.cvx._page_host(page_url)):
                self._toast("No pude leer la dirección de esta página, así que no escribo la contraseña "
                            "(protección contra páginas falsas). Cópiala desde CipherVault.")
                g.log.info("Auto-escritura cancelada: navegador sin dirección legible")
                return
            matches = g.cvx.match_entries_by_url(page_url, entries)
            where = g.cvx._page_host(page_url)
            by_title = False
        else:
            matches = g.cvx.match_entries(title, entries)
            where = title[:60]
            by_title = True
        if not matches:
            self._toast(f"No hay ninguna contraseña para «{where}».\n"
                        "Guárdala con la página web del sitio (o el nombre del sitio) para usar el atajo.")
            return
        if len(matches) == 1 and not by_title:
            self._autotype_entry(matches[0]["id"], hwnd)
            return
        # Por título (programas de escritorio) siempre se confirma, aunque haya una sola cuenta.
        self._autotype_chooser(matches[:12], hwnd, title)

    def _autotype_chooser(self, matches: list[dict], hwnd: int, title: str):
        win = g.tk.Toplevel(self.root)
        win.title("¿Qué cuenta?")
        win.configure(bg=g.C["bg"])
        win.attributes("-topmost", True)
        self._set_popup_geometry(win, 460, 140 + 44 * len(matches))
        self._label(win, "¿Qué cuenta quieres escribir?", font_size=13, bold=True).pack(pady=(16, 2))
        self._label(win, title[:70], color=g.C["muted"], font_size=9).pack(pady=(0, 10))
        for entry in matches:
            text = f"{entry['service']} — {entry['username'] or '(sin usuario)'}"

            def pick(pid=entry["id"]):
                win.destroy()
                self.root.after(150, lambda: self._autotype_entry(pid, hwnd))
            self._btn(win, text, pick).pack(fill="x", padx=30, pady=3)
        self._btn(win, "Cancelar", win.destroy).pack(pady=10)
        win.focus_force()

    def _autotype_entry(self, password_id: int, hwnd: int):
        if not self.current_user:
            return
        creds = self._credentials_for(password_id)
        if not creds:
            self._toast("No se pudo descifrar esa contraseña.")
            return
        username, password, _totp = creds
        g.cvx.focus_window(hwnd)
        press_enter = bool(self.config.get("autotype_enter", False))

        def done(_result, error):
            if error and g.sys.platform == "darwin":
                g.log.warning("Auto-escritura falló: %s", error)
                self._toast("macOS no dejó escribir: da permiso a CipherVault en Ajustes del Sistema → "
                            "Privacidad y seguridad → Accesibilidad, y vuelve a abrir la app.")
            elif error:
                g.log.warning("Auto-escritura falló: %s", error)
                self._toast("Windows no dejó escribir en esa ventana (si es un programa abierto como "
                            "administrador, abre CipherVault también como administrador).")
        self._run_background(lambda: g.cvx.type_login(username, password, press_enter), done)

    # ─────────────────────────────────────────
    #  WINDOWS HELLO
    # ─────────────────────────────────────────
    @staticmethod
    def _hello_users() -> list[str]:
        if not g.IS_WINDOWS:
            return []
        try:
            with g.db() as conn:
                return [r[0] for r in conn.execute(
                    "SELECT username FROM users WHERE hello_wrapped IS NOT NULL AND hello_wrapped <> ''")]
        except g.sqlite3.Error:
            return []

    def _enable_hello(self):
        """Activa el desbloqueo con Windows Hello para la cuenta abierta."""
        if not self._ask_master():
            return
        username = self.current_user["username"]
        key = self.current_user.get("vault_key")
        if not key:
            g.messagebox.showerror("Windows Hello", "Cierra sesión y vuelve a entrar con tu contraseña maestra.")
            return

        def enroll():
            if not g.cvx.hello_available():
                raise g.cvx.HelloError("Este equipo no tiene Windows Hello configurado (huella, rostro o PIN). "
                                     "Actívalo en Configuración de Windows → Cuentas → Opciones de inicio de sesión.")
            challenge = g.os.urandom(32)
            signature = g.cvx.hello_sign(username, challenge, create=True)
            return g._b64(challenge), g.cvx.hello_wrap_key(key, signature)

        def done(result, error):
            if error:
                g.messagebox.showerror("Windows Hello", str(error) if isinstance(error, g.cvx.HelloError)
                                     else "No se pudo activar Windows Hello. Revisa el archivo de registro.")
                if not isinstance(error, g.cvx.HelloError):
                    g.log.error("Fallo al activar Windows Hello", exc_info=error)
                return
            challenge, wrapped = result
            with g.db() as conn:
                conn.execute("UPDATE users SET hello_challenge=?, hello_wrapped=? WHERE id=?",
                             (challenge, wrapped, self.current_user["id"]))
            g.log.info("Windows Hello activado para %s", username)
            g.messagebox.showinfo("✅ Windows Hello activado",
                                "Desde ahora puedes entrar con tu huella, rostro o PIN de Windows.\n\n"
                                "Tu contraseña maestra sigue funcionando: no la olvides.")
            self._tab_settings()
        self._toast("Sigue las instrucciones de Windows Hello…", 3)
        self._run_background(enroll, done)

    def _disable_hello(self):
        username = self.current_user["username"]
        with g.db() as conn:
            conn.execute("UPDATE users SET hello_challenge=NULL, hello_wrapped=NULL WHERE id=?",
                         (self.current_user["id"],))
        self._run_background(lambda: g.cvx.hello_delete(username), lambda *_: None)
        g.messagebox.showinfo("Windows Hello", "Windows Hello quedó desactivado para esta cuenta.")
        self._tab_settings()

    def _login_hello(self):
        """Inicia sesión con Windows Hello en lugar de la contraseña maestra."""
        uname = self.entry_user.get().strip()
        hello_users = self._hello_users()
        if not uname and len(hello_users) == 1:
            uname = hello_users[0]
        if not uname:
            g.messagebox.showinfo("Windows Hello", "Escribe tu usuario y vuelve a pulsar «Entrar con Windows Hello».")
            return
        remaining = self._lock_remaining(uname)
        if remaining:
            g.messagebox.showerror("Espera un momento", f"Demasiados intentos. Intenta de nuevo en {remaining} segundos.")
            return
        with g.db() as conn:
            user = g.get_user_by_name(conn, uname)
        if not user or not user.get("hello_wrapped") or not user.get("hello_challenge"):
            g.messagebox.showinfo("Windows Hello", "Esa cuenta no tiene Windows Hello activado. Entra con tu "
                                                 "contraseña maestra y actívalo en Configuración.")
            return
        challenge = g.base64.urlsafe_b64decode(user["hello_challenge"].encode("ascii"))

        def unlock():
            signature = g.cvx.hello_sign(user["username"], challenge)
            return g.cvx.hello_unwrap_key(user["hello_wrapped"], signature)

        def done(key, error):
            if error:
                if isinstance(error, g.cvx.HelloError):
                    g.messagebox.showerror("Windows Hello", str(error))
                else:
                    g.log.error("Fallo de Windows Hello en el login", exc_info=error)
                    g.messagebox.showerror("Windows Hello", "No se pudo usar Windows Hello. Entra con tu contraseña maestra.")
                return
            auth = g.authenticate_with_key(key, user)
            if not auth.ok:
                g.messagebox.showerror("Windows Hello", "La clave guardada ya no corresponde a tu contraseña "
                                                      "maestra. Entra con ella y vuelve a activar Windows Hello.")
                return
            self._clear_failures(uname)
            self._open_session(user, auth)
        self._run_background(unlock, done)


    def _logout(self):
        """Cierra la sesión actual (olvida la clave de la bóveda) y regresa a la pantalla de login."""
        self.current_user = None
        self._security_pwds = []
        self.is_developer = g.DeveloperLicenseManager.is_developer_machine()
        self.user_version = self._initial_version()
        self._setup_styles()
        self.show_login()
