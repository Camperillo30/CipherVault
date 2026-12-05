"""
ui_desarrollador_login.py – Panel de desarrollador del inicio de sesión (solo en modo desarrollador desde el código fuente).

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


class DesarrolladorLoginMixin:
    # ─────────────────────────────────────────
    #  PANEL DE DESARROLLADOR (login)
    # ─────────────────────────────────────────
    def _show_dev_panel(self):
        """Muestra información técnica del equipo y accesos rápidos para iniciar sesión como developer o configurar sus credenciales."""
        win = self._inline_page()
        win.title("⚙️ Dev Panel")
        self._set_popup_geometry(win, 560, 480)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        win.grab_set()

        self._label(win, "⚙️ Panel de Desarrollador",
                    font_size=18, bold=True, color=g.C["primary"]).pack(pady=(20, 8))

        body = self._card(win, padx=24, pady=20)
        body.pack(fill="x", padx=24)

        dev_user_actual, _ = g.DeveloperLicenseManager.get_dev_credentials()
        info = [
            f"• Máquina: {g.platform.node()}",
            f"• Usuario SO: {g.getpass.getuser()}",
            f"• Sistema: {g.platform.system()} {g.platform.release()}",
            f"• Python: {g.platform.python_version()}",
            f"• Directorio: {g.BASE_PATH}",
            f"• Licencia dev: {g.os.path.exists(g.LICENSE_FILE)}",
            f"• DB: {g.os.path.basename(g.DB_FILE)}",
            f"• Usuario developer configurado: {dev_user_actual}",
        ]
        for line in info:
            self._label(body, line, font_size=10, color=g.C["muted"]).pack(anchor="w", pady=2)

        btn_r = g.tk.Frame(win, bg=g.C["bg"])
        btn_r.pack(pady=(16, 6))
        self._btn(btn_r, "🔐 Login como Developer",
                  lambda: [win.destroy(), self._auto_dev_login()],
                  "Dev.TButton").pack(side="left", padx=6)
        self._btn(btn_r, "👤 Configurar usuario/clave",
                  lambda: [win.destroy(), self._configure_dev_credentials()]).pack(side="left", padx=6)

        btn_r2 = g.tk.Frame(win, bg=g.C["bg"])
        btn_r2.pack(pady=(0, 10))
        self._btn(btn_r2, "↩️ Volver", win.destroy).pack(side="left", padx=6)

    def _configure_dev_credentials(self):
        """Formulario para elegir el usuario/contraseña de la cuenta developer,
        sin tener que tocar el .env a mano. Se guarda en un archivo local
        (dev_credentials.json) que nunca se versiona ni se distribuye."""
        win = self._inline_page()
        win.title("👤 Usuario/clave de Developer")
        self._set_popup_geometry(win, 420, 360)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        win.grab_set()

        self._label(win, "👤 Configurar cuenta Developer",
                    font_size=15, bold=True, color=g.C["primary"]).pack(pady=(20, 4))

        current_user, current_pass = g.DeveloperLicenseManager.get_dev_credentials()
        existing_user_row = None
        try:
            with g.db() as conn:
                existing_user_row = conn.execute("SELECT username FROM users WHERE username=?",
                                                 (current_user,)).fetchone()
        except g.sqlite3.Error:
            pass

        if existing_user_row:
            self._label(
                win,
                f"⚠️ Ya existe una cuenta '{current_user}'. Si cambias la\n"
                f"contraseña aquí y mantienes el mismo usuario, la cuenta\n"
                f"ya creada seguirá usando su contraseña original para\n"
                f"descifrar tu bóveda (no se puede re-derivar sin ella).\n"
                f"Usa un usuario nuevo si quieres una cuenta limpia.",
                font_size=9, color=g.C["warning"]
            ).pack(padx=20, pady=(0, 10))

        body = self._card(win, padx=20, pady=16)
        body.pack(fill="x", padx=20)

        self._label(body, "Usuario:", font_size=10).pack(anchor="w")
        entry_user = g.ttk.Entry(body, width=28, font=("Segoe UI", 11))
        entry_user.insert(0, current_user)
        entry_user.pack(fill="x", pady=(2, 10))

        self._label(body, "Contraseña:", font_size=10).pack(anchor="w")
        entry_pass = g.ttk.Entry(body, width=28, font=("Segoe UI", 11), show="•")
        entry_pass.pack(fill="x", pady=(2, 4))

        def save():
            u = entry_user.get().strip()
            p = entry_pass.get()
            if not u or not p:
                g.messagebox.showwarning("Datos incompletos", "Escribe usuario y contraseña.")
                return
            if len(p) < 12:
                g.messagebox.showwarning("Contraseña débil", "Usa al menos 12 caracteres.")
                return
            g.DeveloperLicenseManager.save_dev_credentials(u, p)
            g.messagebox.showinfo(
                "✅ Guardado",
                f"Credenciales guardadas.\nUsuario: {u}\n\n"
                f"Usa '🔐 Login como Developer' en el Dev Panel para entrar."
            )
            win.destroy()

        btn_r = g.tk.Frame(win, bg=g.C["bg"])
        btn_r.pack(pady=16)
        self._btn(btn_r, "💾 Guardar", save, "Primary.TButton").pack(side="left", padx=6)
        self._btn(btn_r, "↩️ Cancelar", win.destroy).pack(side="left", padx=6)

    def _auto_dev_login(self):
        """Login rápido de developer (solo ejecutando desde código fuente en una máquina autorizada).
        Crea la cuenta si no existe, con el mismo formato que cualquier cuenta (v3 + vault_salt).
        Si la cuenta ya existe con OTRA contraseña, no toca nada: antes ese caso re-cifraba la
        bóveda con la clave equivocada y la dejaba ilegible."""
        if not g.DeveloperLicenseManager.is_developer_machine():
            g.messagebox.showerror("Dev login", "El modo desarrollador no está habilitado en este equipo.")
            return
        dev_username, dev_password = g.DeveloperLicenseManager.get_dev_credentials()
        if not dev_username or not dev_password:
            g.messagebox.showinfo("Dev login",
                                "Configura usuario y contraseña con «Configurar usuario/clave» "
                                "(o CIPHERVAULT_DEV_USERNAME / CIPHERVAULT_DEV_PASSWORD en tu .env).")
            return
        with g.db() as conn:
            user = g.get_user_by_name(conn, dev_username)
            if user is None:
                vault_salt = g._b64(g.os.urandom(16))
                key = g._derive_vault_key(dev_password, vault_salt)
                conn.execute(
                    "INSERT INTO users(username,email,password_hash,master_key,vault_salt,version,is_developer) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (dev_username, "", g._make_login_hash(key), "v3", vault_salt, "developer", 1))
                user = g.get_user_by_name(conn, dev_username)
        auth = g.authenticate(dev_password, user)
        if not auth.ok:
            g.messagebox.showerror(
                "Dev login",
                f"La cuenta '{dev_username}' ya existe con otra contraseña maestra. No se modificó nada.\n"
                "Usa «Configurar usuario/clave» para elegir un usuario nuevo, o inicia sesión normalmente.")
            return
        self._open_session(user, auth)
