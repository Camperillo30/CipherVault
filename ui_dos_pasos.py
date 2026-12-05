"""
ui_dos_pasos.py – Verificación en dos pasos al iniciar sesión, códigos de respaldo y cambio de contraseña maestra.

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


class DosPasosMixin:
    # ══════════════════════════════════════════
    #  VERIFICACIÓN EN DOS PASOS AL INICIAR SESIÓN
    # ══════════════════════════════════════════
    def _draw_qr(self, parent, text: str, size: int = 220) -> g.tk.Canvas:
        """Dibuja un código QR en un Canvas (fondo blanco y margen, para que lo lea el celular)."""
        matrix = g.cvx.qr_matrix(text)
        border = 4
        n = len(matrix) + 2 * border
        cell = max(2, self._s(size) // n)
        canvas = g.tk.Canvas(parent, width=cell * n, height=cell * n, bg="white", highlightthickness=0, bd=0)
        for y, row in enumerate(matrix):
            for x, dark in enumerate(row):
                if dark:
                    x0, y0 = (x + border) * cell, (y + border) * cell
                    canvas.create_rectangle(x0, y0, x0 + cell, y0 + cell, fill="black", width=0)
        return canvas

    def _enable_login_2fa(self):
        """Activa la verificación en dos pasos: muestra el QR, pide un código para confirmar
        que el celular quedó bien configurado y entrega los códigos de respaldo."""
        if not g.get_features(self.user_version).get("login_2fa"):
            g.messagebox.showinfo("Verificación en dos pasos", "Disponible en los planes Premium y Equipo.")
            self._show_plans_screen()
            return
        if not self._ask_master():
            return
        secret = g.cvx.new_login_secret()
        account = self.current_user.get("email") or self.current_user["username"]
        uri = g.cvx.login_totp_uri(secret, account)

        win = self._inline_page()
        win.title("Verificación en dos pasos")
        body = g.tk.Frame(win, bg=g.C["bg"])
        body.pack(fill="x", padx=24, pady=8)
        self._label(body, "📱 Verificación en dos pasos", font_size=20, bold=True).pack(anchor="w")
        self._label(body, "Después de tu contraseña maestra, CipherVault te pedirá el código de 6 dígitos "
                          "que muestra tu celular. Así nadie entra solo con tu contraseña.",
                    color=g.C["muted"], font_size=10, wraplength=self._s(640), justify="left").pack(anchor="w", pady=(4, 14))
        card = self._card(body, padx=24, pady=20)
        card.pack(fill="x")
        cols = g.tk.Frame(card, bg=g.C["card"])
        cols.pack(fill="x")
        try:
            self._draw_qr(cols, uri).pack(side="left", padx=(0, 24), anchor="n")
        except ImportError:
            g.log.warning("Falta el paquete segno: no se puede dibujar el QR")
        steps = g.tk.Frame(cols, bg=g.C["card"])
        steps.pack(side="left", fill="both", expand=True)
        self._label(steps, "1. Abre Google Authenticator, Microsoft Authenticator o una app similar y "
                           "escanea este código QR.", wraplength=self._s(420), justify="left").pack(anchor="w")
        self._label(steps, "¿No puedes escanearlo? Agrega una cuenta con esta clave:", color=g.C["muted"],
                    font_size=10).pack(anchor="w", pady=(10, 2))
        key_var = g.tk.StringVar(value=g.cvx.group_secret(secret))
        key_row = g.tk.Frame(steps, bg=g.C["card"])
        key_row.pack(anchor="w")
        g.tk.Entry(key_row, textvariable=key_var, state="readonly", width=40, font=("Consolas", 12),
                 readonlybackground=g.C["card2"], fg=g.C["text"], relief="flat", bd=6).pack(side="left")
        self._btn(key_row, "📋", lambda: self._copy_secret(secret, 60)).pack(side="left", padx=(6, 0))
        self._label(steps, "2. Escribe el código de 6 dígitos que aparece en la app:",
                    wraplength=self._s(420), justify="left").pack(anchor="w", pady=(16, 4))
        code_var = g.tk.StringVar()
        code_row = g.tk.Frame(steps, bg=g.C["card"])
        code_row.pack(anchor="w")
        code_entry = g.ttk.Entry(code_row, textvariable=code_var, width=10, font=("Consolas", 14))
        code_entry.pack(side="left")
        code_entry.focus_set()
        msg = self._label(steps, "", color=g.C["danger"], font_size=10)
        msg.pack(anchor="w", pady=(6, 0))

        def confirm(_event=None):
            counter = g.cvx.verify_login_totp(secret, code_var.get())
            if counter is None:
                msg.config(text="El código no coincide. Espera al siguiente y revisa la hora del celular.")
                return
            codes = g.cvx.new_backup_codes()
            uid = self.current_user["id"]
            with g.db() as conn:
                conn.execute("UPDATE users SET login_totp=?, login_totp_last=?, login_totp_backup=? WHERE id=?",
                             (g.enc_text(self.current_user["vault"], secret), str(counter),
                              g.json.dumps([g.cvx.hash_backup_code(uid, c) for c in codes]), uid))
            g.log.info("Verificación en dos pasos activada")
            win.destroy()
            self._show_backup_codes(codes, first_time=True)

        code_entry.bind("<Return>", confirm)
        self._btn(code_row, "✅ Verificar y activar", confirm, style="Primary.TButton").pack(side="left", padx=(8, 0))
        self._btn(body, "Cancelar", win.destroy).pack(anchor="w", pady=(14, 0))

    def _show_backup_codes(self, codes: list[str], first_time: bool = False):
        """Muestra una sola vez los códigos de respaldo, con opción de copiarlos o guardarlos."""
        win = self._inline_page()
        win.title("Códigos de respaldo")
        body = g.tk.Frame(win, bg=g.C["bg"])
        body.pack(fill="x", padx=24, pady=8)
        title = "✅ Verificación en dos pasos activada" if first_time else "🔁 Códigos de respaldo nuevos"
        self._label(body, title, font_size=20, bold=True).pack(anchor="w")
        self._label(body, "Guarda estos códigos en un lugar seguro (por ejemplo, en tu kit de emergencia). "
                          "Cada uno sirve una sola vez para entrar si pierdes o cambias el celular. "
                          "No se volverán a mostrar." + ("" if first_time else " Los códigos anteriores ya no sirven."),
                    color=g.C["muted"], font_size=10, wraplength=self._s(640), justify="left").pack(anchor="w", pady=(4, 14))
        card = self._card(body, padx=24, pady=20)
        card.pack(anchor="w")
        grid = g.tk.Frame(card, bg=g.C["card"])
        grid.pack()
        for i, code in enumerate(codes):
            g.tk.Label(grid, text=code, bg=g.C["card"], fg=g.C["text"], font=("Consolas", 14, "bold")
                     ).grid(row=i // 2, column=i % 2, padx=18, pady=4)
        text = "Códigos de respaldo de CipherVault (" + (self.current_user.get("email") or
                                                          self.current_user["username"]) + ")\n" + "\n".join(codes)

        def save():
            path = g.filedialog.asksaveasfilename(parent=self.root, defaultextension=".txt",
                                                initialfile="CipherVault-codigos-de-respaldo.txt",
                                                filetypes=[("Texto", "*.txt")])
            if path:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text + "\n")
                g.messagebox.showinfo("Guardado", "Códigos guardados. Guarda ese archivo en un lugar seguro.")

        row = g.tk.Frame(body, bg=g.C["bg"])
        row.pack(anchor="w", pady=(14, 0))
        self._btn(row, "📋 Copiar", lambda: self._copy_secret(text, 60)).pack(side="left", padx=(0, 8))
        self._btn(row, "💾 Guardar .txt", save).pack(side="left", padx=(0, 8))

        def done():
            win.destroy()
            self._tab_settings()
        self._btn(row, "Listo", done, style="Primary.TButton").pack(side="left")

    def _regen_backup_codes(self):
        if not self._ask_master():
            return
        codes = g.cvx.new_backup_codes()
        uid = self.current_user["id"]
        with g.db() as conn:
            conn.execute("UPDATE users SET login_totp_backup=? WHERE id=?",
                         (g.json.dumps([g.cvx.hash_backup_code(uid, c) for c in codes]), uid))
        g.log.info("Códigos de respaldo de la verificación en dos pasos regenerados")
        self._show_backup_codes(codes)

    def _disable_login_2fa(self):
        """Desactiva la verificación en dos pasos (pide la maestra y un código vigente)."""
        if not self._ask_master():
            return
        with g.db() as conn:
            user = g.get_user_by_id(conn, self.current_user["id"])
        try:
            secret = g.dec_text(self.current_user["vault"], user.get("login_totp"))
        except Exception:  # noqa: BLE001
            secret = ""
        code = g.simpledialog.askstring("Desactivar verificación en dos pasos",
                                      "Escribe el código de 6 dígitos de tu celular\n(o un código de respaldo):",
                                      parent=self.root)
        if code is None:
            return
        if not self._consume_login_code(user, secret, code):
            self._register_failure(user["username"])
            g.messagebox.showerror("Error", "El código no es correcto o ya se usó.")
            return
        with g.db() as conn:
            conn.execute("UPDATE users SET login_totp=NULL, login_totp_last=NULL, login_totp_backup=NULL "
                         "WHERE id=?", (user["id"],))
        g.log.info("Verificación en dos pasos desactivada")
        g.messagebox.showinfo("Verificación en dos pasos", "Se desactivó. Ahora entras solo con tu contraseña maestra.")
        self._tab_settings()

    def _change_master_password(self):
        """Cambia la contraseña maestra: pide la actual, genera un salt nuevo y vuelve a cifrar
        TODA la bóveda en una sola transacción (si algo falla, no cambia nada)."""
        if not self._ask_master():
            return
        new_pwd = g.simpledialog.askstring("Nueva contraseña maestra",
                                         "Nueva contraseña maestra (mínimo 12 caracteres):", show="*")
        if not new_pwd:
            return
        if len(new_pwd) < 12:
            g.messagebox.showerror("Contraseña insuficiente", "Debe tener al menos 12 caracteres.")
            return
        if g.simpledialog.askstring("Confirmar", "Escríbela otra vez:", show="*") != new_pwd:
            g.messagebox.showerror("No coinciden", "Las contraseñas no coinciden. No se cambió nada.")
            return

        self._safety_backup("cambiar la contraseña maestra")
        old_vault = self.current_user["vault"]
        new_salt = g._b64(g.os.urandom(16))
        new_key = g._derive_vault_key(new_pwd, new_salt)
        new_vault = g._fernet_from_key(new_key)
        skipped = 0
        try:
            with g.db() as conn:
                rows = conn.execute(
                    "SELECT id, service, username, password_encrypted, notes, url, totp, category, strength "
                    "FROM passwords WHERE user_id=?",
                    (self.current_user["id"],)).fetchall()
                for pid, service, username, value, notes, url, totp, category, strength in rows:
                    try:
                        plain = old_vault.decrypt(value.encode("utf-8"))
                    except g.InvalidToken:
                        skipped += 1      # ya era ilegible: se deja igual
                        continue
                    conn.execute(
                        "UPDATE passwords SET service=?, username=?, password_encrypted=?, notes=?, url=?, totp=?, "
                        "category=?, strength=? WHERE id=?",
                        (g.enc_text(new_vault, g.dec_text(old_vault, service)),
                         g.enc_text(new_vault, g.dec_text(old_vault, username)),
                         new_vault.encrypt(plain).decode("ascii"),
                         g.enc_text(new_vault, g.dec_text(old_vault, notes)),
                         g.enc_text(new_vault, g.dec_text(old_vault, url)),
                         g.enc_text(new_vault, g.dec_text(old_vault, totp)),
                         g.enc_text(new_vault, g.dec_text(old_vault, category) or "General"),
                         g.enc_text(new_vault, g.dec_text(old_vault, strength)), pid))
                for hid, encrypted in conn.execute(
                        "SELECT id, password_encrypted FROM password_history WHERE user_id=?",
                        (self.current_user["id"],)).fetchall():
                    try:
                        plain_old = old_vault.decrypt(encrypted.encode("utf-8"))
                    except g.InvalidToken:
                        continue
                    conn.execute("UPDATE password_history SET password_encrypted=? WHERE id=?",
                                 (new_vault.encrypt(plain_old).decode("ascii"), hid))
                user = g.get_user_by_id(conn, self.current_user["id"])
                seal = None
                if str(user.get("version") or "") in g.REDEEMABLE_PLANS and user.get("license_seal"):
                    seal = g.license_seal(user["id"], user["version"], user.get("license_expiry"), new_salt)
                # Windows Hello guardaba la clave anterior: se desactiva y hay que volver a activarlo.
                conn.execute("UPDATE users SET password_hash=?, vault_salt=?, master_key='v3', "
                             "license_seal=COALESCE(?, license_seal), hello_challenge=NULL, hello_wrapped=NULL "
                             "WHERE id=?",
                             (g._make_login_hash(new_key), new_salt, seal, user["id"]))
                hello_was_on = bool(user.get("hello_wrapped"))
                for column in ("sync_path", "sync_key", "team_priv", "team_path", "login_totp", "team_trust"):
                    if user.get(column):
                        conn.execute(f"UPDATE users SET {column}=? WHERE id=?",
                                     (g.enc_text(new_vault, g.dec_text(old_vault, user[column])), user["id"]))
        except g.sqlite3.Error:
            g.log.exception("Fallo al cambiar la contraseña maestra")
            g.messagebox.showerror("Error", "No se pudo cambiar la contraseña. No se hicieron cambios.")
            return
        self.current_user["vault"] = new_vault
        g.log.info("Contraseña maestra cambiada")
        extra = f"\n\n{skipped} entrada(s) ya eran ilegibles y se dejaron como estaban." if skipped else ""
        if hello_was_on:
            extra += "\n\nWindows Hello se desactivó: vuelve a activarlo en Configuración."
        g.messagebox.showinfo("✅ Contraseña cambiada",
                            "Tu contraseña maestra se cambió y la bóveda se volvió a cifrar. Los respaldos "
                            "anteriores (carpeta backups y archivos .cvault) siguen abriéndose con la "
                            "contraseña de ese momento." + extra)

    def _dev_activate_license(self):
        """
        Activa una licencia directamente en la DB (modo desarrollador).
        Útil para activar sin pasar por el flujo de Wompi/Make.
        """
        win = self._inline_page()
        win.title("🔑 Activar licencia — Dev")
        self._set_popup_geometry(win, 480, 400)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        win.grab_set()

        self._label(win, "🔑 Activar licencia directa",
                    font_size=16, bold=True).pack(pady=(20, 4))
        self._label(win,
                    "Activa directamente en la DB (sin pasar por Make)",
                    color=g.C["muted"], font_size=9).pack(pady=(0, 12))

        body = self._card(win, padx=24, pady=20)
        body.pack(fill="x", padx=20)

        self._label(body, "Usuario:", bold=True, color=g.C["muted"]).grid(row=0, column=0, sticky="w", pady=6)
        uv = g.tk.StringVar(value=self.current_user["username"] if self.current_user else "")
        g.ttk.Entry(body, textvariable=uv, width=26).grid(row=0, column=1, padx=10, pady=6)

        self._label(body, "Plan:", bold=True, color=g.C["muted"]).grid(row=1, column=0, sticky="w", pady=6)
        pv = g.tk.StringVar(value="premium")
        g.ttk.Combobox(body, textvariable=pv, values=sorted(g.REDEEMABLE_PLANS - {"developer"}),
                     width=23, state="readonly").grid(row=1, column=1, padx=10, pady=6)

        self._label(body, "Meses:", bold=True, color=g.C["muted"]).grid(row=2, column=0, sticky="w", pady=6)
        mv = g.tk.StringVar(value="1")
        g.ttk.Combobox(body, textvariable=mv, values=["1","3","6","12"],
                     width=23, state="readonly").grid(row=2, column=1, padx=10, pady=6)

        self._label(body, "Referencia:", bold=True, color=g.C["muted"]).grid(row=3, column=0, sticky="w", pady=6)
        rv = g.tk.StringVar(value=f"DEV-{int(g.datetime.now().timestamp())}")
        g.ttk.Entry(body, textvariable=rv, width=26).grid(row=3, column=1, padx=10, pady=6)

        status_lbl = self._label(win, "", color=g.C["success"], font_size=10)
        status_lbl.pack(pady=(8, 0))

        def activate():
            username  = uv.get().strip()
            plan_key  = pv.get()
            meses     = int(mv.get())
            reference = rv.get().strip()

            if not username:
                g.messagebox.showerror("Error", "Ingresa un nombre de usuario.")
                return
            if plan_key not in g.REDEEMABLE_PLANS:
                g.messagebox.showerror("Error", f"Plan inválido: {plan_key}")
                return

            expiry = g.datetime.now() + g.timedelta(days=30 * meses)
            try:
                with g.db() as conn:
                    found = g.set_user_license(conn, username, plan_key, expiry, reference,
                                             "dev_manual", "developer", f"{meses} mes(es)")
            except g.sqlite3.Error:
                g.log.exception("Fallo en la activación manual")
                g.messagebox.showerror("Error", "No se pudo activar. Revisa el archivo de registro.")
                return
            if not found:
                g.messagebox.showerror("Error", f"Usuario '{username}' no encontrado en la DB.")
                return
            status_lbl.config(
                text=f"✅ Licencia {plan_key.upper()} activada hasta {expiry.strftime('%d/%m/%Y')}")
            g.messagebox.showinfo("✅ Licencia activada",
                f"Usuario:  {username}\nPlan:     {plan_key.upper()}\n"
                f"Válida hasta: {expiry.strftime('%d/%m/%Y')}\nReferencia: {reference}\n\n"
                "El usuario verá el plan activo en su próximo login.")
            win.destroy()

        btn_r = g.tk.Frame(win, bg=g.C["bg"])
        btn_r.pack(pady=12)
        self._btn(btn_r, "✅ Activar en DB", activate, "Primary.TButton").pack(side="left", padx=6)
        self._btn(btn_r, "↩️ Cancelar", win.destroy).pack(side="left", padx=6)
