"""
ui_contrasenas.py – Lista de contraseñas, formulario para agregar, detalles, edición, historial y borrado.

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


class ContrasenasMixin:
    # ─────────────────────────────────────────
    #  TAB: LISTA DE CONTRASEÑAS
    # ─────────────────────────────────────────
    def _tab_list(self):
        """Pestaña de la bóveda: tabla con todas las contraseñas guardadas, buscador, selector de orden y barra de uso del límite del plan."""
        self._clear_content()
        f = self.content_frame

        self._label(f, "📋 Mis contraseñas", font_size=20, bold=True).pack(anchor="w")

        # controles
        ctrl = g.tk.Frame(f, bg=g.C["bg"])
        ctrl.pack(fill="x", pady=(8, 12))

        self.list_add_button = self._btn(ctrl, "➕ Agregar nueva", self._show_add_form, "Primary.TButton")
        self.list_add_button.pack(side="left", padx=(0, 8))

        self._label(ctrl, "Ordenar:", color=g.C["muted"]).pack(side="left", padx=(8, 4))
        sort_opts = [("Alfabético", "service"), ("Por ID", "id"), ("Reciente", "date")]
        self.sort_var = g.tk.StringVar(value=next(n for n, v in sort_opts if v == self.password_sort_order))
        cb = g.ttk.Combobox(ctrl, textvariable=self.sort_var,
                          values=[n for n,_ in sort_opts], width=12, state="readonly")
        cb.pack(side="left")
        cb.bind("<<ComboboxSelected>>", lambda _: self._on_sort_change(sort_opts))

        self._label(ctrl, "🔍", color=g.C["muted"]).pack(side="left", padx=(16, 4))
        self.search_var = g.tk.StringVar()
        self.list_search_entry = g.ttk.Entry(ctrl, textvariable=self.search_var, width=22)
        self.list_search_entry.pack(side="left")
        self.search_var.trace("w", lambda *_: self._load_passwords())

        # tabla
        tbl = g.tk.Frame(f, bg=g.C["card"])
        tbl.pack(fill="both", expand=True)

        cols = ("ID","Servicio","Usuario","Fortaleza","Categoría","Actualizado")
        self.tree = g.ttk.Treeview(tbl, columns=cols, show="headings", height=18)
        widths = dict(ID=50, Servicio=160, Usuario=160, Fortaleza=110, Categoría=120, Actualizado=130)
        for col in cols:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=self._s(widths.get(col, 100)))
        if not g.get_features(self.user_version)["categories"]:
            self.tree["displaycolumns"] = tuple(c for c in cols if c != "Categoría")

        sb = g.ttk.Scrollbar(tbl, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True, padx=8, pady=8)
        sb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._on_pwd_select)

        # límite
        feats = g.get_features(self.user_version)
        mp = feats["max_passwords"]
        if mp != -1:
            cnt = self._count_passwords()
            pct = min(cnt/mp, 1.0)
            inf = g.tk.Frame(f, bg=g.C["card"], padx=12, pady=8)
            inf.pack(fill="x", pady=(8, 0))
            self._label(inf, f"Usando {cnt}/{mp} contraseñas", color=g.C["muted"], font_size=10).pack(anchor="w")
            bar_bg = g.tk.Frame(inf, bg=g.C["border"], height=6)
            bar_bg.pack(fill="x", pady=4)
            bar_bg.pack_propagate(False)
            col_bar = g.C["success"] if pct < 0.8 else g.C["warning"] if pct < 0.95 else g.C["danger"]
            g.tk.Frame(bar_bg, bg=col_bar).place(relwidth=pct, relheight=1)

        self._load_passwords()

    def _on_sort_change(self, sort_opts):
        """Aplica el criterio de orden elegido en el combobox y vuelve a cargar la tabla."""
        sel = self.sort_var.get()
        for name, val in sort_opts:
            if name == sel:
                self.password_sort_order = val
                break
        self._save_config()
        self._load_passwords()

    def _strengths(self) -> list[str]:
        """Fortaleza de cada contraseña del usuario (columna cifrada; las antiguas en claro también sirven)."""
        vault = self.current_user["vault"]
        with g.db() as conn:
            rows = conn.execute("SELECT strength FROM passwords WHERE user_id=?",
                                (self.current_user["id"],)).fetchall()
        return [g.dec_text(vault, value) for (value,) in rows]

    def _count_passwords(self) -> int:
        """Cantidad de contraseñas guardadas por el usuario actual."""
        with g.db() as conn:
            return conn.execute("SELECT COUNT(*) FROM passwords WHERE user_id=?",
                                (self.current_user["id"],)).fetchone()[0]

    def _load_passwords(self):
        """Lee las contraseñas del usuario, descifra servicio y usuario, aplica orden y
        filtro de búsqueda (en memoria, porque esos campos están cifrados) y llena la tabla."""
        for item in self.tree.get_children():
            self.tree.delete(item)
        vault = self.current_user["vault"]
        with g.db() as conn:
            rows = conn.execute(
                "SELECT id,service,username,strength,category,updated_at FROM passwords WHERE user_id=?",
                (self.current_user["id"],)).fetchall()
        records = [(pid, g.dec_text(vault, svc), g.dec_text(vault, uname), g.dec_text(vault, strength),
                    g.dec_text(vault, cat), upd)
                   for pid, svc, uname, strength, cat, upd in rows]
        if self.password_sort_order == "id":
            records.sort(key=lambda r: r[0])
        elif self.password_sort_order == "date":
            records.sort(key=lambda r: r[5] or "", reverse=True)
        else:
            records.sort(key=lambda r: r[1].lower())
        term = self.search_var.get().lower() if hasattr(self, "search_var") else ""
        for pid, svc, uname, strength, cat, upd in records:
            if term and term not in svc.lower() and term not in uname.lower():
                continue
            try:
                upd_fmt = g.datetime.strptime(upd, "%Y-%m-%d %H:%M:%S").strftime("%d/%m/%Y")
            except (TypeError, ValueError):
                upd_fmt = upd or "—"
            self.tree.insert("", "end", values=(pid, svc, uname, strength, cat, upd_fmt))

    def _on_pwd_select(self, _event):
        """Al seleccionar una fila de la tabla, guarda su ID y muestra los botones de ver detalles / editar / eliminar."""
        sel = self.tree.selection()
        if not sel:
            return
        self.selected_password_id = self.tree.item(sel[0])["values"][0]
        if hasattr(self, "_action_row"):
            self._action_row.destroy()
        self._action_row = g.tk.Frame(self.content_frame, bg=g.C["bg"])
        self._action_row.pack(fill="x", pady=(8, 0))
        self._btn(self._action_row, "👁️ Ver detalles", self._show_pwd_details).pack(side="left", padx=4)
        self._btn(self._action_row, "✏️ Editar",       self._edit_password).pack(side="left", padx=4)
        self._btn(self._action_row, "📄 Duplicar",     self._duplicate_password).pack(side="left", padx=4)
        self._btn(self._action_row, "🗑️ Eliminar",     self._delete_password, "Danger.TButton").pack(side="left", padx=4)

    # ─────────────────────────────────────────
    #  FORMULARIO AGREGAR CONTRASEÑA
    # ─────────────────────────────────────────
    def _show_add_form(self, prefill_password="", prefill: dict | None = None):
        """Muestra el formulario para agregar una contraseña nueva, respetando el límite máximo
        de contraseñas del plan actual. `prefill` (al duplicar) trae los datos de otra entrada."""
        prefill = prefill or {}
        feats = g.get_features(self.user_version)
        mp = feats["max_passwords"]
        if mp != -1:
            cnt = self._count_passwords()
            if cnt >= mp:
                extra = ("\n\nLas que ya tienes siguen disponibles: puedes verlas, editarlas, "
                         "copiarlas y exportarlas." if cnt > mp else "")
                g.messagebox.showwarning("Límite alcanzado",
                    f"Tienes {cnt} contraseñas y el plan {g.get_features(self.user_version)['name']} permite "
                    f"guardar hasta {mp}.\nCompra o renueva un plan para agregar más." + extra)
                return

        self._clear_content()
        f = self.content_frame
        self._label(f, "📄 Duplicar contraseña" if prefill else "➕ Agregar contraseña",
                    font_size=20, bold=True).pack(anchor="w", pady=(0, 4 if prefill else 16))
        if prefill:
            self._label(f, "Es una copia nueva: cambia lo que necesites (por ejemplo el usuario) y guárdala. "
                           "La original no se modifica.", color=g.C["muted"], font_size=10
                        ).pack(anchor="w", pady=(0, 12))

        form = self._card(f, padx=28, pady=24)
        form.pack(fill="x")

        self._label(form, "Servicio:", bold=True, color=g.C["muted"]).grid(row=0, column=0, sticky="w", pady=6)
        self.add_service  = g.tk.StringVar(value=prefill.get("service", ""))
        g.ttk.Entry(form, textvariable=self.add_service, width=40).grid(row=0, column=1, padx=12, pady=6)

        self._label(form, "Usuario / Email:", bold=True, color=g.C["muted"]).grid(row=2, column=0, sticky="w", pady=6)
        self.add_uname = g.tk.StringVar(value=prefill.get("username", ""))
        g.ttk.Entry(form, textvariable=self.add_uname, width=40).grid(row=2, column=1, padx=12, pady=6)

        self._label(form, "Página web (opcional):", bold=True, color=g.C["muted"]).grid(row=1, column=0, sticky="w", pady=6)
        self.add_url = g.tk.StringVar(value=prefill.get("url", ""))
        g.ttk.Entry(form, textvariable=self.add_url, width=40).grid(row=1, column=1, padx=12, pady=6)

        self.add_totp = g.tk.StringVar(value=prefill.get("totp", "") if feats.get("totp") else "")
        if feats.get("totp"):
            self._label(form, "Clave 2FA (opcional):", bold=True, color=g.C["muted"]).grid(row=6, column=0, sticky="w", pady=6)
            g.ttk.Entry(form, textvariable=self.add_totp, width=40).grid(row=6, column=1, padx=12, pady=6)
            self._label(form, "La clave Base32 o el enlace otpauth:// que muestra el sitio al activar la "
                              "verificación en dos pasos (debajo del código QR).",
                        color=g.C["muted"], font_size=8, wraplength=self._s(380), justify="left"
                        ).grid(row=7, column=1, sticky="w", padx=12)

        self._label(form, "Contraseña:", bold=True, color=g.C["muted"]).grid(row=3, column=0, sticky="w", pady=6)
        pwd_row = g.tk.Frame(form, bg=g.C["card"])
        pwd_row.grid(row=3, column=1, padx=12, pady=6, sticky="w")
        self.add_pwd = g.tk.StringVar(value=prefill.get("password", prefill_password))
        self.add_pwd_entry = g.ttk.Entry(pwd_row, textvariable=self.add_pwd, show="•", width=30)
        self.add_pwd_entry.pack(side="left")
        self._btn(pwd_row, "👁️", lambda: self._toggle_vis(self.add_pwd_entry)).pack(side="left", padx=4)
        self._btn(pwd_row, "🎲 Gen", self._autofill_password).pack(side="left", padx=2)

        if feats["categories"]:
            self._label(form, "Categoría:", bold=True, color=g.C["muted"]).grid(row=4, column=0, sticky="w", pady=6)
            self.add_cat = g.tk.StringVar(value=prefill.get("category") or "General")
            g.ttk.Combobox(form, textvariable=self.add_cat, width=37,
                         values=["General","Trabajo","Personal","Finanzas","Redes Sociales","Correo"],
                         state="readonly").grid(row=4, column=1, padx=12, pady=6)

        self._label(form, f"Notas (máx {feats['notes_max_length']}):", bold=True, color=g.C["muted"]).grid(row=5, column=0, sticky="nw", pady=6)
        self.add_notes = g.tk.Text(form, height=4, width=40,
                                 bg=g.C["card2"], fg=g.C["text"], font=("Segoe UI", 10))
        self.add_notes.grid(row=5, column=1, padx=12, pady=6)
        if prefill.get("notes"):
            self.add_notes.insert("1.0", prefill["notes"][:feats["notes_max_length"]])

        btn_row = g.tk.Frame(form, bg=g.C["card"])
        btn_row.grid(row=8, column=0, columnspan=2, pady=20)
        self._btn(btn_row, "💾 Guardar",   self._save_password, "Primary.TButton").pack(side="left", padx=8)
        self._btn(btn_row, "↩️ Cancelar",  self._tab_list).pack(side="left", padx=8)

    def _toggle_vis(self, entry):
        """Alterna entre mostrar y ocultar el texto de un campo de contraseña."""
        entry.config(show="" if entry.cget("show") == "•" else "•")

    def _autofill_password(self):
        """Rellena el campo de contraseña del formulario con una contraseña aleatoria generada al vuelo."""
        feats = g.get_features(self.user_version)
        length = min(self.config.get("password_length", 16), feats["password_length_max"])
        chars  = g.string.ascii_letters + g.string.digits + g.string.punctuation
        self.add_pwd.set("".join(g.secrets.choice(chars) for _ in range(length)))

    def _save_password(self):
        """Valida y guarda una contraseña nueva. Contraseña, servicio, usuario y notas se
        cifran con la bóveda del usuario antes de tocar la base de datos."""
        svc   = self.add_service.get().strip()
        uname = self.add_uname.get().strip()
        pwd   = self.add_pwd.get()
        cat   = self.add_cat.get() if hasattr(self, "add_cat") else "General"
        notes = self.add_notes.get("1.0", "end-1c").strip() if hasattr(self, "add_notes") else ""
        url   = self.add_url.get().strip() if hasattr(self, "add_url") else ""
        totp  = self.add_totp.get().strip() if hasattr(self, "add_totp") else ""
        feats = g.get_features(self.user_version)

        if not svc or not uname or not pwd:
            g.messagebox.showerror("Error", "Servicio, usuario y contraseña son obligatorios.")
            return
        if totp:
            try:
                g.cvx.parse_totp(totp)
            except ValueError as exc:
                g.messagebox.showerror("Clave 2FA no válida", str(exc))
                return
        if len(notes) > feats["notes_max_length"]:
            g.messagebox.showerror("Notas demasiado largas",
                                 f"Tu plan permite hasta {feats['notes_max_length']} caracteres en las notas.")
            return
        if feats["max_passwords"] != -1 and self._count_passwords() >= feats["max_passwords"]:
            g.messagebox.showwarning("Límite alcanzado", "Has llegado al límite de contraseñas de tu plan.")
            return

        vault = self.current_user["vault"]
        strength, _ = self._eval_strength(pwd)
        try:
            with g.db() as conn:
                conn.execute("""
                    INSERT INTO passwords(user_id,service,username,password_encrypted,strength,category,notes,url,totp)
                    VALUES(?,?,?,?,?,?,?,?,?)
                """, (self.current_user["id"], g.enc_text(vault, svc), g.enc_text(vault, uname),
                      vault.encrypt(pwd.encode("utf-8")).decode("ascii"),
                      g.enc_text(vault, strength), g.enc_text(vault, cat), g.enc_text(vault, notes),
                      g.enc_text(vault, url), g.enc_text(vault, totp)))
            self._auto_backup()
            g.messagebox.showinfo("✅ Guardado", "Contraseña guardada correctamente.")
            self._tab_list()
        except g.sqlite3.Error:
            g.log.exception("No se pudo guardar la contraseña")
            g.messagebox.showerror("Error", "No se pudo guardar. Revisa el archivo de registro.")

    # ─────────────────────────────────────────
    #  DETALLES / EDITAR / ELIMINAR
    # ─────────────────────────────────────────
    def _ask_master(self) -> bool:
        """Pide de nuevo la contraseña maestra antes de una acción sensible (ver detalles,
        editar, exportar) y la valida. Comparte el bloqueo por intentos con el login."""
        return self._ask_master_password() is not None

    def _ask_master_password(self) -> str | None:
        """Como _ask_master, pero devuelve la contraseña (la necesita la sincronización)."""
        username = self.current_user["username"]
        remaining = self._lock_remaining(username)
        if remaining:
            g.messagebox.showerror("Espera un momento", f"Demasiados intentos. Intenta de nuevo en {remaining} segundos.")
            return None
        mp = self._ask_secret("Contraseña maestra", "Ingresa tu contraseña maestra para continuar:")
        if not mp:
            return None
        with g.db() as conn:
            user = g.get_user_by_id(conn, self.current_user["id"])
        if not g.authenticate(mp, user).ok:
            self._register_failure(username)
            g.messagebox.showerror("Error", "Contraseña maestra incorrecta.")
            return None
        self._clear_failures(username)
        return mp

    def _ask_secret(self, title: str, prompt: str) -> str | None:
        """Ventana para escribir una contraseña con los colores de la app: más grande que el
        diálogo del sistema, con botón para mostrar/ocultar lo escrito (así se ve si hay un
        error) y aviso de Bloq Mayús. Devuelve el texto o None si se cancela."""
        result = {"value": None}
        win = g.tk.Toplevel(self.root)
        win.title(title)
        win.configure(bg=g.C["bg"])
        win.resizable(False, False)
        self._set_popup_geometry(win, 520, 300)
        try:
            win.transient(self.root)
        except g.tk.TclError:
            pass

        body = self._card(win, padx=28, pady=22)
        body.pack(fill="both", expand=True, padx=self._s(16), pady=self._s(16))
        self._label(body, f"🔑 {title}", font_size=16, bold=True, color=g.C["primary"]).pack(anchor="w")
        self._label(body, prompt, color=g.C["muted"], font_size=10, wraplength=self._s(440),
                    justify="left").pack(anchor="w", pady=(6, 12))

        row = g.tk.Frame(body, bg=g.C["card"])
        row.pack(fill="x")
        value = g.tk.StringVar()
        entry = g.ttk.Entry(row, textvariable=value, show="•", font=("Segoe UI", 12))
        entry.pack(side="left", fill="x", expand=True)

        def toggle():
            hidden = entry.cget("show") == "•"
            entry.config(show="" if hidden else "•")
            eye.config(text="🙈 Ocultar" if hidden else "👁️ Mostrar")
            entry.focus_set()
        eye = self._btn(row, "👁️ Mostrar", toggle)
        eye.pack(side="left", padx=(8, 0))

        caps = self._label(body, "", color=g.C["warning"], font_size=9)
        caps.pack(anchor="w", pady=(6, 0))

        def check_caps(event):
            state = getattr(event, "state", 0)
            if not isinstance(state, int):      # en FocusIn Tk puede mandar texto
                return
            on = bool(state & 0x2)
            caps.config(text="⚠️ Bloq Mayús está activado" if on else "")
        entry.bind("<KeyRelease>", check_caps, add="+")
        entry.bind("<FocusIn>", check_caps, add="+")

        def accept(_event=None):
            result["value"] = value.get()
            win.destroy()

        def cancel(_event=None):
            win.destroy()

        buttons = g.tk.Frame(body, bg=g.C["card"])
        buttons.pack(fill="x", pady=(14, 0))
        self._btn(buttons, "Cancelar", cancel).pack(side="right")
        self._btn(buttons, "Aceptar", accept, "Primary.TButton").pack(side="right", padx=(0, 8))

        win.bind("<Return>", accept)
        win.bind("<KP_Enter>", accept)
        win.bind("<Escape>", cancel)
        win.protocol("WM_DELETE_WINDOW", cancel)
        try:
            win.grab_set()
        except g.tk.TclError:
            pass
        entry.focus_set()
        self.root.wait_window(win)
        return result["value"]

    def _get_pwd_data(self) -> dict | None:
        """Obtiene y descifra (contraseña, servicio, usuario y notas) la entrada seleccionada en la tabla."""
        if not self.selected_password_id:
            g.messagebox.showwarning("Sin selección", "Selecciona una contraseña primero.")
            return None
        with g.db() as conn:
            row = conn.execute("""
                SELECT service,username,password_encrypted,strength,category,notes,created_at,updated_at,url,totp
                FROM passwords WHERE id=? AND user_id=?
            """, (self.selected_password_id, self.current_user["id"])).fetchone()
        if not row:
            g.messagebox.showerror("Error", "No se encontró la contraseña.")
            return None
        keys = ["service","username","password","strength","category","notes","created_at","updated_at","url","totp"]
        data = dict(zip(keys, row))
        vault = self.current_user["vault"]
        data["strength"] = g.dec_text(vault, data["strength"])
        data["category"] = g.dec_text(vault, data["category"])
        try:
            data["password"] = vault.decrypt(data["password"].encode("utf-8")).decode("utf-8")
        except (g.InvalidToken, UnicodeDecodeError):
            g.messagebox.showerror("Error de bóveda", "No fue posible descifrar esta contraseña.")
            return None
        for field in ("service", "username", "notes", "url", "totp"):
            data[field] = g.dec_text(vault, data[field])
        return data

    HISTORY_KEEP = 5

    def _remember_old_password(self, conn: g.sqlite3.Connection, password_id: int, new_password: str):
        """Antes de cambiar una contraseña guarda la anterior (cifrada) en el historial; se
        conservan las últimas HISTORY_KEEP de cada entrada."""
        row = conn.execute("SELECT uid, password_encrypted FROM passwords WHERE id=? AND user_id=?",
                           (password_id, self.current_user["id"])).fetchone()
        if not row or not row[0]:
            return
        uid, old_encrypted = row
        try:
            old_plain = self.current_user["vault"].decrypt(old_encrypted.encode("utf-8")).decode("utf-8")
        except (g.InvalidToken, UnicodeDecodeError, AttributeError):
            return
        if old_plain == new_password:
            return
        conn.execute("INSERT INTO password_history(user_id, password_uid, password_encrypted) VALUES(?,?,?)",
                     (self.current_user["id"], uid, old_encrypted))
        conn.execute("""DELETE FROM password_history WHERE user_id=? AND password_uid=? AND id NOT IN (
                            SELECT id FROM password_history WHERE user_id=? AND password_uid=?
                            ORDER BY id DESC LIMIT ?)""",
                     (self.current_user["id"], uid, self.current_user["id"], uid, self.HISTORY_KEEP))

    def _password_history(self, password_id: int) -> list[tuple[str, str]]:
        """[(fecha, contraseña anterior)] de la más reciente a la más antigua."""
        vault = self.current_user["vault"]
        with g.db() as conn:
            row = conn.execute("SELECT uid FROM passwords WHERE id=? AND user_id=?",
                               (password_id, self.current_user["id"])).fetchone()
            if not row:
                return []
            rows = conn.execute("SELECT changed_at, password_encrypted FROM password_history "
                                "WHERE user_id=? AND password_uid=? ORDER BY id DESC",
                                (self.current_user["id"], row[0])).fetchall()
        out = []
        for changed_at, encrypted in rows:
            try:
                out.append((changed_at, vault.decrypt(encrypted.encode("utf-8")).decode("utf-8")))
            except (g.InvalidToken, UnicodeDecodeError):
                continue
        return out

    def _show_password_history(self, password_id: int, service: str):
        history = self._password_history(password_id)
        win = self._inline_page()
        win.title(f"Versiones anteriores · {service}")
        self._set_popup_geometry(win, 560, 420)
        win.configure(bg=g.C["bg"])
        self._label(win, f"🕘 Versiones anteriores de {service}", font_size=15, bold=True).pack(pady=(18, 4))
        self._label(win, f"Se guardan las últimas {self.HISTORY_KEEP}, cifradas como el resto de la bóveda.",
                    color=g.C["muted"], font_size=9).pack(pady=(0, 10))
        body = self._card(win, padx=20, pady=14)
        body.pack(fill="x", padx=20)
        if not history:
            self._label(body, "Esta contraseña no se ha cambiado todavía.", color=g.C["muted"]).pack(anchor="w")
        for changed_at, old in history:
            row = g.tk.Frame(body, bg=g.C["card"])
            row.pack(fill="x", pady=3)
            self._label(row, f"Hasta {changed_at}", color=g.C["muted"], font_size=9).pack(side="left")
            self._btn(row, "📋 Copiar", lambda value=old: self._copy_secret(value)).pack(side="right")
        return win

    def _show_pwd_details(self):
        """Muestra en una ventana emergente los detalles de una contraseña guardada, con la contraseña oculta por defecto y opción de verla o copiarla (el portapapeles se limpia solo a los 30 segundos)."""
        if not self.selected_password_id:
            g.messagebox.showwarning("Sin selección", "Selecciona una contraseña.")
            return
        if not self._ask_master():
            return
        d = self._get_pwd_data()
        if not d:
            return

        win = self._inline_page()
        win.title(f"🔐 {d['service']}")
        self._set_popup_geometry(win, 560, 560)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        win.grab_set()

        self._label(win, f"🔐 {d['service']}", font_size=18, bold=True, color=g.C["primary"]).pack(pady=(20,10))

        body = self._card(win, padx=24, pady=20)
        body.pack(fill="both", expand=True, padx=20, pady=(0,20))

        for row_i,(lbl,val) in enumerate([
            ("👤 Usuario",     d["username"]),
            ("🌐 Página web",  d["url"] or "—"),
            *([("📂 Categoría", d["category"] or "—")] if g.get_features(self.user_version)["categories"] else []),
            ("📅 Creada",      d["created_at"]),
            ("🔄 Actualizada", d["updated_at"]),
            ("🛡️ Fortaleza",   d["strength"]),
        ]):
            self._label(body, lbl, bold=True, color=g.C["muted"]).grid(row=row_i, column=0, sticky="w", pady=5)
            self._label(body, val).grid(row=row_i, column=1, sticky="w", padx=12, pady=5)

        # contraseña oculta con toggle
        self._label(body, "🔑 Contraseña:", bold=True, color=g.C["muted"]).grid(row=6, column=0, sticky="w", pady=5)
        pwd_frame = g.tk.Frame(body, bg=g.C["card"])
        pwd_frame.grid(row=6, column=1, sticky="w", padx=12, pady=5)
        pwd_lbl = self._label(pwd_frame, "••••••••")
        pwd_lbl.pack(side="left")

        def toggle_pwd():
            pwd_lbl.config(text=d["password"] if pwd_lbl.cget("text") == "••••••••" else "••••••••")
        def copy_pwd():
            self._copy_secret(d["password"])
            g.messagebox.showinfo("✅", "Contraseña copiada. El portapapeles se limpiará en 30 segundos.")

        self._btn(pwd_frame, "👁️", toggle_pwd).pack(side="left", padx=4)
        self._btn(pwd_frame, "📋", copy_pwd).pack(side="left", padx=2)
        history_count = len(self._password_history(self.selected_password_id))
        if history_count:
            pid, svc = self.selected_password_id, d["service"]
            self._btn(pwd_frame, f"🕘 {history_count}", lambda: self._show_password_history(pid, svc)
                      ).pack(side="left", padx=2)

        if d["totp"]:
            self._label(body, "🔢 Código 2FA:", bold=True, color=g.C["muted"]).grid(row=7, column=0, sticky="w", pady=5)
            totp_frame = g.tk.Frame(body, bg=g.C["card"])
            totp_frame.grid(row=7, column=1, sticky="w", padx=12, pady=5)
            # En todos los planes: ver o copiar un código 2FA ya guardado nunca se bloquea.
            code_lbl = self._label(totp_frame, "------", font_size=14, bold=True, color=g.C["success"])
            code_lbl.pack(side="left")
            secs_lbl = self._label(totp_frame, "", color=g.C["muted"], font_size=9)
            secs_lbl.pack(side="left", padx=6)

            job = {"id": None}

            def tick():
                if not code_lbl.winfo_exists():
                    return
                try:
                    code, left = g.cvx.totp_code(d["totp"])
                    code_lbl.config(text=f"{code[:3]} {code[3:]}")
                    secs_lbl.config(text=f"{left}s")
                except ValueError:
                    code_lbl.config(text="clave no válida")
                    return
                job["id"] = win.after(1000, tick)

            def stop_tick(event):
                if event.widget is win and job["id"]:
                    try:
                        win.after_cancel(job["id"])
                    except g.tk.TclError:
                        pass
            win.bind("<Destroy>", stop_tick, add="+")

            def copy_code():
                try:
                    self._copy_secret(g.cvx.totp_code(d["totp"])[0])
                except ValueError:
                    return
                g.messagebox.showinfo("✅", "Código copiado. El portapapeles se limpiará en 30 segundos.")
            tick()
            self._btn(totp_frame, "📋", copy_code).pack(side="left", padx=2)

        if d["notes"]:
            self._label(body, "📝 Notas:", bold=True, color=g.C["muted"]).grid(row=8, column=0, sticky="nw", pady=5)
            ntxt = g.tk.Text(body, height=3, width=28, bg=g.C["card2"], fg=g.C["text"], font=("Segoe UI", 10))
            ntxt.grid(row=8, column=1, padx=12, pady=5)
            ntxt.insert("1.0", d["notes"])
            ntxt.config(state="disabled")

        self._btn(win, "↩️ Cerrar", win.destroy).pack(pady=8)

    def _duplicate_password(self):
        """Abre el formulario de agregar con los datos de la entrada seleccionada (servicio con
        «(copia)», mismo usuario, contraseña, página, notas, categoría y 2FA) para guardarla
        como una entrada nueva. Útil para otra cuenta del mismo sitio."""
        if not self.selected_password_id:
            g.messagebox.showwarning("Sin selección", "Selecciona una contraseña.")
            return
        if not self._ask_master():
            return
        d = self._get_pwd_data()
        if not d:
            return
        d = dict(d)
        d["service"] = f"{d['service']} (copia)"[:200]
        self._show_add_form(prefill=d)

    def _edit_password(self):
        """Abre un formulario para editar una contraseña existente y guarda los cambios ya cifrados."""
        if not self.selected_password_id:
            g.messagebox.showwarning("Sin selección", "Selecciona una contraseña.")
            return
        if not self._ask_master():
            return
        d = self._get_pwd_data()
        if not d:
            return

        win = self._inline_page()
        win.title(f"✏️ Editar: {d['service']}")
        self._set_popup_geometry(win, 560, 600)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        win.grab_set()

        self._label(win, "✏️ Editar contraseña", font_size=18, bold=True).pack(pady=(18, 10))
        body = self._card(win, padx=24, pady=20)
        body.pack(fill="both", expand=True, padx=20, pady=(0, 10))

        sv, uv, pv, cv = (g.tk.StringVar(value=d[k])
                          for k in ("service","username","password","category"))

        for row_i,(lbl,var) in enumerate([("Servicio:",sv),("Usuario:",uv)]):
            self._label(body, lbl, bold=True, color=g.C["muted"]).grid(row=row_i, column=0, sticky="w", pady=6)
            g.ttk.Entry(body, textvariable=var, width=32).grid(row=row_i, column=1, padx=10, pady=6)

        self._label(body, "Contraseña:", bold=True, color=g.C["muted"]).grid(row=2, column=0, sticky="w", pady=6)
        pf = g.tk.Frame(body, bg=g.C["card"])
        pf.grid(row=2, column=1, padx=10, pady=6, sticky="w")
        pe = g.ttk.Entry(pf, textvariable=pv, show="•", width=24)
        pe.pack(side="left")
        self._btn(pf, "👁️", lambda: self._toggle_vis(pe)).pack(side="left", padx=3)

        if g.get_features(self.user_version)["categories"]:
            self._label(body, "Categoría:", bold=True, color=g.C["muted"]).grid(row=3, column=0, sticky="w", pady=6)
            g.ttk.Combobox(body, textvariable=cv, width=29,
                         values=["General","Trabajo","Personal","Finanzas","Redes Sociales","Correo"],
                         state="readonly").grid(row=3, column=1, padx=10, pady=6)

        self._label(body, "Notas:", bold=True, color=g.C["muted"]).grid(row=4, column=0, sticky="nw", pady=6)
        ntxt = g.tk.Text(body, height=4, width=30, bg=g.C["card2"], fg=g.C["text"], font=("Segoe UI", 10))
        ntxt.grid(row=4, column=1, padx=10, pady=6)
        ntxt.insert("1.0", d["notes"] or "")

        urlv, totpv = g.tk.StringVar(value=d["url"] or ""), g.tk.StringVar(value=d["totp"] or "")
        self._label(body, "Página web:", bold=True, color=g.C["muted"]).grid(row=5, column=0, sticky="w", pady=6)
        g.ttk.Entry(body, textvariable=urlv, width=32).grid(row=5, column=1, padx=10, pady=6)
        if g.get_features(self.user_version).get("totp") or d["totp"]:
            self._label(body, "Clave 2FA:", bold=True, color=g.C["muted"]).grid(row=6, column=0, sticky="w", pady=6)
            g.ttk.Entry(body, textvariable=totpv, width=32, show="•").grid(row=6, column=1, padx=10, pady=6)

        def save_edit():
            ns, nu, np_, nc = sv.get().strip(), uv.get().strip(), pv.get(), cv.get()
            notes = ntxt.get("1.0", "end-1c").strip()
            nurl, ntotp = urlv.get().strip(), totpv.get().strip()
            feats = g.get_features(self.user_version)
            if not ns or not nu or not np_:
                g.messagebox.showerror("Error", "Completa todos los campos obligatorios.")
                return
            if ntotp and not feats.get("totp") and not d["totp"]:
                ntotp = ""   # agregar claves 2FA nuevas es de Premium
            if ntotp:
                try:
                    g.cvx.parse_totp(ntotp)
                except ValueError as exc:
                    g.messagebox.showerror("Clave 2FA no válida", str(exc))
                    return
            # Si la nota ya era más larga (guardada con un plan anterior), se permite mantenerla
            # o acortarla; solo se bloquea hacerla crecer por encima del límite del plan.
            if len(notes) > max(feats["notes_max_length"], len(d["notes"] or "")):
                g.messagebox.showerror("Notas demasiado largas",
                                     f"Tu plan permite hasta {feats['notes_max_length']} caracteres en las notas.")
                return
            vault = self.current_user["vault"]
            strength, _ = self._eval_strength(np_)
            try:
                with g.db() as conn:
                    self._remember_old_password(conn, self.selected_password_id, np_)
                    conn.execute("""
                        UPDATE passwords SET service=?,username=?,password_encrypted=?,
                        strength=?,category=?,notes=?,url=?,totp=?,updated_at=CURRENT_TIMESTAMP
                        WHERE id=? AND user_id=?
                    """, (g.enc_text(vault, ns), g.enc_text(vault, nu),
                          vault.encrypt(np_.encode("utf-8")).decode("ascii"),
                          g.enc_text(vault, strength), g.enc_text(vault, nc), g.enc_text(vault, notes),
                          g.enc_text(vault, nurl), g.enc_text(vault, ntotp),
                          self.selected_password_id, self.current_user["id"]))
                self._auto_backup()
                g.messagebox.showinfo("✅", "Contraseña actualizada.")
                win.destroy()
                self._tab_list()
            except g.sqlite3.Error:
                g.log.exception("No se pudo actualizar la contraseña")
                g.messagebox.showerror("Error", "No se pudo guardar. Revisa el archivo de registro.")

        btn_r = g.tk.Frame(win, bg=g.C["bg"])
        btn_r.pack(pady=10)
        self._btn(btn_r, "💾 Guardar cambios", save_edit, "Primary.TButton").pack(side="left", padx=6)
        self._btn(btn_r, "↩️ Cancelar", win.destroy).pack(side="left", padx=6)

    def _delete_password(self):
        """Elimina la contraseña seleccionada, pidiendo confirmación previa."""
        if not self.selected_password_id:
            g.messagebox.showwarning("Sin selección", "Selecciona una contraseña.")
            return
        if not g.messagebox.askyesno("Confirmar eliminación",
            "¿Seguro que deseas eliminar esta contraseña?\nEsta acción no se puede deshacer."):
            return
        self._safety_backup("borrar")
        try:
            with g.db() as conn:
                conn.execute("DELETE FROM password_history WHERE user_id=? AND password_uid="
                             "(SELECT uid FROM passwords WHERE id=? AND user_id=?)",
                             (self.current_user["id"], self.selected_password_id, self.current_user["id"]))
                conn.execute("DELETE FROM passwords WHERE id=? AND user_id=?",
                             (self.selected_password_id, self.current_user["id"]))
            self._auto_backup()
            g.messagebox.showinfo("✅", "Contraseña eliminada.")
            self.selected_password_id = None
            self._tab_list()
        except g.sqlite3.Error:
            g.log.exception("No se pudo eliminar la contraseña")
            g.messagebox.showerror("Error", "No se pudo eliminar. Revisa el archivo de registro.")
