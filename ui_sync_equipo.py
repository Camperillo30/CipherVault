"""
ui_sync_equipo.py – Sincronización entre equipos (carpeta de OneDrive/Drive) y pestaña de la bóveda de equipo.

Parte de la interfaz de CipherVault separada del archivo principal (paso 2 de
docs/ARQUITECTURA.md). Es un "mixin": CipherVaultApp hereda estos métodos, así que se usan
igual que antes (self._tab_team(), self._sync_now()...).

Todo lo del módulo principal se usa como g.<nombre> y se busca en el momento de usarlo, así
que la configuración, las pruebas y los cambios en tiempo de ejecución siguen funcionando igual.

© 2026 S.C.A Solutions - CipherVault. Todos los derechos reservados.
"""
from __future__ import annotations

import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:                     # solo para las anotaciones de tipo
    import cv_sync as cvs  # noqa: F401

# El módulo principal (también si se ejecuta directamente como script).
g = sys.modules.get("Gestor_contrasenas_secure") or sys.modules["__main__"]


class SyncEquipoMixin:
    # ─────────────────────────────────────────
    #  SINCRONIZACIÓN ENTRE EQUIPOS (carpeta de OneDrive / Google Drive)
    # ─────────────────────────────────────────
    SYNC_INTERVAL_MS = 120_000

    def _sync_config(self) -> dict | None:
        """Ruta y clave del archivo de sincronización de la cuenta abierta, o None."""
        if not self.current_user or not g.get_features(self.user_version).get("sync"):
            return None
        with g.db() as conn:
            user = g.get_user_by_id(conn, self.current_user["id"])
        if not user or not user.get("sync_path") or not user.get("sync_key"):
            return None
        vault = self.current_user["vault"]
        try:
            return {"path": g.Path(g.dec_text(vault, user["sync_path"])),
                    "key": g.dec_text(vault, user["sync_key"]).encode("ascii"),
                    "header": {"salt": g.base64.urlsafe_b64decode(user["sync_salt"].encode("ascii")),
                               "iterations": int(user["sync_iterations"])}}
        except (ValueError, TypeError, AttributeError):
            return None

    def _local_sync_state(self) -> tuple[list[dict], dict]:
        vault = self.current_user["vault"]
        with g.db() as conn:
            rows = conn.execute("""SELECT uid,service,username,password_encrypted,notes,url,totp,category,
                                          created_at,updated_at FROM passwords WHERE user_id=?""",
                                (self.current_user["id"],)).fetchall()
            tombs = dict(conn.execute("SELECT uid, deleted_at FROM sync_tombstones WHERE user_id=?",
                                      (self.current_user["id"],)).fetchall())
        entries = []
        for uid, svc, uname, enc_pwd, notes, url, totp, cat, created, updated in rows:
            try:
                pwd = vault.decrypt(enc_pwd.encode("utf-8")).decode("utf-8")
            except (g.InvalidToken, UnicodeDecodeError, AttributeError):
                continue                       # ilegible: no se sincroniza
            entries.append({"uid": uid, "service": g.dec_text(vault, svc), "username": g.dec_text(vault, uname),
                            "password": pwd, "notes": g.dec_text(vault, notes), "url": g.dec_text(vault, url),
                            "totp": g.dec_text(vault, totp), "category": g.dec_text(vault, cat) or "General",
                            "created_at": created or "", "updated_at": updated or ""})
        return entries, tombs

    def _apply_sync_result(self, local_entries: list[dict], merged: list[dict], tombs: dict) -> int:
        """Deja la base local igual al resultado de la mezcla. Devuelve cuántos cambios hubo."""
        upserts, deletes = g.cvs.plan_local_changes(local_entries, merged)
        if deletes:
            self._safety_backup("sincronizar con borrados")
        if not upserts and not deletes:
            with g.db() as conn:
                for uid, when in tombs.items():
                    conn.execute("INSERT OR REPLACE INTO sync_tombstones(user_id,uid,deleted_at) VALUES(?,?,?)",
                                 (self.current_user["id"], uid, when))
            return 0
        vault = self.current_user["vault"]
        uid_self = self.current_user["id"]
        with g.db() as conn:
            for e in upserts:
                strength, _ = self._eval_strength(e["password"])
                values = (g.enc_text(vault, e["service"]), g.enc_text(vault, e["username"]),
                          vault.encrypt(e["password"].encode("utf-8")).decode("ascii"), g.enc_text(vault, strength),
                          g.enc_text(vault, e["category"][:40]), g.enc_text(vault, e["notes"]), g.enc_text(vault, e["url"]),
                          g.enc_text(vault, e["totp"]), e["updated_at"] or g.cvs.utc_now())
                cur = conn.execute("""UPDATE passwords SET service=?,username=?,password_encrypted=?,strength=?,
                                      category=?,notes=?,url=?,totp=?,updated_at=? WHERE user_id=? AND uid=?""",
                                   values + (uid_self, e["uid"]))
                if cur.rowcount == 0:
                    conn.execute("""INSERT INTO passwords(service,username,password_encrypted,strength,category,
                                    notes,url,totp,updated_at,user_id,uid,created_at)
                                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                                 values + (uid_self, e["uid"], e["created_at"] or g.cvs.utc_now()))
            for uid in deletes:
                conn.execute("DELETE FROM passwords WHERE user_id=? AND uid=?", (uid_self, uid))
            for uid, when in tombs.items():
                conn.execute("INSERT OR REPLACE INTO sync_tombstones(user_id,uid,deleted_at) VALUES(?,?,?)",
                             (uid_self, uid, when))
        return len(upserts) + len(deletes)

    def _schedule_sync(self, delay_ms: int = 3000):
        """Programa una sincronización (agrupa varios cambios seguidos en una sola)."""
        if not hasattr(self, "root"):
            return
        job = getattr(self, "_sync_job", None)
        if job:
            try:
                self.root.after_cancel(job)
            except (g.tk.TclError, ValueError):
                pass
        self._sync_job = self.root.after(delay_ms, self._sync_now)

    def _sync_now(self, interactive: bool = False):
        """Sincroniza con el archivo de la carpeta (en un hilo) y refresca la lista si cambió algo."""
        self._sync_job = None
        cfg = self._sync_config()
        if not cfg or getattr(self, "_sync_running", False):
            return
        if not cfg["path"].parent.is_dir():
            if interactive:
                g.messagebox.showerror("Sincronización", f"No se encuentra la carpeta:\n{cfg['path'].parent}\n\n"
                                                      "¿Está abierto OneDrive / Google Drive?")
            self._sync_status = "⚠️ No se encuentra la carpeta de sincronización"
            return
        self._sync_running = True
        user_id = self.current_user["id"]
        local_entries, local_tombs = self._local_sync_state()
        device = g.platform.node() or "PC"

        def work():
            return g.cvs.sync_folder(cfg["path"], cfg["key"], cfg["header"], local_entries, local_tombs, device)

        def done(result, error):
            self._sync_running = False
            if not self.current_user or self.current_user["id"] != user_id:
                return
            if error:
                g.log.warning("Sincronización falló: %s", error)
                self._sync_status = f"⚠️ {error}" if isinstance(error, g.cvs.SyncError) else "⚠️ No se pudo sincronizar"
                if interactive:
                    g.messagebox.showerror("Sincronización", self._sync_status[2:])
                return
            merged, tombs = result
            try:
                changes = self._apply_sync_result(local_entries, merged, tombs)
            except g.sqlite3.Error:
                g.log.exception("No se pudieron aplicar los cambios sincronizados")
                return
            self._sync_status = f"✅ Sincronizado {g.datetime.now():%d/%m %H:%M}"
            if changes and hasattr(self, "tree"):
                try:
                    if self.tree.winfo_exists():
                        self._load_passwords()
                except g.tk.TclError:
                    pass
            if interactive:
                g.messagebox.showinfo("Sincronización", f"Listo. Cambios recibidos de otros equipos: {changes}")
        self._run_background(work, done)

    def _sync_loop(self):
        """Revisa la carpeta cada 2 minutos mientras haya una sesión abierta."""
        if self.current_user:
            self._sync_now()
        self.root.after(self.SYNC_INTERVAL_MS, self._sync_loop)

    def _enable_sync(self):
        """Elige la carpeta (OneDrive, Google Drive, Dropbox…) y activa la sincronización."""
        if not g.get_features(self.user_version).get("sync"):
            g.messagebox.showinfo("Plan Premium", "La sincronización entre equipos está en Premium.")
            return
        folder = g.filedialog.askdirectory(
            title="Elige una carpeta de OneDrive, Google Drive o Dropbox",
            initialdir=str(next((p for p in (g.Path.home() / "OneDrive", g.Path.home() / "Google Drive",
                                             g.Path.home() / "Dropbox") if p.is_dir()), g.Path.home())))
        if not folder:
            return
        pwd = self._ask_master_password()
        if not pwd:
            return
        path = g.Path(folder) / g.cvs.sync_file_name(self.current_user["username"])
        try:
            header = g.cvs.sync_file_info(path)
            if header:
                key = g.cvs.derive_sync_key(pwd, header["salt"], header["iterations"])
                g.cvs.read_sync(path, key)          # comprueba que la contraseña abre el archivo
            else:
                header = g.cvs.new_sync_header(g.VAULT_KDF_ITERATIONS)
                key = g.cvs.derive_sync_key(pwd, header["salt"], header["iterations"])
        except g.cvs.SyncError as exc:
            g.messagebox.showerror("Sincronización", str(exc))
            return
        vault = self.current_user["vault"]
        with g.db() as conn:
            conn.execute("UPDATE users SET sync_path=?, sync_key=?, sync_salt=?, sync_iterations=? WHERE id=?",
                         (g.enc_text(vault, str(path)), g.enc_text(vault, key.decode("ascii")),
                          g.base64.urlsafe_b64encode(header["salt"]).decode("ascii"), str(header["iterations"]),
                          self.current_user["id"]))
        g.log.info("Sincronización activada en %s", path.parent)
        g.messagebox.showinfo("✅ Sincronización activada",
                            f"Tus contraseñas se guardan cifradas en:\n{path}\n\n"
                            "En tu otro equipo: entra con la MISMA cuenta y contraseña maestra, ve a "
                            "Configuración → Sincronización y elige esta misma carpeta.")
        self._sync_now(interactive=True)
        self._tab_settings()

    def _disable_sync(self):
        with g.db() as conn:
            conn.execute("UPDATE users SET sync_path=NULL, sync_key=NULL, sync_salt=NULL, sync_iterations=NULL "
                         "WHERE id=?", (self.current_user["id"],))
        self._sync_status = ""
        g.messagebox.showinfo("Sincronización", "Sincronización desactivada en este equipo. El archivo de la "
                                              "carpeta no se borró.")
        self._tab_settings()

    # ─────────────────────────────────────────
    #  BÓVEDA DE EQUIPO (plan Equipo)
    # ─────────────────────────────────────────
    def _team_keys(self) -> tuple[bytes, bytes]:
        """(privada, pública) X25519 de la cuenta; se crean la primera vez."""
        vault = self.current_user["vault"]
        with g.db() as conn:
            user = g.get_user_by_id(conn, self.current_user["id"])
            if user.get("team_priv") and user.get("team_pub"):
                priv = g.base64.urlsafe_b64decode(g.dec_text(vault, user["team_priv"]).encode("ascii"))
                return priv, g.base64.urlsafe_b64decode(user["team_pub"].encode("ascii"))
            priv, pub = g.cvs.new_member_keypair()
            conn.execute("UPDATE users SET team_priv=?, team_pub=? WHERE id=?",
                         (g.enc_text(vault, g.base64.urlsafe_b64encode(priv).decode("ascii")),
                          g.base64.urlsafe_b64encode(pub).decode("ascii"), user["id"]))
            return priv, pub

    def _team_path(self) -> g.Path | None:
        with g.db() as conn:
            user = g.get_user_by_id(conn, self.current_user["id"])
        if not user.get("team_path"):
            return None
        return g.Path(g.dec_text(self.current_user["vault"], user["team_path"]))

    def _set_team_path(self, path: g.Path | None):
        vault = self.current_user["vault"]
        with g.db() as conn:
            conn.execute("UPDATE users SET team_path=? WHERE id=?",
                         (g.enc_text(vault, str(path)) if path else None, self.current_user["id"]))

    def _team_trust(self) -> dict | None:
        """Última lista de miembros auténtica que vio esta cuenta (protege contra listas alteradas)."""
        with g.db() as conn:
            user = g.get_user_by_id(conn, self.current_user["id"])
        raw = user.get("team_trust")
        if not raw:
            return None
        try:
            data = g.json.loads(g.dec_text(self.current_user["vault"], raw))
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def _store_team_trust(self, team: "cvs.TeamVault | None"):
        trust = team.trust if team is not None else None
        vault = self.current_user["vault"]
        with g.db() as conn:
            conn.execute("UPDATE users SET team_trust=? WHERE id=?",
                         (g.enc_text(vault, g.json.dumps(trust)) if trust else None, self.current_user["id"]))

    def _open_team(self, quiet: bool = False) -> "cvs.TeamVault | None":
        path = self._team_path()
        if not path:
            return None
        try:
            team = g.cvs.TeamVault.open(path, self._team_keys()[0], self._team_trust())
            self._store_team_trust(team)
        except FileNotFoundError:
            if not quiet:
                g.messagebox.showerror("Equipo", f"No se encuentra el archivo del equipo:\n{path}\n\n"
                                               "¿Está abierta la carpeta compartida (OneDrive/Drive/red)?")
            return None
        except g.cvs.SyncError as exc:
            if not quiet:
                g.messagebox.showerror("Equipo", str(exc))
            return None
        self._team = team
        return team

    def _tab_team(self):
        """Pestaña de la bóveda compartida del equipo."""
        self._clear_content()
        f = self.content_frame
        has_plan = bool(g.get_features(self.user_version).get("team"))
        if not has_plan and not self._team_path():
            self._label(f, "👥 Bóveda de equipo", font_size=20, bold=True).pack(anchor="w")
            self._plan_banner(f, g.C["card"], "Disponible en el plan Equipo",
                              "Comparte contraseñas de la empresa con tus empleados, con roles y permisos.",
                              self._choose_team_plan, "👥 Ver plan Equipo")
            return
        if not has_plan:
            # El plan Equipo venció: la bóveda sigue en la carpeta compartida y se puede abrir
            # en solo lectura (ver y copiar), pero no editar ni administrar miembros.
            team = self._open_team(quiet=True)
            self._label(f, f"👥 {team.name if team else 'Bóveda de equipo'}", font_size=20, bold=True).pack(anchor="w")
            self._plan_banner(f, g.C["warning"], "🔒 Solo lectura: el plan Equipo no está activo",
                              "Puedes ver y copiar las contraseñas del equipo, pero para agregar, editar, borrar "
                              "o administrar miembros hay que renovar el plan Equipo. No se borró nada.",
                              self._choose_team_plan, "👥 Renovar plan Equipo")
            if not team:
                self._label(f, "⚠️ No se pudo abrir el archivo del equipo. Revisa que la carpeta compartida "
                               "esté disponible.", color=g.C["warning"], font_size=10).pack(anchor="w", pady=(10, 0))
                return
            ctrl = g.tk.Frame(f, bg=g.C["bg"])
            ctrl.pack(fill="x", pady=(12, 8))
            self._btn(ctrl, "👁️ Ver", self._team_view).pack(side="left", padx=(0, 6))
            self._btn(ctrl, "🔄 Actualizar", self._tab_team).pack(side="left", padx=3)
            self._btn(ctrl, "🚪 Salir del equipo", self._team_leave).pack(side="right")
            self._team_table(f, team)
            return
        priv, pub = self._team_keys()
        path = self._team_path()
        team = self._open_team(quiet=True) if path else None
        if not team:
            self._label(f, "👥 Bóveda de equipo", font_size=20, bold=True).pack(anchor="w", pady=(0, 12))
            if path:
                self._label(f, f"⚠️ No se pudo abrir el equipo guardado ({path.name}). Revisa que la carpeta "
                               "compartida esté disponible o vuelve a unirte.",
                            color=g.C["warning"], font_size=10, wraplength=self._s(800), justify="left"
                            ).pack(anchor="w", pady=(0, 10))
            card = self._card(f, padx=24, pady=20)
            card.pack(fill="x")
            self._label(card, "Tu código de miembro", bold=True).pack(anchor="w")
            self._label(card, "Envíaselo al administrador del equipo para que te agregue. No es secreto: "
                              "solo sirve para que puedas abrir la bóveda del equipo.",
                        color=g.C["muted"], font_size=9, wraplength=self._s(760), justify="left").pack(anchor="w")
            code = g.cvs.member_code(pub, g.cvs.sig_public(self._team_keys()[0]))   # CVM2: incluye la clave de firma
            row = g.tk.Frame(card, bg=g.C["card"])
            row.pack(anchor="w", pady=8)
            entry = g.ttk.Entry(row, width=64)
            entry.insert(0, code)
            entry.config(state="readonly")
            entry.pack(side="left")
            self._btn(row, "📋 Copiar", lambda: [self.root.clipboard_clear(), self.root.clipboard_append(code),
                                                 g.messagebox.showinfo("✅", "Código copiado.")]).pack(side="left", padx=6)
            actions = self._card(f, padx=24, pady=20)
            actions.pack(fill="x", pady=(12, 0))
            self._label(actions, "¿Cómo funciona?", bold=True).pack(anchor="w")
            for line in ("1. El administrador crea el equipo en una carpeta compartida (OneDrive, Google Drive "
                         "o una carpeta de red de la empresa).",
                         "2. Cada empleado le envía su código de miembro y el administrador lo agrega con un rol.",
                         "3. El empleado pulsa «Unirme a un equipo» y elige el archivo .cvteam de esa carpeta."):
                self._label(actions, line, color=g.C["muted"], font_size=10, wraplength=self._s(760),
                            justify="left").pack(anchor="w", pady=1)
            btns = g.tk.Frame(actions, bg=g.C["card"])
            btns.pack(anchor="w", pady=(12, 0))
            self._btn(btns, "➕ Crear equipo", self._team_create, "Primary.TButton").pack(side="left", padx=(0, 8))
            self._btn(btns, "🔗 Unirme a un equipo", self._team_join).pack(side="left")
            return

        role = g.cvs.ROLES.get(team.my_role, team.my_role)
        self._label(f, f"👥 {team.name}", font_size=20, bold=True).pack(anchor="w")
        self._label(f, f"Tu rol: {role}  ·  {len(team.members)} miembro(s)  ·  {team.path.name}",
                    color=g.C["muted"]).pack(anchor="w", pady=(0, 10))
        for warning in self._team_warnings(team):
            self._label(f, warning, color=g.C["warning"], font_size=10, wraplength=self._s(800),
                        justify="left").pack(anchor="w", pady=(0, 6))
        ctrl = g.tk.Frame(f, bg=g.C["bg"])
        ctrl.pack(fill="x", pady=(0, 8))
        if team.can_edit:
            self._btn(ctrl, "➕ Agregar", lambda: self._team_entry_form(None), "Primary.TButton").pack(side="left", padx=(0, 6))
        self._btn(ctrl, "👁️ Ver", self._team_view).pack(side="left", padx=3)
        if team.can_edit:
            self._btn(ctrl, "✏️ Editar", lambda: self._team_entry_form(self._team_selected())).pack(side="left", padx=3)
            self._btn(ctrl, "🗑️ Eliminar", self._team_delete, "Danger.TButton").pack(side="left", padx=3)
        self._btn(ctrl, "🔄 Actualizar", self._tab_team).pack(side="left", padx=3)
        if team.is_admin:
            self._btn(ctrl, "👤 Miembros", self._team_members).pack(side="left", padx=3)
            self._btn(ctrl, "📜 Actividad", self._team_activity).pack(side="left", padx=3)
            self._btn(ctrl, "🛡️ Informe de seguridad", self._team_report).pack(side="left", padx=3)
        self._btn(ctrl, "🚪 Salir del equipo", self._team_leave).pack(side="right")

        self._team_table(f, team)

    def _team_table(self, f, team):
        """Tabla con las entradas de la bóveda de equipo (doble clic para ver)."""
        tbl = g.tk.Frame(f, bg=g.C["card"])
        tbl.pack(fill="both", expand=True)
        cols = ("Servicio", "Usuario", "Categoría", "Actualizado")
        self.team_tree = g.ttk.Treeview(tbl, columns=cols, show="headings", height=18)
        for col, width in zip(cols, (220, 220, 140, 140)):
            self.team_tree.heading(col, text=col)
            self.team_tree.column(col, width=self._s(width))
        self.team_tree.pack(side="left", fill="both", expand=True, padx=8, pady=8)
        sb = g.ttk.Scrollbar(tbl, orient="vertical", command=self.team_tree.yview)
        self.team_tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        for e in sorted(team.entries, key=lambda x: x["service"].lower()):
            self.team_tree.insert("", "end", iid=e["uid"],
                                  values=(e["service"], e["username"], e["category"], e["updated_at"][:10]))
        self.team_tree.bind("<Double-1>", lambda _e: self._team_view())

    def _team_selected(self) -> dict | None:
        team = getattr(self, "_team", None)
        sel = self.team_tree.selection() if hasattr(self, "team_tree") else ()
        if not team or not sel:
            g.messagebox.showwarning("Sin selección", "Selecciona una entrada del equipo.")
            return None
        return next((e for e in team.entries if e["uid"] == sel[0]), None)

    @staticmethod
    def _team_warnings(team: "cvs.TeamVault") -> list[str]:
        """Avisos de seguridad del equipo para mostrar arriba de la lista."""
        out = []
        if team.roster_tampered:
            out.append("⚠️ Alguien sin permiso modificó la lista de miembros del archivo. Se ignoró y se usa "
                       "la última lista firmada por un administrador.")
        if team.rejected:
            out.append(f"⚠️ Se descartaron {team.rejected} cambio(s) que no estaban firmados por un miembro con "
                       "permiso (posible manipulación del archivo).")
        if team.signature_pending:
            out.append("⏳ Tu firma aún no está registrada: podrás editar cuando el administrador abra el equipo "
                       "en CipherVault. Mientras tanto puedes ver y copiar.")
        if team.legacy:
            out.append("ℹ️ Este equipo usa el formato anterior sin firmas. Se actualiza solo cuando el "
                       "administrador lo abra con esta versión.")
        return out

    def _team_create(self):
        folder = g.filedialog.askdirectory(title="Elige la carpeta compartida del equipo (OneDrive, Drive o red)")
        if not folder:
            return
        name = g.simpledialog.askstring("Crear equipo", "Nombre del equipo (por ejemplo, el de tu empresa):")
        if not name or not name.strip():
            return
        priv, pub = self._team_keys()
        try:
            team = g.cvs.TeamVault.create(g.Path(folder), name, pub, self.current_user["username"],
                                        self.current_user.get("email", ""), admin_priv=priv)
        except (g.cvs.SyncError, OSError) as exc:
            g.messagebox.showerror("Equipo", str(exc))
            return
        self._set_team_path(team.path)
        self._store_team_trust(team)
        g.log.info("Equipo creado: %s", team.path)
        g.messagebox.showinfo("✅ Equipo creado",
                            f"Se creó «{team.name}» en:\n{team.path}\n\nComparte esa carpeta con tus empleados "
                            "y agrégalos en «Miembros» con el código que te envíe cada uno.")
        self._tab_team()

    def _team_join(self):
        path = g.filedialog.askopenfilename(title="Elige el archivo del equipo (.cvteam)",
                                          filetypes=[("Bóveda de equipo de CipherVault", "*.cvteam")])
        if not path:
            return
        try:
            team = g.cvs.TeamVault.open(g.Path(path), self._team_keys()[0])   # primera vez: sin lista guardada
        except (g.cvs.SyncError, OSError) as exc:
            g.messagebox.showerror("Equipo", str(exc))
            return
        self._set_team_path(g.Path(path))
        self._store_team_trust(team)
        g.messagebox.showinfo("✅ Te uniste", f"Ahora ves las contraseñas de «{team.name}».")
        self._tab_team()

    def _team_leave(self):
        if not g.messagebox.askyesno("Salir del equipo", "¿Dejar de ver este equipo en este equipo (PC)? "
                                                       "El administrador sigue pudiendo agregarte de nuevo."):
            return
        self._set_team_path(None)
        self._store_team_trust(None)
        self._team = None
        self._tab_team()

    def _team_save(self, team) -> bool:
        if not g.get_features(self.user_version).get("team"):
            g.messagebox.showwarning("Equipo", "El plan Equipo no está activo: la bóveda está en solo lectura. "
                                             "Renueva el plan para hacer cambios.")
            return False
        try:
            team.save_merged(self._team_keys()[0])
            self._store_team_trust(team)
            return True
        except (g.cvs.SyncError, OSError) as exc:
            g.messagebox.showerror("Equipo", f"No se pudo guardar: {exc}")
            return False

    def _team_view(self):
        entry = self._team_selected()
        if not entry:
            return
        win = self._inline_page()
        win.title(f"👥 {entry['service']}")
        self._set_popup_geometry(win, 540, 440)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        self._label(win, f"👥 {entry['service']}", font_size=17, bold=True, color=g.C["primary"]).pack(pady=(18, 8))
        body = self._card(win, padx=22, pady=18)
        body.pack(fill="both", expand=True, padx=20, pady=(0, 12))
        rows = [("👤 Usuario", entry["username"] or "—"), ("🌐 Página web", entry["url"] or "—"),
                ("📂 Categoría", entry["category"]), ("📝 Notas", entry["notes"] or "—")]
        for i, (lbl, val) in enumerate(rows):
            self._label(body, lbl, bold=True, color=g.C["muted"]).grid(row=i, column=0, sticky="nw", pady=4)
            self._label(body, val, wraplength=self._s(300), justify="left").grid(row=i, column=1, sticky="w", padx=10, pady=4)
        btns = g.tk.Frame(body, bg=g.C["card"])
        btns.grid(row=len(rows), column=0, columnspan=2, pady=(12, 0), sticky="w")
        def copy_password():
            self._copy_secret(entry["password"])
            self._team_log_copy(entry)
            g.messagebox.showinfo("✅", "Copiada (se borra en 30 s).")
        self._btn(btns, "📋 Copiar contraseña", copy_password).pack(side="left", padx=(0, 6))
        if entry["username"]:
            self._btn(btns, "📋 Copiar usuario", lambda: [self.root.clipboard_clear(),
                                                        self.root.clipboard_append(entry["username"])]
                      ).pack(side="left", padx=3)
        if entry["totp"]:
            def copy_code():
                try:
                    self._copy_secret(g.cvx.totp_code(entry["totp"])[0])
                    self._team_log_copy(entry, "el código 2FA")
                    g.messagebox.showinfo("✅", "Código 2FA copiado.")
                except ValueError:
                    g.messagebox.showerror("2FA", "La clave 2FA guardada no es válida.")
            self._btn(btns, "🔢 Copiar código 2FA", copy_code).pack(side="left", padx=3)
        self._btn(win, "Cerrar", win.destroy).pack(pady=(0, 12))

    def _team_entry_form(self, entry: dict | None):
        team = getattr(self, "_team", None)
        if not team:
            return
        data = dict(entry or {})
        win = self._inline_page()
        win.title("Entrada del equipo")
        self._set_popup_geometry(win, 560, 560)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        self._label(win, "✏️ Editar entrada" if entry else "➕ Nueva entrada del equipo",
                    font_size=16, bold=True).pack(pady=(18, 8))
        body = self._card(win, padx=22, pady=18)
        body.pack(fill="both", expand=True, padx=20, pady=(0, 10))
        fields = [("service", "Servicio *"), ("url", "Página web"), ("username", "Usuario"),
                  ("password", "Contraseña *"), ("totp", "Clave 2FA"), ("category", "Categoría")]
        vars_ = {}
        for i, (key, label) in enumerate(fields):
            self._label(body, label, bold=True, color=g.C["muted"]).grid(row=i, column=0, sticky="w", pady=5)
            var = g.tk.StringVar(value=data.get(key, "") or ("General" if key == "category" else ""))
            g.ttk.Entry(body, textvariable=var, width=34, show="•" if key == "password" else "").grid(
                row=i, column=1, padx=10, pady=5)
            vars_[key] = var
        self._label(body, "Notas", bold=True, color=g.C["muted"]).grid(row=len(fields), column=0, sticky="nw", pady=5)
        notes = g.tk.Text(body, height=3, width=34, bg=g.C["card2"], fg=g.C["text"], font=("Segoe UI", 10))
        notes.grid(row=len(fields), column=1, padx=10, pady=5)
        notes.insert("1.0", data.get("notes", ""))

        def save():
            values = {k: v.get().strip() for k, v in vars_.items()}
            values["password"] = vars_["password"].get()
            values["notes"] = notes.get("1.0", "end-1c").strip()
            if not values["service"] or not values["password"]:
                g.messagebox.showerror("Faltan datos", "Servicio y contraseña son obligatorios.")
                return
            if values["totp"]:
                try:
                    g.cvx.parse_totp(values["totp"])
                except ValueError as exc:
                    g.messagebox.showerror("Clave 2FA no válida", str(exc))
                    return
            values["uid"] = data.get("uid", "")
            values["created_at"] = data.get("created_at", "")
            try:
                team.upsert(values)
            except g.cvs.SyncError as exc:
                g.messagebox.showerror("Equipo", str(exc))
                return
            if self._team_save(team):
                win.destroy()
                self._tab_team()
        btns = g.tk.Frame(win, bg=g.C["bg"])
        btns.pack(pady=(0, 12))
        self._btn(btns, "💾 Guardar", save, "Primary.TButton").pack(side="left", padx=6)
        self._btn(btns, "Cancelar", win.destroy).pack(side="left", padx=6)

    def _team_delete(self):
        team = getattr(self, "_team", None)
        entry = self._team_selected()
        if not team or not entry:
            return
        if not g.messagebox.askyesno("Eliminar", f"¿Eliminar «{entry['service']}» para TODO el equipo?"):
            return
        try:
            team.delete(entry["uid"])
        except g.cvs.SyncError as exc:
            g.messagebox.showerror("Equipo", str(exc))
            return
        if self._team_save(team):
            self._tab_team()

    def _team_log_copy(self, entry: dict, what: str = "la contraseña"):
        """Anota en el registro de actividad que se copió un dato (sin molestar si falla)."""
        team = getattr(self, "_team", None)
        if not team:
            return
        try:
            team.log_copy(entry, what)
            team.save_merged(self._team_keys()[0])
        except (g.cvs.SyncError, OSError) as exc:
            g.log.warning("No se pudo anotar la copia en el registro del equipo: %s", exc)

    def _team_activity(self):
        """Registro de actividad del equipo (solo administradores): quién creó, editó, borró o
        copió cada contraseña, y los cambios de miembros."""
        team = getattr(self, "_team", None)
        if not team or not team.is_admin:
            return
        try:
            team = self._team = team.refresh(self._team_keys()[0])
            self._store_team_trust(team)
        except (g.cvs.SyncError, OSError):
            pass
        win = self._inline_page()
        win.title("Actividad del equipo")
        self._set_popup_geometry(win, 820, 560)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        self._label(win, f"📜 Actividad de {team.name}", font_size=16, bold=True).pack(pady=(18, 4))
        self._label(win, f"Últimos {g.cvs.ACTIVITY_MAX} movimientos, del más reciente al más antiguo. "
                         "Fechas en hora de Colombia.", color=g.C["muted"], font_size=9).pack(pady=(0, 8))
        frame = g.tk.Frame(win, bg=g.C["card"])
        frame.pack(fill="both", expand=True, padx=20)
        cols = ("Fecha", "Persona", "Acción")
        tree = g.ttk.Treeview(frame, columns=cols, show="headings", height=16)
        for col, width in zip(cols, (150, 180, 420)):
            tree.heading(col, text=col)
            tree.column(col, width=self._s(width))
        sb = g.ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True, padx=6, pady=6)
        sb.pack(side="right", fill="y")
        for event in reversed(team.activity):
            try:
                when = (g.datetime.strptime(event["at"][:19], g.SQL_DATETIME) - g.timedelta(hours=5)).strftime("%d/%m/%Y %H:%M")
            except (KeyError, ValueError):
                when = event.get("at", "")
            who = team.members.get(event.get("by"), {}).get("name") or event.get("by_name", "—")
            tree.insert("", "end", values=(when, who, f"{event.get('action', '')} {event.get('target', '')}".strip()))
        if not team.activity:
            tree.insert("", "end", values=("—", "—", "Todavía no hay movimientos registrados."))
        self._btn(win, "Cerrar", win.destroy).pack(pady=12)

    def _team_report(self):
        """Informe de seguridad de la bóveda del equipo (solo administradores)."""
        team = getattr(self, "_team", None)
        if not team or not team.is_admin:
            return
        rep = g.cvs.security_report(team.entries, lambda pwd: g.evaluate_strength(pwd)[0])
        win = self._inline_page()
        win.title("Informe de seguridad del equipo")
        self._set_popup_geometry(win, 720, 600)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        color = g.C["success"] if rep["score"] >= 80 else g.C["warning"] if rep["score"] >= 50 else g.C["danger"]
        self._label(win, f"🛡️ Seguridad de {team.name}", font_size=16, bold=True).pack(pady=(18, 4))
        self._label(win, f"Puntaje: {rep['score']}/100 · {rep['total']} contraseña(s) compartida(s)",
                    font_size=13, bold=True, color=color).pack(pady=(0, 10))
        body = self._card(win, padx=22, pady=16)
        body.pack(fill="both", expand=True, padx=20)
        sections = [
            ("🔴 Débiles", rep["weak"], "Cámbialas por una generada con el generador de CipherVault."),
            ("🟠 Repetidas", sorted(set(rep["reused"])), "La misma contraseña en varios servicios: si se filtra una, caen todas."),
            ("🕒 Sin cambiar en 6 meses", rep["stale"], "Conviene renovarlas, sobre todo si alguien salió del equipo."),
            ("🔢 Sin código 2FA", rep["no_2fa"], "Si el servicio lo permite, activa la verificación en dos pasos."),
        ]
        for title, names, tip in sections:
            self._label(body, f"{title}: {len(names)}", bold=True).pack(anchor="w", pady=(6, 0))
            text = ", ".join(names[:12]) + (f" y {len(names) - 12} más" if len(names) > 12 else "")
            self._label(body, text if names else "Ninguna 👍", color=g.C["text"] if names else g.C["success"],
                        font_size=9, wraplength=self._s(620), justify="left").pack(anchor="w")
            if names:
                self._label(body, tip, color=g.C["muted"], font_size=9, wraplength=self._s(620),
                            justify="left").pack(anchor="w")
        self._btn(win, "Cerrar", win.destroy).pack(pady=12)

    def _team_members(self):
        team = getattr(self, "_team", None)
        if not team or not team.is_admin:
            return
        win = self._inline_page()
        win.title("Miembros del equipo")
        self._set_popup_geometry(win, 720, 520)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        self._label(win, f"👤 Miembros de {team.name}", font_size=16, bold=True).pack(pady=(18, 8))
        tree = g.ttk.Treeview(win, columns=("Nombre", "Email", "Rol"), show="headings", height=10)
        for col, width in (("Nombre", 200), ("Email", 260), ("Rol", 140)):
            tree.heading(col, text=col)
            tree.column(col, width=self._s(width))
        tree.pack(fill="both", expand=True, padx=20)
        for fp, m in team.members.items():
            label = g.cvs.ROLES.get(m["role"], m["role"]) + (" (tú)" if fp == team.my_fp else "")
            tree.insert("", "end", iid=fp, values=(m["name"], m.get("email", ""), label))

        def add():
            code = g.simpledialog.askstring("Agregar miembro", "Pega el código de miembro (CVM1-…) que te envió:",
                                          parent=win)
            if not code:
                return
            name = g.simpledialog.askstring("Agregar miembro", "Nombre de la persona:", parent=win) or ""
            email = g.simpledialog.askstring("Agregar miembro", "Email (opcional):", parent=win) or ""
            role = self._choose("Rol", "¿Qué puede hacer esta persona?", [
                ("lector", "👁️ Solo ver y copiar"), ("editor", "✏️ Ver, agregar y editar"),
                ("admin", "🛡️ Administrador (también maneja miembros)")])
            if not role:
                return
            try:
                team.add_member(code, name, email, role)
            except g.cvs.SyncError as exc:
                g.messagebox.showerror("Agregar miembro", str(exc), parent=win)
                return
            if self._team_save(team):
                win.destroy()
                g.messagebox.showinfo("✅ Miembro agregado", f"{name or 'La persona'} ya puede unirse con "
                                                          f"«Unirme a un equipo» eligiendo {team.path.name}.")
                self._team_members()

        def change_role():
            sel = tree.selection()
            if not sel:
                return
            role = self._choose("Cambiar rol", "Nuevo rol:", [
                ("lector", "👁️ Solo lectura"), ("editor", "✏️ Editor"), ("admin", "🛡️ Administrador")])
            if not role:
                return
            try:
                team.set_role(sel[0], role)
            except g.cvs.SyncError as exc:
                g.messagebox.showerror("Rol", str(exc), parent=win)
                return
            if self._team_save(team):
                win.destroy()
                self._team_members()

        def remove():
            sel = tree.selection()
            if not sel:
                return
            name = team.members.get(sel[0], {}).get("name", "")
            if not g.messagebox.askyesno("Quitar miembro",
                                       f"¿Quitar a {name}? Se cambiará la clave del equipo para que ya no pueda "
                                       "abrirlo.\n\nImportante: lo que ya vio no se puede borrar de su memoria. "
                                       "Cambia las contraseñas importantes que tenía acceso.", parent=win):
                return
            try:
                team.remove_member(sel[0])
            except g.cvs.SyncError as exc:
                g.messagebox.showerror("Quitar miembro", str(exc), parent=win)
                return
            if self._team_save(team):
                win.destroy()
                self._team_members()

        btns = g.tk.Frame(win, bg=g.C["bg"])
        btns.pack(pady=12)
        self._btn(btns, "➕ Agregar miembro", add, "Primary.TButton").pack(side="left", padx=5)
        self._btn(btns, "🔁 Cambiar rol", change_role).pack(side="left", padx=5)
        self._btn(btns, "🚫 Quitar", remove, "Danger.TButton").pack(side="left", padx=5)
        self._btn(btns, "Cerrar", win.destroy).pack(side="left", padx=5)
