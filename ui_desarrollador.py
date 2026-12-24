"""
ui_desarrollador.py – Pestaña Dev Tools (solo en modo desarrollador) y exportar / importar la bóveda (.cvault, CSV, JSON de Bitwarden).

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


class DesarrolladorMixin:
    # ─────────────────────────────────────────
    #  DEV TOOLS
    # ─────────────────────────────────────────
    def _tab_dev_tools(self):
        """Pestaña de herramientas de desarrollador (solo visible en modo developer): estadísticas de la base de datos, datos de prueba, limpieza de contraseñas, acceso a la carpeta de datos, exportación y activación manual de licencias."""
        self._clear_content()
        f = self.content_frame
        self._label(f, "⚡ Dev Tools", font_size=20, bold=True, color=g.C["primary"]).pack(anchor="w", pady=(0, 16))

        tools = [
            ("📊 Stats DB",            self._dev_db_stats),
            ("🗂️ Generar datos prueba", self._dev_generate_test_data),
            ("🧹 Limpiar mis datos",    self._dev_reset_my_passwords),
            ("📁 Abrir carpeta datos",  self._dev_open_folder),
            ("📋 Exportar todo",        self._dev_export_all),
            ("🔑 Activar licencia manual", self._dev_activate_license),
        ]
        grid = g.tk.Frame(f, bg=g.C["bg"])
        grid.pack(fill="x")
        for i,(txt,cmd) in enumerate(tools):
            card = self._card(grid, padx=16, pady=14)
            card.grid(row=i//3, column=i%3, padx=6, pady=6, sticky="nsew")
            grid.columnconfigure(i%3, weight=1)
            self._label(card, txt, bold=True, color=g.C["secondary"]).pack(anchor="w", pady=(0, 8))
            self._btn(card, "Abrir", cmd, "Primary.TButton").pack(anchor="w")

    def _dev_db_stats(self):
        """Muestra estadísticas rápidas de la base de datos local (usuarios, contraseñas y tamaño en disco)."""
        with g.db() as conn:
            users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            pwds = conn.execute("SELECT COUNT(*) FROM passwords").fetchone()[0]
        size  = g.os.path.getsize(g.DB_FILE) / 1024
        g.messagebox.showinfo("📊 Stats DB",
            f"Usuarios: {users}\nContraseñas totales: {pwds}\n"
            f"Tamaño DB: {size:.1f} KB\nRuta: {g.DB_FILE}\nLog: {g.LOG_FILE}")

    def _dev_generate_test_data(self):
        """Inserta un conjunto de contraseñas de ejemplo, útil para probar la interfaz sin capturar datos reales."""
        samples = [
            ("Google","test@gmail.com","G00gle!2025","MUY FUERTE","Trabajo"),
            ("GitHub","dev@github.com","GitH0b!Dev","MUY FUERTE","Trabajo"),
            ("Netflix","user@netflix.com","N3tfl!x24","FUERTE","Personal"),
            ("Spotify","music@spotify.com","Sp0t!fy24","MODERADA","Personal"),
            ("PayPal","pay@paypal.com","P@yP4l2025","MUY FUERTE","Finanzas"),
        ]
        vault = self.current_user["vault"]
        with g.db() as conn:
            for svc, uname, pwd, strength, cat in samples:
                conn.execute("""INSERT INTO passwords(user_id,service,username,password_encrypted,strength,category,notes)
                                VALUES(?,?,?,?,?,?,?)""",
                             (self.current_user["id"], g.enc_text(vault, svc), g.enc_text(vault, uname),
                              vault.encrypt(pwd.encode("utf-8")).decode("ascii"), g.enc_text(vault, strength),
                              g.enc_text(vault, cat), g.enc_text(vault, "")))
        g.messagebox.showinfo("✅", f"Se agregaron {len(samples)} contraseñas de prueba.")

    def _dev_reset_my_passwords(self):
        """Elimina todas las contraseñas guardadas del usuario actual, con confirmación previa."""
        if g.messagebox.askyesno("⚠️ Confirmar",
            "¿Eliminar TODAS tus contraseñas? Esta acción no se puede deshacer."):
            self._safety_backup("borrar todo")
            with g.db() as conn:
                conn.execute("DELETE FROM password_history WHERE user_id=?", (self.current_user["id"],))
                conn.execute("DELETE FROM passwords WHERE user_id=?", (self.current_user["id"],))
            g.messagebox.showinfo("✅", "Todas tus contraseñas eliminadas.")

    def _dev_open_folder(self):
        """Abre en el explorador de archivos del sistema operativo la carpeta donde vive la base de datos y la configuración."""
        folder = g.os.path.dirname(g.DB_FILE)
        try:
            if g.platform.system() == "Windows":
                g.os.startfile(folder)  # noqa: S606 - carpeta propia de datos  # nosec B606
            elif g.platform.system() == "Darwin":
                import subprocess; subprocess.run(["open", folder])
            else:
                import subprocess; subprocess.run(["xdg-open", folder])
        except Exception as e:
            g.messagebox.showerror("Error", str(e))

    def _dev_export_all(self):
        """Atajo de Dev Tools que reutiliza la exportación cifrada de la bóveda (_export_vault)."""
        self._export_vault()

    @staticmethod
    def _safe_filename(text: str) -> str:
        """Deja solo letras, números, punto, guion y guion bajo (para nombres de archivo)."""
        return g.re.sub(r"[^A-Za-z0-9_.\-]", "_", text or "") or "usuario"

    def _choose(self, title: str, message: str, options: list[tuple[str, str]],
                inline: bool = False) -> str | None:
        """Una opción por botón; devuelve la clave elegida o None. Por defecto es una ventanita
        de pregunta; con `inline=True` se muestra como pantalla dentro de la app."""
        win = self._inline_page() if inline else g.tk.Toplevel(self.root)
        win.title(title)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        self._set_popup_geometry(win, 560, 150 + 56 * len(options))
        choice: dict[str, str | None] = {"value": None}
        self._label(win, title, font_size=15, bold=True).pack(pady=(18, 4))
        self._label(win, message, color=g.C["muted"], font_size=10, wraplength=self._s(500),
                    justify="center").pack(padx=20, pady=(0, 12))
        for key, text in options:
            def pick(k=key):
                choice["value"] = k
                win.destroy()
            self._btn(win, text, pick, "Primary.TButton" if key == options[0][0] else "Secondary.TButton"
                      ).pack(fill="x", padx=40, pady=4)
        self._btn(win, "Cancelar", win.destroy).pack(pady=(8, 12))
        try:
            win.grab_set()
        except g.tk.TclError:
            pass
        self.root.wait_window(win)
        return choice["value"]

    def _vault_records(self) -> list[dict] | None:
        """Todas las entradas del usuario, descifradas (para exportar)."""
        vault = self.current_user["vault"]
        with g.db() as conn:
            rows = conn.execute("""SELECT service,username,password_encrypted,strength,category,notes,
                                          created_at,url,totp
                                   FROM passwords WHERE user_id=?""", (self.current_user["id"],)).fetchall()
        records = []
        try:
            for service, username, encrypted, strength, category, notes, created_at, url, totp in rows:
                records.append({"service": g.dec_text(vault, service), "username": g.dec_text(vault, username),
                                "password": vault.decrypt(encrypted.encode("utf-8")).decode("utf-8"),
                                "strength": g.dec_text(vault, strength), "category": g.dec_text(vault, category),
                                "notes": g.dec_text(vault, notes),
                                "created_at": created_at, "url": g.dec_text(vault, url),
                                "totp": g.dec_text(vault, totp)})
        except (g.InvalidToken, UnicodeDecodeError):
            g.messagebox.showerror("Error de bóveda", "No se pudo preparar la exportación.")
            return None
        return records

    def _export_vault(self):
        """Exportar: respaldo cifrado .cvault (recomendado) o CSV sin cifrar para llevar
        las contraseñas a otro gestor o navegador."""
        if not g.get_features(self.user_version).get("export"):
            g.messagebox.showwarning("Exportar", "La exportación no está disponible en este plan.")
            return
        fmt = self._choose("Exportar bóveda", "¿En qué formato quieres exportar tus contraseñas?", [
            ("cvault", "🔒 Respaldo cifrado .cvault (recomendado)"),
            ("csv", "📄 CSV sin cifrar (para Chrome, Edge, Bitwarden…)"),
        ])
        if fmt == "csv":
            self._export_csv()
        elif fmt == "cvault":
            self._export_cvault()

    def _export_cvault(self):
        """Crea un respaldo cifrado (.cvault) en la ubicación que elija el usuario, protegido
        con una contraseña propia."""
        if not self._ask_master():
            return
        export_password = g.simpledialog.askstring(
            "Proteger exportación", "Crea una contraseña para el archivo exportado (mínimo 12 caracteres):", show="*")
        if not export_password or len(export_password) < 12:
            g.messagebox.showerror("Contraseña insuficiente", "La contraseña de exportación debe tener al menos 12 caracteres.")
            return
        confirm = g.simpledialog.askstring("Confirmar contraseña", "Escríbela otra vez:", show="*")
        if confirm != export_password:
            g.messagebox.showerror("No coinciden", "Las contraseñas no coinciden. No se creó el archivo.")
            return
        records = self._vault_records()
        if records is None:
            return

        stamp = g.datetime.now().strftime("%Y%m%d_%H%M%S")
        documents = g.Path.home() / "Documents"
        path = g.filedialog.asksaveasfilename(
            title="Guardar respaldo cifrado", defaultextension=".cvault",
            initialdir=str(documents if documents.is_dir() else g.DATA_PATH),
            initialfile=f"export_{self._safe_filename(self.current_user['username'])}_{stamp}.cvault",
            filetypes=[("Respaldo cifrado de CipherVault", "*.cvault")])
        if not path:
            return
        salt = g.os.urandom(16)
        key = g.hashlib.pbkdf2_hmac("sha256", export_password.encode("utf-8"), salt, g.VAULT_KDF_ITERATIONS, dklen=32)
        payload = g._fernet_from_key(key).encrypt(g.json.dumps(records, ensure_ascii=False).encode("utf-8"))
        try:
            g.Path(path).write_text(g.json.dumps({
                "format": "CipherVault encrypted backup v1", "salt": g._b64(salt),
                "iterations": g.VAULT_KDF_ITERATIONS, "ciphertext": g._b64(payload)}, indent=2), encoding="utf-8")
        except OSError as exc:
            g.messagebox.showerror("No se pudo guardar", str(exc))
            return
        g.messagebox.showinfo("✅ Exportado", f"Respaldo cifrado guardado en:\n{path}\n\nNo compartas la contraseña de exportación.")

    def _export_csv(self):
        """Exporta un CSV SIN CIFRAR (formato de Chrome/Edge + totp y categoría), con advertencia."""
        if not g.messagebox.askyesno(
                "⚠️ Archivo sin cifrar",
                "El CSV guarda tus contraseñas en TEXTO PLANO: cualquiera que abra el archivo puede leerlas.\n\n"
                "Úsalo solo para importarlas en otro gestor o navegador y bórralo justo después.\n\n¿Continuar?"):
            return
        if not self._ask_master():
            return
        records = self._vault_records()
        if records is None:
            return
        stamp = g.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = g.filedialog.asksaveasfilename(
            title="Guardar CSV (sin cifrar)", defaultextension=".csv",
            initialfile=f"ciphervault_{self._safe_filename(self.current_user['username'])}_{stamp}.csv",
            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        try:
            # utf-8-sig: Excel lo abre con tildes correctas.
            g.Path(path).write_text(g.cvx.records_to_csv(records), encoding="utf-8-sig", newline="")
        except OSError as exc:
            g.messagebox.showerror("No se pudo guardar", str(exc))
            return
        g.log.info("Bóveda exportada a CSV (%d entradas)", len(records))
        g.messagebox.showinfo("✅ CSV exportado",
                            f"Se exportaron {len(records)} contraseñas a:\n{path}\n\n"
                            "Recuerda borrar este archivo cuando termines.")

    def _insert_records(self, records: list, source: str) -> dict | None:
        """Guarda entradas importadas (de .cvault o CSV). Omite las que ya existen (mismo
        servicio y usuario) y respeta el límite del plan. Devuelve el conteo o None si falla."""
        feats = g.get_features(self.user_version)
        vault = self.current_user["vault"]
        counts = {"imported": 0, "duplicate": 0, "limit": 0, "invalid": 0}
        try:
            with g.db() as conn:
                existing = {(g.dec_text(vault, s).lower(), g.dec_text(vault, u).lower()) for s, u in conn.execute(
                    "SELECT service, username FROM passwords WHERE user_id=?", (self.current_user["id"],))}
                total = len(existing)
                for rec in records:
                    if not isinstance(rec, dict) or not all(isinstance(rec.get(k), str) and rec.get(k)
                                                            for k in ("service", "password")) \
                            or not isinstance(rec.get("username", ""), str):
                        counts["invalid"] += 1
                        continue
                    username = rec.get("username", "")
                    ident = (rec["service"].lower(), username.lower())
                    if ident in existing:
                        counts["duplicate"] += 1
                        continue
                    if feats["max_passwords"] != -1 and total >= feats["max_passwords"]:
                        counts["limit"] += 1
                        continue
                    notes = str(rec.get("notes") or "")[:feats["notes_max_length"]]
                    totp = str(rec.get("totp") or "").strip()
                    if totp:
                        try:
                            g.cvx.parse_totp(totp)
                        except ValueError:
                            notes = (notes + f"\n2FA (no reconocido): {totp}").strip()[:feats["notes_max_length"]]
                            totp = ""
                    strength, _ = self._eval_strength(rec["password"])
                    conn.execute(
                        "INSERT INTO passwords(user_id,service,username,password_encrypted,strength,category,"
                        "notes,url,totp) VALUES(?,?,?,?,?,?,?,?,?)",
                        (self.current_user["id"], g.enc_text(vault, rec["service"]), g.enc_text(vault, username),
                         vault.encrypt(rec["password"].encode("utf-8")).decode("ascii"), g.enc_text(vault, strength),
                         g.enc_text(vault, str(rec.get("category") or "General")[:40]), g.enc_text(vault, notes),
                         g.enc_text(vault, str(rec.get("url") or "")), g.enc_text(vault, totp)))
                    existing.add(ident)
                    total += 1
                    counts["imported"] += 1
        except g.sqlite3.Error:
            g.log.exception("Fallo al importar (%s)", source)
            g.messagebox.showerror("Error", "No se pudo importar. No se hicieron cambios.")
            return None
        g.log.info("Importación %s: %s", source, counts)
        self._auto_backup()
        return counts

    def _import_summary(self, counts: dict, extra: str = "") -> str:
        summary = f"Importadas: {counts['imported']}"
        if counts["duplicate"]:
            summary += f"\nYa existían (omitidas): {counts['duplicate']}"
        if counts["limit"]:
            summary += (f"\nSuperaban el límite de tu plan (omitidas): {counts['limit']}"
                        "\n→ Con Premium no hay límite de contraseñas.")
        if counts["invalid"]:
            summary += f"\nEntradas inválidas (omitidas): {counts['invalid']}"
        return summary + extra

    def _offer_delete_source(self, path: str, counts: dict):
        """Ofrece borrar el archivo importado (está sin cifrar), pero solo si no quedó nada por
        fuera: si faltan contraseñas, ese archivo puede ser la única copia que tiene el usuario."""
        missing = counts["limit"] + counts["invalid"]
        if missing:
            g.messagebox.showwarning(
                "Conserva el archivo",
                f"{missing} contraseña(s) de este archivo NO se guardaron en CipherVault. No lo borres "
                f"hasta tenerlas en otro lugar, y guárdalo en un sitio seguro porque está sin cifrar:\n{path}")
            return
        if counts["imported"] and g.messagebox.askyesno(
                "Borrar el archivo",
                "El archivo tiene tus contraseñas SIN CIFRAR. Ya están guardadas en CipherVault.\n\n"
                f"¿Borrar ahora el archivo?\n{path}"):
            try:
                g.Path(path).unlink()
            except OSError as exc:
                g.messagebox.showwarning("No se pudo borrar", f"Bórralo a mano: {exc}")

    def _import_vault(self, path: str | None = None):
        """Importa contraseñas desde un respaldo .cvault de CipherVault o desde un CSV exportado
        por Chrome, Edge, Firefox, Bitwarden, LastPass, 1Password, KeePass, Apple u otro gestor."""
        if path is None:
            path = g.filedialog.askopenfilename(
                title="Elegir archivo para importar",
                filetypes=[("Respaldo de CipherVault, CSV o JSON de Bitwarden", "*.cvault *.csv *.json"),
                           ("Respaldo cifrado de CipherVault", "*.cvault"),
                           ("CSV de navegador u otro gestor", "*.csv"), ("Todos los archivos", "*.*")])
        if not path:
            return
        self._safety_backup("importar")
        if path.lower().endswith(".json"):
            self._import_json(path)
        elif path.lower().endswith(".csv"):
            self._import_csv(path)
        else:
            self._import_cvault(path)

    def _import_json(self, path: str):
        """Importa la exportación JSON (sin cifrar) de Bitwarden y ofrece borrar el archivo."""
        try:
            raw = g.Path(path).read_bytes()
            if len(raw) > g.cvx.MAX_CSV_BYTES:
                raise ValueError("El archivo es demasiado grande.")
            records, skipped = g.cvx.parse_bitwarden_json(raw.decode("utf-8-sig"))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            g.messagebox.showerror("No se pudo leer el archivo", str(exc))
            return
        if not records:
            g.messagebox.showwarning("Sin contraseñas", "El archivo no tiene contraseñas para importar.")
            return
        counts = self._insert_records(records, "csv")
        if counts is None:
            return
        extra = f"\nElementos que no son inicios de sesión: {skipped}" if skipped else ""
        g.messagebox.showinfo("Importación terminada", self._import_summary(counts, extra))
        self._offer_delete_source(path, counts)
        if hasattr(self, "content_frame") and self.content_frame.winfo_exists():
            self._tab_list()

    def _import_csv(self, path: str):
        """Importa un CSV de contraseñas y ofrece borrar el archivo (está sin cifrar)."""
        try:
            raw = g.Path(path).read_bytes()
            if len(raw) > g.cvx.MAX_CSV_BYTES:
                raise ValueError("El archivo es demasiado grande.")
            records, skipped = g.cvx.parse_password_csv(g.cvx.decode_csv_bytes(raw))
        except (OSError, ValueError, g.csv.Error) as exc:
            g.messagebox.showerror("No se pudo leer el CSV", str(exc))
            return
        if not records:
            g.messagebox.showwarning("Sin contraseñas", "El archivo no tiene contraseñas para importar.")
            return
        counts = self._insert_records(records, "csv")
        if counts is None:
            return
        extra = f"\nFilas sin contraseña o que no son inicios de sesión: {skipped}" if skipped else ""
        g.messagebox.showinfo("Importación terminada", self._import_summary(counts, extra))
        self._offer_delete_source(path, counts)
        if hasattr(self, "content_frame") and self.content_frame.winfo_exists():
            self._tab_list()

    def _import_cvault(self, path: str):
        """Importa un respaldo .cvault (creado con «Exportar bóveda»)."""
        if not self._ask_master():
            return
        backup_password = g.simpledialog.askstring(
            "Contraseña del respaldo", "Escribe la contraseña con la que se protegió ese archivo:", show="*")
        if not backup_password:
            return
        try:
            data = g.json.loads(g.Path(path).read_text(encoding="utf-8"))
            iterations = int(data["iterations"])
            if not 100_000 <= iterations <= 5_000_000:
                raise ValueError("iteraciones fuera de rango")
            salt = g.base64.urlsafe_b64decode(data["salt"].encode("ascii"))
            token = g.base64.urlsafe_b64decode(data["ciphertext"].encode("ascii"))
            key = g.hashlib.pbkdf2_hmac("sha256", backup_password.encode("utf-8"), salt, iterations, dklen=32)
            records = g.json.loads(g._fernet_from_key(key).decrypt(token).decode("utf-8"))
            if not isinstance(records, list):
                raise ValueError("formato inesperado")
        except (OSError, ValueError, KeyError, TypeError, g.InvalidToken):
            g.messagebox.showerror("No se pudo abrir",
                                 "El archivo está dañado o la contraseña es incorrecta. No se importó nada.")
            return
        counts = self._insert_records(records, "cvault")
        if counts is None:
            return
        g.messagebox.showinfo("Importación terminada", self._import_summary(counts))
        if hasattr(self, "content_frame") and self.content_frame.winfo_exists():
            self._tab_list()
