"""
ui_configuracion.py – Pestaña de Configuración (bloqueo, tema, tamaño de letra, actualizaciones).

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


class ConfiguracionMixin:
    # ─────────────────────────────────────────
    #  CONFIGURACIÓN
    # ─────────────────────────────────────────
    def _tab_settings(self):
        """Pestaña de configuración: longitud predeterminada del generador y resumen de las funciones incluidas en el plan actual."""
        self._clear_content()
        f = self.content_frame
        self._label(f, "⚙️ Configuración", font_size=20, bold=True).pack(anchor="w", pady=(0, 16))

        card = self._card(f, padx=24, pady=20)
        card.pack(fill="x")

        feats = g.get_features(self.user_version)
        max_l = feats["password_length_max"]

        self._label(card, "Longitud predeterminada de contraseñas:",
                    bold=True, color=g.C["muted"]).pack(anchor="w", pady=(0, 6))
        lf = g.tk.Frame(card, bg=g.C["card"])
        lf.pack(fill="x", pady=(0, 16))
        self.settings_len = g.tk.IntVar(value=min(self.config.get("password_length", 16), max_l))
        g.tk.Scale(lf, from_=8, to=max_l, variable=self.settings_len,
                 orient="horizontal", bg=g.C["card"], fg=g.C["text"],
                 troughcolor=g.C["border"], highlightbackground=g.C["card"],
                 length=220).pack(side="left")
        self._label(lf, f"Máx: {max_l}", color=g.C["muted"]).pack(side="left", padx=10)

        self._label(card, "Bloqueo automático por inactividad:",
                    bold=True, color=g.C["muted"]).pack(anchor="w", pady=(0, 6))
        current_lock = self._lock_timeout_seconds()
        labels = {label: secs for label, secs in self.LOCK_CHOICES}
        current_label = next((label for label, secs in self.LOCK_CHOICES if secs == current_lock),
                             self.LOCK_CHOICES[3][0])
        self.settings_lock = g.tk.StringVar(value=current_label)
        g.ttk.Combobox(card, textvariable=self.settings_lock, values=list(labels), width=18,
                     state="readonly").pack(anchor="w", pady=(0, 16))

        look = g.tk.Frame(card, bg=g.C["card"])
        look.pack(anchor="w", pady=(0, 16))
        self._label(look, "Tema:", bold=True, color=g.C["muted"]).grid(row=0, column=0, sticky="w")
        self.settings_theme = g.tk.StringVar(value="Claro" if self.config.get("theme") == "light" else "Oscuro")
        g.ttk.Combobox(look, textvariable=self.settings_theme, values=["Oscuro", "Claro"], width=10,
                     state="readonly").grid(row=0, column=1, padx=(8, 24))
        self._label(look, "Tamaño de letra:", bold=True, color=g.C["muted"]).grid(row=0, column=2, sticky="w")
        self.settings_font = g.tk.StringVar(value=self.config.get("font_scale", "Normal"))
        g.ttk.Combobox(look, textvariable=self.settings_font, values=list(g.FONT_SCALES), width=12,
                     state="readonly").grid(row=0, column=3, padx=8)
        self.settings_updates = g.tk.BooleanVar(value=bool(self.config.get("check_updates", True)))
        g.tk.Checkbutton(card, text="Avisarme cuando haya una versión nueva (consulta GitHub una vez al día)",
                       variable=self.settings_updates, bg=g.C["card"], fg=g.C["text"], selectcolor=g.C["bg"],
                       activebackground=g.C["card"], font=("Segoe UI", 10)).pack(anchor="w", pady=(0, 16))

        btn_r = g.tk.Frame(card, bg=g.C["card"])
        btn_r.pack()
        self._btn(btn_r, "💾 Guardar", self._save_settings, "Primary.TButton").pack(side="left", padx=6)
        self._btn(btn_r, "🔄 Restablecer", self._reset_settings).pack(side="left", padx=6)

        # seguridad de la cuenta
        # Seguridad (izquierda) y funciones del plan (derecha) en una misma fila.
        sec_info_row = g.tk.Frame(f, bg=g.C["bg"])
        sec_info_row.pack(fill="x", pady=(12, 0))
        # Auto-escritura (izquierda) y sincronización (derecha) en otra fila.
        extra_row = g.tk.Frame(f, bg=g.C["bg"])
        extra_row.pack(fill="x", pady=(12, 0))
        sec = self._card(sec_info_row, padx=24, pady=20)
        sec.pack(side="left", fill="both", expand=True, padx=(0, 6))
        self._label(sec, "Seguridad de la cuenta", bold=True).pack(anchor="w", pady=(0, 8))
        sec_row = g.tk.Frame(sec, bg=g.C["card"])
        sec_row.pack(anchor="w")
        self._btn(sec_row, "🔐 Cambiar contraseña maestra", self._change_master_password).pack(side="left", padx=(0, 8))
        self._btn(sec_row, "📄 Kit de emergencia (PDF)", self._save_emergency_kit).pack(side="left")

        if g.IS_WINDOWS:
            with g.db() as conn:
                hello_on = bool((g.get_user_by_id(conn, self.current_user["id"]) or {}).get("hello_wrapped"))
            self._label(sec, "Windows Hello (huella, rostro o PIN)", bold=True,
                        color=g.C["muted"]).pack(anchor="w", pady=(14, 4))
            if hello_on:
                self._label(sec, "✅ Activado: puedes entrar sin escribir la contraseña maestra.",
                            color=g.C["success"], font_size=10).pack(anchor="w")
                self._btn(sec, "Desactivar Windows Hello", self._disable_hello).pack(anchor="w", pady=(6, 0))
            else:
                self._btn(sec, "🪟 Activar Windows Hello", self._enable_hello).pack(anchor="w")

        # verificación en dos pasos al iniciar sesión (Premium y Equipo)
        with g.db() as conn:
            u2 = g.get_user_by_id(conn, self.current_user["id"]) or {}
        tfa_on = bool(u2.get("login_totp"))
        self._label(sec, "Verificación en dos pasos al iniciar sesión", bold=True,
                    color=g.C["muted"]).pack(anchor="w", pady=(14, 4))
        if tfa_on:
            try:
                left = len(g.json.loads(u2.get("login_totp_backup") or "[]"))
            except ValueError:
                left = 0
            self._label(sec, f"✅ Activada: después de la contraseña maestra se pide el código de tu "
                             f"celular. Códigos de respaldo sin usar: {left}.",
                        color=g.C["success"], font_size=10, wraplength=self._s(440), justify="left").pack(anchor="w")
            row2 = g.tk.Frame(sec, bg=g.C["card"])
            row2.pack(anchor="w", pady=(6, 0))
            self._btn(row2, "🔁 Nuevos códigos de respaldo", self._regen_backup_codes).pack(side="left", padx=(0, 8))
            self._btn(row2, "Desactivar", self._disable_login_2fa).pack(side="left")
        elif g.get_features(self.user_version).get("login_2fa"):
            self._label(sec, "Pide además un código de 6 dígitos de Google Authenticator, Microsoft "
                             "Authenticator u otra app similar cada vez que entras.",
                        color=g.C["muted"], font_size=10, wraplength=self._s(440), justify="left").pack(anchor="w")
            self._btn(sec, "📱 Activar verificación en dos pasos", self._enable_login_2fa).pack(anchor="w", pady=(6, 0))
        else:
            self._label(sec, "🔒 Disponible en los planes Premium y Equipo.", color=g.C["muted"],
                        font_size=10).pack(anchor="w")
            self._btn(sec, "Ver planes", self._show_plans_screen).pack(anchor="w", pady=(6, 0))

        # auto-escritura (Windows y macOS)
        if g.IS_WINDOWS or g.sys.platform == "darwin":
            auto = self._card(extra_row, padx=24, pady=16)
            auto.pack(side="left", fill="both", expand=True, padx=(0, 6))
            self._label(auto, f"Auto-escritura ({g.cvx.AUTOTYPE_HOTKEY_LABEL})", bold=True).pack(anchor="w")
            self._label(auto, "Abre la página de inicio de sesión, haz clic en el campo de usuario y pulsa "
                              f"{g.cvx.AUTOTYPE_HOTKEY_LABEL}: CipherVault escribe tu usuario y contraseña. "
                              "En el navegador reconoce el sitio por la dirección de la página (la página "
                              "web guardada o, si no la tiene, el nombre del servicio); en otros programas, "
                              "por el título de la ventana.",
                        color=g.C["muted"], font_size=9, wraplength=self._s(440), justify="left"
                        ).pack(anchor="w", pady=(4, 8))
            self.settings_autotype = g.tk.BooleanVar(value=bool(self.config.get("autotype_enabled", True)))
            self.settings_enter = g.tk.BooleanVar(value=bool(self.config.get("autotype_enter", False)))
            for text, var in (("Activar el atajo", self.settings_autotype),
                              ("Pulsar Enter al final (inicia sesión de una vez)", self.settings_enter)):
                g.tk.Checkbutton(auto, text=text, variable=var, bg=g.C["card"], fg=g.C["text"],
                               selectcolor=g.C["card2"], activebackground=g.C["card"],
                               activeforeground=g.C["text"], font=("Segoe UI", 10), highlightthickness=0,
                               command=self._save_autotype_settings).pack(anchor="w")
            hotkey = getattr(self, "_hotkey", None)
            if hotkey and hotkey.error:
                self._label(auto, f"⚠️ {hotkey.error}", color=g.C["warning"], font_size=9,
                            wraplength=self._s(440), justify="left").pack(anchor="w", pady=(6, 0))
            if g.sys.platform == "darwin" and not g.cvx.mac_accessibility_trusted():
                self._btn(auto, "Abrir ajustes de Accesibilidad",
                          g.cvx.open_mac_accessibility_settings).pack(anchor="w", pady=(6, 0))

        # info versión
        if feats.get("sync"):
            sync_card = self._card(extra_row, padx=24, pady=16)
            sync_card.pack(side="left", fill="both", expand=True, padx=(6, 0))
            cfg = self._sync_config()
            head = g.tk.Frame(sync_card, bg=g.C["card"])
            head.pack(fill="x")
            self._label(head, "Sincronizar entre tus equipos", bold=True).pack(side="left")
            if cfg:
                self._label(sync_card, f"📁 {cfg['path']}", color=g.C["muted"], font_size=9,
                            wraplength=self._s(440), justify="left").pack(anchor="w", pady=(4, 0))
                if getattr(self, "_sync_status", ""):
                    self._label(sync_card, self._sync_status, color=g.C["muted"], font_size=9).pack(anchor="w")
                row = g.tk.Frame(sync_card, bg=g.C["card"])
                row.pack(anchor="w", pady=(6, 0))
                self._btn(row, "🔄 Sincronizar ahora", lambda: self._sync_now(interactive=True)).pack(side="left", padx=(0, 6))
                self._btn(row, "Desactivar", self._disable_sync).pack(side="left")
            else:
                self._label(sync_card, "Elige una carpeta de OneDrive, Google Drive o Dropbox. Tus contraseñas "
                                       "se guardan ahí cifradas: nunca pasan por servidores de CipherVault.",
                            color=g.C["muted"], font_size=9, wraplength=self._s(440), justify="left"
                            ).pack(anchor="w", pady=(4, 6))
                self._btn(sync_card, "📁 Elegir carpeta y activar", self._enable_sync).pack(anchor="w")

        info = self._card(sec_info_row, padx=24, pady=20)
        info.pack(side="left", fill="both", expand=True, padx=(6, 0))
        self._label(info, f"✅ Funciones de tu plan {feats['name']}:", bold=True).pack(anchor="w", pady=(0, 8))
        for feature, val in [
            ("Máx contraseñas",     "Ilimitadas" if feats["max_passwords"]==-1 else str(feats["max_passwords"])),
            ("Análisis de seguridad", "✅" if feats["security_analysis"] else "❌"),
            ("Categorías",           "✅" if feats["categories"] else "❌"),
            ("Exportación",          "✅" if feats["export"] else "❌"),
            ("Backup automático",    "✅" if feats["backup"] else "❌"),
            ("Long. máx contraseña", f"{feats['password_length_max']} caracteres"),
        ]:
            row = g.tk.Frame(info, bg=g.C["card"])
            row.pack(fill="x", pady=2)
            self._label(row, feature, color=g.C["muted"]).pack(side="left")
            self._label(row, val, color=g.C["text"]).pack(side="left", padx=12)

    LOCK_CHOICES = [("Desactivado", 0), ("1 minuto", 60), ("2 minutos", 120), ("5 minutos", 300),
                    ("10 minutos", 600), ("15 minutos", 900), ("30 minutos", 1800)]

    def _save_autotype_settings(self):
        self.config["autotype_enabled"] = bool(self.settings_autotype.get())
        self.config["autotype_enter"] = bool(self.settings_enter.get())
        self._save_config()
        self._start_autotype()

    def _save_settings(self):
        """Guarda la longitud de contraseña predeterminada y el tiempo de bloqueo automático."""
        self.config["password_length"] = self.settings_len.get()
        self.config["lock_timeout"] = dict(self.LOCK_CHOICES).get(self.settings_lock.get(), 300)
        appearance = (self.config.get("theme"), self.config.get("font_scale"))
        if hasattr(self, "settings_theme"):
            self.config["theme"] = "light" if self.settings_theme.get() == "Claro" else "dark"
            self.config["font_scale"] = self.settings_font.get() if self.settings_font.get() in g.FONT_SCALES else "Normal"
            self.config["check_updates"] = bool(self.settings_updates.get())
        self._save_config()
        if appearance != (self.config.get("theme"), self.config.get("font_scale")):
            self._apply_appearance()           # se redibuja todo con el tema y tamaño nuevos
            self._setup_styles()
            self._show_main()
            self._tab_settings()
        g.messagebox.showinfo("✅ Guardado", "Configuración guardada.")

    def _reset_settings(self):
        """Restablece la configuración a sus valores por defecto, con confirmación previa."""
        if g.messagebox.askyesno("Confirmar", "¿Restablecer configuración por defecto?"):
            self.config["password_length"] = 16
            self.config["lock_timeout"] = 300
            self.config["theme"], self.config["font_scale"] = "dark", "Normal"
            self.config["check_updates"] = True
            self._save_config()
            self._apply_appearance()
            self._setup_styles()
            self._show_main()
            self._tab_settings()
