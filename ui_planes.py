"""
ui_planes.py – Pantalla de planes (pago con Wompi), activación e información de la licencia.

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


class PlanesMixin:
    # ─────────────────────────────────────────
    #  PLANES / PAGO CON WOMPI
    # ─────────────────────────────────────────
    def _show_plans_screen(self, preselect: str = ""):
        """Pantalla de planes: clara, con info completa de cada uno."""
        self._clear_content() if hasattr(self, "content_frame") and self.content_frame.winfo_exists() else None

        if preselect and preselect in g.ALL_PLANES:
            self._show_wompi_checkout(preselect)
            return

        win = self._inline_page()
        win.title("Planes CipherVault")
        self._set_popup_geometry(win, 980, 720)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        win.grab_set()

        # ── Header ──────────────────────────────────────────
        header = g.tk.Frame(win, bg=g.C["bg"])
        header.pack(fill="x", pady=(16, 4))
        self._label(header, "Elige tu plan", font_size=24, bold=True,
                    color=g.C["primary"]).pack()
        self._label(header, "Todas las opciones incluyen Premium completo · Pago seguro con Wompi "
                            "(PSE, Nequi o tarjeta) · El plan se vincula al email usado en el pago",
                    color=g.C["muted"], font_size=10).pack(pady=(4, 0))
        self._label(header, f"El plan gratis sigue disponible con hasta {g.FREE_MAX_PASSWORDS} contraseñas, "
                            "y en todos los planes puedes exportar tu bóveda.",
                    color=g.C["muted"], font_size=9).pack(pady=(2, 0))

        # ── Tarjetas de planes ──────────────────────────────
        plans_frame = g.tk.Frame(win, bg=g.C["bg"])
        plans_frame.pack(fill="both", expand=True, padx=30, pady=12)

        for i, (plan_key, plan) in enumerate(g.planes_en_venta().items()):
            outer_card = g.tk.Frame(plans_frame, bg=g.C["card"], padx=2, pady=2)
            outer_card.grid(row=0, column=i, padx=12, sticky="nsew")
            plans_frame.columnconfigure(i, weight=1)

            # franja superior de color
            g.tk.Frame(outer_card, bg=plan["color"], height=6).pack(fill="x")

            card = g.tk.Frame(outer_card, bg=g.C["card"], padx=18, pady=14)
            card.pack(fill="both", expand=True)

            # nombre del plan (+ etiqueta destacada, si tiene)
            if plan.get("badge"):
                g.tk.Label(card, text=plan["badge"], font=("Segoe UI", 8, "bold"),
                         bg=plan["color"], fg="#000000", padx=6).pack(anchor="w", pady=(0, 4))
            self._label(card, plan["nombre"], font_size=18, bold=True,
                        color=plan["color"]).pack(anchor="w")

            # precio grande y claro
            # precio_cop ya está expresado en pesos colombianos, no en centavos
            cop_formatted = f"COP {plan['precio_cop']:,.0f}".replace(",", ".")
            self._label(card, cop_formatted, font_size=22, bold=True,
                        color=g.C["text"]).pack(anchor="w", pady=(6, 0))
            self._label(card, plan["periodo"].strip(), font_size=10,
                        color=g.C["muted"]).pack(anchor="w", pady=(0, 4))

            # descripcion corta
            self._label(card, plan["descripcion"], color=g.C["muted"],
                        font_size=10, wraplength=self._s(230), justify="left").pack(anchor="w", pady=(0, 8))

            # separador
            g.tk.Frame(card, bg=g.C["border"], height=1).pack(fill="x", pady=(0, 8))

            # lista de caracteristicas, una por linea, clara
            for feat in plan.get("features", []):
                feat_row = g.tk.Frame(card, bg=g.C["card"])
                feat_row.pack(anchor="w", fill="x", pady=1)
                g.tk.Label(feat_row, text="✓", font=("Segoe UI", 10, "bold"),
                         bg=g.C["card"], fg=g.C["success"]).pack(side="left", padx=(0, 8))
                self._label(feat_row, feat, color=g.C["text"], font_size=9,
                            wraplength=self._s(210), justify="left").pack(side="left")

            # boton comprar
            def on_buy(pk=plan_key, pw=win):
                pw.destroy()
                self._show_wompi_checkout(pk)

            g.tk.Button(card, text=f"Elegir {plan['nombre'].lower()}",
                      command=on_buy,
                      bg=plan["color"], fg="#000000",
                      font=("Segoe UI", 11, "bold"),
                      relief="flat", padx=18, pady=10,
                      cursor="hand2").pack(fill="x", pady=(10, 0))

        # ── plan para empresas ──────────────────────────────
        team = g.TEAM_PLANES["equipo_3"]
        strip = g.tk.Frame(win, bg=g.C["card"], padx=18, pady=10)
        strip.pack(fill="x", padx=42, pady=(0, 4))
        # El botón va primero para que un texto largo no lo recorte.
        g.tk.Button(strip, text="Ver paquetes", command=lambda: [win.destroy(), self._choose_team_plan()],
                  bg=team["color"], fg="#000000", font=("Segoe UI", 10, "bold"), relief="flat",
                  padx=12, pady=4, cursor="hand2").pack(side="right")
        team_price = f"COP {team['precio_cop']:,.0f}".replace(",", ".")
        team_year = f" · anual con {g.ahorro_equipo_anual()} % menos" if g.equipo_anual_disponible() else ""
        self._label(strip, f"👥 ¿Para tu empresa? Plan Equipo desde {team_price}/mes{team_year}",
                    bold=True, color=team["color"]).pack(side="left")
        self._label(strip, "  Hasta 34 % menos por persona · registro de actividad e informe de seguridad",
                    color=g.C["muted"],
                    font_size=9).pack(side="left")

        # ── pie de pagina: explicacion breve y clara ─────────
        footer = g.tk.Frame(win, bg=g.C["bg"])
        footer.pack(fill="x", padx=30, pady=(0, 8))
        foot_btns = g.tk.Frame(footer, bg=g.C["bg"])
        foot_btns.pack(pady=(8, 0))
        self._btn(foot_btns, "🔑 Ya tengo un código",
                  lambda: [win.destroy(), self._activate_license_dialog()]).pack(side="left", padx=6)
        self._btn(foot_btns, "Volver", win.destroy).pack(side="left", padx=6)

    def _choose_team_plan(self):
        """Elige la duración (mensual o anual) y el paquete del plan Equipo, y abre su pago."""
        anual = False
        while True:
            key = self._choose("Plan Equipo", "Un solo pago de la empresa; te llegan por correo los códigos "
                                              "para repartir. Incluye Premium para cada persona, bóveda "
                                              "compartida con roles, registro de actividad e informe de "
                                              "seguridad.", self._team_plan_options(anual), inline=True)
            if key != "cambiar_periodo":
                break
            anual = not anual
        if key:
            self._show_wompi_checkout(key)

    def _team_plan_options(self, anual: bool) -> list[tuple[str, str]]:
        """Botones de la pantalla del plan Equipo: los paquetes y el cambio entre mensual y anual."""
        options = []
        if not anual and g.equipo_anual_disponible():
            options.append(("cambiar_periodo", f"📅 Ver pago anual: ahorra {g.ahorro_equipo_anual()} %"))
        for key, plan in (g.TEAM_PLANES_ANUAL if anual else g.TEAM_PLANES).items():
            price = f"COP {plan['precio_cop']:,.0f}".replace(",", ".")
            per_user = (f" · {plan['precio_cop'] // plan['usuarios']:,.0f} por persona{' al año' if anual else ''}".replace(",", ".")
                        + (f" (−{plan['ahorro_pct']} %)" if plan["ahorro_pct"] > 0 else "")
                        if plan["usuarios"] else "")
            options.append((key, f"{plan['nombre'].split(' · ')[1]} — {price}{plan['periodo']}{per_user}"))
        if anual:
            options.append(("cambiar_periodo", "📅 Ver pago mensual"))
        return options

    def _show_wompi_checkout(self, plan_key: str):
        """Abre el Payment Link fijo de Wompi para el plan y muestra las instrucciones de activación."""
        plan = g.ALL_PLANES[plan_key]

        if not g.WompiHelper.has_link(plan_key):
            g.messagebox.showerror(
                "Link no configurado",
                f"No hay un link de pago configurado para el plan {plan['nombre']} en esta versión. "
                "Escribe a soporte para completar tu compra.")
            return

        user_email = ""
        if self.current_user:
            user_email = self.current_user.get("email", "") or ""

        g.WompiHelper.open_checkout(plan_key)

        win = self._inline_page()
        win.title("💳 Pago en proceso")
        self._set_popup_geometry(win, 600, 580)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        win.grab_set()

        self._label(win, "✅ Checkout abierto en tu navegador",
                    font_size=16, bold=True, color=g.C["success"]).pack(pady=(24, 8))
        price_text = f"COP {plan['precio_cop']:,.0f}".replace(",", ".")
        plan_title = plan["nombre"] if plan["plan"] == "equipo" else f"Premium {plan['nombre'].lower()}"
        self._label(win, f"Plan seleccionado: {plan_title} · {price_text}{plan['periodo']}",
                    color=g.C["muted"]).pack()

        body = self._card(win, padx=24, pady=20)
        body.pack(fill="x", padx=24, pady=16)

        # Aviso crítico: el código solo funciona en la cuenta con el email usado en el pago
        warn = g.tk.Frame(body, bg=g.C["warning"], padx=14, pady=10)
        warn.pack(fill="x", pady=(0, 14))
        if plan["plan"] == "equipo":
            n_codes = (f"los {plan['usuarios']} códigos" if plan["usuarios"] else "el código de empresa")
            warn_text = (f"⚠️ Te llegarán {n_codes} al email que escribas en Wompi.\n"
                         "Repártelos: cada persona lo activa en SU cuenta, con su propio correo.")
        elif user_email:
            warn_text = (f"⚠️ IMPORTANTE: paga con este email exacto:\n{user_email}\n"
                         f"El código sirve para esta cuenta, hasta en {g.MAX_DEVICES} equipos.")
        else:
            warn_text = ("⚠️ IMPORTANTE: paga con el MISMO email de tu cuenta de CipherVault.\n"
                         f"El código sirve para esa cuenta, hasta en {g.MAX_DEVICES} equipos.")
        g.tk.Label(warn, text=warn_text, font=("Segoe UI", 10, "bold"), wraplength=self._s(460),
                 bg=g.C["warning"], fg="#000000", justify="left").pack(anchor="w")

        if plan["plan"] == "equipo":
            steps = [
                "1️⃣  Completa el pago en la ventana del navegador.",
                "2️⃣  Al aprobarse, te llega un correo con los códigos (revisa también spam).",
                "3️⃣  Dale un código a cada persona: lo pega en «Activar licencia» de su cuenta.",
                "4️⃣  Luego crea el equipo en la pestaña «Bóveda de equipo» y agrega a cada persona.",
            ]
        else:
            steps = None
        steps = steps or [
            "1️⃣  Completa el pago en la ventana del navegador.",
            "2️⃣  Al aprobarse, recibirás un correo con tu código de activación.",
            "3️⃣  Vuelve aquí, pulsa «Activar licencia» y pega el código.",
            "4️⃣  Tu plan queda activo de inmediato (revisa también la carpeta de spam).",
        ]
        for step in steps:
            self._label(body, step, font_size=10, color=g.C["text"], wraplength=self._s(460),
                        justify="left").pack(anchor="w", pady=3)

        def reopen():
            g.WompiHelper.open_checkout(plan_key)

        btn_r = g.tk.Frame(win, bg=g.C["bg"])
        btn_r.pack(pady=12)
        g.tk.Button(btn_r, text="🔄 Reabrir checkout", command=reopen,
                  bg=g.C["wompi"], fg="#ffffff", font=("Segoe UI", 11, "bold"),
                  relief="flat", padx=16, pady=8, cursor="hand2").pack(side="left", padx=6)
        self._btn(btn_r, "🔑 Activar licencia",
                  lambda: [win.destroy(), self._activate_license_dialog()],
                  "Primary.TButton").pack(side="left", padx=6)
        self._btn(btn_r, "Cerrar", win.destroy).pack(side="left", padx=6)

    # ─────────────────────────────────────────
    #  INFORMACIÓN DE LICENCIA
    # ─────────────────────────────────────────
    def _show_license_info(self):
        """Muestra en una ventana emergente el estado actual de la licencia: usuario, email, plan, vigencia y tipo de cuenta."""
        win = self._inline_page()
        win.title("📜 Mi licencia")
        self._set_popup_geometry(win, 480, 360)
        win.configure(bg=g.C["bg"])
        win.transient(self.root)
        win.grab_set()

        self._label(win, "📜 Información de licencia",
                    font_size=18, bold=True, color=g.C["primary"]).pack(pady=(20, 12))

        body = self._card(win, padx=24, pady=20)
        body.pack(fill="x", padx=24)

        uname = self.current_user["username"] if self.current_user else "—"
        ver   = g.get_features(self.user_version)

        if self.is_developer:
            status = "Ilimitada ⚡"
            color  = g.C["primary"]
        else:
            expiry = self.current_user.get("license_expiry") if self.current_user else None
            if expiry:
                try:
                    ed = g.datetime.strptime(expiry, "%Y-%m-%d %H:%M:%S")
                    lic_status = self.current_user.get("license_status")
                    if lic_status == "grace":
                        status = (f"Venció el {ed.strftime('%d/%m/%Y')} · período de gracia "
                                  f"({g.grace_days_left(expiry)} día(s))")
                        color  = g.C["warning"]
                    elif lic_status in ("expired", "tampered"):
                        status = f"Venció el {ed.strftime('%d/%m/%Y')} · plan gratis"
                        color  = g.C["danger"]
                    elif ed.year >= g.datetime.now().year + 50:
                        status = "De por vida"
                        color  = g.C["success"]
                    else:
                        status = f"Activa hasta {ed.strftime('%d/%m/%Y')}"
                        color  = g.C["warning"] if (ed - g.datetime.now()).days < g.RENEW_NOTICE_DAYS else g.C["success"]
                except Exception:
                    status = expiry
                    color  = g.C["muted"]
            else:
                status = "Versión gratuita"
                color  = g.C["muted"]

        items = [
            ("👤 Usuario",  uname),
            ("📧 Email",    (self.current_user.get("email") if self.current_user else None) or "— (no registrado)"),
            ("📦 Plan",     ver["name"]),
            ("⚡ Estado",   status),
            ("🔑 Tipo",     self.user_version.upper()),
        ]
        for lbl, val in items:
            row = g.tk.Frame(body, bg=g.C["card"])
            row.pack(fill="x", pady=4)
            self._label(row, lbl, bold=True, color=g.C["muted"]).pack(side="left")
            self._label(row, val, color=color).pack(side="left", padx=12)

        btn_r = g.tk.Frame(win, bg=g.C["bg"])
        btn_r.pack(pady=16)
        if self.user_version not in ("premium","developer"):
            self._btn(btn_r, "💳 Comprar plan", self._show_plans_screen, "Wompi.TButton").pack(side="left", padx=6)
        if self.current_user and self.user_version != "developer":
            self._btn(btn_r, "🔑 Activar licencia",
                      lambda: [win.destroy(), self._activate_license_dialog()]).pack(side="left", padx=6)
        self._btn(btn_r, "✅ Cerrar", win.destroy, "Primary.TButton").pack(side="left", padx=6)
