"""
ui_seguridad.py – Pestaña de Análisis de seguridad (fortaleza, repetidas, filtraciones).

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


class SeguridadMixin:
    # ─────────────────────────────────────────
    #  TAB: ANÁLISIS DE SEGURIDAD
    # ─────────────────────────────────────────
    def _tab_security(self):
        """
        Pestaña de análisis de seguridad (solo planes de pago): distribución de fortaleza,
        contraseñas duplicadas (comparando el texto ya descifrado, porque Fernet no produce
        el mismo cifrado dos veces) y búsqueda opcional de contraseñas filtradas
        (Have I Been Pwned, sin enviar nunca la contraseña).
        """
        self._clear_content()
        f = self.content_frame
        self._label(f, "🛡️ Análisis de seguridad", font_size=20, bold=True).pack(anchor="w", pady=(0, 16))

        if not g.get_features(self.user_version)["security_analysis"]:
            self._label(f, "🔒 Esta función requiere un plan de pago.",
                        font_size=14, color=g.C["warning"]).pack(pady=30)
            self._btn(f, "💳 Ver planes", self._show_plans_screen, "Wompi.TButton").pack()
            return

        vault = self.current_user["vault"]
        # La fortaleza va cifrada (no revela qué claves son débiles): se cuenta aquí.
        counts: dict[str, int] = {}
        for value in self._strengths():
            counts[value] = counts.get(value, 0) + 1
        dist = sorted(counts.items())
        with g.db() as conn:
            stored = conn.execute("SELECT service,password_encrypted FROM passwords WHERE user_id=?",
                                  (self.current_user["id"],)).fetchall()
        all_pwds = []
        for service, encrypted in stored:
            try:
                all_pwds.append((g.dec_text(vault, service),
                                 vault.decrypt(encrypted.encode("utf-8")).decode("utf-8")))
            except (g.InvalidToken, UnicodeDecodeError):
                continue
        self._security_pwds = all_pwds

        password_counts: dict[str, int] = {}
        for _, plain in all_pwds:
            password_counts[plain] = password_counts.get(plain, 0) + 1
        dups = sum(1 for count in password_counts.values() if count > 1)

        total = sum(c for _,c in dist)

        card = self._card(f)
        card.pack(fill="x", pady=(0, 12))
        self._label(card, "📊 Distribución de fortaleza", bold=True, font_size=12).pack(anchor="w", pady=(0, 10))

        for strength, count in dist:
            pct = count/total*100 if total else 0
            col_s = g.C["success"] if strength in ("FUERTE","MUY FUERTE") else \
                    g.C["warning"] if strength == "MODERADA" else g.C["danger"]
            emoji = "✅" if strength in ("FUERTE","MUY FUERTE") else \
                    "⚠️" if strength == "MODERADA" else "❌"
            self._label(card, f"{emoji} {strength}: {count} ({pct:.1f}%)", color=col_s).pack(anchor="w", pady=2)

        dup_col = g.C["danger"] if dups else g.C["success"]
        self._label(card, f"🔍 Contraseñas duplicadas: {dups}", color=dup_col).pack(anchor="w", pady=(10, 0))
        # Qué cuentas comparten contraseña (si una se filtra, caen todas las del grupo).
        for group in g.reused_groups(all_pwds)[:8]:
            self._label(card, "   • Misma contraseña en: " + ", ".join(group), color=g.C["warning"], font_size=9,
                        wraplength=self._s(760), justify="left").pack(anchor="w")

        # Servicios con contraseñas débiles
        if self.user_version in ("premium","developer"):
            weak = [svc for svc,pwd in all_pwds if self._eval_strength(pwd)[1] < 3]
            if weak:
                card2 = self._card(f)
                card2.pack(fill="x", pady=(0, 12))
                self._label(card2, "⚠️ Servicios con contraseñas débiles:",
                            bold=True, color=g.C["warning"]).pack(anchor="w", pady=(0, 8))
                for svc in weak[:8]:
                    self._label(card2, f"   • {svc}", color=g.C["text"]).pack(anchor="w", pady=1)
                if len(weak) > 8:
                    self._label(card2, f"   ... y {len(weak)-8} más", color=g.C["muted"]).pack(anchor="w")

        # Contraseñas filtradas (opcional, requiere internet)
        card_p = self._card(f)
        card_p.pack(fill="x", pady=(0, 12))
        self._label(card_p, "🌐 Contraseñas filtradas", bold=True, font_size=12).pack(anchor="w", pady=(0, 6))
        self._label(card_p,
                    "Comprueba si alguna de tus contraseñas aparece en filtraciones públicas. De cada "
                    "contraseña solo se envían los primeros 5 caracteres de su huella SHA-1 (k-anonimato); "
                    "la contraseña nunca sale de tu equipo.",
                    color=g.C["muted"], font_size=9, wraplength=self._s(640), justify="left").pack(anchor="w")
        self.pwned_status = g.tk.StringVar(value="")
        self._btn(card_p, "Buscar contraseñas filtradas", self._check_pwned).pack(anchor="w", pady=(8, 4))
        self._label(card_p, "", color=g.C["text"], font_size=10, wraplength=self._s(640), justify="left",
                    textvariable=self.pwned_status).pack(anchor="w")

        # Recomendaciones
        card3 = self._card(f)
        card3.pack(fill="x")
        self._label(card3, "💡 Recomendaciones", bold=True, font_size=12).pack(anchor="w", pady=(0, 10))
        recs = []
        weak_cnt = sum(c for s,c in dist if s in ("DÉBIL","MODERADA"))
        if weak_cnt:  recs.append(f"• Actualiza {weak_cnt} contraseña(s) débil(es)")
        if dups:      recs.append(f"• Cambia {dups} contraseña(s) duplicada(s)")
        if not recs:  recs.append("• ¡Excelente! Tu seguridad es sólida 🎉")
        for r in recs:
            self._label(card3, r, color=g.C["text"]).pack(anchor="w", pady=2)

    def _check_pwned(self):
        """Revisa en segundo plano cada contraseña contra Have I Been Pwned y muestra el resultado."""
        pwds = list(getattr(self, "_security_pwds", []))
        if not pwds:
            self.pwned_status.set("No hay contraseñas para revisar.")
            return
        if not g.messagebox.askyesno(
                "Buscar contraseñas filtradas",
                "Se consultará el servicio Have I Been Pwned por internet. Solo se envían 5 caracteres "
                "del hash de cada contraseña, nunca la contraseña.\n\n¿Continuar?"):
            return
        self.pwned_status.set("Revisando…")
        status_var = self.pwned_status

        def worker():
            found, error = [], None
            try:
                for service, plain in pwds:
                    hits = g.PwnedPasswords.count(plain)
                    if hits:
                        found.append((service, hits))
            except OSError:
                error = "No se pudo conectar con el servicio. Revisa tu conexión a internet."

            def show():
                if error:
                    status_var.set(error)
                elif found:
                    lines = [f"• {svc}: aparece en {n:,} filtraciones".replace(",", ".") for svc, n in found[:10]]
                    more = f"\n… y {len(found) - 10} más" if len(found) > 10 else ""
                    status_var.set("⚠️ Cambia estas contraseñas cuanto antes:\n" + "\n".join(lines) + more)
                else:
                    status_var.set("✅ Ninguna de tus contraseñas aparece en filtraciones conocidas.")
            self.root.after(0, show)

        g.threading.Thread(target=worker, daemon=True, name="pwned-check").start()
