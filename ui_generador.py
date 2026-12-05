"""
ui_generador.py – Pestaña del generador de contraseñas y frases.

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


class GeneradorMixin:
    # ─────────────────────────────────────────
    #  TAB: GENERADOR
    # ─────────────────────────────────────────
    def _tab_generator(self):
        """Pestaña del generador de contraseñas: controles de longitud y tipos de caracteres, resultado generado con su nivel de fortaleza, y acciones para copiar o guardar."""
        self._clear_content()
        f = self.content_frame

        self._label(f, "🔑 Generador de contraseñas", font_size=20, bold=True).pack(anchor="w")
        self._label(f, "Crea contraseñas fuertes al instante", color=g.C["muted"]).pack(anchor="w", pady=(0, 16))

        feats = g.get_features(self.user_version)
        max_l = feats["password_length_max"]

        cfg = self._card(f)
        cfg.pack(fill="x", pady=(0, 12))
        self.gen_config_card = cfg
        self._label(cfg, "⚙️ Configuración", bold=True, font_size=12).pack(anchor="w", pady=(0, 10))

        lf = g.tk.Frame(cfg, bg=g.C["card"])
        lf.pack(fill="x", pady=(0, 10))
        self._label(lf, f"Longitud (máx {max_l}):", color=g.C["muted"]).pack(side="left")
        self.gen_len = g.tk.IntVar(value=min(self.config.get("password_length", 16), max_l))
        g.tk.Scale(lf, from_=8, to=max_l, variable=self.gen_len,
                 orient="horizontal", bg=g.C["card"], fg=g.C["text"],
                 troughcolor=g.C["border"], highlightbackground=g.C["card"],
                 length=200).pack(side="left", padx=12)
        self._label(lf, str(self.gen_len.get()), color=g.C["muted"]).pack(side="left")

        # Tipo: contraseña aleatoria o frase de palabras (más fácil de recordar y de escribir).
        mode_row = g.tk.Frame(cfg, bg=g.C["card"])
        mode_row.pack(fill="x", pady=(0, 8))
        self.gen_mode = g.tk.StringVar(value=self.config.get("generator_mode", "password"))
        for text, value in (("Contraseña aleatoria", "password"), ("Frase de palabras", "phrase")):
            g.tk.Radiobutton(mode_row, text=text, value=value, variable=self.gen_mode, command=self._do_generate,
                           bg=g.C["card"], fg=g.C["text"], selectcolor=g.C["bg"], activebackground=g.C["card"],
                           font=("Segoe UI", 10)).pack(side="left", padx=(0, 14))
        phrase_row = g.tk.Frame(cfg, bg=g.C["card"])
        phrase_row.pack(fill="x", pady=(0, 8))
        self._label(phrase_row, "Palabras (frase):", color=g.C["muted"]).pack(side="left")
        max_words = 5 if self.user_version == "free" else 10
        self.gen_words = g.tk.IntVar(value=min(5, max_words))
        g.tk.Spinbox(phrase_row, from_=4, to=max_words, textvariable=self.gen_words, width=4,
                   command=self._do_generate).pack(side="left", padx=8)

        opf = g.tk.Frame(cfg, bg=g.C["card"])
        opf.pack(fill="x")
        self.gen_upper  = g.tk.BooleanVar(value=True)
        self.gen_lower  = g.tk.BooleanVar(value=True)
        self.gen_digits = g.tk.BooleanVar(value=True)
        self.gen_syms   = g.tk.BooleanVar(value=True)
        for text, var in [
            ("Mayúsculas (A-Z)", self.gen_upper),
            ("Minúsculas (a-z)", self.gen_lower),
            ("Números (0-9)",    self.gen_digits),
            ("Símbolos (!@#$)",  self.gen_syms),
        ]:
            g.tk.Checkbutton(opf, text=text, variable=var,
                           bg=g.C["card"], fg=g.C["text"],
                           selectcolor=g.C["bg"], activebackground=g.C["card"],
                           font=("Segoe UI", 10)).pack(anchor="w", pady=2)

        res = self._card(f)
        res.pack(fill="x", pady=(0, 12))
        self._label(res, "🔐 Contraseña generada:", bold=True, font_size=12).pack(anchor="w", pady=(0, 8))

        self.gen_result = g.tk.StringVar()
        g.ttk.Entry(res, textvariable=self.gen_result, font=("Consolas", 13), width=45).pack(fill="x", pady=(0, 4))

        self.gen_strength_lbl = self._label(res, "", color=g.C["success"])
        self.gen_strength_lbl.pack(anchor="w", pady=(0, 10))

        row = g.tk.Frame(res, bg=g.C["card"])
        row.pack()
        self.gen_actions_row = row
        self._btn(row, "🎲 Generar",    self._do_generate, "Primary.TButton").pack(side="left", padx=4)
        self._btn(row, "📋 Copiar",     self._copy_generated).pack(side="left", padx=4)
        self._btn(row, "💾 Guardar",    self._save_generated_form).pack(side="left", padx=4)

        self._do_generate()

    def _do_generate(self):
        """Genera una nueva contraseña aleatoria según las opciones elegidas (longitud y tipos de caracteres habilitados) y actualiza la indicación de fortaleza."""
        feats = g.get_features(self.user_version)
        if getattr(self, "gen_mode", None) is not None and self.gen_mode.get() == "phrase":
            try:
                words = int(self.gen_words.get())
            except (g.tk.TclError, ValueError):
                words = 5
            pwd = g.cvf.passphrase(min(words, 5 if self.user_version == "free" else 10))
            self.gen_result.set(pwd)
            strength, score = self._eval_strength(pwd)
            colors_ = {5: g.C["success"], 4: g.C["success"], 3: g.C["warning"], 2: g.C["danger"], 1: g.C["danger"]}
            bits = round(g.cvf.entropy_bits(len(pwd.split("-"))))
            self.gen_strength_lbl.config(text=f"Fortaleza: {strength}  ·  ≈{bits} bits de azar",
                                         fg=colors_.get(score, g.C["muted"]))
            return
        length = min(self.gen_len.get(), feats["password_length_max"])
        pools = [pool for enabled, pool in ((self.gen_lower.get(), g.string.ascii_lowercase),
                                            (self.gen_upper.get(), g.string.ascii_uppercase),
                                            (self.gen_digits.get(), g.string.digits),
                                            (self.gen_syms.get(), g.string.punctuation)) if enabled]
        if not pools:
            pools = [g.string.ascii_letters + g.string.digits]
        pwd = g.generate_password(length, pools)
        self.gen_result.set(pwd)
        strength, score = self._eval_strength(pwd)
        colors_ = {5: g.C["success"], 4: g.C["success"], 3: g.C["warning"], 2: g.C["danger"], 1: g.C["danger"]}
        self.gen_strength_lbl.config(text=f"Fortaleza: {strength}", fg=colors_.get(score, g.C["muted"]))

    def _copy_secret(self, text: str, seconds: int = 30):
        """Copia un secreto al portapapeles y lo borra a los `seconds` segundos si sigue ahí.
        Usa la ventana principal (no una emergente), así el borrado ocurre aunque se cierre
        la ventana desde la que se copió."""
        # Se marca como privado: no queda en el historial de Windows (Win+V), ni en el
        # portapapeles en la nube, ni en los historiales de macOS (ver cv_portapapeles).
        g.cvp.copy_secret(self.root, text)

        def clear_clipboard():
            try:
                g.cvp.clear_if_unchanged(self.root, text)
            except g.tk.TclError:
                pass
        self.root.after(seconds * 1000, clear_clipboard)

    def _copy_generated(self):
        """Copia la contraseña generada al portapapeles (se borra sola a los 30 s)."""
        pwd = self.gen_result.get()
        if pwd:
            self._copy_secret(pwd)
            g.messagebox.showinfo("✅ Copiado", "Contraseña copiada. El portapapeles se limpiará en 30 segundos.")

    def _save_generated_form(self):
        """Abre el formulario de 'agregar contraseña' con la contraseña recién generada ya rellenada."""
        pwd = self.gen_result.get()
        if not pwd:
            g.messagebox.showwarning("Vacío", "Genera una contraseña primero.")
            return
        self._show_add_form(prefill_password=pwd)
