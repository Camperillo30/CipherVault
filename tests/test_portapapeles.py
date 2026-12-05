"""Portapapeles privado: la lógica de Windows se prueba con una API simulada que registra
las llamadas (en Linux no hay portapapeles de Windows), y el respaldo de Tk con una ventana real."""
import tkinter as tk

import pytest

import cv_portapapeles as cvp


class FakeWin:
    def __init__(self, open_ok=True):
        self.open_ok, self.calls, self.data, self.formats = open_ok, [], {}, {}

    def open(self):
        self.calls.append("open"); return self.open_ok

    def empty(self):
        self.calls.append("empty"); self.data.clear()

    def register(self, name):
        return self.formats.setdefault(name, 0xC000 + len(self.formats))

    def put(self, fmt, data):
        self.data[fmt] = data; return True

    def close(self):
        self.calls.append("close")


def test_windows_marca_el_contenido_como_privado():
    api = FakeWin()
    assert cvp.windows_copy_private("Zq9#mLp2", api)
    assert api.data[cvp.CF_UNICODETEXT] == "Zq9#mLp2\0".encode("utf-16-le")
    for name in cvp.PRIVATE_FORMATS:                       # los tres formatos, con DWORD 0
        assert api.data[api.formats[name]] == b"\0\0\0\0"
    assert api.calls == ["open", "empty", "close"]          # siempre se cierra


def test_windows_portapapeles_ocupado_no_rompe():
    api = FakeWin(open_ok=False)
    assert cvp.windows_copy_private("x", api) is False


def test_mac_usa_tipo_oculto():
    class PB:
        def __init__(self): self.types, self.values = None, {}
        def clearContents(self): self.values.clear()
        def declareTypes_owner_(self, types, owner): self.types = types
        def setString_forType_(self, value, kind): self.values[kind] = value; return True

    pb = PB()

    class AppKit:
        NSPasteboardTypeString = "public.utf8-plain-text"
        class NSPasteboard:
            @staticmethod
            def generalPasteboard(): return pb

    assert cvp.mac_copy_private("secreto", AppKit)
    assert cvp.MAC_CONCEALED_TYPE in pb.types and pb.values["public.utf8-plain-text"] == "secreto"


@pytest.fixture
def root():
    try:
        r = tk.Tk()
    except tk.TclError:
        pytest.skip("sin pantalla")
    r.withdraw()
    yield r
    r.destroy()


def test_tk_copia_y_borra_solo_si_no_cambio(root):
    assert cvp.copy_secret(root, "clave-1") == "tk"        # en Linux usa Tk
    assert root.clipboard_get() == "clave-1"
    root.clipboard_clear(); root.clipboard_append("otra cosa")
    assert cvp.clear_if_unchanged(root, "clave-1") is False and root.clipboard_get() == "otra cosa"
    cvp.copy_secret(root, "clave-2")
    assert cvp.clear_if_unchanged(root, "clave-2") is True
    with pytest.raises(tk.TclError):
        root.clipboard_get()
