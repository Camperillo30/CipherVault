"""
cv_portapapeles.py – Copiar secretos al portapapeles sin dejar rastro.

El borrado a los 30 s que hace CipherVault no alcanza al HISTORIAL del portapapeles de
Windows (Win+V) ni al portapapeles en la nube, que guardan su propia copia. Este módulo
marca el contenido como "privado" para que esos servicios no lo guarden:

  · Windows 10/11: formatos ExcludeClipboardContentFromMonitorProcessing,
    CanIncludeInClipboardHistory = 0 y CanUploadToCloudClipboard = 0 (documentados por
    Microsoft; es lo mismo que hacen KeePass y Bitwarden).
  · macOS: tipo org.nspasteboard.ConcealedType (convención de nspasteboard.org que respetan
    los gestores de historial del portapapeles).
  · Otros sistemas (o si algo falla): el portapapeles normal de Tk.

No usa paquetes nuevos: ctypes en Windows y pyobjc (ya incluido para macOS).

© 2026 S.C.A Solutions - CipherVault. Todos los derechos reservados.
"""
from __future__ import annotations

import logging
import os
import sys
import time

log = logging.getLogger("ciphervault")

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002
PRIVATE_FORMATS = ("ExcludeClipboardContentFromMonitorProcessing",
                   "CanIncludeInClipboardHistory",
                   "CanUploadToCloudClipboard")
MAC_CONCEALED_TYPE = "org.nspasteboard.ConcealedType"


class _WinApi:
    """Funciones de Windows con sus tipos (64 bits: los handles son punteros)."""

    def __init__(self):                                   # pragma: no cover - solo Windows
        import ctypes
        from ctypes import wintypes
        self.ctypes = ctypes
        u = ctypes.WinDLL("user32", use_last_error=True)
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        u.OpenClipboard.argtypes, u.OpenClipboard.restype = (wintypes.HWND,), wintypes.BOOL
        u.CloseClipboard.restype = wintypes.BOOL
        u.EmptyClipboard.restype = wintypes.BOOL
        u.RegisterClipboardFormatW.argtypes = (wintypes.LPCWSTR,)
        u.RegisterClipboardFormatW.restype = wintypes.UINT
        u.SetClipboardData.argtypes = (wintypes.UINT, ctypes.c_void_p)
        u.SetClipboardData.restype = ctypes.c_void_p
        k.GlobalAlloc.argtypes, k.GlobalAlloc.restype = (wintypes.UINT, ctypes.c_size_t), ctypes.c_void_p
        k.GlobalLock.argtypes, k.GlobalLock.restype = (ctypes.c_void_p,), ctypes.c_void_p
        k.GlobalUnlock.argtypes, k.GlobalUnlock.restype = (ctypes.c_void_p,), wintypes.BOOL
        k.GlobalFree.argtypes, k.GlobalFree.restype = (ctypes.c_void_p,), ctypes.c_void_p
        self.user32, self.kernel32 = u, k

    def open(self) -> bool:                               # pragma: no cover - solo Windows
        for _ in range(10):                               # otro programa puede tenerlo abierto
            if self.user32.OpenClipboard(None):
                return True
            time.sleep(0.02)
        return False

    def put(self, fmt: int, data: bytes) -> bool:         # pragma: no cover - solo Windows
        handle = self.kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not handle:
            return False
        ptr = self.kernel32.GlobalLock(handle)
        if not ptr:
            self.kernel32.GlobalFree(handle)
            return False
        self.ctypes.memmove(ptr, data, len(data))
        self.kernel32.GlobalUnlock(handle)
        if not self.user32.SetClipboardData(fmt, handle):
            self.kernel32.GlobalFree(handle)              # si falla, la memoria sigue siendo nuestra
            return False
        return True

    def register(self, name: str) -> int:                 # pragma: no cover - solo Windows
        return int(self.user32.RegisterClipboardFormatW(name))

    def empty(self) -> None:                              # pragma: no cover - solo Windows
        self.user32.EmptyClipboard()

    def close(self) -> None:                              # pragma: no cover - solo Windows
        self.user32.CloseClipboard()


def windows_copy_private(text: str, api=None) -> bool:
    """Pone `text` en el portapapeles de Windows marcado como privado. `api` permite
    probar la lógica sin Windows. Devuelve False si no se pudo (se usa el de Tk)."""
    api = api or _WinApi()
    if not api.open():
        return False
    try:
        api.empty()
        if not api.put(CF_UNICODETEXT, (text + "\0").encode("utf-16-le")):
            return False
        zero = (0).to_bytes(4, "little")                 # DWORD 0 = "no lo guardes"
        for name in PRIVATE_FORMATS:
            fmt = api.register(name)
            if fmt:
                api.put(fmt, zero)
        return True
    finally:
        api.close()


def windows_clear(api=None) -> None:
    api = api or _WinApi()
    if api.open():
        try:
            api.empty()
        finally:
            api.close()


def mac_copy_private(text: str, appkit=None) -> bool:
    """macOS: copia con el tipo ConcealedType para que los historiales no lo guarden."""
    if appkit is None:                                    # pragma: no cover - solo macOS
        import AppKit as appkit
    pasteboard = appkit.NSPasteboard.generalPasteboard()
    pasteboard.clearContents()
    pasteboard.declareTypes_owner_([appkit.NSPasteboardTypeString, MAC_CONCEALED_TYPE], None)
    ok = pasteboard.setString_forType_(text, appkit.NSPasteboardTypeString)
    pasteboard.setString_forType_("", MAC_CONCEALED_TYPE)
    return bool(ok)


def copy_secret(root, text: str) -> str:
    """Copia un secreto. Devuelve qué método se usó: 'windows' | 'mac' | 'tk'."""
    try:
        if os.name == "nt" and windows_copy_private(text):
            return "windows"
        if sys.platform == "darwin" and mac_copy_private(text):
            return "mac"
    except Exception as exc:  # noqa: BLE001 - nunca debe impedir copiar
        log.info("Portapapeles privado no disponible (%s); se usa el normal", type(exc).__name__)
    root.clipboard_clear()
    root.clipboard_append(text)
    return "tk"


def clear_if_unchanged(root, text: str) -> bool:
    """Borra el portapapeles solo si todavía contiene `text` (si el usuario copió otra
    cosa, no se toca). Devuelve True si se borró."""
    try:
        current = root.clipboard_get()
    except Exception:  # noqa: BLE001 - portapapeles vacío o con una imagen
        return False
    if current != text:
        return False
    try:
        if os.name == "nt":
            windows_clear()
        elif sys.platform == "darwin":                    # pragma: no cover - solo macOS
            import AppKit
            AppKit.NSPasteboard.generalPasteboard().clearContents()
    except Exception as exc:  # noqa: BLE001
        log.info("No se pudo vaciar el portapapeles del sistema (%s)", type(exc).__name__)
    root.clipboard_clear()
    return True
