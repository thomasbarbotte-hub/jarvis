"""Protection de cles liee au compte Windows (DPAPI)."""
import abc
import os
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KeyProtector(abc.ABC):
    @abc.abstractmethod
    def protect(self, data: bytes) -> bytes: ...

    @abc.abstractmethod
    def unprotect(self, blob: bytes) -> bytes: ...


class DpapiProtector(KeyProtector):
    """Chiffre avec DPAPI : seul CE compte Windows, sur CE PC, peut dechiffrer."""
    _ENTROPY = b"jarvis-v1-entropy"

    def __init__(self):
        if sys.platform != "win32":
            raise RuntimeError("DPAPI n'existe que sous Windows.")

    @staticmethod
    def _run(fn_name: str, data: bytes, entropy: bytes) -> bytes:
        import ctypes
        from ctypes import wintypes

        class BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.c_void_p)]

        def mk(b: bytes):
            buf = ctypes.create_string_buffer(b, len(b))
            return BLOB(len(b), ctypes.cast(buf, ctypes.c_void_p)), buf

        crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        inb, _k1 = mk(data)
        ent, _k2 = mk(entropy)
        out = BLOB()
        if fn_name == "protect":
            ok = crypt32.CryptProtectData(ctypes.byref(inb), "JARVIS", ctypes.byref(ent),
                                          None, None, 0, ctypes.byref(out))
        else:
            ok = crypt32.CryptUnprotectData(ctypes.byref(inb), None, ctypes.byref(ent),
                                            None, None, 0, ctypes.byref(out))
        if not ok:
            raise ctypes.WinError()
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            kernel32.LocalFree(out.pbData)

    def protect(self, data: bytes) -> bytes:
        return self._run("protect", data, self._ENTROPY)

    def unprotect(self, blob: bytes) -> bytes:
        return self._run("unprotect", blob, self._ENTROPY)


class DevOnlyProtector(KeyProtector):
    """UNIQUEMENT pour les tests automatiques. N'offre AUCUNE protection liee a Windows."""

    def __init__(self, key: bytes | None = None):
        self._key = key or os.urandom(32)

    def protect(self, data: bytes) -> bytes:
        n = os.urandom(12)
        return n + AESGCM(self._key).encrypt(n, data, b"dev")

    def unprotect(self, blob: bytes) -> bytes:
        return AESGCM(self._key).decrypt(blob[:12], blob[12:], b"dev")


def default_protector() -> KeyProtector:
    """Windows -> DPAPI. Ailleurs : erreur (on ne degrade jamais en silence)."""
    return DpapiProtector()
