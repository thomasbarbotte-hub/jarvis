"""Auto-test technique : s'execute sur le vrai Windows (aussi lors de la compilation automatique)."""
import os
import tempfile
import traceback


def run(dev: bool = False) -> int:
    failed = []

    def check(name, fn):
        try:
            info = fn()
            print(f"OK     {name}" + (f" ({info})" if info else ""))
        except Exception:  # noqa: BLE001
            failed.append(name)
            print(f"ECHEC  {name}")
            traceback.print_exc()

    from jarvis_core.protector import DevOnlyProtector, DpapiProtector

    def protector():
        return DevOnlyProtector() if dev else DpapiProtector()

    def t_dpapi():
        p = protector()
        a, b = p.protect(b"secret-jarvis"), p.protect(b"secret-jarvis")
        assert a != b, "deux chiffrements identiques : sel manquant"
        assert p.unprotect(a) == b"secret-jarvis" and b"secret-jarvis" not in a
        bad = bytearray(a)
        bad[-3] ^= 0xFF
        try:
            p.unprotect(bytes(bad))
        except Exception:  # noqa: BLE001
            return "alteration detectee"
        raise AssertionError("un blob altere a ete accepte")

    def t_vault():
        from jarvis_core.vault import Vault
        with tempfile.TemporaryDirectory() as d:
            v = Vault(d, protector())
            v.initialize()
            db = v.open_db()
            db.conn.execute("create table m(t)")
            db.conn.execute("insert into m values ('donnee-privee-XYZ')")
            db.save()
            assert b"donnee-privee-XYZ" not in v.db_path.read_bytes()
            assert v.open_db().conn.execute("select t from m").fetchone()[0] == "donnee-privee-XYZ"

    def t_pin():
        from jarvis_core.auth import PinAuth
        with tempfile.TemporaryDirectory() as d:
            a = PinAuth(os.path.join(d, "auth.bin"), protector())
            a.set_pin("482913")
            assert not a.verify("000111").ok and a.verify("482913").ok
            for _ in range(3):
                a.verify("000111")
            assert a.verify("482913").retry_after > 0

    def t_hello():
        from jarvis_core.hello import WindowsHelloVerifier
        v = WindowsHelloVerifier(timeout=60)
        ok = v.available()
        return f"disponible={ok}" + (f", detail={v.last_error}" if v.last_error else "")

    def t_audio_libs():
        import numpy, psutil  # noqa: F401
        import sounddevice as sd
        try:
            n = len(sd.query_devices())
        except Exception as e:  # noqa: BLE001
            return f"bibliotheque OK, peripheriques non listes ({type(e).__name__})"
        return f"bibliotheque OK, {n} peripherique(s) audio"

    if not dev:
        check("DPAPI (protection liee a Windows)", t_dpapi)
    check("Coffre chiffre", t_vault)
    check("Code PIN + blocage", t_pin)
    check("Pont Windows Hello (sans crash)", t_hello)
    check("Bibliotheques audio embarquees", t_audio_libs)
    print("\nSELFTEST OK" if not failed else "\nSELFTEST ECHEC : " + ", ".join(failed))
    return 1 if failed else 0
