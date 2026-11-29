"""JARVIS - Test micro / haut-parleur (Etape A). Aucun enregistrement n'est sauvegarde."""
import ctypes
import os
import platform
import sys
import time

SR = 16000


def desktop_dir() -> str:
    try:
        buf = ctypes.create_unicode_buffer(260)
        ctypes.windll.shell32.SHGetFolderPathW(None, 0, None, 0, buf)  # 0 = Bureau reel (OneDrive inclus)
        if buf.value and os.path.isdir(buf.value):
            return buf.value
    except Exception:  # noqa: BLE001
        pass
    return os.path.expanduser("~")


def pause():
    try:
        input("\nAppuyez sur Entrée pour fermer cette fenêtre...")
    except EOFError:
        pass


def countdown(msg: str, seconds: int = 3):
    print(msg)
    for i in range(seconds, 0, -1):
        print(f"  {i}...", flush=True)
        time.sleep(1)


def main() -> int:
    if "--selftest" in sys.argv or "--selftest-dev" in sys.argv:
        import selftest
        return selftest.run(dev="--selftest-dev" in sys.argv)

    print("=== JARVIS - TEST MICRO ET HAUT-PARLEUR ===")
    print("Ce test dure environ 30 secondes. Rien n'est enregistré sur le disque.\n")
    try:
        import numpy as np
        import psutil
        import sounddevice as sd
        import audio_metrics as am
    except Exception as e:  # noqa: BLE001
        print(f"ERREUR : composant audio indisponible ({type(e).__name__}: {e})")
        pause()
        return 1

    m = {"windows": platform.platform()}
    proc = psutil.Process()
    m["ram_avail_before_gb"] = psutil.virtual_memory().available / 1e9
    try:
        din, dout = sd.query_devices(kind="input"), sd.query_devices(kind="output")
        m.update(input_name=din["name"], output_name=dout["name"],
                 default_low_latency_ms=din["default_low_input_latency"] * 1000)
        t0 = time.perf_counter()
        s = sd.InputStream(samplerate=SR, channels=1, dtype="float32")
        s.start()
        m["stream_open_ms"] = (time.perf_counter() - t0) * 1000
        s.stop()
        s.close()
    except Exception as e:  # noqa: BLE001
        print(f"ERREUR : micro inaccessible ({type(e).__name__}: {e})")
        print("Vérifiez : Paramètres > Confidentialité > Microphone > autoriser les applications de bureau.")
        pause()
        return 1

    def record(seconds):
        r = sd.rec(int(seconds * SR), samplerate=SR, channels=1, dtype="float32")
        sd.wait()
        return r[:, 0]

    try:
        countdown("ÉTAPE 1/3 : restez SILENCIEUX pendant 3 secondes (pas de parole, pas de musique).")
        silence = record(3.0)
        m["noise_db"] = am.dbfs(silence)

        countdown("\nÉTAPE 2/3 : après le compte à rebours, dites à voix normale : "
                  "« Bonjour JARVIS, ceci est un test de ma voix » (5 secondes).")
        speech = record(5.0)
        m["speech_db"], m["speech_peak_db"] = am.dbfs(speech), am.peak_dbfs(speech)

        countdown("\nÉTAPE 3/3 : un son va sortir du haut-parleur (volume normal de votre PC, SANS casque). "
                  "Restez silencieux.")
        t = np.arange(int(1.5 * SR)) / SR
        tone = 0.2 * np.sin(2 * np.pi * 1000 * t)
        fade = int(0.02 * SR)
        tone[:fade] *= np.linspace(0, 1, fade)
        tone[-fade:] *= np.linspace(1, 0, fade)
        pad = np.zeros(int(0.4 * SR))
        play = np.concatenate([pad, tone, pad]).astype("float32").reshape(-1, 1)
        try:
            rec = sd.playrec(play, samplerate=SR, channels=1, dtype="float32")
            sd.wait()
            a, b = int(0.5 * SR), int(0.5 * SR) + int(1.3 * SR)
            mic_tone = rec[a:b, 0]
            noise_ref = silence[: len(mic_tone)]
            m["echo_margin_db"] = am.band_db(mic_tone, SR, 1000) - am.band_db(noise_ref, SR, 1000)
        except Exception as e:  # noqa: BLE001
            m["echo_error"] = f"{type(e).__name__}: {e}"
    except Exception as e:  # noqa: BLE001
        print(f"ERREUR pendant le test : {type(e).__name__}: {e}")
        pause()
        return 1

    m["ram_avail_after_gb"] = psutil.virtual_memory().available / 1e9
    m["proc_rss_mb"] = proc.memory_info().rss / 1e6
    lines = am.build_report(m)
    print("\n" + "\n".join(lines))
    path = os.path.join(desktop_dir(), "JARVIS-Rapport-Micro.txt")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        print(f"\nRapport enregistré sur le Bureau : JARVIS-Rapport-Micro.txt")
    except OSError:
        print("\n(Impossible d'écrire le rapport : copiez simplement le texte ci-dessus.)")
    print("Copiez le rapport et collez-le dans la conversation.")
    pause()
    return 0


if __name__ == "__main__":
    sys.exit(main())
