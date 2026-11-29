"""Mesures audio pures (testables sans micro)."""
import numpy as np


def dbfs(x) -> float:
    x = np.asarray(x, dtype=np.float64).ravel()
    if x.size == 0:
        return -120.0
    rms = float(np.sqrt(np.mean(x * x)))
    return 20 * np.log10(max(rms, 1e-9))


def peak_dbfs(x) -> float:
    x = np.asarray(x, dtype=np.float64).ravel()
    return 20 * np.log10(max(float(np.max(np.abs(x))) if x.size else 0.0, 1e-9))


def band_db(x, sr: int, f0: float, width: float = 150.0) -> float:
    """Puissance (dB) autour de f0. Meme longueur d'entree => differences en dB comparables."""
    x = np.asarray(x, dtype=np.float64).ravel()
    n = len(x)
    spec = np.fft.rfft(x * np.hanning(n))
    f = np.fft.rfftfreq(n, 1.0 / sr)
    m = (f >= f0 - width) & (f <= f0 + width)
    p = float(np.sum(np.abs(spec[m]) ** 2)) / (n ** 2)
    return 10 * np.log10(max(p, 1e-20))


def build_report(m: dict) -> list[str]:
    """Transforme les mesures en rapport lisible. Les seuils sont INDICATIFS."""
    L = ["=== RAPPORT MICRO / HAUT-PARLEUR JARVIS ===", ""]
    L.append(f"Système : {m.get('windows', '?')}")
    L.append(f"Micro par défaut : {m.get('input_name', '?')}")
    L.append(f"Sortie par défaut : {m.get('output_name', '?')}")
    L.append(f"Ouverture du flux micro : {m.get('stream_open_ms', 0):.0f} ms "
             f"(latence annoncée par le pilote : {m.get('default_low_latency_ms', 0):.0f} ms)")
    L.append(f"RAM disponible : {m.get('ram_avail_before_gb', 0):.1f} Go avant, "
             f"{m.get('ram_avail_after_gb', 0):.1f} Go après ; ce test utilise {m.get('proc_rss_mb', 0):.0f} Mo")
    L.append("")

    noise, speech = m.get("noise_db"), m.get("speech_db")
    L.append("[Bruit de fond]")
    if noise is None:
        L.append("- Mesure impossible.")
    else:
        verdict = "très bon" if noise < -55 else "correct" if noise < -45 else "bruyant"
        L.append(f"- {noise:.1f} dBFS ({verdict})")
    L.append("[Votre voix]")
    if speech is None:
        L.append("- Mesure impossible.")
    else:
        snr = speech - noise if noise is not None else None
        if snr is not None and snr < 6:
            L.append(f"- {speech:.1f} dBFS : voix NON détectée (quasi identique au bruit de fond). "
                     "Micro coupé, ou trop loin, ou mauvais micro sélectionné.")
        else:
            level = "trop faible" if speech < -40 else "trop fort" if speech > -10 else "bon niveau"
            L.append(f"- Niveau : {speech:.1f} dBFS ({level}), crête {m.get('speech_peak_db', 0):.1f} dBFS")
            if m.get("speech_peak_db", -99) > -1:
                L.append("- ATTENTION : saturation (écrêtage) détectée, la voix serait déformée.")
            if snr is not None:
                q = "bonne" if snr > 25 else "correcte" if snr > 15 else "médiocre"
                L.append(f"- Rapport voix/bruit : {snr:.0f} dB ({q})")
    L.append("[Écho haut-parleur -> micro (important pour pouvoir interrompre JARVIS)]")
    margin = m.get("echo_margin_db")
    if margin is None:
        L.append("- Test impossible : " + m.get("echo_error", "inconnu"))
    else:
        strength = "FORT" if margin > 30 else "modéré" if margin > 15 else "faible"
        L.append(f"- Le micro capte le haut-parleur {margin:.0f} dB au-dessus du bruit : écho {strength}.")
        if strength == "FORT":
            L.append("  => Sans casque, JARVIS risque de se couper tout seul. Un casque est recommandé.")
    L += ["", "Aucun enregistrement n'a été sauvegardé : l'audio reste en mémoire et disparaît à la fermeture."]
    return L
