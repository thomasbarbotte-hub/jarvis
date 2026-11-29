import numpy as np
import audio_metrics as am

SR = 16000
t = np.arange(int(1.3 * SR)) / SR
tone = 0.2 * np.sin(2 * np.pi * 1000 * t)


def test_dbfs_of_known_sine():
    assert abs(am.dbfs(0.5 * np.sin(2 * np.pi * 440 * t)) - (-9.03)) < 0.1
    assert am.dbfs([]) == -120.0


def test_band_db_detects_frequency_and_scale():
    assert am.band_db(tone, SR, 1000) > am.band_db(tone, SR, 3000) + 40
    assert abs((am.band_db(0.1 * tone, SR, 1000) - am.band_db(tone, SR, 1000)) - (-20)) < 0.1


def test_peak_and_clipping_flag():
    assert am.peak_dbfs([0.0, 1.0, -0.2]) > -0.1
    rep = "\n".join(am.build_report({"noise_db": -60, "speech_db": -20, "speech_peak_db": -0.1}))
    assert "saturation" in rep


def test_report_cases():
    good = "\n".join(am.build_report({"noise_db": -62, "speech_db": -25, "speech_peak_db": -8, "echo_margin_db": 10}))
    assert "bonne" in good and "écho faible" in good
    nospeech = "\n".join(am.build_report({"noise_db": -50, "speech_db": -48, "speech_peak_db": -40}))
    assert "NON détectée" in nospeech
    echo = "\n".join(am.build_report({"noise_db": -60, "speech_db": -25, "speech_peak_db": -9, "echo_margin_db": 40}))
    assert "écho FORT" in echo and "casque" in echo
    missing = "\n".join(am.build_report({"echo_error": "boom"}))
    assert "Test impossible : boom" in missing and "Aucun enregistrement" in missing
