"""Deroule complet de mictest.py avec un faux micro (detecte les bugs de code avant Windows)."""
import builtins
import sys
import types

import numpy as np


def make_fake_sd(echo_gain):
    sd = types.ModuleType("sounddevice")
    rng = np.random.default_rng(0)
    state = {"calls": 0}

    def query_devices(kind=None):
        return {"name": "Micro simulé", "default_low_input_latency": 0.09}

    class InputStream:
        def __init__(self, **k): pass
        def start(self): pass
        def stop(self): pass
        def close(self): pass

    def rec(frames, samplerate, channels, dtype):
        state["calls"] += 1
        noise = rng.normal(0, 0.001, (frames, 1)).astype("float32")
        if frames == 5 * samplerate:  # etape "voix"
            t = np.arange(frames) / samplerate
            noise += (0.1 * np.sin(2 * np.pi * 300 * t)).reshape(-1, 1).astype("float32")
        return noise

    def playrec(data, samplerate, channels, dtype):
        return (echo_gain * data + rng.normal(0, 0.001, data.shape)).astype("float32")

    sd.query_devices, sd.InputStream, sd.rec, sd.playrec = query_devices, InputStream, rec, playrec
    sd.wait = lambda: None
    return sd


def run_flow(monkeypatch, tmp_path, capsys, echo_gain):
    import mictest
    monkeypatch.setitem(sys.modules, "sounddevice", make_fake_sd(echo_gain))
    monkeypatch.setattr(mictest.time, "sleep", lambda s: None)
    monkeypatch.setattr(builtins, "input", lambda *a: "")
    monkeypatch.setattr(mictest, "desktop_dir", lambda: str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["mictest"])
    assert mictest.main() == 0
    out = capsys.readouterr().out
    return out, (tmp_path / "JARVIS-Rapport-Micro.txt").read_text(encoding="utf-8")


def test_full_flow_strong_echo(monkeypatch, tmp_path, capsys):
    out, report = run_flow(monkeypatch, tmp_path, capsys, echo_gain=0.5)
    assert "RAPPORT MICRO" in out and "écho FORT" in report and "Micro simulé" in report


def test_full_flow_weak_echo(monkeypatch, tmp_path, capsys):
    _, report = run_flow(monkeypatch, tmp_path, capsys, echo_gain=0.0)
    assert "écho faible" in report and "bonne" in report
