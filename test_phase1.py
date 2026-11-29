import json
import pytest
from argon2 import PasswordHasher

from jarvis_core import rules
from jarvis_core.audit import AuditLog
from jarvis_core.auth import PinAuth, PinError
from jarvis_core.hello import FakeVerifier
from jarvis_core.protector import DevOnlyProtector
from jarvis_core.session import Level, Session
from jarvis_core.vault import EncryptedDB, Vault, VaultError

FAST = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
KEY = b"k" * 32
PIN = "482913"


class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t
    def advance(self, s): self.t += s


def env(tmp_path, clock=None, hello=True):
    clock = clock or Clock()
    prot = DevOnlyProtector(KEY)
    auth = PinAuth(tmp_path / "auth.bin", prot, clock, FAST)
    if not auth.is_set:
        auth.set_pin(PIN)
    audit = AuditLog(tmp_path / "audit.log", clock)
    return Session(auth, FakeVerifier(hello), audit, clock), auth, audit, clock


# ---------- coffre chiffre ----------
def test_vault_no_plaintext_on_disk(tmp_path):
    v = Vault(tmp_path, DevOnlyProtector(KEY)); v.initialize()
    db = v.open_db()
    db.conn.execute("create table m(t text)")
    db.conn.execute("insert into m values ('strategie-secrete-XYZ')")
    db.save()
    assert b"strategie-secrete-XYZ" not in v.db_path.read_bytes()
    db2 = v.open_db()
    assert db2.conn.execute("select t from m").fetchone()[0] == "strategie-secrete-XYZ"


def test_vault_wrong_key_refused(tmp_path):
    v = Vault(tmp_path, DevOnlyProtector(KEY)); v.initialize()
    db = v.open_db(); db.conn.execute("create table m(t)"); db.save()
    with pytest.raises(VaultError):
        EncryptedDB(v.db_path, b"x" * 32)


def test_vault_tamper_detected_and_backup_used(tmp_path):
    v = Vault(tmp_path, DevOnlyProtector(KEY)); v.initialize()
    db = v.open_db()
    db.conn.execute("create table m(t)"); db.conn.execute("insert into m values ('v1')"); db.save()
    db.conn.execute("insert into m values ('v2')"); db.save()
    raw = bytearray(v.db_path.read_bytes()); raw[-5] ^= 0xFF
    v.db_path.write_bytes(bytes(raw))
    rows = [r[0] for r in v.open_db().conn.execute("select t from m")]
    assert rows == ["v1"]  # derniere version valide, jamais de donnees alterees
    bak = v.db_path.with_suffix(".jvdb.bak")
    bak.write_bytes(b"garbage")
    with pytest.raises(VaultError):
        v.open_db()


def test_vault_fts5_available(tmp_path):
    v = Vault(tmp_path, DevOnlyProtector(KEY)); v.initialize()
    db = v.open_db()
    db.conn.execute("create virtual table n using fts5(txt)")
    db.conn.execute("insert into n values ('projet jarvis trading')")
    assert db.conn.execute("select count(*) from n where n match 'trading'").fetchone()[0] == 1


# ---------- PIN ----------
@pytest.mark.parametrize("bad", ["123456", "111111", "654321", "12ab56", "123", "1" + "7" * 12])
def test_weak_pins_rejected(tmp_path, bad):
    a = PinAuth(tmp_path / "a.bin", DevOnlyProtector(KEY), Clock(), FAST)
    with pytest.raises(PinError):
        a.set_pin(bad)


def test_pin_never_stored_in_clear(tmp_path):
    _, auth, _, _ = env(tmp_path)
    raw = (tmp_path / "auth.bin").read_bytes()
    assert PIN.encode() not in raw
    state = json.loads(DevOnlyProtector(KEY).unprotect(raw))
    assert state["hash"].startswith("$argon2id$") and PIN not in json.dumps(state)


def test_pin_lockout_schedule_and_persistence(tmp_path):
    s, auth, _, clock = env(tmp_path)
    assert not auth.verify("000111").ok and not auth.verify("000111").ok  # 2 echecs : pas de delai
    r = auth.verify("000111")                                             # 3e : 30 s
    assert r.retry_after == 30
    assert not auth.verify(PIN).ok                                        # bon code refuse pendant le blocage
    auth2 = PinAuth(tmp_path / "auth.bin", DevOnlyProtector(KEY), clock, FAST)  # "redemarrage"
    assert not auth2.verify(PIN).ok
    clock.advance(31)
    assert auth2.verify("000111").retry_after == 60                       # 4e echec : 60 s
    clock.advance(61)
    assert auth2.verify(PIN).ok
    assert auth2.verify("000111").retry_after == 0                        # compteur remis a zero


def test_change_pin_requires_old_pin_or_hello(tmp_path):
    _, auth, _, _ = env(tmp_path)
    with pytest.raises(PinError):
        auth.change_pin("739204")
    with pytest.raises(PinError):
        auth.change_pin("739204", old_pin="999888")
    auth.change_pin("739204", old_pin=PIN)
    assert auth.verify("739204").ok
    auth.change_pin("590318", hello_verified=True)
    assert auth.verify("590318").ok


# ---------- sessions et refus ----------
def test_starts_locked_and_denies_everything(tmp_path):
    s, *_ = env(tmp_path)
    for a in ("chat_general", "read_memory", "read_trading", "change_settings"):
        assert not s.authorize(a).allowed


def test_wrong_pin_refused_right_pin_unlocks(tmp_path):
    s, *_ = env(tmp_path)
    assert not s.unlock_with_pin("000111").ok and s.level == Level.LOCKED
    assert s.unlock_with_pin(PIN).ok and s.authorize("write_memory").allowed


def test_voice_alone_never_enough_for_sensitive(tmp_path):
    s, *_ = env(tmp_path)
    assert s.voice_heard(True) == "owner_voice_accepted"
    assert s.authorize("read_memory").allowed
    d = s.authorize("read_trading")
    assert not d.allowed and d.needs_strong_auth
    assert s.unlock_with_hello()
    assert s.authorize("read_trading").allowed


def test_strong_auth_expires(tmp_path):
    s, _, _, clock = env(tmp_path)
    s.unlock_with_pin(PIN)
    clock.advance(rules.SECURITY_RULES["strong_auth_window_s"] + 1)
    assert s.authorize("write_trading").needs_strong_auth
    assert s.authorize("read_memory").allowed  # non sensible : session toujours ouverte


def test_unknown_voice_refused_and_speaker_change_locks(tmp_path):
    s, *_ = env(tmp_path)
    assert s.voice_heard(False) == "unknown_voice_ask_pin" and s.level == Level.LOCKED
    s.unlock_with_pin(PIN)
    assert s.voice_heard(False) == "locked_speaker_change"
    assert s.level == Level.LOCKED and not s.authorize("read_memory").allowed


def test_inactivity_relocks(tmp_path):
    s, _, _, clock = env(tmp_path)
    s.unlock_with_pin(PIN)
    clock.advance(601)
    assert not s.authorize("read_memory").allowed and s.level == Level.LOCKED


def test_hello_failure_does_not_unlock(tmp_path):
    s, *_ = env(tmp_path, hello=False)
    assert not s.unlock_with_hello() and s.level == Level.LOCKED


def test_guest_mode_limits_and_expiry(tmp_path):
    s, _, _, clock = env(tmp_path)
    s.voice_heard(True)
    with pytest.raises(PermissionError):
        s.grant_guest(30)  # exige une authentification forte
    s.unlock_with_pin(PIN)
    s.grant_guest(30)
    assert s.level == Level.GUEST
    assert s.authorize("chat_general").allowed
    for a in ("read_memory", "read_conversations", "read_files", "read_trading", "change_settings", "export_data"):
        assert not s.authorize(a).allowed
    clock.advance(31 * 60)
    assert not s.authorize("chat_general").allowed and s.level == Level.LOCKED


def test_guest_duration_capped(tmp_path):
    s, _, _, clock = env(tmp_path)
    s.unlock_with_pin(PIN); s.grant_guest(100000)
    clock.advance(121 * 60)
    assert not s.authorize("chat_general").allowed


def test_unknown_actions_and_orders_always_denied(tmp_path):
    s, *_ = env(tmp_path)
    s.unlock_with_pin(PIN)
    for a in ("place_order", "transfer_money", "modify_security_rules", ""):
        assert not s.authorize(a).allowed
    assert rules.SECURITY_RULES["financial_orders_allowed"] is False


def test_rules_are_immutable():
    with pytest.raises(TypeError):
        rules.SECURITY_RULES["pin_min_length"] = 1
    with pytest.raises(TypeError):
        rules.SECURITY_RULES["voice_alone_sufficient_for_sensitive"] = True


def test_audit_chain_ok_tamper_detected_and_no_secret(tmp_path):
    s, _, audit, _ = env(tmp_path)
    s.unlock_with_pin("000111"); s.unlock_with_pin(PIN); s.authorize("read_memory")
    text = (tmp_path / "audit.log").read_text()
    assert PIN not in text and "000111" not in text
    assert audit.verify()
    (tmp_path / "audit.log").write_text(text.replace('"ok": false', '"ok": true', 1))
    assert not audit.verify()


# ---------- Windows Hello (pont PowerShell, execution simulee) ----------
from jarvis_core.hello import WindowsHelloVerifier


def _v(output=None, exc=None):
    def runner(script, timeout):
        if exc:
            raise exc
        runner.script = script
        return output
    return WindowsHelloVerifier(runner=runner), runner


def test_hello_only_verified_opens():
    v, _ = _v("bruit\nRESULT=Verified\n")
    assert v.verify("test")
    for bad in ("Canceled", "RetriesExhausted", "DeviceNotPresent", "NotConfiguredForUser", "ERROR boom", ""):
        v, _ = _v(f"RESULT={bad}\n")
        assert not v.verify("test")


def test_hello_failures_are_refusals():
    import subprocess
    v, _ = _v(exc=subprocess.TimeoutExpired("powershell", 90))
    assert not v.verify("x") and "Timeout" in v.last_error
    v, _ = _v("pas de resultat")
    assert not v.verify("x")


def test_hello_availability_and_reason_injection_blocked():
    v, _ = _v("RESULT=Available\n")
    assert v.available()
    v, r = _v("RESULT=Verified\n")
    v.verify("x'; Remove-Item C:\\ -Recurse; '")
    assert "Remove-Item C:\\" not in r.script and "';" not in r.script.split("RequestVerificationAsync(")[1].split(")")[0]
