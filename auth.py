"""Code PIN : Argon2id, delais progressifs persistants, etat protege par DPAPI."""
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from .protector import KeyProtector
from .rules import SECURITY_RULES as R


class PinError(Exception):
    pass


@dataclass
class AuthResult:
    ok: bool
    reason: str = ""
    retry_after: float = 0.0


def _weak(pin: str) -> str | None:
    if not pin.isdigit():
        return "Le code doit contenir uniquement des chiffres."
    if not R["pin_min_length"] <= len(pin) <= R["pin_max_length"]:
        return f"Le code doit faire entre {R['pin_min_length']} et {R['pin_max_length']} chiffres."
    if len(set(pin)) == 1:
        return "Code trop simple (chiffre repete)."
    if pin in "01234567890123456789" or pin in "98765432109876543210":
        return "Code trop simple (suite de chiffres)."
    return None


class PinAuth:
    def __init__(self, state_path, protector: KeyProtector, clock=time.time,
                 hasher: PasswordHasher | None = None):
        self.path, self.protector, self.clock = Path(state_path), protector, clock
        # 32 Mo de memoire : compromis securite / RAM limitee du PC
        self.hasher = hasher or PasswordHasher(time_cost=3, memory_cost=32768, parallelism=2)
        self._state = self._read()

    def _read(self) -> dict:
        if not self.path.exists():
            return {"hash": None, "fails": 0, "locked_until": 0.0}
        try:
            return json.loads(self.protector.unprotect(self.path.read_bytes()))
        except Exception as e:  # noqa: BLE001
            raise PinError("Etat d'authentification illisible ou altere.") from e

    def _write(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_bytes(self.protector.protect(json.dumps(self._state).encode()))
        os.replace(tmp, self.path)

    @property
    def is_set(self) -> bool:
        return self._state["hash"] is not None

    def set_pin(self, new_pin: str):
        problem = _weak(new_pin)
        if problem:
            raise PinError(problem)
        self._state.update(hash=self.hasher.hash(new_pin), fails=0, locked_until=0.0)
        self._write()

    def change_pin(self, new_pin: str, *, old_pin: str | None = None, hello_verified: bool = False):
        """Changer le code exige l'ancien code OU une verification Windows Hello."""
        if not hello_verified:
            if old_pin is None or not self.verify(old_pin).ok:
                raise PinError("Ancien code requis (ou verification Windows Hello).")
        self.set_pin(new_pin)

    def _delay_for(self, fails: int) -> int:
        delay = 0
        for threshold, seconds in R["lockout_schedule"]:
            if fails >= threshold:
                delay = seconds
        return delay

    def verify(self, pin: str) -> AuthResult:
        if not self.is_set:
            return AuthResult(False, "Aucun code configure.")
        now = self.clock()
        if now < self._state["locked_until"]:  # pendant le blocage : on ne teste meme pas le code
            return AuthResult(False, "Trop d'essais. Patientez.", self._state["locked_until"] - now)
        try:
            self.hasher.verify(self._state["hash"], pin)
        except (VerifyMismatchError, InvalidHashError):
            self._state["fails"] += 1
            delay = self._delay_for(self._state["fails"])
            self._state["locked_until"] = now + delay if delay else 0.0
            self._write()
            return AuthResult(False, "Code incorrect.", float(delay))
        self._state.update(fails=0, locked_until=0.0)
        self._write()
        return AuthResult(True)
