"""Sessions et politique d'acces. Principe : tout ce qui n'est pas explicitement autorise est refuse."""
import time
from dataclasses import dataclass
from enum import Enum

from .audit import AuditLog
from .auth import AuthResult, PinAuth
from .hello import OwnerVerifier
from .rules import SECURITY_RULES as R


class Level(Enum):
    LOCKED = "locked"
    GUEST = "guest"
    OWNER = "owner"


# nom : (action sensible -> authentification forte requise, autorisee pour un invite)
ACTIONS = {
    "chat_general": (False, True),
    "read_memory": (False, False),
    "read_conversations": (False, False),
    "write_memory": (True, False),
    "forget_memory": (True, False),
    "read_files": (True, False),
    "read_trading": (True, False),
    "write_trading": (True, False),
    "change_settings": (True, False),
    "change_pin": (True, False),
    "export_data": (True, False),
    "delete_data": (True, False),
    "grant_guest": (True, False),
    "send_external_risky": (True, False),
}
# NB : aucune action "place_order" n'existe : JARVIS ne passe aucun ordre financier.


@dataclass
class Decision:
    allowed: bool
    reason: str
    needs_strong_auth: bool = False


class Session:
    def __init__(self, pin_auth: PinAuth, verifier: OwnerVerifier, audit: AuditLog, clock=time.time):
        self.pin, self.verifier, self.audit, self.clock = pin_auth, verifier, audit, clock
        self.level = Level.LOCKED
        self._last_activity = clock()
        self._strong_at: float | None = None
        self._guest_until = 0.0

    # --- etat interne ---
    def _lock(self, why: str):
        if self.level != Level.LOCKED:
            self.audit.log("lock", why=why)
        self.level, self._strong_at, self._guest_until = Level.LOCKED, None, 0.0

    def _expire(self):
        now = self.clock()
        if self.level == Level.OWNER and now - self._last_activity > R["inactivity_timeout_s"]:
            self._lock("inactivity")
        elif self.level == Level.GUEST and now >= self._guest_until:
            self._lock("guest_expired")

    def _strong_fresh(self) -> bool:
        return self._strong_at is not None and self.clock() - self._strong_at <= R["strong_auth_window_s"]

    def _become_owner(self, strong: bool, how: str):
        self.level = Level.OWNER
        self._last_activity = self.clock()
        self._strong_at = self.clock() if strong else None
        self.audit.log("unlock", how=how, strong=strong)

    # --- authentification ---
    def unlock_with_pin(self, pin: str) -> AuthResult:
        res = self.pin.verify(pin)
        self.audit.log("pin_attempt", ok=res.ok, retry_after=round(res.retry_after))
        if res.ok:
            self._become_owner(True, "pin")
        return res

    def unlock_with_hello(self) -> bool:
        ok = self.verifier.verify("JARVIS : confirmez votre identite")
        self.audit.log("hello_attempt", ok=ok)
        if ok:
            self._become_owner(True, "windows_hello")
        return ok

    def voice_heard(self, is_owner: bool) -> str:
        """Resultat de la reconnaissance vocale. La voix donne le confort, jamais la preuve."""
        self._expire()
        if is_owner:
            if self.level == Level.OWNER:
                self._last_activity = self.clock()
                return "owner_voice_ok"
            self._become_owner(False, "voice")  # session SANS authentification forte
            return "owner_voice_accepted"
        if self.level == Level.OWNER:
            self._lock("speaker_change")
            return "locked_speaker_change"
        return "guest_voice_ok" if self.level == Level.GUEST else "unknown_voice_ask_pin"

    # --- politique ---
    def authorize(self, action: str) -> Decision:
        self._expire()
        if action not in ACTIONS:
            return Decision(False, "unknown_action")
        sensitive, guest_ok = ACTIONS[action]
        if self.level == Level.LOCKED:
            d = Decision(False, "locked")
        elif self.level == Level.GUEST:
            d = Decision(guest_ok, "guest_ok" if guest_ok else "guest_forbidden")
        elif sensitive and not self._strong_fresh():
            d = Decision(False, "strong_auth_required", True)
        else:
            self._last_activity = self.clock()
            d = Decision(True, "ok")
        self.audit.log("authorize", action=action, allowed=d.allowed, reason=d.reason)
        return d

    def grant_guest(self, minutes: int):
        d = self.authorize("grant_guest")
        if not d.allowed:
            raise PermissionError(d.reason)
        minutes = max(1, min(int(minutes), R["guest_max_minutes"]))
        self.level, self._strong_at = Level.GUEST, None
        self._guest_until = self.clock() + minutes * 60
        self.audit.log("guest_granted", minutes=minutes)

    def lock(self):
        self._lock("manual")
