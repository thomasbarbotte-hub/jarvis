"""Journal d'evenements a chaine de hachage (detecte toute modification). Aucun secret n'y est ecrit."""
import hashlib
import json
import time
from pathlib import Path


class AuditLog:
    def __init__(self, path, clock=time.time):
        self.path, self.clock = Path(path), clock

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        lines = self.path.read_text(encoding="utf-8").strip().splitlines()
        return json.loads(lines[-1])["hash"] if lines else "0" * 64

    def log(self, event: str, **detail):
        rec = {"ts": round(self.clock(), 3), "event": event, "detail": detail, "prev": self._last_hash()}
        rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")

    def verify(self) -> bool:
        prev = "0" * 64
        if not self.path.exists():
            return True
        for line in self.path.read_text(encoding="utf-8").splitlines():
            rec = json.loads(line)
            h = rec.pop("hash")
            if rec["prev"] != prev or hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest() != h:
                return False
            prev = h
        return True
