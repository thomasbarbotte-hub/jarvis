"""Base SQLite chiffree (AES-256-GCM). Le fichier sur disque ne contient jamais de clair."""
import os
import sqlite3
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .protector import KeyProtector

MAGIC = b"JVDB1"


class VaultError(Exception):
    pass


def _atomic_write(path: Path, data: bytes):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class Vault:
    """Gere la cle maitresse (32 octets aleatoires), protegee par DPAPI."""

    def __init__(self, directory: str | Path, protector: KeyProtector):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.protector = protector
        self.key_path = self.dir / "vault.key"
        self.db_path = self.dir / "memory.jvdb"

    def initialize(self) -> None:
        if self.key_path.exists():
            raise VaultError("Coffre deja initialise.")
        _atomic_write(self.key_path, self.protector.protect(os.urandom(32)))

    def key(self) -> bytes:
        try:
            return self.protector.unprotect(self.key_path.read_bytes())
        except Exception as e:  # noqa: BLE001
            raise VaultError("Impossible de dechiffrer la cle maitresse.") from e

    def open_db(self) -> "EncryptedDB":
        return EncryptedDB(self.db_path, self.key())


class EncryptedDB:
    def __init__(self, path: Path, key: bytes):
        if len(key) != 32:
            raise VaultError("Cle invalide.")
        self.path, self._key = Path(path), key
        self.bak = self.path.with_suffix(self.path.suffix + ".bak")
        self.conn = sqlite3.connect(":memory:")
        self._load()

    def _decrypt_file(self, p: Path) -> bytes:
        raw = p.read_bytes()
        if not raw.startswith(MAGIC):
            raise VaultError("Format inconnu.")
        n, ct = raw[len(MAGIC):len(MAGIC) + 12], raw[len(MAGIC) + 12:]
        return AESGCM(self._key).decrypt(n, ct, MAGIC)

    def _load(self):
        if not self.path.exists() and not self.bak.exists():
            return  # base neuve
        for p in (self.path, self.bak):
            if p.exists():
                try:
                    self.conn.deserialize(self._decrypt_file(p))
                    return
                except (InvalidTag, VaultError):
                    continue
        raise VaultError("Cle incorrecte ou fichier altere : base illisible.")

    def save(self):
        self.conn.commit()
        data = self.conn.serialize()
        n = os.urandom(12)
        blob = MAGIC + n + AESGCM(self._key).encrypt(n, data, MAGIC)
        if self.path.exists():
            os.replace(self.path, self.bak)  # derniere version valide conservee
        _atomic_write(self.path, blob)

    def close(self):
        self.save()
        self.conn.close()
