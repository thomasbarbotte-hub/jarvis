# JARVIS - noyau securise (Phase 1)
Modules : protector (DPAPI), vault (base chiffree AES-256-GCM), auth (PIN Argon2id + delais),
hello (Windows Hello), session (politique d'acces, invite, relock), audit (journal a chaine de hachage).
Tests : `pip install cryptography argon2-cffi pytest` puis `python -m pytest` (28 tests).
Valide sur le PC du proprietaire : Windows Hello (via PowerShell). Non teste : DpapiProtector.
