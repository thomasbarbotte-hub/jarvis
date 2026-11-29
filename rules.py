"""Regles de securite. Lecture seule : la memoire / l'apprentissage ne peuvent PAS les modifier.
(MappingProxyType + tuples = non modifiables a l'execution.)"""
from types import MappingProxyType

SECURITY_RULES = MappingProxyType({
    "pin_min_length": 6,
    "pin_max_length": 12,
    # (nombre d'echecs consecutifs, delai de blocage en secondes)
    "lockout_schedule": ((3, 30), (4, 60), (5, 300), (6, 900), (7, 3600)),
    "inactivity_timeout_s": 600,
    "strong_auth_window_s": 300,
    "guest_max_minutes": 120,
    "voice_alone_sufficient_for_sensitive": False,
    "external_ai_may_receive_personal_data": False,
    "financial_orders_allowed": False,
})
