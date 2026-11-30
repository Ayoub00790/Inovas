# -*- coding: utf-8 -*-
"""Journal d'audit de la mission.

Règle : on journalise les DÉCISIONS (route, nombre d'entités masquées,
repli local...), jamais les valeurs réelles ni la table de correspondance.

Intégrité : chaque ligne porte l'empreinte SHA-256 de la ligne précédente (« prev ») et la
sienne (« h »). Modifier, supprimer ou insérer une ligne casse la chaîne : la commande
`python -m inova.main verify` indique la première ligne falsifiée.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from .crypto import chain_hash


class AuditLog:
    def __init__(self, run_dir: Path):
        run_dir.mkdir(parents=True, exist_ok=True)
        self.path = run_dir / "audit.jsonl"
        self._prev = ""
        if self.path.exists():                       # reprise : on repart de la dernière empreinte
            lines = self.path.read_text(encoding="utf-8").splitlines()
            self._prev = json.loads(lines[-1]).get("h", "") if lines else ""

    def event(self, kind: str, **data) -> None:
        record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": kind, **data, "prev": self._prev}
        record["h"] = chain_hash(self._prev, record)
        self._prev = record["h"]
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
