# -*- coding: utf-8 -*-
"""Table de correspondance jeton <-> valeur réelle.

- Reste 100 % LOCALE, chiffrée sur disque (Fernet / AES).
- Une par mission : les jetons ne se mélangent ni entre clients ni entre missions.
- Durée de vie réglable (gateway.vault_retention_days) : 0 = détruite à la fin de la mission,
  N = conservée chiffrée N jours puis purgée au lancement d'une mission suivante.
- Cohérente : une même valeur reçoit toujours le même jeton ;
  deux valeurs différentes reçoivent deux jetons différents.
- Jamais affichée ni journalisée (__repr__ volontairement muet).
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from ..core.crypto import KeyStoreError, get_key

TOKEN_RE = re.compile(r"\[([A-Z_]+_\d+)\]")


class Vault:
    def __init__(self, vault_dir: str | Path, engagement_id: str, key_store: str = "auto"):
        self.dir = Path(vault_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self.path = self.dir / f"{engagement_id}.vault"
        key, self.key_source = get_key(self.dir, key_store)   # jamais journalisée
        self._fernet = Fernet(key)
        self._forward: dict[str, str] = {}   # valeur réelle -> jeton
        self._reverse: dict[str, str] = {}   # jeton -> valeur réelle
        self._counters: dict[str, int] = {}
        self._load()

    # ---------- persistance chiffrée ----------
    def _load(self) -> None:
        if self.path.exists():
            try:
                data = json.loads(self._fernet.decrypt(self.path.read_bytes()))
            except InvalidToken as exc:
                raise KeyStoreError(f"Coffre {self.path.name} illisible : clé différente ou fichier modifié. "
                                    "Changer engagement.id pour une nouvelle mission, ou restaurer la clé.") from exc
            self._forward = data["forward"]
            self._counters = data["counters"]
            self._reverse = {t: v for v, t in self._forward.items()}

    def save(self) -> None:
        blob = json.dumps({"forward": self._forward, "counters": self._counters}).encode()
        self.path.write_bytes(self._fernet.encrypt(blob))
        os.chmod(self.path, 0o600)

    # ---------- jetons ----------
    def token_for(self, entity: str, value: str) -> str:
        key = value.strip()
        if key in self._forward:
            return self._forward[key]
        self._counters[entity] = self._counters.get(entity, 0) + 1
        token = f"[{entity}_{self._counters[entity]}]"
        self._forward[key] = token
        self._reverse[token] = key
        return token

    def restore(self, text: str) -> str:
        """Réinjecte les vraies valeurs (jetons inconnus laissés tels quels)."""
        return TOKEN_RE.sub(lambda m: self._reverse.get(m.group(0), m.group(0)), text)

    def values(self) -> list[str]:
        """Toutes les valeurs réelles masquées (pour le contrôle de l'outbox, en LOCAL)."""
        return list(self._forward)

    def lookup(self, token: str) -> str | None:
        """Valeur réelle d'un jeton (usage LOCAL uniquement : interface sur 127.0.0.1)."""
        return self._reverse.get(token)

    def destroy(self) -> bool:
        """Efface la table : mémoire vidée, fichier écrasé puis supprimé. Renvoie True si un fichier existait."""
        self._forward.clear()
        self._reverse.clear()
        self._counters.clear()
        return _wipe(self.path)

    def __len__(self) -> int:
        return len(self._forward)

    def __repr__(self) -> str:   # ne jamais exposer le contenu
        return f"<Vault entries={len(self)}>"


def _wipe(path: Path) -> bool:
    """Écrase le fichier avec des octets aléatoires avant de le supprimer."""
    if not path.exists():
        return False
    size = path.stat().st_size
    fd = os.open(path, os.O_WRONLY | getattr(os, "O_BINARY", 0))
    try:
        os.write(fd, os.urandom(size))
        os.fsync(fd)
    finally:
        os.close(fd)
    path.unlink()
    return True


def purge_expired(vault_dir: str | Path, retention_days: float) -> list[str]:
    """Supprime les coffres plus vieux que la durée de conservation. Renvoie les noms purgés."""
    vault_dir = Path(vault_dir)
    if not vault_dir.exists():
        return []
    limit = time.time() - max(retention_days, 0) * 86400
    purged = []
    for p in vault_dir.glob("*.vault"):
        if p.stat().st_mtime < limit and _wipe(p):
            purged.append(p.stem)
    return purged
