# -*- coding: utf-8 -*-
"""Table de correspondance jeton <-> valeur réelle.

- Reste 100 % LOCALE, chiffrée sur disque (Fernet / AES), ou seulement en mémoire.
- Une par MISSION : les jetons ne se mélangent ni entre clients ni entre missions, et la table
  n'est jamais réinitialisée pendant la mission (sinon les jetons de la réponse du cloud ne
  pourraient plus être traduits).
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
    def __init__(self, vault_dir: str | Path | None, name: str, key_store: str = "auto"):
        """vault_dir=None : coffre en mémoire uniquement (rien n'est écrit sur le disque)."""
        self._forward: dict[str, str] = {}   # valeur réelle -> jeton
        self._reverse: dict[str, str] = {}   # jeton -> valeur réelle
        self._counters: dict[str, int] = {}
        self.created = time.time()
        if vault_dir is None:
            self.dir = self.path = None
            self.key_source = "mémoire (aucun fichier)"
            self._fernet = None
            return
        self.dir = Path(vault_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self.path = self.dir / f"{name}.vault"
        key, self.key_source = get_key(self.dir, key_store)   # jamais journalisée
        self._fernet = Fernet(key)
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
        if self.path is None:                 # coffre en mémoire
            return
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
        """Fin de mission : mémoire vidée, fichier écrasé puis supprimé. Renvoie True si un fichier existait."""
        self._forward.clear()
        self._reverse.clear()
        self._counters.clear()
        return self.path is not None and _wipe(self.path)

    def __len__(self) -> int:
        return len(self._forward)

    def __repr__(self) -> str:   # ne jamais exposer le contenu
        return f"<Vault entries={len(self)}>"


def shred(path: Path) -> None:
    """Écrase le fichier avec des octets aléatoires avant de le supprimer."""
    try:
        size = path.stat().st_size
        with open(path, "rb+") as f:                 # binaire : pas d'encodage
            f.write(os.urandom(max(size, 1)))
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    path.unlink(missing_ok=True)


def _wipe(path: Path) -> bool:
    """shred() qui dit si un fichier existait (coffre, missions expirées)."""
    if not path.exists():
        return False
    shred(path)
    return True


MISSION_VAULT = re.compile(r"_\d{8}-\d{6}-\d{3}\.vault$")


def purge_expired(vault_dir: str | Path, retention_days: float) -> list[str]:
    """Supprime les coffres de mission arrivés à expiration.

    Avec une conservation de 0 jour, le coffre est déjà détruit en fin de mission ; on ne
    purge ici que les restes d'une mission interrompue, au bout d'un jour. Les anciens coffres
    « par engagement » (ENG-2026-001.vault) ne sont jamais supprimés automatiquement :
    la commande check les signale.
    """
    vault_dir = Path(vault_dir)
    if not vault_dir.exists():
        return []
    limit = time.time() - max(retention_days, 1) * 86400
    removed = []
    for f in vault_dir.glob("*.vault"):
        if MISSION_VAULT.search(f.name) and f.stat().st_mtime < limit:
            shred(f)
            removed.append(f.name)
    return removed


def legacy_vaults(vault_dir: str | Path) -> list[str]:
    """Anciens coffres partagés par toutes les missions d'un engagement."""
    vault_dir = Path(vault_dir)
    if not vault_dir.exists():
        return []
    return [f.name for f in vault_dir.glob("*.vault") if not MISSION_VAULT.search(f.name)]
