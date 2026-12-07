# -*- coding: utf-8 -*-
"""Protection de la base locale de SafePent IA : clé, chiffrement, empreintes.

Ce qui est protégé, et comment :

  | Donnée                         | Protection                                  |
  |--------------------------------|---------------------------------------------|
  | coffre jeton <-> vraie valeur  | chiffré (Fernet : AES-128 + HMAC-SHA256)    |
  | mission.json, summary.json     | chiffrés avec la même clé (.json.enc)       |
  | journal d'audit                | chaîne d'empreintes SHA-256 (falsification  |
  |                                | d'une ligne = chaîne cassée)                |
  | index des preuves              | empreinte SHA-256 de chaque fichier +       |
  |                                | sceau HMAC-SHA256 de l'index                |

Hachage ou chiffrement ? Un hachage est à sens unique : parfait pour PROUVER qu'une
donnée n'a pas changé (preuves, journal), inutilisable pour le coffre, dont il faut
RETROUVER les vraies valeurs pour les remettre dans la réponse. Le coffre est donc
chiffré, et l'intégrité est vérifiée par HMAC (inclus dans Fernet).

Où est la clé ? (premier moyen disponible, dans cet ordre)
  1. variable d'environnement INOVA_VAULT_KEY (clé Fernet) ;
  2. variable INOVA_PASSPHRASE : clé DÉRIVÉE d'une phrase secrète par scrypt
     (hachage lent et salé : une phrase volée ne se devine pas par force brute rapide) ;
  3. coffre du système d'exploitation via `keyring` (Windows : Gestionnaire
     d'identification, protégé par DPAPI ; macOS : Trousseau) ;
  4. à défaut, fichier .key à côté du coffre : protection FAIBLE, signalée par `check`.
Réglage : security.key_store = auto | keyring | file (settings.yaml).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

KEYRING_SERVICE, KEYRING_USER = "INOVA", "vault-key"
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}

_cache: dict[str, tuple[bytes, str]] = {}


class KeyStoreError(RuntimeError):
    pass


def _keyring():
    try:
        import keyring
        from keyring.backends import fail
        if isinstance(keyring.get_keyring(), fail.Keyring):
            return None
        return keyring
    except Exception:
        return None


def derive_key(passphrase: str, salt: bytes) -> bytes:
    raw = hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, dklen=32,
                         maxmem=64 * 1024 * 1024, **SCRYPT)
    return base64.urlsafe_b64encode(raw)


def get_key(key_dir: str | Path, store: str = "auto") -> tuple[bytes, str]:
    """Retourne (clé Fernet, source de la clé). La clé n'est jamais journalisée."""
    key_dir = Path(key_dir)
    store = os.environ.get("INOVA_KEY_STORE", store)
    cache_key = f"{key_dir.resolve()}|{store}"
    if cache_key in _cache:
        return _cache[cache_key]
    key_dir.mkdir(parents=True, exist_ok=True)
    key_file = key_dir / ".key"

    if os.environ.get("INOVA_VAULT_KEY"):
        result = os.environ["INOVA_VAULT_KEY"].encode(), "variable d'environnement INOVA_VAULT_KEY"
    elif os.environ.get("INOVA_PASSPHRASE"):
        salt_file = key_dir / ".salt"
        if not salt_file.exists():
            salt_file.write_bytes(os.urandom(16))
        result = (derive_key(os.environ["INOVA_PASSPHRASE"], salt_file.read_bytes()),
                  "phrase secrète (dérivation scrypt)")
    elif store in ("auto", "keyring") and (kr := _keyring()) is not None:
        stored = kr.get_password(KEYRING_SERVICE, KEYRING_USER)
        if stored is None:
            # migration : l'ancienne clé sur disque passe dans le coffre du système puis est effacée
            stored = key_file.read_text(encoding="utf-8").strip() if key_file.exists() else Fernet.generate_key().decode()
            kr.set_password(KEYRING_SERVICE, KEYRING_USER, stored)
        if key_file.exists() and key_file.read_text(encoding="utf-8").strip() == stored:
            key_file.unlink()
        result = stored.encode(), "coffre du système d'exploitation (keyring)"
    elif store == "keyring":
        raise KeyStoreError("security.key_store = keyring, mais aucun coffre système n'est disponible "
                        "(installer le paquet keyring).")
    else:
        if not key_file.exists():
            key_file.write_bytes(Fernet.generate_key())
            os.chmod(key_file, 0o600)
        result = key_file.read_bytes().strip(), "fichier local .key (protection faible)"
    Fernet(result[0])                       # clé mal formée : erreur immédiate et claire
    _cache[cache_key] = result
    return result


def key_from_settings(settings: dict) -> tuple[bytes, str]:
    from .config import ROOT
    vault_dir = Path(settings.get("gateway", {}).get("vault_dir", ".inova_vault"))
    if not vault_dir.is_absolute():
        vault_dir = ROOT / vault_dir
    return get_key(vault_dir, settings.get("security", {}).get("key_store", "auto"))


# ---------------------------------------------------------------------------
# Fichiers JSON chiffrés (base des missions)
# ---------------------------------------------------------------------------
def write_json(path: Path, data, key: bytes | None) -> Path:
    """Écrit `path` en clair si key est None, sinon `path.enc` chiffré (et supprime le clair)."""
    blob = json.dumps(data, ensure_ascii=False, indent=1).encode("utf-8")
    if key is None:
        path.write_bytes(blob)
        return path
    enc = path.with_name(path.name + ".enc")
    enc.write_bytes(Fernet(key).encrypt(blob))
    if path.exists():
        path.unlink()
    return enc


def read_json(path: Path, key: bytes | None = None):
    """Lit `path` (clair) ou `path.enc` (chiffré). Sans clé, la clé de l'installation est utilisée."""
    path = Path(path)
    enc = path.with_name(path.name + ".enc")
    if enc.exists():
        if key is None:
            from .config import ROOT, load_yaml
            key = key_from_settings(load_yaml(ROOT / "config" / "settings.yaml"))[0]
        try:
            return json.loads(Fernet(key).decrypt(enc.read_bytes()))
        except InvalidToken as exc:
            raise KeyStoreError(f"{enc.name} : clé incorrecte ou fichier modifié.") from exc
    return json.loads(path.read_text(encoding="utf-8"))


def json_exists(path: Path) -> bool:
    return path.exists() or path.with_name(path.name + ".enc").exists()


# ---------------------------------------------------------------------------
# Empreintes : chaîne du journal, sceau de l'index des preuves
# ---------------------------------------------------------------------------
def chain_hash(prev: str, record: dict) -> str:
    body = json.dumps({k: v for k, v in record.items() if k != "h"}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()


def verify_chain(path: Path) -> dict:
    """Vérifie la chaîne d'empreintes d'un journal JSONL. Première ligne cassée si falsifié."""
    prev, n = "", 0
    if not path.exists():
        return {"ok": True, "lines": 0, "broken_at": None}
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        rec = json.loads(line)
        if "h" not in rec:                                # ancien journal, sans chaîne
            return {"ok": None, "lines": i - 1, "broken_at": None}
        if rec.get("prev") != prev or rec["h"] != chain_hash(prev, rec):
            return {"ok": False, "lines": i - 1, "broken_at": i}
        prev, n = rec["h"], i
    return {"ok": True, "lines": n, "broken_at": None}


def seal(data: dict, key: bytes) -> str:
    body = json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def verify_seal(data: dict, key: bytes) -> bool:
    expected = data.get("seal_hmac_sha256")
    body = {k: v for k, v in data.items() if k != "seal_hmac_sha256"}
    return bool(expected) and hmac.compare_digest(expected, seal(body, key))
