# -*- coding: utf-8 -*-
"""Garde-fou n°6 : preuve de la lettre de mission signée.

Avant, le mandat n'était que DÉCLARÉ (client, référence, signataire, dates). Désormais, pour une
cible RÉELLE, la mission ne démarre que si la lettre signée (PDF) est jointe :
  - le PDF est rangé dans config/mandats/ (jamais versionné) ;
  - son empreinte SHA-256 est notée dans le périmètre au dépôt, recalculée à chaque mission et
    inscrite au journal d'audit : un fichier remplacé ou modifié après coup est REFUSÉ.

Exemptés (pour ne pas freiner les essais) :
  - la démonstration (données fictives, aucun outil lancé) ;
  - le laboratoire : toutes les cibles sont sur la machine elle-même (127.0.0.1, localhost).
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .scope import OutOfScopeError

MAX_PDF = 10 * 1024 * 1024               # 10 Mo
_SAFE = re.compile(r"[^A-Za-z0-9_.-]+")


def mandate_dir(settings: dict) -> Path:
    from ..core.config import ROOT
    d = Path(settings.get("security", {}).get("mandate_dir", "config/mandats"))
    return d if d.is_absolute() else ROOT / d


def required(scope: dict, demo: bool) -> str | None:
    """None si la lettre est obligatoire, sinon la raison de l'exemption."""
    from ..llm.catalog import targets_are_local
    if demo:
        return "démonstration"
    if targets_are_local(scope):
        return "laboratoire (cibles sur la machine)"
    return None


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 16), b""):
            h.update(block)
    return h.hexdigest()


def verify(settings: dict, scope: dict, demo: bool) -> dict:
    """Vérifie la lettre signée. Lève OutOfScopeError si elle manque ou a été modifiée."""
    exempt = required(scope, demo)
    if exempt:
        return {"required": False, "exempt": exempt}
    auth = scope.get("authorization", {}) or {}
    name = str(auth.get("letter_file") or "").strip()
    if not name:
        raise OutOfScopeError("Cible réelle : la lettre de mission signée (PDF) doit être jointe "
                              "au périmètre avant de lancer la mission.")
    path = Path(name)
    path = path if path.is_absolute() else mandate_dir(settings) / path
    if not path.is_file():
        raise OutOfScopeError(f"Lettre de mission introuvable : {path.name}")
    with open(path, "rb") as f:
        if f.read(5) != b"%PDF-":
            raise OutOfScopeError("La lettre de mission doit être un PDF.")
    digest = sha256_of(path)
    expected = str(auth.get("letter_sha256") or "").strip().lower()
    if not expected:
        raise OutOfScopeError("Empreinte SHA-256 de la lettre absente du périmètre : rejoindre la lettre.")
    if digest != expected:
        raise OutOfScopeError("La lettre de mission a été modifiée ou remplacée depuis son dépôt "
                              "(empreinte SHA-256 différente) : arrêt.")
    return {"required": True, "file": path.name, "sha256": digest, "size": path.stat().st_size,
            "reference": auth.get("reference"), "signed_by": auth.get("signed_by")}


def store(settings: dict, filename: str, data: bytes) -> dict:
    """Range un PDF déposé depuis l'interface ; retourne son nom et son empreinte."""
    if not data.startswith(b"%PDF-"):
        raise ValueError("Le fichier déposé n'est pas un PDF.")
    if len(data) > MAX_PDF:
        raise ValueError("PDF trop volumineux (10 Mo au plus).")
    digest = hashlib.sha256(data).hexdigest()
    stem = _SAFE.sub("_", Path(filename or "lettre").stem)[:60] or "lettre"
    d = mandate_dir(settings)
    d.mkdir(parents=True, exist_ok=True)
    name = f"{digest[:12]}_{stem}.pdf"
    (d / name).write_bytes(data)
    return {"file": name, "sha256": digest, "size": len(data)}
