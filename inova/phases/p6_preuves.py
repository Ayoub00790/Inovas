# -*- coding: utf-8 -*-
"""Phase 6 — Preuves : indexer et sceller chaque élément.

- chaque fichier de preuve reçoit son empreinte SHA-256 (le moindre octet modifié la change) ;
- l'index entier est scellé par un HMAC-SHA256 calculé avec la clé de SafePent IA : sans la clé,
  impossible de modifier une preuve ET de recalculer son empreinte sans que cela se voie.
Vérification : python -m inova.main verify
"""
from __future__ import annotations

import hashlib
import json

from ..core.context import Context
from ..core.crypto import key_from_settings, seal


def run(ctx: Context) -> None:
    evidence_dir = ctx.run_dir / "evidence"
    files = []
    for p in sorted(evidence_dir.glob("*")):
        if p.is_file():
            files.append({"file": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})

    index = {
        "files": files,
        "findings": [{"id": f.id, "asset": f.asset, "evidence": f.evidence,
                      "verified": f.verified} for f in ctx.findings],
    }
    index["seal_hmac_sha256"] = seal(index, key_from_settings(ctx.settings)[0])
    out = ctx.run_dir / "evidence_index.json"
    out.write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"   {len(files)} fichier(s) scellé(s), {len(ctx.findings)} constat(s) indexé(s) -> {out.name}")
