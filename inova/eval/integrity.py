# -*- coding: utf-8 -*-
"""Vérification d'intégrité d'une mission : la base a-t-elle été modifiée après coup ?

  1. journal d'audit : chaîne d'empreintes SHA-256 intacte ;
  2. preuves : chaque fichier a toujours l'empreinte SHA-256 enregistrée en phase 6 ;
  3. index des preuves : sceau HMAC-SHA256 valide (calculé avec la clé de SafePent IA) ;
  4. mission.json : chiffré et déchiffrable avec la clé (sinon : clé perdue ou fichier modifié).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ..core.crypto import key_from_settings, read_json, verify_chain, verify_seal
from ..core.results import resolve_run


def _latest(runs_root: Path) -> Path:
    runs = sorted(p for p in runs_root.iterdir() if p.is_dir() and (p / "audit.jsonl").exists())
    if not runs:
        raise FileNotFoundError("aucune mission enregistrée")
    return runs[-1]


def verify_run(runs_root: Path, settings: dict, run: str | None = None) -> dict:
    run_dir = resolve_run(runs_root, run) if run else _latest(runs_root)
    key, source = key_from_settings(settings)
    checks = []

    chain = verify_chain(run_dir / "audit.jsonl")
    checks.append(("Journal d'audit (chaîne SHA-256)", chain["ok"],
                   f"{chain['lines']} ligne(s) intacte(s)" if chain["ok"] else
                   "journal antérieur à la chaîne d'empreintes" if chain["ok"] is None else
                   f"falsifié à partir de la ligne {chain['broken_at']}"))

    idx_path = run_dir / "evidence_index.json"
    if idx_path.exists():
        index = json.loads(idx_path.read_text(encoding="utf-8"))
        bad = [f["file"] for f in index.get("files", [])
               if not (run_dir / "evidence" / f["file"]).exists()
               or hashlib.sha256((run_dir / "evidence" / f["file"]).read_bytes()).hexdigest() != f["sha256"]]
        checks.append(("Preuves (empreinte SHA-256 par fichier)", not bad,
                       f"{len(index.get('files', []))} fichier(s) intact(s)" if not bad
                       else "modifié(s) ou manquant(s) : " + ", ".join(bad)))
        if "seal_hmac_sha256" in index:
            ok = verify_seal(index, key)
            checks.append(("Index des preuves (sceau HMAC-SHA256)", ok,
                           "sceau valide" if ok else "index modifié, ou clé différente"))
        else:
            checks.append(("Index des preuves (sceau HMAC-SHA256)", None, "mission antérieure au sceau"))

    encrypted = (run_dir / "mission.json.enc").exists()
    try:
        read_json(run_dir / "mission.json", key)
        checks.append(("Base de la mission (mission.json)", True if encrypted else None,
                       "chiffrée et lisible avec la clé" if encrypted else "en clair (mission antérieure "
                       "ou security.encrypt_missions: false)"))
    except Exception as exc:
        checks.append(("Base de la mission (mission.json)", False, str(exc)))

    return {"mission": run_dir.name, "key_source": source,
            "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks],
            "ok": all(ok is not False for _, ok, _ in checks)}


def print_report(res: dict) -> None:
    print(f"\nSafePent IA — intégrité de la mission {res['mission']}")
    print(f"   clé : {res['key_source']}\n")
    for c in res["checks"]:
        mark = {True: "OK ", False: "KO ", None: " - "}[c["ok"]]
        print(f"  [{mark}] {c['name']} : {c['detail']}")
    print("\n" + ("Aucune modification détectée." if res["ok"] else "ATTENTION : modification détectée."))
