# -*- coding: utf-8 -*-
"""Sauvegarde et relecture des missions (historique).

Chaque dossier runs/<mission>/ contient :
  rapport.md · audit.jsonl · usage.jsonl · evidence_index.json
  cloud_outbox.jsonl (si route CLOUD) · mission.json (détail) · summary.json (résumé)
Tout reste en LOCAL (dossier non versionné). mission.json contient les textes RÉELS :
il est chiffré (mission.json.enc, même clé que le coffre) si security.encrypt_missions est vrai.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import asdict
from pathlib import Path

from .crypto import json_exists, key_from_settings, read_json, write_json

RUN_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")


def _read_jsonl(path: Path) -> list:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


SEVERITIES = ("critical", "high", "medium", "low", "info")


def _targets_local(scope: dict) -> bool:
    from ..llm.catalog import targets_are_local
    return targets_are_local(scope)


def _severity(findings: list[dict]) -> dict:
    return {s: sum(f.get("severity") == s for f in findings) for s in SEVERITIES}


def save_mission(ctx) -> dict:
    d = ctx.decision
    trace = ctx.reasoner.trace if ctx.reasoner else []
    usage = ctx.llm.summary()
    audit = _read_jsonl(ctx.audit.path)
    pentest = ctx.scope.get("pentest", {})
    auth = ctx.scope.get("authorization", {})
    mission = {
        "run": ctx.run_dir.name, "started_at": ctx.started_at,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "demo": ctx.demo,
        "client": auth.get("client"), "reference": auth.get("reference"),
        "pentest": pentest,
        "decision": {"route": d.route.value, "complexity": d.complexity,
                     "sensitivity": d.sensitivity, "reasons": d.reasons},
        "services": [asdict(s) for s in ctx.services],
        "findings": [asdict(f) for f in ctx.findings],
        "trace": trace,
        "usage": usage, "usage_calls": ctx.llm.calls,
        "budget": {"cloud_calls": ctx.budget.cloud_calls, "tokens": ctx.budget.tokens,
                   "elapsed_s": round(ctx.budget.elapsed(), 1),
                   "max_cloud_calls": ctx.budget.max_cloud_calls, "max_tokens": ctx.budget.max_tokens},
        "outbox_check": ctx.outbox_check,
        "vault": ctx.vault_info,
        "stopped": ctx.stopped or None,
        "mandate": ctx.mandate or None,
        "spacy_models": getattr(ctx.passerelle, "models", None),
    }
    summary = {
        "run": mission["run"], "started_at": ctx.started_at, "demo": ctx.demo,
        "client": mission["client"],
        "type": pentest.get("type"), "classification": pentest.get("data_classification"),
        "route": d.route.value, "complexity": d.complexity, "sensitivity": d.sensitivity,
        "local_model": ctx.llm.local_model, "cloud_model": ctx.llm.cloud_model,   # pour comparer les missions
        "stopped": bool(ctx.stopped),
        "lab": _targets_local(ctx.scope),          # cibles sur la machine : jamais purgée automatiquement
        "findings": len(ctx.findings),
        "severity": _severity([asdict(f) for f in ctx.findings]),
        "act": sum(f.decision == "ACT" for f in ctx.findings),
        "attend": sum(f.decision == "ATTEND" for f in ctx.findings),
        "verified": sum(bool(f.verified) for f in ctx.findings),
        "local_calls": usage["local"]["calls"], "cloud_calls": usage["cloud"]["calls"],
        "fail_closed": sum(e["event"] in ("fail_closed", "cloud_indisponible") for e in audit),
        "injections": sum(e.get("count", 1) for e in audit if e["event"] == "injection_suspectee"),
        "actions_signalees": sum(e["event"] == "action_signalee" for e in audit),
        "masked_entities": sum(e.get("entities", 0) for e in audit if e["event"] == "masking"),
        "tokens": sum(u["prompt_tokens"] + u["completion_tokens"] for u in usage.values()),
        "cost_usd": usage["cloud"]["cost_usd"],
        "duration_s": mission["budget"]["elapsed_s"],
        "outbox_leaks": len(ctx.outbox_check.get("leaks", [])) if ctx.outbox_check else 0,
        # dénominateurs des compteurs du tableau de bord
        "distinct_values": ctx.vault_info.get("entries"),          # valeurs sensibles distinctes masquées
        "outbox_checked": ctx.outbox_check.get("checked_values") if ctx.outbox_check else None,
        # détail des valeurs retrouvées : type, source, phase et 3 premiers caractères, jamais la valeur
        "outbox_leak_details": leak_details(ctx.outbox_check),
    }
    key = key_from_settings(ctx.settings)[0] if ctx.settings.get("security", {}).get("encrypt_missions", True) else None
    write_json(ctx.run_dir / "mission.json", mission, key)
    write_json(ctx.run_dir / "summary.json", summary, key)
    return summary


def leak_details(outbox_check: dict | None) -> list[dict]:
    """Ce que l'interface peut montrer d'une valeur retrouvée : jamais la valeur entière."""
    return [{"phase": l.get("phase"), "type": l.get("type"), "source": l.get("source", ""),
             "apercu": l.get("apercu", "")} for l in (outbox_check or {}).get("leaks", [])]


def load_mission(run_dir: Path, key: bytes | None = None) -> dict:
    """Tout ce dont l'interface a besoin pour afficher une mission (nouvelle ou passée)."""
    run_dir = Path(run_dir)
    data = read_json(run_dir / "mission.json", key)
    data["audit"] = _read_jsonl(run_dir / "audit.jsonl")
    data["outbox"] = _read_jsonl(run_dir / "cloud_outbox.jsonl")
    report = run_dir / "rapport.md"
    data["report"] = report.read_text(encoding="utf-8") if report.exists() else ""
    try:
        data["summary"] = read_json(run_dir / "summary.json", key) if json_exists(run_dir / "summary.json") else {}
    except (OSError, ValueError, RuntimeError):
        data["summary"] = {}
    return data


def list_missions(runs_root: Path, key: bytes | None = None) -> list[dict]:
    out = []
    if runs_root.exists():
        for d in runs_root.iterdir():
            f = d / "summary.json"
            if not d.is_dir() or not json_exists(f):
                continue
            try:
                summ = read_json(f, key)
                # missions enregistrées avant l'ajout de ces champs : on les retrouve dans mission.json
                if "severity" not in summ or (summ.get("outbox_leaks") and "outbox_leak_details" not in summ) \
                        or "outbox_checked" not in summ:
                    mission = read_json(f.parent / "mission.json", key)
                    summ.setdefault("severity", _severity(mission.get("findings", [])))
                    oc = mission.get("outbox_check") or {}
                    summ.setdefault("outbox_checked", oc.get("checked_values"))
                    summ.setdefault("outbox_leak_details", leak_details(oc))
                out.append(summ)
            except (OSError, ValueError, RuntimeError):
                continue
    return sorted(out, key=lambda s: s.get("started_at", ""), reverse=True)


def purge_missions(runs_root: Path, retention_days: float, key: bytes | None = None,
                   keep: str | None = None) -> list[str]:
    """Conservation limitée (security.mission_retention_days) : efface les missions RÉELLES
    plus anciennes que N jours. Jamais : la démonstration, le laboratoire, une mission dont la
    nature est inconnue (enregistrée avant ce réglage), ni la mission en cours (keep)."""
    import datetime as dt
    import shutil
    from ..gateway.vault import _wipe
    if retention_days <= 0:
        return []
    limit = dt.datetime.now() - dt.timedelta(days=retention_days)
    purged = []
    for summ in list_missions(runs_root, key):
        name = summ.get("run")
        if not name or name == keep or summ.get("demo") is not False or summ.get("lab") is not False:
            continue
        try:
            started = dt.datetime.fromisoformat(str(summ.get("started_at")))
        except ValueError:
            continue
        if started >= limit or not RUN_NAME.match(name):
            continue
        d = runs_root / name
        for f in sorted(d.rglob("*"), reverse=True):     # contenu écrasé avant suppression
            if f.is_file():
                _wipe(f)
        shutil.rmtree(d, ignore_errors=True)
        purged.append(name)
    return purged


def resolve_run(runs_root: Path, name: str) -> Path:
    """Chemin sûr vers une mission (refuse ../ et noms inattendus)."""
    if not RUN_NAME.match(name or ""):
        raise ValueError("nom de mission invalide")
    path = (runs_root / name).resolve()
    if path.parent != runs_root.resolve() or not json_exists(path / "mission.json"):
        raise FileNotFoundError("mission introuvable")
    return path
