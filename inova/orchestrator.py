# -*- coding: utf-8 -*-
"""L'orchestrateur LOCAL : enchaîne les 7 phases selon la route décidée."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Optional

from .core.audit import AuditLog
from .core.budget import Budget
from .core.config import load_yaml
from .core.context import Context
from .core.models import Route
from .core.results import save_mission
from .guardrails.scope import OutOfScopeError, ScopeGuard
from .llm.client import LLMClient
from .phases import (p1_config, p2_recon, p3_vulnscan, p4_priorisation,
                     p5_exploitation, p6_preuves, p7_rapport)
from .router.reasoner import Reasoner
from .tools.runner import ToolRunner

PHASE_NAMES = ["Configuration + aiguillage", "Reconnaissance", "Recherche de vulnérabilités",
               "Priorisation", "Exploitation (confirmation)", "Preuves", "Rapport"]
PHASES = [p2_recon, p3_vulnscan, p4_priorisation, p5_exploitation, p6_preuves, p7_rapport]


def _title(i: int, ctx: Context) -> None:
    print(f"\n{'=' * 70}\n PHASE {i + 1} · {PHASE_NAMES[i]}\n{'=' * 70}")
    if ctx.on_phase:
        ctx.on_phase(i, PHASE_NAMES[i])


def build_context(settings: dict, scope: dict, demo: bool, auto_approve: bool) -> Context:
    eng = settings["engagement"]
    stamp = f"{time.strftime('%Y%m%d-%H%M%S')}-{int(time.time() * 1000) % 1000:03d}"
    run_dir = Path(eng.get("output_dir", "runs")) / f"{eng['id']}_{stamp}"
    ctx = Context(settings=settings, scope=scope, run_dir=run_dir, audit=AuditLog(run_dir),
                  demo=demo, auto_approve=auto_approve and demo,
                  fixtures_dir=Path(__file__).resolve().parent.parent / "tests" / "fixtures",
                  started_at=time.strftime("%Y-%m-%dT%H:%M:%S"))
    ctx.guard = ScopeGuard(scope)
    if not ctx.guard.authorization_valid():
        raise OutOfScopeError("Le mandat n'est pas valide à la date d'aujourd'hui : arrêt.")
    ctx.budget = Budget(settings)
    ctx.llm = LLMClient(settings, usage_log=run_dir / "usage.jsonl", budget=ctx.budget)
    return ctx


def run(settings_path: str, scope_path: str, demo: bool = False, auto_approve: bool = False) -> Context:
    return run_with(load_yaml(settings_path), load_yaml(scope_path), demo, auto_approve)


def run_with(settings: dict, scope: dict, demo: bool = False, auto_approve: bool = False,
             approver: Optional[Callable[[str, str], bool]] = None,
             on_phase: Optional[Callable[[int, str], None]] = None) -> Context:
    ctx = build_context(settings, scope, demo, auto_approve)
    ctx.approver, ctx.on_phase = approver, on_phase

    _title(0, ctx)
    t0 = time.time()
    p1_config.run(ctx)
    ctx.audit.event("duree_phase", phase=PHASE_NAMES[0], s=round(time.time() - t0, 1))

    # La passerelle (Presidio) n'est chargée que si le pentest part au cloud
    vault = None
    retention = float(ctx.settings.get("security", {}).get("vault_retention_days", 0))
    if ctx.decision.route == Route.CLOUD:
        from .gateway.passerelle import Passerelle
        from .gateway.vault import Vault, purge_expired
        from .core.config import ROOT
        vault_dir = Path(ctx.settings["gateway"].get("vault_dir", ".inova_vault"))
        vault_dir = vault_dir if vault_dir.is_absolute() else ROOT / vault_dir
        purged = purge_expired(vault_dir, retention)
        if purged:
            ctx.audit.event("coffres_purges", nombre=len(purged))
        # un coffre PAR MISSION (nom = dossier de la mission), jamais partagé entre missions
        vault = Vault(vault_dir, ctx.run_dir.name,
                      ctx.settings.get("security", {}).get("key_store", "auto"))
        ctx.audit.event("coffre", mission=ctx.run_dir.name, conservation_jours=retention)
        ctx.passerelle = Passerelle(ctx.settings, ctx.scope, vault,
                                    ctx.settings["engagement"].get("language", "fr"))

    ctx.reasoner = Reasoner(ctx.decision, ctx.passerelle, ctx.llm, ctx.audit, guard=ctx.guard)
    ctx.runner = ToolRunner(ctx.settings, ctx.guard, ctx.run_dir, ctx.audit)

    for i, phase in enumerate(PHASES, start=1):
        _title(i, ctx)
        t0 = time.time()
        phase.run(ctx)
        ctx.audit.event("duree_phase", phase=PHASE_NAMES[i], s=round(time.time() - t0, 1))

    save_mission(ctx)
    # Le coffre n'a plus d'utilité une fois le rapport écrit et l'outbox contrôlée :
    # les textes réels sont dans mission.json (chiffré). Conservation 0 jour = destruction.
    if vault is not None and retention <= 0:
        vault.destroy()
        ctx.audit.event("coffre_detruit", mission=ctx.run_dir.name)
        print("   Table de correspondance détruite (fin de mission).")
    elif vault is not None:
        print(f"   Table de correspondance conservée chiffrée {retention:g} jour(s), puis purgée.")
    if ctx.on_phase:
        ctx.on_phase(len(PHASE_NAMES), "terminée")
    print(f"\nMission terminée. Dossier : {ctx.run_dir}")
    return ctx
