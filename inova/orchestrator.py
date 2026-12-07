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
from .guardrails import stop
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
    # cible réelle : la lettre signée doit être jointe et inchangée (démo et laboratoire exemptés)
    from .guardrails import mandate
    try:
        ctx.mandate = mandate.verify(settings, scope, demo)
    except OutOfScopeError as exc:
        ctx.audit.event("mandat_refuse", raison=str(exc))
        raise
    if ctx.mandate["required"]:
        ctx.audit.event("mandat_verifie", fichier=ctx.mandate["file"], sha256=ctx.mandate["sha256"])
    else:
        ctx.audit.event("mandat_non_requis", raison=ctx.mandate["exempt"])
    ctx.budget = Budget(settings)
    ctx.llm = LLMClient(settings, usage_log=run_dir / "usage.jsonl", budget=ctx.budget)
    return ctx


def _open_vault(ctx: Context) -> None:
    """Un coffre par mission (nommé comme son dossier) ; les coffres expirés sont purgés."""
    from .core.config import ROOT
    from .gateway.passerelle import Passerelle
    from .gateway.vault import Vault, purge_expired
    gw = ctx.settings["gateway"]
    vault_dir = Path(gw.get("vault_dir", ".inova_vault"))
    vault_dir = vault_dir if vault_dir.is_absolute() else ROOT / vault_dir
    days = float(gw.get("vault_retention_days", 0))
    # purge toujours : avec 0 jour, elle retire aussi le coffre d'une mission interrompue (au bout d'un jour)
    purged = purge_expired(vault_dir, days)
    if purged:
        ctx.audit.event("coffres_purges", nombre=len(purged), retention_jours=days)
    vault = Vault(vault_dir, ctx.run_dir.name, ctx.settings.get("security", {}).get("key_store", "auto"))
    ctx.vault_info = {"name": ctx.run_dir.name, "retention_days": days, "destroyed": False}
    ctx.passerelle = Passerelle(ctx.settings, ctx.scope, vault,
                                ctx.settings["engagement"].get("language", "fr"))


def _purge_old_missions(ctx: Context) -> None:
    """Conservation limitée des missions réelles (désactivée par défaut : 0 = sans limite)."""
    from .core.crypto import key_from_settings
    from .core.results import purge_missions
    sec = ctx.settings.get("security", {})
    days = float(sec.get("mission_retention_days", 0) or 0)
    if days <= 0:
        return
    key = key_from_settings(ctx.settings)[0] if sec.get("encrypt_missions", True) else None
    purged = purge_missions(ctx.run_dir.parent, days, key, keep=ctx.run_dir.name)
    if purged:
        ctx.audit.event("missions_purgees", nombre=len(purged), retention_jours=days)
        print(f"  Conservation : {len(purged)} mission(s) réelle(s) de plus de {days:g} jours effacée(s).")


def _close_vault(ctx: Context) -> None:
    if not ctx.passerelle or not ctx.vault_info:
        return
    entries = ctx.vault_info["entries"] = len(ctx.passerelle.vault)   # valeurs sensibles distinctes
    if ctx.vault_info["retention_days"] <= 0:
        ctx.passerelle.vault.destroy()
        ctx.vault_info["destroyed"] = True
        ctx.audit.event("coffre_detruit", entrees=entries)
        print("   Table de correspondance détruite (fin de mission).")
    else:
        ctx.audit.event("coffre_conserve", retention_jours=ctx.vault_info["retention_days"])
        print(f"   Table de correspondance conservée chiffrée {ctx.vault_info['retention_days']:g} "
              "jour(s), puis purgée.")


def run(settings_path: str, scope_path: str, demo: bool = False, auto_approve: bool = False) -> Context:
    return run_with(load_yaml(settings_path), load_yaml(scope_path), demo, auto_approve)


def run_with(settings: dict, scope: dict, demo: bool = False, auto_approve: bool = False,
             approver: Optional[Callable[[str, str], bool]] = None,
             on_phase: Optional[Callable[[int, str], None]] = None,
             stop_event=None) -> Context:
    ctx = build_context(settings, scope, demo, auto_approve)
    ctx.approver, ctx.on_phase, ctx.stop_event = approver, on_phase, stop_event
    _purge_old_missions(ctx)

    _title(0, ctx)
    t0 = time.time()
    p1_config.run(ctx)
    ctx.audit.event("duree_phase", phase=PHASE_NAMES[0], s=round(time.time() - t0, 1))

    # La passerelle (Presidio) n'est chargée que si le pentest part au cloud
    if ctx.decision.route == Route.CLOUD:
        _open_vault(ctx)

    ctx.reasoner = Reasoner(ctx.decision, ctx.passerelle, ctx.llm, ctx.audit, guard=ctx.guard)
    ctx.runner = ToolRunner(ctx.settings, ctx.guard, ctx.run_dir, ctx.audit)
    ctx.runner.stop_event = stop_event

    current = PHASE_NAMES[0]
    try:
        try:
            for i, phase in enumerate(PHASES, start=1):
                current = PHASE_NAMES[i]
                stop.check(ctx)                    # bouton d'arrêt : aucune nouvelle phase
                _title(i, ctx)
                t0 = time.time()
                phase.run(ctx)
                ctx.audit.event("duree_phase", phase=PHASE_NAMES[i], s=round(time.time() - t0, 1))
        except stop.MissionStopped as exc:
            _stopped(ctx, current, exc)
    finally:
        # rapport écrit (ou mission interrompue) : la table n'est plus utile
        _close_vault(ctx)

    save_mission(ctx)
    if ctx.on_phase and not ctx.stopped:
        ctx.on_phase(len(PHASE_NAMES), "terminée")
    print(f"\nMission {'arrêtée' if ctx.stopped else 'terminée'}. Dossier : {ctx.run_dir}")
    return ctx


def _stopped(ctx: Context, phase: str, exc: Exception) -> None:
    """Arrêt demandé : on trace, on scelle ce qui a été produit, on écrit un rapport minimal."""
    ctx.stopped = {"phase": phase, "at": time.strftime("%Y-%m-%dT%H:%M:%S"), "reason": str(exc)}
    ctx.audit.event("mission_arretee", phase=phase, raison=str(exc))
    print(f"\n■ Mission ARRÊTÉE pendant la phase « {phase} » ({exc}).")
    try:                                   # les preuves déjà produites restent vérifiables
        p6_preuves.run(ctx)
    except Exception as e:                 # l'arrêt ne doit jamais échouer
        ctx.audit.event("preuves_non_scellees", erreur=type(e).__name__)
    (ctx.run_dir / "rapport.md").write_text(
        f"# Mission arrêtée\n\nLa mission a été arrêtée par le pentesteur pendant la phase "
        f"« {phase} » ({ctx.stopped['at'].replace('T', ' ')}).\n\n"
        f"Constats relevés avant l'arrêt : {len(ctx.findings)}. Aucune action n'a été lancée après "
        f"l'arrêt ; la table de correspondance a été détruite ; le journal d'audit trace l'arrêt.\n",
        encoding="utf-8")
