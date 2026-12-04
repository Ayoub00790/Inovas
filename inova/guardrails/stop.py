# -*- coding: utf-8 -*-
"""Garde-fou n°5 : le bouton d'arrêt.

Le pentesteur peut arrêter une mission à tout moment (bouton « Arrêter la mission » de
l'interface). L'arrêt :
  - tue immédiatement l'outil en cours (nmap, nuclei, katana) ;
  - refuse la validation en attente et toute validation suivante ;
  - n'enchaîne aucune nouvelle phase ni aucun nouvel appel à l'IA ;
  - scelle les preuves déjà produites, détruit la table de correspondance
    et inscrit l'arrêt dans le journal d'audit (phase, heure).
Un appel à l'IA déjà parti se termine (au plus le délai configuré) mais n'est suivi de rien.
"""
from __future__ import annotations


class MissionStopped(Exception):
    """Levée quand le pentesteur a demandé l'arrêt de la mission."""


def requested(ctx) -> bool:
    ev = getattr(ctx, "stop_event", None)
    return bool(ev is not None and ev.is_set())


def check(ctx) -> None:
    """À appeler entre deux étapes : lève MissionStopped si l'arrêt a été demandé."""
    if requested(ctx):
        raise MissionStopped("arrêt demandé par le pentesteur")
