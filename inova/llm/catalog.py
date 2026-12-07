# -*- coding: utf-8 -*-
"""Modèles proposés à l'utilisateur (onglet Mission) et application de son choix.

Seuls les modèles déclarés dans settings.models peuvent être choisis : l'interface ne peut pas
envoyer un nom de modèle arbitraire à LiteLLM. Chaque modèle cloud porte son tarif ; un modèle
« lab_only » (niveau gratuit dont les données peuvent servir au fournisseur) est refusé dès
qu'une cible du périmètre n'est pas sur la machine elle-même.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import urllib.request
from urllib.parse import urlparse

from .client import API_KEY_VARS

LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}


def _catalog(settings: dict) -> tuple[list[str], dict[str, dict]]:
    m = settings.get("models") or {}
    llm = settings.get("llm", {})
    # Modèles locaux : ceux de la liste, plus ceux réellement installés dans Ollama (ils tournent sur
    # la machine, rien ne sort) : un « ollama pull » suffit pour qu'un modèle soit proposé.
    installed = sorted(_ollama_installed(settings) or [])
    local = list(dict.fromkeys([llm.get("local_model", "ollama/qwen2.5:7b"), *m.get("local", []), *installed]))
    cloud = {k: dict(v or {}) for k, v in (m.get("cloud") or {}).items()}
    default_cloud = llm.get("cloud_model")
    if default_cloud and default_cloud not in cloud:       # le modèle par défaut reste choisissable
        p = settings.get("pricing", {})
        cloud = {default_cloud: {"input_per_million": p.get("cloud_input_per_million", 0),
                                 "output_per_million": p.get("cloud_output_per_million", 0)}, **cloud}
    return local, cloud


def _ollama_installed(settings: dict) -> set[str] | None:
    """Modèles présents dans Ollama, ou None si Ollama n'est pas joignable (ou en mode simulé)."""
    llm = settings.get("llm", {})
    if llm.get("local_mode", "mock") != "live":
        return None
    base = (llm.get("local_api_base") or "http://localhost:11434").rstrip("/")
    try:
        with urllib.request.urlopen(base + "/api/tags", timeout=1.5) as r:
            return {"ollama/" + t["name"] for t in json.loads(r.read().decode("utf-8")).get("models", [])}
    except (OSError, ValueError):
        return None


def key_var(model: str) -> str | None:
    return API_KEY_VARS.get(model.split("/", 1)[0])


def describe(settings: dict) -> dict:
    """Ce que l'interface affiche : modèles, installés ou non, clé présente ou non, tarif."""
    installed = _ollama_installed(settings)
    local, cloud = _catalog(settings)
    live_cloud = settings.get("llm", {}).get("cloud_mode", "mock") == "live"
    llm = settings.get("llm", {})
    return {
        "local_mode": llm.get("local_mode", "mock"), "cloud_mode": llm.get("cloud_mode", "mock"),
        "default_local": llm.get("local_model"), "default_cloud": llm.get("cloud_model"),
        "local": [{"id": m, "installed": None if installed is None else m in installed} for m in local],
        "cloud": [{"id": m, "free": bool(c.get("free")), "lab_only": bool(c.get("lab_only")),
                   "input_per_million": c.get("input_per_million"), "output_per_million": c.get("output_per_million"),
                   "key_var": key_var(m),
                   "key_ok": (not live_cloud) or not key_var(m) or bool(os.environ.get(key_var(m) or "")),
                   } for m, c in cloud.items()],
    }


def targets_are_local(scope: dict) -> bool:
    """Toutes les cibles sont-elles sur la machine elle-même (laboratoire Docker) ?"""
    t = scope.get("targets", {}) or {}
    hosts = [urlparse(u).hostname or "" for u in t.get("urls", [])] + list(t.get("domains", []))
    for h in hosts:
        h = h.strip("[]").lower()
        if h in LOOPBACK_NAMES:
            continue
        try:
            if not ipaddress.ip_address(h).is_loopback:
                return False
        except ValueError:
            return False
    for r in t.get("ip_ranges", []):
        try:
            net = ipaddress.ip_network(r, strict=False)
        except ValueError:
            return False
        if not (net.network_address.is_loopback and net.broadcast_address.is_loopback):
            return False
    return bool(hosts or t.get("ip_ranges"))


def apply_choice(settings: dict, scope: dict, local_model: str | None, cloud_model: str | None,
                 demo: bool) -> dict:
    """Copie des réglages avec les modèles choisis. Lève ValueError si le choix est refusé."""
    local, cloud = _catalog(settings)
    s = copy.deepcopy(settings)
    llm = s.setdefault("llm", {})
    if local_model:
        if local_model not in local:
            raise ValueError(f"modèle local non proposé : {local_model}")
        llm["local_model"] = local_model
    if cloud_model:
        if cloud_model not in cloud:
            raise ValueError(f"modèle cloud non proposé : {cloud_model}")
        llm["cloud_model"] = cloud_model
    chosen = llm.get("cloud_model")
    c = cloud.get(chosen, {})
    if c.get("lab_only") and not demo and not targets_are_local(scope):
        raise ValueError(f"{chosen} est réservé au laboratoire (niveau gratuit : les données peuvent "
                         "servir au fournisseur) ; une cible du périmètre n'est pas sur cette machine.")
    if chosen in cloud:                                   # tarif du modèle choisi
        s["pricing"] = {"cloud_input_per_million": c.get("input_per_million", 0) or 0,
                        "cloud_output_per_million": c.get("output_per_million", 0) or 0,
                        "free": bool(c.get("free"))}
    return s
