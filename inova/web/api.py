# -*- coding: utf-8 -*-
"""Logique de l'interface, indépendante du serveur HTTP (testable directement).

Toutes ces fonctions tournent sur la machine du pentesteur : l'interface
n'écoute que sur 127.0.0.1, c'est pourquoi elle peut afficher les valeurs
réelles et la table de correspondance.
"""
from __future__ import annotations

import copy
import threading
import time
import traceback
import uuid
from dataclasses import asdict
from pathlib import Path

import yaml

from ..core.config import (ROOT, build_profile, load_dotenv, load_yaml, validate_scope)
from ..core.models import PentestProfile, SafePrompt
from ..core.results import list_missions, load_mission, resolve_run
from ..llm.client import TOKEN_RE, LLMClient
from ..router.aiguilleur import Aiguilleur
from ..router.reasoner import SYSTEM

MAX_TEXT = 20_000
DEMO_IDLE_S = 15 * 60             # table de l'onglet Passerelle vidée après 15 min d'inactivité
APPROVAL_TIMEOUT_S = 900          # sans réponse en 15 min : refus par défaut


class MissionManager:
    """Une mission à la fois, en arrière-plan, avec validation humaine depuis l'interface."""

    def __init__(self, api: "InovaAPI"):
        self.api = api
        self._lock = threading.Lock()
        self._reset()

    def _reset(self):
        self.status, self.phase, self.phase_name = "idle", -1, ""
        self.pending, self.result, self.error = None, None, None
        self.decisions: list[dict] = []
        self._event, self._decision = None, False
        self._stop = threading.Event()          # bouton « Arrêter la mission »

    # --- appelés par le fil de la mission ---
    def _on_phase(self, i: int, name: str) -> None:
        self.phase, self.phase_name = i, name

    def _approve(self, action: str, details: str) -> bool:
        if self._stop.is_set():                 # mission arrêtée : plus aucune action autorisée
            self.decisions.append({"action": action, "approved": False, "by": "arrêt de la mission"})
            return False
        self._event, self._decision = threading.Event(), False
        self.pending = {"id": uuid.uuid4().hex[:8], "action": action, "details": details,
                        "since": time.strftime("%H:%M:%S")}
        self.status = "waiting_approval"
        answered = self._event.wait(APPROVAL_TIMEOUT_S)
        decision = self._decision if answered and not self._stop.is_set() else False
        self.decisions.append({"action": action, "approved": decision,
                               "by": "arrêt de la mission" if self._stop.is_set()
                               else "humain" if answered else "délai dépassé"})
        self.pending, self.status = None, "running"
        return decision

    def _run(self, params: dict) -> None:
        from ..orchestrator import run_with
        try:
            settings, scope, demo = self.api.mission_inputs(params)
            # Hors démo, la validation humaine est OBLIGATOIRE : la case de l'interface est ignorée.
            interactive = bool(params.get("interactive", True)) or not demo
            ctx = run_with(settings, scope, demo=demo, auto_approve=not interactive,
                           approver=self._approve, on_phase=self._on_phase, stop_event=self._stop)
            self.result = load_mission(ctx.run_dir, self.api.key)
            self.status = "stopped" if ctx.stopped else "done"
        except Exception as exc:
            traceback.print_exc()
            self.error, self.status = f"{type(exc).__name__} : {exc}", "error"

    # --- appelés par l'interface ---
    def start(self, params: dict) -> dict:
        with self._lock:
            if self.status in ("running", "waiting_approval"):
                raise RuntimeError("une mission est déjà en cours")
            self._reset()
            self.status = "running"
            threading.Thread(target=self._run, args=(params,), daemon=True).start()
        return {"ok": True}

    def stop(self, _p=None) -> dict:
        """Bouton d'arrêt : outil en cours tué, validation en attente refusée, plus rien n'est lancé."""
        if self.status not in ("running", "waiting_approval"):
            raise RuntimeError("aucune mission en cours")
        self._stop.set()
        if self._event is not None:             # débloque une validation en attente (refus)
            self._decision = False
            self._event.set()
        return {"ok": True}

    def decide(self, p: dict) -> dict:
        if not self.pending or p.get("id") != self.pending["id"]:
            raise ValueError("aucune validation en attente avec cet identifiant")
        self._decision = bool(p.get("approve"))
        self._event.set()
        return {"ok": True}

    def state(self) -> dict:
        return {"status": self.status, "phase": self.phase, "phase_name": self.phase_name,
                "pending": self.pending, "error": self.error, "decisions": self.decisions,
                "stopping": self._stop.is_set() and self.status in ("running", "waiting_approval"),
                "result": self.result if self.status in ("done", "stopped") else None}


class CompareJob:
    """Comparaison de modèles en arrière-plan (plusieurs minutes avec de vrais modèles)."""

    def __init__(self, api: "InovaAPI"):
        self.api = api
        self._lock = threading.Lock()
        self.status, self.progress, self.result, self.error = "idle", {}, None, None

    def _on_progress(self, done: int, total: int, model: str | None) -> None:
        self.progress = {"done": done, "total": total, "model": model}

    def _run(self, settings: dict, scope: dict, models: list[str], mission: dict | None, limit: int) -> None:
        from ..eval.compare_models import run_comparison, to_markdown
        try:
            out = run_comparison(settings, scope, models, live=None, save=True, mission=mission,
                                 limit=limit, on_progress=self._on_progress)
            out["markdown"] = to_markdown(out)
            self.result, self.status = out, "done"
        except Exception as exc:
            traceback.print_exc()
            self.error, self.status = f"{type(exc).__name__} : {exc}", "error"

    def start(self, p: dict) -> dict:
        from ..llm.catalog import _catalog
        local, cloud = _catalog(self.api.settings)
        allowed = [*local, *cloud]
        models = [m for m in dict.fromkeys(p.get("models") or []) if m]
        if not models:
            raise ValueError("choisis au moins un modèle")
        bad = [m for m in models if m not in allowed]
        if bad:                         # l'interface ne peut pas envoyer un nom de modèle arbitraire
            raise ValueError(f"modèle non proposé : {', '.join(bad)}")
        limit = max(1, min(int(p.get("limit") or 8), 20))
        run = p.get("run") or ""
        mission = load_mission(resolve_run(self.api.runs_root, run), self.api.key) if run else None
        settings = copy.deepcopy(self.api.settings)
        settings["engagement"]["output_dir"] = str(self.api.runs_root)
        with self._lock:
            if self.status == "running":
                raise RuntimeError("une comparaison est déjà en cours")
            self.status, self.result, self.error = "running", None, None
            self.progress = {"done": 0, "total": 0, "model": None}
            threading.Thread(target=self._run, args=(settings, copy.deepcopy(self.api.scope), models, mission, limit),
                             daemon=True).start()
        return {"ok": True}

    def state(self) -> dict:
        return {"status": self.status, "progress": self.progress, "error": self.error,
                "result": self.result if self.status == "done" else None}


class InovaAPI:
    def __init__(self, root: Path = ROOT):
        load_dotenv(root)
        self.root = root
        self.settings = load_yaml(root / "config" / "settings.yaml")
        self.runs_root = root / self.settings["engagement"].get("output_dir", "runs")
        self._load_scope()
        self._passerelle = None
        self._passerelle_used = 0.0
        self.demo_vault_resets = 0
        self._lock = threading.Lock()
        self.mission = MissionManager(self)
        self.compare = CompareJob(self)

    def _load_scope(self):
        own = self.root / "config" / "scope.yaml"
        self.scope_file = own if own.exists() else self.root / "config" / "scope.example.yaml"
        self.scope = load_yaml(self.scope_file)

    # ------------------------------------------------------------------
    def info(self) -> dict:
        llm = LLMClient(self.settings)
        router = self.settings.get("router", {})
        auth = self.scope.get("authorization", {})
        from ..gateway.passerelle import pick_spacy_models
        try:
            models = pick_spacy_models(self.settings)
        except RuntimeError:
            models = {}
        return {
            "local_mode": llm.local_mode, "cloud_mode": llm.cloud_mode,
            "local_model": llm.local_model, "cloud_model": llm.cloud_model,
            "thresholds": {"complexity": router.get("complexity_threshold", 0.55),
                           "sensitivity": router.get("sensitivity_threshold", 0.70)},
            "budget": self.settings.get("budget", {}),
            "tools_dry_run": bool(self.settings.get("tools", {}).get("dry_run", True)),
            "spacy_models": models,
            "scope_file": self.scope_file.name,
            "client": auth.get("client"), "reference": auth.get("reference"),
            "valid_from": str(auth.get("valid_from")), "valid_until": str(auth.get("valid_until")),
            "targets": self.scope.get("targets", {}),
            "mandate": self.mandate_status(),
            "profile": asdict(build_profile(self.scope)),
            "models": self.models(),
        }

    def models(self, _p=None) -> dict:
        from ..llm.catalog import describe, targets_are_local
        return {**describe(self.settings), "targets_local": targets_are_local(self.scope)}

    # ------------------------------------------------------------------
    # Périmètre
    # ------------------------------------------------------------------
    def get_scope(self, _p=None) -> dict:
        return {"scope": self.scope, "file": self.scope_file.name,
                "example": load_yaml(self.root / "config" / "scope.example.yaml")}

    def save_scope(self, p: dict) -> dict:
        scope = p.get("scope") or {}
        errors = validate_scope(scope)
        if errors:
            return {"ok": False, "errors": errors}
        path = self.root / "config" / "scope.yaml"
        path.write_text("# Périmètre enregistré depuis l'interface SafePent IA\n"
                        + yaml.safe_dump(scope, allow_unicode=True, sort_keys=False), encoding="utf-8")
        with self._lock:
            self._load_scope()
            self._passerelle = None          # la deny-list dépend du périmètre
        return {"ok": True, "file": path.name}

    # ------------------------------------------------------------------
    # 1) Aiguillage
    # ------------------------------------------------------------------
    def route(self, p: dict) -> dict:
        profile = PentestProfile(
            pentest_type=str(p.get("pentest_type", "web_boite_noire")),
            authenticated=bool(p.get("authenticated")),
            custom_application=bool(p.get("custom_application")),
            exploitation_chaining=bool(p.get("exploitation_chaining")),
            nb_targets=max(1, min(int(p.get("nb_targets", 1)), 50)),
            data_classification=str(p.get("data_classification", "interne")),
            sector=str(p.get("sector", "")),
            sensitive_terms=["x"] if p.get("sensitive_terms") else [])
        router = Aiguilleur(self.settings)
        d = router.decide(profile)
        return {"route": d.route.value, "complexity": d.complexity, "sensitivity": d.sensitivity,
                "reasons": d.reasons,
                "thresholds": {"complexity": router.c_thr, "sensitivity": router.s_thr}}

    # ------------------------------------------------------------------
    # 2) Passerelle
    # ------------------------------------------------------------------
    def passerelle(self):
        """Table de démonstration : EN MÉMOIRE uniquement (rien sur le disque), vidée
        automatiquement après DEMO_IDLE_S d'inactivité ou quand le périmètre change."""
        now = time.time()
        if self._passerelle is not None and now - self._passerelle_used > DEMO_IDLE_S:
            self._passerelle = None
            self.demo_vault_resets += 1
        if self._passerelle is None:
            from ..gateway.passerelle import Passerelle
            from ..gateway.vault import Vault
            vault = Vault(None, "INTERFACE")
            self._passerelle = Passerelle(self.settings, self.scope, vault,
                                          self.settings["engagement"].get("language", "fr"))
        self._passerelle_used = now
        return self._passerelle

    def reset_vault(self, _p=None) -> dict:
        with self._lock:
            self._passerelle = None
            self.passerelle()
        return {"ok": True}

    def mask(self, p: dict) -> dict:
        text = str(p.get("text", ""))[:MAX_TEXT]
        with self._lock:
            pas = self.passerelle()
            res, spans = pas.mask_detailed(text)
            safe = res.uncertain_spans <= pas.max_uncertain and not res.residual_leaks
            # table de correspondance : chaque jeton présent dans le texte masqué
            # (une URL masquée par morceaux en contient plusieurs)
            mapping = [{"token": t, "entity": t[1:].rsplit("_", 1)[0], "value": pas.vault.lookup(t)}
                       for t in dict.fromkeys(TOKEN_RE.findall(res.masked_text))]
            cloud_raw = restored = None
            if safe and p.get("simulate_cloud", True):
                llm = LLMClient(self.settings)
                cloud_raw = llm.cloud(SafePrompt(res.masked_text, pas), SYSTEM, phase="passerelle")
                restored = pas.restore(cloud_raw)
        return {"text": text, "masked": res.masked_text, "spans": spans, "mapping": mapping,
                "entities": res.nb_entities, "uncertain": res.uncertain_spans,
                "residual": res.residual_leaks, "safe": safe,
                "max_uncertain": pas.max_uncertain, "min_confidence": pas.min_conf,
                "cloud_raw": cloud_raw, "restored": restored, "models": pas.models}

    # ------------------------------------------------------------------
    # 3) Mission
    # ------------------------------------------------------------------
    @property
    def key(self) -> bytes:
        """Clé de la base locale (missions chiffrées), même emplacement que pour les missions."""
        from ..core.crypto import get_key
        vault_dir = self.root / self.settings["gateway"].get("vault_dir", ".inova_vault")
        return get_key(vault_dir, self.settings.get("security", {}).get("key_store", "auto"))[0]

    def mission_inputs(self, p: dict) -> tuple[dict, dict, bool]:
        scope = copy.deepcopy(self.scope)
        pentest = scope.setdefault("pentest", {})
        for key in ("type", "data_classification", "sector"):
            if p.get(key):
                pentest[key] = p[key]
        for key in ("authenticated", "custom_application", "exploitation_chaining"):
            if key in p:
                pentest[key] = bool(p[key])
        demo = p.get("source", "demo") != "tools"
        from ..llm.catalog import apply_choice
        # modèles choisis dans l'interface : seuls ceux de settings.models sont acceptés
        settings = apply_choice(self.settings, scope, p.get("local_model") or None,
                                p.get("cloud_model") or None, demo)
        settings["engagement"]["output_dir"] = str(self.runs_root)
        settings["gateway"]["vault_dir"] = str(self.root / settings["gateway"].get("vault_dir", ".inova_vault"))
        sec = settings.setdefault("security", {})
        sec["mandate_dir"] = str(self._mandate_dir())
        return settings, scope, demo

    # ------------------------------------------------------------------
    # Lettre de mission signée (preuve du mandat)
    # ------------------------------------------------------------------
    def _mandate_dir(self) -> Path:
        d = Path(self.settings.get("security", {}).get("mandate_dir", "config/mandats"))
        return d if d.is_absolute() else self.root / d

    def mandate_status(self, _p=None) -> dict:
        from ..guardrails import mandate
        auth = self.scope.get("authorization", {}) or {}
        exempt = mandate.required(self.scope, demo=False)
        out = {"required": exempt is None, "exempt": exempt, "file": auth.get("letter_file"),
               "sha256": auth.get("letter_sha256"), "ok": False, "error": None}
        if out["file"]:
            try:
                s = {"security": {"mandate_dir": str(self._mandate_dir())}}
                scope = {**self.scope, "targets": {"urls": ["https://exemple.invalid"]}}   # force la vérification
                out["ok"] = bool(mandate.verify(s, scope, demo=False))
            except Exception as exc:
                out["error"] = str(exc)
        return out

    def mandate_upload(self, p: dict) -> dict:
        """Dépôt du PDF signé : rangé dans config/mandats/, empreinte notée dans le périmètre."""
        import base64
        import binascii
        from ..guardrails import mandate
        try:
            data = base64.b64decode(str(p.get("data", "")), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("fichier illisible")
        s = {"security": {"mandate_dir": str(self._mandate_dir())}}
        info = mandate.store(s, str(p.get("filename", "lettre.pdf")), data)
        scope = copy.deepcopy(self.scope)
        auth = scope.setdefault("authorization", {})
        auth["letter_file"], auth["letter_sha256"] = info["file"], info["sha256"]
        res = self.save_scope({"scope": scope})
        if not res.get("ok"):
            raise ValueError("Périmètre incomplet, lettre non associée : " + " ".join(res.get("errors", [])))
        return {"ok": True, **info}

    def run(self, p: dict) -> dict:
        """Mission complète, synchrone, validations automatiques (tests, scripts)."""
        from ..orchestrator import run_with
        settings, scope, demo = self.mission_inputs(p)
        ctx = run_with(settings, scope, demo=demo, auto_approve=True)
        return load_mission(ctx.run_dir, self.key)

    def mission_start(self, p: dict) -> dict:
        return self.mission.start(p)

    def mission_status(self, _p=None) -> dict:
        return self.mission.state()

    def mission_decide(self, p: dict) -> dict:
        return self.mission.decide(p)

    def mission_stop(self, p=None) -> dict:
        return self.mission.stop(p)

    # ------------------------------------------------------------------
    # 4) Historique
    # ------------------------------------------------------------------
    def history(self, _p=None) -> dict:
        return {"missions": list_missions(self.runs_root, self.key)}

    def history_item(self, name: str) -> dict:
        return load_mission(resolve_run(self.runs_root, name), self.key)

    # ------------------------------------------------------------------
    # 5) Évaluation (taux de fuite)
    # ------------------------------------------------------------------
    def evaluate(self, p: dict) -> dict:
        from ..eval.leak_eval import run_eval
        settings = copy.deepcopy(self.settings)
        settings["engagement"]["output_dir"] = str(self.runs_root)
        model = p.get("model")
        if model:
            settings["gateway"]["spacy_models"] = {"fr": [model], "en": ["en_core_web_sm"]}
        with self._lock:
            return run_eval(settings, self.scope, self.root / "tests" / "fixtures" / "leak_cases.json", save=True)

    def eval_models(self, _p=None) -> dict:
        import spacy
        return {"installed": [m for m in ("fr_core_news_md", "fr_core_news_sm", "fr_core_news_lg")
                              if spacy.util.is_package(m)]}

    # ------------------------------------------------------------------
    # 6) Comparaison de modèles (mêmes constats, plusieurs modèles)
    # ------------------------------------------------------------------
    def compare_start(self, p: dict) -> dict:
        return self.compare.start(p)

    def compare_status(self, _p=None) -> dict:
        return self.compare.state()

    def compare_list(self, _p=None) -> dict:
        from ..eval.compare_models import list_comparisons
        return {"comparisons": list_comparisons(self.runs_root)}

    def compare_item(self, name: str) -> dict:
        from ..eval.compare_models import load_comparison
        return load_comparison(self.runs_root, name)
