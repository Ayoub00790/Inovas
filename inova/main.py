# -*- coding: utf-8 -*-
"""Point d'entrée en ligne de commande.

    python -m inova.main web                  interface graphique locale (recommandé)
    python -m inova.main check                diagnostic avant une vraie mission
    python -m inova.main run [--demo]         mission complète (7 phases)
    python -m inova.main route                décision de l'aiguilleur
    python -m inova.main mask "texte"         démonstration de la passerelle
    python -m inova.main eval-leaks           taux de fuite sur le corpus de test
    python -m inova.main eval-detection       rappel et précision de la dernière mission (laboratoire)
    python -m inova.main verify               intégrité d'une mission (journal, preuves, chiffrement)
    python -m inova.main outbox               valeurs sensibles retrouvées dans ce qui est parti au cloud
    python -m inova.main compare-models       même tâche sur plusieurs modèles (open source et API)
    python -m inova.main compare-models --run last   … sur les constats réels de la dernière mission

--scope est facultatif : config/scope.yaml s'il existe, sinon config/scope.example.yaml.
"""
from __future__ import annotations

import argparse
import sys

from .core.config import ROOT, build_profile, load_dotenv, load_yaml


def default_scope() -> str:
    own = ROOT / "config" / "scope.yaml"
    return str(own if own.exists() else ROOT / "config" / "scope.example.yaml")


def main() -> None:
    load_dotenv()
    ap = argparse.ArgumentParser(prog="inova", description="SafePent IA — pentest assisté par IA, confidentialité maîtrisée")
    ap.add_argument("--settings", default=str(ROOT / "config" / "settings.yaml"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    w = sub.add_parser("web", help="ouvrir l'interface graphique locale")
    w.add_argument("--port", type=int, default=8000)
    w.add_argument("--no-browser", action="store_true")

    c = sub.add_parser("check", help="vérifier la configuration (Ollama, passerelle, cloud)")
    c.add_argument("--scope", default=None)

    r = sub.add_parser("run", help="lancer une mission complète (7 phases)")
    r.add_argument("--scope", default=None)
    r.add_argument("--demo", action="store_true", help="données d'exemple, aucun outil lancé")
    r.add_argument("--auto-approve", action="store_true", help="valide automatiquement (démo uniquement)")

    d = sub.add_parser("route", help="afficher la décision de l'aiguilleur")
    d.add_argument("--scope", default=None)

    m = sub.add_parser("mask", help="démontrer la passerelle sur un texte")
    m.add_argument("--scope", default=None)
    m.add_argument("text")

    e = sub.add_parser("eval-leaks", help="mesurer le taux de fuite sur le corpus de test")
    e.add_argument("--scope", default=None)
    e.add_argument("--corpus", default=str(ROOT / "tests" / "fixtures" / "leak_cases.json"))
    e.add_argument("--model", default=None, help="forcer un modèle spaCy français (ex. fr_core_news_sm)")
    dt = sub.add_parser("eval-detection", help="rappel et précision d'une mission sur le laboratoire")
    dt.add_argument("--run", default=None, help="dossier de mission (par défaut : la dernière)")
    dt.add_argument("--expected", default=str(ROOT / "lab" / "attendu.yaml"))

    v = sub.add_parser("verify", help="vérifier l'intégrité d'une mission (journal, preuves, chiffrement)")
    v.add_argument("--run", default=None, help="dossier de mission (par défaut : la dernière)")

    ob = sub.add_parser("outbox", help="valeurs sensibles retrouvées dans les envois au cloud, mission par mission")
    ob.add_argument("--all", action="store_true", help="afficher aussi les missions sans alerte")

    cm = sub.add_parser("compare-models", help="même tâche d'analyse sur plusieurs modèles (open et API)")
    cm.add_argument("--models", default=None, help="liste séparée par des virgules (sinon settings.compare_models)")
    cm.add_argument("--no-mask", action="store_true", help="ne pas passer le contexte par la passerelle")
    cm.add_argument("--repeat", type=int, default=1, help="répétitions par modèle (stabilité)")
    cm.add_argument("--run", default=None,
                    help="constats RÉELS d'une mission enregistrée (nom du dossier, ou « last » / « derniere ») ; "
                         "sinon constats fictifs")
    cm.add_argument("--expected", default=None, help="vérité terrain (défaut : lab/attendu.yaml)")
    cm.add_argument("--limit", type=int, default=8, help="nombre maximal de constats analysés (avec --run)")

    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):      # console Windows (cp1252) : ✓ ⚠ ne font pas planter
        sys.stdout.reconfigure(errors="replace")
    scope = getattr(a, "scope", None) or default_scope()

    if a.cmd == "web":
        from .web.server import serve
        serve(port=a.port, open_browser=not a.no_browser)

    elif a.cmd == "check":
        from .diagnostic import run as check
        sys.exit(check(a.settings, scope))

    elif a.cmd == "run":
        from .guardrails.scope import OutOfScopeError
        from .orchestrator import run
        try:
            run(a.settings, scope, demo=a.demo, auto_approve=a.auto_approve)
        except OutOfScopeError as exc:          # mandat expiré, lettre absente ou modifiée
            raise SystemExit(f"\n⛔ Mission refusée : {exc}")

    elif a.cmd == "route":
        from .router.aiguilleur import Aiguilleur
        dec = Aiguilleur(load_yaml(a.settings)).decide(build_profile(load_yaml(scope)))
        print(f"ROUTE : {dec.route.value}  (complexité {dec.complexity}, sensibilité {dec.sensitivity})")
        for why in dec.reasons:
            print(" -", why)

    elif a.cmd == "mask":
        from .gateway.passerelle import Passerelle
        from .gateway.vault import Vault
        settings = load_yaml(a.settings)
        p = Passerelle(settings, load_yaml(scope), Vault(None, "demo"),
                       settings["engagement"].get("language", "fr"))
        safe, res = p.to_safe_prompt(a.text)
        print("Texte masqué  :", res.masked_text)
        print(f"Entités : {res.nb_entities} · incertaines : {res.uncertain_spans} · "
              f"fuites résiduelles : {res.residual_leaks or 'aucune'}")
        print("Envoi cloud   :", "AUTORISÉ" if safe else "REFUSÉ -> repli local (fail-closed)")

    elif a.cmd == "eval-leaks":
        from .eval.leak_eval import print_report, run_eval
        settings = load_yaml(a.settings)
        if a.model:
            settings.setdefault("gateway", {})["spacy_models"] = {"fr": [a.model], "en": ["en_core_web_sm"]}
        print_report(run_eval(settings, load_yaml(scope), a.corpus, save=True))

    elif a.cmd == "eval-detection":
        from .eval.detection import evaluate_run, print_report as show
        settings = load_yaml(a.settings)
        runs_root = ROOT / settings["engagement"].get("output_dir", "runs")
        from .core.crypto import key_from_settings
        show(evaluate_run(runs_root, a.run, a.expected, key_from_settings(settings)[0]))

    elif a.cmd == "verify":
        from .eval.integrity import print_report as show, verify_run
        settings = load_yaml(a.settings)
        res = verify_run(ROOT / settings["engagement"].get("output_dir", "runs"), settings, a.run)
        show(res)
        sys.exit(0 if res["ok"] else 1)

    elif a.cmd == "outbox":
        from .core.crypto import key_from_settings
        from .core.results import list_missions
        settings = load_yaml(a.settings)
        missions = list_missions(ROOT / settings["engagement"].get("output_dir", "runs"),
                                 key_from_settings(settings)[0])
        alerts = [m for m in missions if m.get("outbox_leaks")]
        print(f"\nSafePent IA — contrôle de l'outbox : {len(missions)} mission(s), "
              f"{len(alerts)} avec au moins une valeur retrouvée en clair\n")
        for m in missions:
            if not m.get("outbox_leaks") and not a.all:
                continue
            print(f"  {m['run']}  ({m.get('started_at', '')[:16].replace('T', ' ')}, "
                  f"{'démo' if m.get('demo') else 'outils réels'}, route {m.get('route')})")
            print(f"     {m.get('outbox_leaks', 0)} valeur(s) retrouvée(s) sur "
                  f"{m.get('outbox_checked') or 0} valeur(s) connue(s) vérifiée(s)")
            for l in m.get("outbox_leak_details", []):
                print(f"     - phase {l['phase']} · {l['type']} · aperçu « {l['apercu']} » · source : {l['source']}")
        if not alerts:
            print("  Aucune valeur sensible connue n'a été retrouvée dans les envois au cloud.")

    elif a.cmd == "compare-models":
        from .eval.compare_models import print_report as show, run_comparison
        settings = load_yaml(a.settings)
        models = [m.strip() for m in a.models.split(",")] if a.models else None
        mission = expected = None
        if a.expected:
            from .eval.detection import load_expected
            expected = load_expected(a.expected)
        if a.run:
            from .core.crypto import get_key
            from .core.results import list_missions, load_mission, resolve_run
            runs_root = ROOT / settings["engagement"].get("output_dir", "runs")
            key = get_key(ROOT / settings["gateway"].get("vault_dir", ".inova_vault"),
                          settings.get("security", {}).get("key_store", "auto"))[0]
            name = a.run
            if a.run in ("last", "derniere"):
                # la dernière mission faite avec les outils réels ET qui a des constats
                # (une mission vide : outils en dry_run, labo éteint… n'a rien à comparer)
                missions = [m for m in list_missions(runs_root, key) if m.get("findings")]
                if not missions:
                    print("\nAucune mission avec des constats : lancer d'abord une mission "
                          "(« Outils réels » sur le labo), ou omettre --run pour les constats fictifs.")
                    sys.exit(1)
                chosen = ([m for m in missions if not m.get("demo")] or missions)[0]
                name = chosen["run"]
                print(f"Mission comparée : {name} ({'démo' if chosen.get('demo') else 'outils réels'}, "
                      f"{chosen['findings']} constat(s))")
            mission = load_mission(resolve_run(runs_root, name), key)
        try:
            out = run_comparison(settings, load_yaml(scope), models, mask=not a.no_mask, repeat=a.repeat,
                                 mission=mission, limit=a.limit, live=None, expected=expected)   # modes de settings.yaml
        except (ValueError, FileNotFoundError) as exc:
            print(f"\nComparaison impossible : {exc}")
            sys.exit(1)
        show(out)


if __name__ == "__main__":
    main()
