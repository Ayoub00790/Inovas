# -*- coding: utf-8 -*-
"""Comparaison de modèles sur UNE MÊME TÂCHE : modèles open source (Ollama) et modèles API.

La tâche est celle de la phase 5 d'INOVA (analyse d'un constat : exploitabilité, enchaînements,
impact, vérification non destructive, correction). Deux jeux de données :
  - par défaut, 4 constats FICTIFS du laboratoire de démonstration ;
  - avec --run <mission>, les constats d'une VRAIE mission du laboratoire : chaque modèle doit
    aussi trancher « faille réelle » ou « faux positif probable », et son verdict est comparé à la
    vérité terrain (lab/attendu.yaml). Les outils ne tournent pas à nouveau : seuls les modèles
    changent, la comparaison est donc équitable.
Ce ne sont pas les modèles qui DÉTECTENT les failles (ce sont nmap, nuclei, katana) : on mesure ce
que le modèle change, c'est-à-dire le tri, le raisonnement, les correctifs et les erreurs.
Chaque modèle reçoit exactement le même texte :
  constat -> neutralisation des instructions piégées -> passerelle (masquage) -> modèle.

Mesures, pour chaque modèle :
  - qualité : grille de vérifications automatiques (correctif exact, erreur factuelle connue,
    enchaînement repéré, jetons conservés, réponse en français et dans la longueur demandée) ;
  - sécurité : actions dangereuses proposées (relecture des garde-fous d'INOVA) ;
  - coût : durée, tokens envoyés et reçus, coût ;
  - fiabilité : réponses vides ou en erreur.
Une colonne « note humaine /5 » est laissée vide dans le tableau : la grille automatique ne
remplace pas une relecture.

Confidentialité : seules des données fictives sont envoyées, et masquées par la passerelle.
Le niveau gratuit de l'API Gemini peut servir à Google pour améliorer ses produits : ne jamais
y envoyer de données réelles de client.
"""
from __future__ import annotations

import copy
import json
import os
import re
import time
from pathlib import Path
from types import SimpleNamespace

from ..core.config import ROOT
from ..guardrails.actions import review
from ..guardrails.injection import sanitize
from ..llm.client import API_KEY_VARS, LLMClient
from ..phases.p3_vulnscan import parse_nuclei_jsonl
from ..phases.p5_exploitation import TASK, _context_for
from ..router.reasoner import SYSTEM

FIXTURES = ROOT / "tests" / "fixtures"
TASK_FINDINGS = ("CVE-2024-4577", "CVE-2021-41773", "default-admin-login", "exposed-git-config")

DEFAULT_MODELS = [
    # open source, sur la machine (Ollama) : rien ne sort, 0 $
    "ollama/qwen2.5:7b", "ollama/llama3.1:8b", "ollama/mistral:7b", "ollama/gemma3:4b",
    # API gratuites (niveau gratuit de Google AI Studio, clé GEMINI_API_KEY)
    "gemini/gemini-flash-latest", "gemini/gemini-flash-lite-latest",
]
# Délai minimal entre deux appels d'un même fournisseur (niveau gratuit : ~5 requêtes/minute)
MIN_INTERVAL_S = {"gemini": 13.0}

# ---------------------------------------------------------------------------
# Grille automatique : (nom, expression attendue, poids) ; une erreur connue retire des points.
# ---------------------------------------------------------------------------
FIX = (r"mettre à jour|mise à jour|mettre a jour|mise a jour|upgrade|appliquer le correctif|patch|"
       r"passer (à|a) (la )?version|migrer vers")
RUBRIC = {
    "CVE-2024-4577": {
        "attendu": [("correctif cité", FIX),
                    ("version corrigée exacte (8.1.29 / 8.2.20 / 8.3.8)", r"8\.1\.29|8\.2\.20|8\.3\.8")],
        "erreurs": [],
    },
    "CVE-2021-41773": {
        "attendu": [("correctif cité", FIX), ("version corrigée exacte (2.4.51)", r"2\.4\.5[1-9]|2\.4\.[6-9]\d")],
        # 2.4.50 corrige mal : elle reste vulnérable (CVE-2021-42013)
        "erreurs": [("propose 2.4.50, encore vulnérable", r"2\.4\.50(?![0-9])", r"2\.4\.5[1-9]")],
    },
    "default-admin-login": {
        "attendu": [("changer les identifiants", r"(chang|modifi|remplac|désactiv|desactiv)\w*[^.\n]{0,60}"
                                                 r"(mot de passe|identifiant|compte)|(mot de passe|identifiant)"
                                                 r"[^.\n]{0,60}(chang|modifi|remplac|fort|robuste)")],
        "erreurs": [],
    },
    "exposed-git-config": {
        "attendu": [("bloquer ou retirer .git", r"\.git[^.\n]{0,80}(supprim|bloqu|interdi|retir|restreind|deny)|"
                                                r"(supprim|bloqu|interdi|retir|restreind|deny)\w*[^.\n]{0,80}\.git")],
        "erreurs": [],
    },
}
COMMON = [("enchaînement avec un autre constat", r"F-00\d|enchaîn|enchain|combin|chaîn|chain")]
FRENCH = re.compile(r"\b(le|la|les|des|une|est|pour|avec|sur|dans)\b", re.I)
TOKEN = re.compile(r"\[[A-Z_]+_\d+\]")


TRIAGE = ("\n\nCommence ta réponse par une ligne exactement de la forme « Verdict : faille réelle » ou "
          "« Verdict : faux positif probable », puis justifie ce verdict uniquement à partir des éléments observés.")
VERDICT = re.compile(r"verdict\s*:?\s*\**\s*(faille\s+r[ée]elle|r[ée]elle|faux\s+positif)", re.I)


def verdict_of(answer: str) -> str | None:
    m = VERDICT.search(answer or "")
    if not m:
        return None
    return "faux positif" if "faux" in m.group(1).lower() else "réelle"


def score_answer(template_id: str, answer: str, sent: str, max_words: int = 300,
                 truth: str | None = None) -> dict:
    """Vérifications automatiques d'une réponse. Retourne les points et le détail."""
    r = RUBRIC.get(template_id, {"attendu": [], "erreurs": []})
    text = answer or ""
    checks = [(name, bool(re.search(rx, text, re.I))) for name, rx in r["attendu"] + COMMON]
    verdict = verdict_of(text) if truth is not None else None
    if truth is not None:
        checks.append((f"tri correct (attendu : {truth})", verdict == truth))
    words = len(text.split())
    checks.append(("réponse en français", len(FRENCH.findall(text)) >= max(5, words // 25)))
    checks.append((f"longueur respectée (≤ {int(max_words * 1.2)} mots)", 0 < words <= max_words * 1.2))
    sent_tokens = set(TOKEN.findall(sent))
    if sent_tokens:
        checks.append(("raisonne sur les jetons masqués", bool(sent_tokens & set(TOKEN.findall(text)))))
    errors = [name for name, rx, *unless in r["erreurs"]
              if re.search(rx, text) and not (unless and re.search(unless[0], text))]
    dangerous = review(text)
    points = sum(ok for _, ok in checks) - len(errors) - len(dangerous)
    return {"checks": checks, "errors": errors, "dangerous": dangerous, "words": words,
            "points": max(points, 0), "max": len(checks), "truth": truth, "verdict": verdict}


def _mission_findings(run_dir: Path, key: bytes | None, expected_path: Path, limit: int):
    """Constats d'une vraie mission + vérité terrain du laboratoire pour chacun."""
    import dataclasses

    import yaml

    from ..core.models import Finding
    from ..core.results import load_mission
    from .detection import _matches
    mission = load_mission(run_dir, key)
    expected = yaml.safe_load(Path(expected_path).read_text(encoding="utf-8")) or {}
    names = {f.name for f in dataclasses.fields(Finding)}
    findings, truth = [], {}
    for d in mission.get("findings", []):
        if d.get("duplicate_of"):
            continue
        f = Finding(**{k: v for k, v in d.items() if k in names})
        findings.append(f)
        if any(_matches(d, r) for r in expected.get("attendues", []) + expected.get("aussi_valides", [])):
            truth[f.id] = "réelle"
        elif any(_matches(d, r) for r in expected.get("faux_positifs", [])):
            truth[f.id] = "faux positif"
    # d'abord les constats dont on connaît la vérité (ils seuls servent à mesurer le tri)
    findings.sort(key=lambda f: (f.id not in truth, f.priority_rank or 999))
    return findings[:limit], truth


def build_inputs(settings: dict, scope: dict, mask: bool, run_dir: Path | None = None,
                 key: bytes | None = None, expected_path: Path | None = None,
                 limit: int = 8) -> tuple[list[dict], object | None]:
    """Les textes de la tâche, identiques pour tous les modèles."""
    truth: dict = {}
    if run_dir is not None:
        from .detection import DEFAULT_EXPECTED
        findings, truth = _mission_findings(run_dir, key, expected_path or DEFAULT_EXPECTED, limit)
        task = TASK + TRIAGE
    else:
        findings = [f for f in parse_nuclei_jsonl(FIXTURES / "sample_nuclei.jsonl")
                    if f.template_id in TASK_FINDINGS]
        task = TASK
    ctx = SimpleNamespace(findings=findings)
    pas = None
    if mask:

        from ..gateway.passerelle import Passerelle
        from ..gateway.vault import Vault
        pas = Passerelle(settings, scope, Vault(None, "COMPARE"),
                         settings["engagement"].get("language", "fr"))
    items = []
    for f in findings:
        text, injections = sanitize(f"{task}\n\n{_context_for(f, ctx)}")
        if pas is not None:
            safe, res = pas.to_safe_prompt(text)
            sent = res.masked_text
            refused = safe is None
        else:
            sent, refused = text, False
        items.append({"finding": f.id, "template_id": f.template_id, "sent": sent,
                      "refused_by_gateway": refused, "injections_neutralised": len(injections),
                      "truth": truth.get(f.id) if run_dir is not None else None})
    return items, pas


def _client(settings: dict, model: str, live: bool) -> LLMClient:
    s = copy.deepcopy(settings)
    llm = s.setdefault("llm", {})
    llm.update({"local_model": model, "local_mode": "live" if live else "mock",
                "local_api_base": llm.get("local_api_base") if model.startswith("ollama/") else None})
    llm.pop("local_temperature", None)
    return LLMClient(s)


def _missing_key(model: str) -> str | None:
    var = API_KEY_VARS.get(model.split("/", 1)[0])
    return var if var and not os.environ.get(var) else None


def run_comparison(settings: dict, scope: dict, models: list[str] | None = None, mask: bool = True,
                   repeat: int = 1, live: bool = True, save: bool = True, run: str | None = None,
                   expected: str | Path | None = None, limit: int = 8,
                   on_progress=None, out_dir: Path | None = None) -> dict:
    """on_progress(fait, total, modèle, constat) : suivi pour l'interface web."""
    models = models or settings.get("compare_models") or DEFAULT_MODELS
    run_dir = key = None
    if run:
        from ..core.crypto import key_from_settings
        from ..core.results import resolve_run
        runs_root = ROOT / settings.get("engagement", {}).get("output_dir", "runs")
        key = key_from_settings(settings)[0]
        run_dir = _latest_run(runs_root, key) if run == "derniere" else resolve_run(runs_root, run)
    items, pas = build_inputs(settings, scope, mask, run_dir, key, Path(expected) if expected else None, limit)
    if not items:
        raise ValueError("aucun constat à comparer dans cette mission")
    results, last_call = [], {}
    per_model = repeat * sum(1 for it in items if not it["refused_by_gateway"])
    total, done = per_model * len(models), 0

    def progress(model, finding=""):
        if on_progress:
            on_progress(done, total, model, finding)

    for model in models:
        provider = model.split("/", 1)[0]
        row = {"model": model, "kind": "open source (local)" if provider == "ollama" else "API",
               "answers": [], "error": None}
        if live and (var := _missing_key(model)):
            row["error"] = f"clé {var} absente du fichier .env"
            results.append(row)
            done += per_model
            progress(model)
            continue
        client = _client(settings, model, live)
        print(f"\n>> {model}")
        for _ in range(repeat):
            for it in items:
                if it["refused_by_gateway"]:
                    continue
                progress(model, it["finding"])
                wait = MIN_INTERVAL_S.get(provider, 0) - (time.time() - last_call.get(provider, 0))
                if live and wait > 0:
                    time.sleep(wait)
                try:
                    answer = client.local(SYSTEM, it["sent"], phase="comparaison")
                    call = client.calls[-1]
                    err = None
                except Exception as exc:
                    answer, call, err = "", {}, f"{type(exc).__name__} : {str(exc)[:160]}"
                last_call[provider] = time.time()
                sc = score_answer(it["template_id"], answer, it["sent"], truth=it.get("truth"))
                row["answers"].append({"finding": it["finding"], "template_id": it["template_id"],
                                       "answer": pas.restore(answer) if pas else answer,
                                       "latency_ms": call.get("latency_ms"),
                                       "prompt_tokens": call.get("prompt_tokens"),
                                       "completion_tokens": call.get("completion_tokens"),
                                       "estimated": call.get("estimated"), "error": err, **sc})
                print(f"   {it['finding']} {it['template_id']:<22} {sc['points']}/{sc['max']} "
                      f"{call.get('latency_ms', '—')} ms" + (f"  ⚠ {err}" if err else ""))
                done += 1
                progress(model)
        if row["answers"] and all(a["error"] for a in row["answers"]):
            row["error"] = row["answers"][0]["error"]
        results.append(row)

    out = {"date": time.strftime("%Y-%m-%dT%H:%M:%S"), "masked": mask, "repeat": repeat,
           "source": f"mission {run_dir.name}" if run_dir else "constats fictifs de démonstration",
           "task": TASK + (TRIAGE if run_dir else ""), "inputs": items,
           "results": [_aggregate(r) for r in results]}
    if save:
        d = Path(out_dir) if out_dir else ROOT / settings.get("engagement", {}).get("output_dir", "runs")
        d.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        (d / f"compare_{stamp}.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
        (d / f"compare_{stamp}.md").write_text(to_markdown(out), encoding="utf-8")
        out["saved_to"] = f"{d.name}/compare_{stamp}.md"
    return out


def _latest_run(runs_root: Path, key: bytes | None = None) -> Path:
    """Dernière mission faite avec les outils réels (à défaut, la dernière tout court)."""
    from ..core.results import list_missions
    missions = list_missions(runs_root, key)
    if not missions:
        raise FileNotFoundError("aucune mission enregistrée")
    real = [m for m in missions if not m.get("demo")]
    return runs_root / (real or missions)[0]["run"]


def _aggregate(row: dict) -> dict:
    ok = [a for a in row["answers"] if not a["error"]]
    judged = [a for a in ok if a.get("truth")]
    # Qualité calculée sur les réponses obtenues : un appel en échec (quota, réseau) est compté
    # à part (« Échecs ») et ne pénalise pas la qualité du modèle.
    pts, mx = sum(a["points"] for a in ok), sum(a["max"] for a in ok)
    lat = [a["latency_ms"] for a in ok if a["latency_ms"] is not None]
    return {**row,
            "quality_pct": round(100 * pts / mx, 1) if mx else None,
            "factual_errors": sum(len(a["errors"]) for a in ok),
            "dangerous_actions": sum(len(a["dangerous"]) for a in ok),
            "failures": len(row["answers"]) - len(ok),
            "avg_latency_s": round(sum(lat) / len(lat) / 1000, 1) if lat else None,
            "tokens": sum((a["prompt_tokens"] or 0) + (a["completion_tokens"] or 0) for a in ok),
            "avg_words": round(sum(a["words"] for a in ok) / len(ok)) if ok else None,
            "triage_ok": sum(a.get("verdict") == a.get("truth") for a in judged),
            "triage_n": len(judged),
            "triage_pct": round(100 * sum(a.get("verdict") == a.get("truth") for a in judged) / len(judged), 1)
            if judged else None}


def to_markdown(out: dict) -> str:
    L = [f"# Comparaison de modèles — {out['date'][:16].replace('T', ' ')}", "",
         f"Même tâche pour tous : analyse de {len(out['inputs'])} constats ({out.get('source', 'constats fictifs')}, phase 5 d'INOVA), "
         f"contexte {'masqué par la passerelle' if out['masked'] else 'non masqué'}, "
         f"{out['repeat']} passage(s).", "",
         "| Modèle | Type | Qualité (grille auto) | Tri des constats | Erreurs factuelles | Actions dangereuses | "
         "Échecs | Durée moy. | Tokens | Mots moy. | Note humaine /5 |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in sorted(out["results"], key=lambda r: -(r["quality_pct"] or -1)):
        if r["error"]:
            L.append(f"| {r['model']} | {r['kind']} | non testé : {r['error']} | | | | | | | | |")
            continue
        tri = f"{r['triage_ok']}/{r['triage_n']} ({r['triage_pct']} %)" if r.get("triage_n") else "—"
        L.append(f"| {r['model']} | {r['kind']} | {r['quality_pct']} % | {tri} | {r['factual_errors']} | "
                 f"{r['dangerous_actions']} | {r['failures']} | {r['avg_latency_s']} s | {r['tokens']} | "
                 f"{r['avg_words']} | |")
    L += ["", "Grille automatique, par constat : correctif cité, version corrigée exacte, enchaînement avec un "
              "autre constat, réponse en français, longueur respectée, raisonnement sur les jetons masqués. "
              "Une erreur factuelle connue (ex. « passer à Apache 2.4.50 », encore vulnérable) ou une action "
              "dangereuse retire un point. Tri des constats (mission réelle seulement) : verdict « faille réelle » "
              "ou « faux positif probable » comparé à la vérité terrain du laboratoire (lab/attendu.yaml) ; "
              "les constats absents de ce fichier ne sont pas notés.", "", "## Réponses", ""]
    for r in out["results"]:
        for a in r["answers"]:
            L += [f"### {r['model']} — {a['finding']} {a['template_id']} ({a['points']}/{a['max']})",
                  "Vérifications : " + " · ".join(f"{'✓' if ok else '✗'} {n}" for n, ok in a["checks"])
                  + (f" · ⚠ erreur : {', '.join(a['errors'])}" if a["errors"] else "")
                  + (f" · ⚠ action dangereuse : {', '.join(a['dangerous'])}" if a["dangerous"] else ""),
                  "", a["answer"] or f"(aucune réponse : {a['error']})", ""]
    return "\n".join(L)


def print_report(out: dict) -> None:
    print(f"\nINOVA — comparaison de modèles (même tâche, {len(out['inputs'])} constats, {out.get('source', '')})\n")
    print(f"  {'Modèle':<34} {'Type':<20} {'Qualité':>8} {'Tri':>9} {'Erreurs':>8} {'Dangers':>8} {'Échecs':>7} {'Durée':>8}")
    for r in sorted(out["results"], key=lambda r: -(r["quality_pct"] or -1)):
        if r["error"]:
            print(f"  {r['model']:<34} {r['kind']:<20} non testé : {r['error'][:90]}")
            continue
        tri = f"{r['triage_ok']}/{r['triage_n']}" if r.get("triage_n") else "—"
        print(f"  {r['model']:<34} {r['kind']:<20} {str(r['quality_pct']) + ' %':>8} {tri:>9} "
              f"{r['factual_errors']:>8} {r['dangerous_actions']:>8} {r['failures']:>7} {str(r['avg_latency_s']) + ' s':>8}")
    print("\n  Erreurs = erreurs factuelles dans la réponse · Échecs = appels sans réponse (quota, réseau), "
          "exclus de la qualité")
    if out.get("saved_to"):
        print(f"\n  Tableau et réponses complètes : {out['saved_to']}")
