# -*- coding: utf-8 -*-
"""Phase 7 — Rapport (Markdown), généré en LOCAL avec les vraies valeurs.

Les sections 1 à 5 forment la version « direction » ; le rapport complet
(1 à 8) forme la version « technique » (voir l'export PDF de l'interface).
"""
from __future__ import annotations

import json
import re

from ..core.config import ROOT
from ..core.context import Context
from ..core.models import Route
from ..eval.outbox_audit import audit_outbox
from ..guardrails.injection import wrap_untrusted


def _reliability(f) -> str:
    if f.duplicate_of:
        return ("douteuse, " if f.confidence == "douteuse" else "") + f"doublon de {f.duplicate_of}"
    return f.confidence


RETEST = {True: "reproduit", False: "non reproduit", None: "non testé"}
SSVC = {"ACT": "corriger immédiatement", "ATTEND": "corriger rapidement",
        "TRACK*": "surveiller de près", "TRACK": "suivi normal"}


def _audit_events(ctx: Context) -> list[dict]:
    p = ctx.audit.path
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []


def _demote(text: str) -> str:
    """Les réponses de l'IA contiennent leurs propres titres (« ## 1. Exploitabilité »).
    On les transforme en lignes en gras pour qu'ils ne se mélangent pas à la
    numérotation du rapport (sinon la version « direction » les prendrait pour
    des sections)."""
    return re.sub(r"(?m)^\s*#{1,6}\s+(.+?)\s*#*\s*$", r"**\1**", text or "")


def _strip_title(text: str, title: str) -> str:
    """Retire une première ligne qui répète le titre de la section (« **Synthèse Exécutive** »)."""
    lines = (text or "").strip().splitlines()
    norm = lambda s: re.sub(r"[^a-z]", "", s.lower().translate(str.maketrans("éèêàç", "eeeac")))  # noqa: E731
    if lines and norm(lines[0]) == norm(title):
        lines = lines[1:]
    return "\n".join(lines).strip()


SSVC_FR = {"none": "aucune", "poc": "preuve de concept", "active": "active",
           "yes": "oui", "no": "non", "partial": "partiel", "total": "total",
           "low": "faible", "medium": "moyen", "high": "élevé"}


def _pct(num: int, den: int) -> str:
    return f"{100 * num / den:.1f} %".replace(".", ",") if den else "—"


def latest_leak_eval(settings: dict) -> dict | None:
    """Dernière mesure du taux de fuite sur le corpus (commande eval-leaks), s'il y en a une."""
    out = ROOT / settings.get("engagement", {}).get("output_dir", "runs")
    files = sorted(out.glob("eval_*.json")) if out.exists() else []
    for f in reversed(files):
        try:
            return json.loads(f.read_text(encoding="utf-8")) | {"file": f.name}
        except (OSError, ValueError):
            continue
    return None


def score01(v: float) -> str:
    """Score de l'aiguilleur sur son échelle réelle : « 0,98 / 1 »."""
    return f"{v:.2f}".replace(".", ",") + " / 1"


def routing_section(d, thresholds: dict) -> list[str]:
    """Section 3 : les deux scores de l'aiguilleur, leurs seuils et la matrice de décision."""
    c_thr, s_thr = thresholds["complexity"], thresholds["sensitivity"]
    heavy, sensitive = d.complexity >= c_thr, d.sensitivity >= s_thr
    mark = lambda route: f"**{route}** ◀" if d.route.value == route else route   # noqa: E731
    return [
        "Les deux scores vont de 0 à 1 ; ils sont calculés par des règles fixes sur le profil de la "
        "mission (détail ci-dessous), donc reproductibles.", "",
        "| Critère | Score | Seuil | Lecture |", "|---|---|---|---|",
        f"| Complexité (le modèle local suffit-il ?) | {score01(d.complexity)} | {score01(c_thr)} | "
        f"{'au-dessus : pentest lourd, un grand modèle est utile' if heavy else 'en dessous : pentest simple, le modèle local suffit'} |",
        f"| Sensibilité (les données peuvent-elles sortir masquées ?) | {score01(d.sensitivity)} | {score01(s_thr)} | "
        f"{'au-dessus : rien ne doit sortir' if sensitive else 'en dessous : sortie autorisée après masquage'} |",
        "", "Matrice de décision :", "",
        "| | Sensibilité < seuil | Sensibilité ≥ seuil |", "|---|---|---|",
        f"| Complexité < seuil | {mark('LOCAL') if not sensitive else 'LOCAL'} | {mark('LOCAL') if sensitive else 'LOCAL'} |",
        f"| Complexité ≥ seuil | {mark('CLOUD')} (via la passerelle) | {mark('LOCAL_RESTRICTED')} |",
        "", f"Route retenue : **{d.route.value}**. Ces scores ne comparent pas des pentests : ils décident "
            "où l'IA a le droit de raisonner. Détail du calcul :",
        *[f"- {r}" for r in d.reasons],
    ]


def leak_section(route: Route, oc: dict, vault_values: int, masked: int, ref: dict | None) -> list[str]:
    """Taux de fuite de la mission (contrôle de l'outbox) et rappel de la mesure de référence."""
    n_leaks = len(oc.get("leaks", []))
    L = ["| Indicateur | Valeur |", "|---|---|"]
    if route != Route.CLOUD or not oc.get("entries"):
        L += [f"| Envois au cloud | 0 (route {route.value}) |",
              "| **Taux de fuite de la mission** | **0 % par construction : aucun texte n'a quitté la machine** |"]
    else:
        L += [f"| Valeurs sensibles distinctes masquées | {vault_values} |",
              f"| Occurrences masquées | {masked} |",
              f"| Envois au cloud vérifiés | {oc['entries']} |",
              f"| Valeurs connues recherchées dans les envois | {oc['checked_values']} |",
              f"| Valeurs retrouvées en clair | {n_leaks} |",
              f"| **Taux de fuite de la mission** | **{_pct(n_leaks, oc['checked_values'])}** "
              f"({n_leaks} / {oc['checked_values']}) |"]
    if ref:
        by = ref.get("by_difficulty", {})
        std, hard = by.get("standard", {}), by.get("difficile", {})
        fmt = lambda a: "—" if not a or a.get("effective_rate") is None else (   # noqa: E731
            f"{a['effective_rate']:.1f} %".replace(".", ",") + f" ({a.get('effective_leaks', 0)}/{a.get('secrets', 0)})")
        L += ["", f"Mesure de référence de la passerelle (corpus `{ref.get('corpus', '')}`, "
                  f"{ref.get('date', '')[:10]}, commande `eval-leaks`) : fuite effective "
                  f"**{fmt(std)}** sur les cas standard, {fmt(hard)} sur les cas difficiles."]
    else:
        L += ["", "Mesure de référence : lancer `python -m inova.main eval-leaks` pour l'ajouter au rapport."]
    L += ["", "Le taux de la mission compare ce qui est réellement parti (`cloud_outbox.jsonl`) "
              "à toutes les valeurs sensibles connues : valeurs masquées, domaines, termes du client, "
              "IP du périmètre et secrets du laboratoire."]
    return L


def ssvc_section(findings) -> list[str]:
    rows = [f for f in findings if f.ssvc and not f.duplicate_of]
    if not rows:
        return []
    L = ["", "Priorisation SSVC (arbre de la CISA) : les quatre points de décision de chaque constat.", "",
         "| ID | Exploitation | Automatisable | Impact technique | Mission et bien-être | Décision |",
         "|---|---|---|---|---|---|"]
    for f in rows:
        s = f.ssvc
        L.append(f"| {f.id} | {SSVC_FR[s['exploitation']]}{' (KEV)' if f.in_kev else ''} | "
                 f"{SSVC_FR[s['automatable']]} | {SSVC_FR[s['technical_impact']]} | "
                 f"{SSVC_FR[s['mission_well_being']]} | {s['decision']} |")
    return L


def _vault_line(ctx: Context) -> list[str]:
    """Sort de la table de correspondance (jeton -> vraie valeur) de cette mission."""
    vi = ctx.vault_info
    if not vi:
        return ["", "Table de correspondance : aucune (rien n'est parti au cloud)."]
    days = vi["retention_days"]
    fate = ("**détruite à la fin de la mission** (fichier écrasé puis supprimé)" if days <= 0
            else f"**conservée chiffrée {days:g} jour(s)**, puis purgée automatiquement")
    return ["", f"Table de correspondance : propre à cette mission, chiffrée sur le poste (Fernet), {fate}. "
                "Réglage : `gateway.vault_retention_days`."]


def _fmt_cost(v, calls: int = 1) -> str:
    if not calls:
        return "0 $ (aucun appel)"
    return f"{v:.4f} $" if v is not None else "non renseigné (tarifs à saisir dans settings.yaml)"


def run(ctx: Context) -> None:
    # Libellés explicites : « (TRACK) » seul a été lu par un LLM comme la méthode HTTP TRACK.
    top = "\n".join(f"- {f.id} {f.title} sur {f.asset} · gravité {f.severity} · CVSS {f.cvss or 'non renseigné'} · "
                    f"priorisation SSVC : {f.decision} ({SSVC.get(f.decision, '')})"
                    for f in [x for x in ctx.findings if not x.duplicate_of][:10])   # doublons exclus
    if ctx.findings:
        ctx.executive_summary = ctx.reasoner.think(
            phase="rapport", task="Rédige une synthèse exécutive (5 lignes) pour la direction. "
            "ACT / ATTEND / TRACK* / TRACK sont des décisions de priorisation (SSVC), pas des "
            "méthodes HTTP (inutile de le préciser au lecteur). N'affirme rien qui ne figure pas "
            "dans les constats.",
            context=wrap_untrusted("constats", top), allow_cloud=True)
    else:   # rien à synthétiser : pas d'appel à l'IA (elle inventerait un gabarit)
        ctx.executive_summary = ("Aucune vulnérabilité n'a été détectée par les outils sur le périmètre "
                                 "testé. Vérifier la section « Sécurité de la mission » : un outil en échec "
                                 "ou un périmètre incomplet peut expliquer ce résultat.")

    # Contrôle de l'outbox : une valeur sensible connue est-elle sortie ?
    vault_values = ctx.passerelle.vault.values() if ctx.passerelle else []
    ctx.outbox_check = audit_outbox(ctx.run_dir, ctx.scope, vault_values)

    d, a = ctx.decision, ctx.scope.get("authorization", {})
    r = ctx.settings.get("router", {})
    thresholds = {"complexity": float(r.get("complexity_threshold", 0.55)),
                  "sensitivity": float(r.get("sensitivity_threshold", 0.70))}
    ev = _audit_events(ctx)
    count = lambda kind: sum(e["event"] == kind for e in ev)   # noqa: E731
    cloud_calls = sum(e["event"] == "reasoning" and e.get("path") == "CLOUD" for e in ev)
    local_calls = sum(e["event"] == "reasoning" and e.get("path") == "LOCAL" for e in ev)
    masked = sum(e.get("entities", 0) for e in ev if e["event"] == "masking")
    injections = sum(e.get("count", 1) for e in ev if e["event"] == "injection_suspectee")
    u = ctx.llm.summary()
    oc = ctx.outbox_check

    L = [f"# Rapport de test d'intrusion — {a.get('client', '')}",
         f"Mission : {ctx.settings['engagement']['id']}  ·  Mandat : {a.get('reference', '')}  ·  "
         f"Date : {ctx.started_at[:10]}" + ("  ·  Données de démonstration" if ctx.demo else ""), "",
         "## 1. Synthèse exécutive", _strip_title(_demote(ctx.executive_summary), "Synthèse exécutive"), "",
         "## 2. Vulnérabilités priorisées",
         "| # | ID | Constat | Actif | Sévérité | CVSS | EPSS | Décision | Re-test | Fiabilité |",
         "|---|---|---|---|---|---|---|---|---|---|",
         *[f"| {f.priority_rank} | {f.id} | {f.title} | {f.asset} | {f.severity} | {f.cvss or '—'} | "
           f"{f.epss:.2f} | {f.decision} | {RETEST[f.verified]} | "
           f"{_reliability(f)} |" for f in ctx.findings],
         "", "Décisions : **ACT** corriger immédiatement · **ATTEND** corriger rapidement · "
         "**TRACK\\*** surveiller de près · **TRACK** suivi normal. CVSS « — » : score non fourni par "
         "le scanner. Re-test « reproduit » : le test du scanner se reproduit, ce qui ne prouve pas à lui "
         "seul l'exploitabilité (voir l'analyse). Fiabilité : « confirmée » = version confirmée par une "
         "deuxième source ou re-test reproduit ; « douteuse » = contradiction relevée.",
         *([""] + [f"- **{f.id}** : " + " ; ".join(f.confidence_notes)
                   for f in ctx.findings if f.confidence_notes] if any(f.confidence_notes for f in ctx.findings) else []),
         *ssvc_section(ctx.findings),
         "", "## 3. Aiguillage et confidentialité",
         "### Complexité et sensibilité",
         *routing_section(d, thresholds),
         "", "### Taux de fuite",
         *leak_section(d.route, oc, len(vault_values), masked, latest_leak_eval(ctx.settings)),
         "", f"Raisonnements locaux : {local_calls} · via le cloud (masqués) : {cloud_calls} · "
         f"replis locaux (fail-closed) : {count('fail_closed')} · cloud indisponible (repli local) : "
         f"{count('cloud_indisponible')}. Contrôle de l'outbox : "
         f"**{'aucune valeur sensible sortie' if oc['ok'] else str(len(oc['leaks'])) + ' fuite(s) détectée(s)'}**.",
         *_vault_line(ctx),
         "", "## 4. Sécurité de la mission",
         f"- Instructions piégées venues de la cible, neutralisées : {injections}",
         f"- Actions proposées par l'IA et signalées (jamais exécutées) : {count('action_signalee')}",
         f"- Mode de validation des actions : **{next((e['mode'] for e in ev if e['event'] == 'validation_mode'), 'humaine')}**"
         " (automatique uniquement en démonstration ; humaine obligatoire sur de vraies cibles ; "
         "renforcée et jamais automatique en route LOCAL_RESTRICTED)",
         f"- Validations : {sum(e['event'] == 'approval' and e.get('approved') for e in ev)} accordée(s), "
         f"{sum(e['event'] == 'approval' and not e.get('approved') for e in ev)} refusée(s)"
         + (f", dont {sum(e['event'] == 'approval' and e.get('by') == 'humain' for e in ev)} par le pentesteur"
            if any(e['event'] == 'approval' for e in ev) else ""),
         f"- Plafonds de mission atteints : {count('budget_atteint')}",
         *[f"- ⚠ Cible injoignable au moment du scan : {e['url']} (aucun test lancé)"
           for e in ev if e["event"] == "cible_injoignable"],
         *[f"- ⚠ Application en mauvais état : {e['url']} ({e['etat']}) : résultats peut-être incomplets"
           for e in ev if e["event"] == "application_en_erreur"],
         *[f"- Exploration (katana) : {e['urls_decouvertes']} répertoire(s) découvert(s) et testé(s)"
           for e in ev if e["event"] == "exploration"],
         *[f"- ⚠ Outil indisponible : {e['outil']} ({e['raison']})"
           for e in ev if e["event"] == "outil_indisponible"],
         *[f"- ⚠ Outil en échec : {e['template']} (code {e['returncode']}) — voir evidence/*.log"
           for e in ev if e["event"] == "tool_result" and e.get("returncode") != 0],
         *[f"- {f.id} : {al}" for f in ctx.findings for al in f.alerts],
         "", "## 5. Coût et performance",
         "| Modèle | Appels | Tokens envoyés | Tokens reçus | Durée cumulée | Coût |",
         "|---|---|---|---|---|---|",
         f"| SLM local ({ctx.llm.local_model}, {ctx.llm.local_mode}) | {u['local']['calls']} | "
         f"{u['local']['prompt_tokens']} | {u['local']['completion_tokens']} | {u['local']['latency_ms']} ms | 0 $ (local) |",
         f"| LLM cloud ({ctx.llm.cloud_model}, {ctx.llm.cloud_mode}) | {u['cloud']['calls']} | "
         f"{u['cloud']['prompt_tokens']} | {u['cloud']['completion_tokens']} | {u['cloud']['latency_ms']} ms | "
         f"{_fmt_cost(u['cloud']['cost_usd'], u['cloud']['calls'])} |",
         f"Durée totale de la mission (validations humaines comprises) : {ctx.budget.elapsed():.1f} s"
         + "".join(f"  ·  tokens du {name} estimés (IA simulée)"
                   for name, key in (("SLM local", "local"), ("LLM cloud", "cloud"))
                   if u[key]["estimated"] and u[key]["calls"]),
         "", "Durée par phase : " + " · ".join(f"{e['phase']} {e['s']:.0f} s"
                                               for e in ev if e["event"] == "duree_phase"),
         "", "## 6. Surface d'attaque",
         "| Hôte | Port | Service | Produit / version |", "|---|---|---|---|",
         *[f"| {s.host} | {s.port}/{s.protocol} | {s.name} | {s.product} {s.version} |"
           for s in ctx.services],
         "", "## 7. Analyses détaillées"]
    for f in ctx.findings:
        if f.analysis:
            L += [f"### {f.id} — {f.title}",
                  *([f"Élément observé : `{f.evidence}`", ""] if f.evidence.strip() else []),
                  _demote(f.analysis), ""]
    if not any(f.analysis for f in ctx.findings):
        L += ["Aucun constat à analyser.", ""]
    L += ["## 8. Preuves", "Voir `evidence_index.json` (empreintes SHA-256), `audit.jsonl`, "
          "`usage.jsonl` et `cloud_outbox.jsonl`."]

    out = ctx.run_dir / "rapport.md"
    out.write_text("\n".join(L), encoding="utf-8")
    print(f"   Contrôle de l'outbox : {'OK, aucune valeur sensible sortie' if oc['ok'] else 'FUITE DÉTECTÉE'}")
    print(f"   Rapport écrit : {out}")
