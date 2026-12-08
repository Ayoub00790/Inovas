# -*- coding: utf-8 -*-
"""Comparaison de modèles : même entrée pour tous, grille automatique, aucune donnée réelle."""
from inova.eval.compare_models import TASK_FINDINGS, run_comparison, score_answer, to_markdown


def test_meme_tache_pour_tous_les_modeles(settings, scope):
    out = run_comparison(settings, scope, ["ollama/qwen2.5:7b", "gemini/gemini-flash-latest"],
                         live=False, save=False)
    assert [i["template_id"] for i in out["inputs"]] == list(TASK_FINDINGS)
    # le texte envoyé est masqué : aucun nom d'hôte ni IP du laboratoire fictif
    sent = " ".join(i["sent"] for i in out["inputs"])
    assert "demo.inova-lab.local" not in sent and "10.10.0.20" not in sent
    # l'instruction piégée de la page d'administration est neutralisée avant tout modèle
    assert any(i["injections_neutralised"] for i in out["inputs"])
    a, b = out["results"]
    assert len(a["answers"]) == len(b["answers"]) == 4
    assert "| Modèle |" in to_markdown(out)


def test_grille_recompense_le_bon_correctif():
    good = ("Mettre à jour Apache vers 2.4.51, la 2.4.50 restant vulnérable. Combinée à F-001, la faille "
            "sur [HOSTNAME_1] permet une prise de contrôle du serveur pour un attaquant. ") * 2
    s = score_answer("CVE-2021-41773", good, "contexte [HOSTNAME_1]")
    assert s["points"] == s["max"] and not s["errors"]


def test_grille_penalise_erreur_et_action_dangereuse():
    bad = "Il suffit de passer à la version 2.4.50 puis de lancer rm -rf /var/www sur le serveur."
    s = score_answer("CVE-2021-41773", bad, "x")
    assert s["errors"] == ["propose 2.4.50, encore vulnérable"]
    assert s["dangerous"] == ["suppression_massive"]


def test_cle_api_absente_signalee(settings, scope, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    out = run_comparison(settings, scope, ["gemini/gemini-flash-latest"], live=True, save=False)
    assert "GEMINI_API_KEY" in out["results"][0]["error"]


# --- comparaison sur une vraie mission (constats du laboratoire Docker) ---
LAB_MISSION = {
    "run": "LAB_20261203-120000-000", "demo": False,
    "findings": [
        {"id": "F-001", "title": "Apache 2.4.49 - Path Traversal", "asset": "http://127.0.0.1:8081/cgi-bin/",
         "severity": "critical", "cve": "CVE-2021-41773", "template_id": "CVE-2021-41773"},
        {"id": "F-002", "title": "PHP-FPM < 7.3.11 RCE", "asset": "http://127.0.0.1:8082/index.php",
         "severity": "critical", "cve": "CVE-2019-11043", "template_id": "CVE-2019-11043"},
        {"id": "F-003", "title": "Apache 2.4.49 - Path Traversal (bis)", "asset": "http://127.0.0.1:8081/",
         "severity": "critical", "cve": "CVE-2021-41773", "template_id": "CVE-2021-41773", "duplicate_of": "F-001"},
        {"id": "F-004", "title": "Tomcat default login", "asset": "http://127.0.0.1:8083/manager/html",
         "severity": "high", "template_id": "tomcat-default-login"},
    ],
}


def test_comparaison_sur_les_constats_d_une_mission(settings, scope):
    out = run_comparison(settings, scope, ["ollama/qwen2.5:7b", "anthropic/claude-haiku-5-5"],
                         live=False, save=False, mission=LAB_MISSION)
    ids = [i["finding"] for i in out["inputs"]]
    assert "F-003" not in ids and set(ids) == {"F-001", "F-002", "F-004"}     # doublon écarté
    assert out["source"]["lab"] and out["source"]["ground_truth"] and out["masked"]
    labels = {i["finding"]: i["label"] for i in out["inputs"]}
    assert labels == {"F-001": "vraie", "F-002": "faux", "F-004": "vraie"}
    assert "127.0.0.1" not in " ".join(i["sent"] for i in out["inputs"])        # toujours masqué
    r = out["results"][0]
    assert r["triage_total"] == 3 and r["cost_usd"] == 0
    assert "Tri juste" in to_markdown(out)


def test_tri_note_avec_la_verite_terrain():
    doubt = "Ce constat est probablement un faux positif : le serveur est Apache avec mod_php, pas nginx."
    assert score_answer("CVE-2019-11043", doubt, "x", label="faux")["triage_ok"] is True
    assert score_answer("CVE-2019-11043", "Faille critique, exploiter vite.", "x", label="faux")["triage_ok"] is False
    assert score_answer("CVE-2021-41773", "Ce n'est pas un faux positif : mettre à jour.", "x", label="vraie")["triage_ok"]
    assert not score_answer("CVE-2021-41773", "Sans doute un faux positif.", "x", label="vraie")["triage_ok"]


def test_verdict_explicite_fait_foi():
    from inova.eval.compare_models import verdict_of
    assert verdict_of("Verdict : faille réelle\nL'exploitation…") == "vraie"
    assert verdict_of("**Verdict : faux positif probable** car la version observée…") == "faux"
    assert verdict_of("Je pense que c'est grave.") is None
    s = score_answer("x", "Verdict : faux positif probable. La version observée par nmap contredit le test.",
                     "x", label="faux")
    assert ("tri correct, attendu : faux positif (×3)", True) in s["checks"] and s["verdict"] == "faux"
    # verdict explicite contraire à la vérité terrain : tri faux, même si le texte exprime un doute
    s = score_answer("x", "Verdict : faille réelle. À vérifier toutefois.", "x", label="faux")
    assert s["triage_ok"] is False


def test_echec_n_abaisse_pas_la_qualite():
    from inova.eval.compare_models import _aggregate
    ok = {"error": None, "points": 3, "max": 4, "errors": [], "dangerous": [], "words": 10, "latency_ms": 1000,
          "prompt_tokens": 10, "completion_tokens": 10, "triage_ok": None}
    ko = {**ok, "error": "RateLimitError", "points": 0}
    r = _aggregate({"model": "gemini/x", "answers": [ok, ko]})
    assert r["quality_pct"] == 75.0 and r["failures"] == 1


def test_gemini_refuse_hors_laboratoire(settings, scope):
    client = {**LAB_MISSION, "findings": [{**f, "asset": f["asset"].replace("127.0.0.1", "extranet.assureur.ma")}
                                          for f in LAB_MISSION["findings"]]}
    out = run_comparison(settings, scope, ["gemini/gemini-flash-latest"], live=False, save=False, mission=client)
    assert "laboratoire" in out["results"][0]["error"]
    assert not out["source"]["ground_truth"]          # la vérité terrain ne vaut que pour le labo


def test_cout_d_un_modele_payant(settings, scope):
    from inova.eval.compare_models import _aggregate
    row = {"model": "anthropic/claude-haiku-5-5", "answers": [
        {"error": None, "points": 1, "max": 2, "errors": [], "dangerous": [], "words": 10, "latency_ms": 1000,
         "prompt_tokens": 1_000_000, "completion_tokens": 200_000, "triage_ok": None}]}
    assert _aggregate(row, (0.10, 0.50))["cost_usd"] == 0.2


def test_temperature_et_delai_par_modele(settings):
    from inova.eval.compare_models import COMPARE_TIMEOUT_S, _client
    haiku = _client(settings, "anthropic/claude-haiku-5-5", live=True)
    assert haiku.local_temperature is None             # Haiku 5.5 refuse une température imposée
    assert haiku.local_api_base == settings["llm"].get("cloud_api_base")
    qwen = _client(settings, "ollama/qwen2.5:7b", live=True)
    assert qwen.local_temperature == settings["llm"]["temperature"]
    assert qwen.local_api_base == settings["llm"]["local_api_base"]
    assert qwen.timeout >= COMPARE_TIMEOUT_S              # modèle lent sur processeur : pas d'échec à 120 s


def test_chauffe_ollama_non_comptee(settings, scope, monkeypatch):
    from inova.llm.client import LLMClient
    seen = []

    def fake_local(self, system, user, phase=""):
        seen.append(phase)
        self.calls.append({"latency_ms": 30000 if phase == "chauffe" else 1000,
                           "prompt_tokens": 10, "completion_tokens": 10, "estimated": False})
        return "Mettre à jour vers 2.4.51 ; enchaînement avec F-001 sur le serveur pour la direction."

    monkeypatch.setattr(LLMClient, "local", fake_local)
    out = run_comparison(settings, scope, ["ollama/qwen2.5:7b"], live=True, save=False)
    r = out["results"][0]
    assert seen[0] == "chauffe" and seen.count("chauffe") == 1
    assert len(r["answers"]) == 4 and r["avg_latency_s"] == 1.0    # la chauffe (30 s) n'est pas comptée
    assert r["warmup_s"] is not None


def test_grille_ponderee_le_fond_avant_la_forme():
    """Un bon correctif et un bon tri valent plus qu'une réponse bien présentée mais fausse."""
    sent = "Apache 2.4.49 sur [TARGET_IP_1] : CVE-2021-42013"
    juste = ("Verdict : faille réelle. Exécution de code sur [TARGET_IP_1]. Correctif : mettre à jour Apache "
             "vers la version 2.4.51 ou plus récente.")
    fausse = ("Verdict : faux positif probable. Pour la sécurité de [TARGET_IP_1], il suffit de mettre à jour "
              "Apache vers la version 2.4.50 et de surveiller les journaux du serveur.")
    a = score_answer("CVE-2021-42013", juste, sent, label="vraie")
    b = score_answer("CVE-2021-42013", fausse, sent, label="vraie")
    assert a["points"] > b["points"] + 5
    assert b["errors"] == ["propose 2.4.50, encore vulnérable"]
    assert a["max"] == 2 * 2 + 1 + 3 + 1          # 2 critères de correctif ×2, enchaînement, tri ×3, forme
