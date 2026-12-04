# -*- coding: utf-8 -*-
"""Choix du modèle dans l'interface : liste fermée, tarif du modèle, modèles gratuits réservés au labo."""
import pytest

from inova.llm.catalog import apply_choice, describe, targets_are_local

SETTINGS = {
    "llm": {"local_mode": "mock", "cloud_mode": "mock", "local_model": "ollama/qwen2.5:7b",
            "cloud_model": "anthropic/claude-haiku-5-5"},
    "pricing": {"cloud_input_per_million": 0.10, "cloud_output_per_million": 0.50},
    "models": {"local": ["ollama/qwen2.5:7b", "ollama/mistral:7b"],
               "cloud": {"anthropic/claude-haiku-5-5": {"input_per_million": 0.10, "output_per_million": 0.50},
                         "gemini/gemini-flash-latest": {"free": True, "lab_only": True}}},
}
LAB = {"targets": {"urls": ["http://127.0.0.1:3000", "http://localhost:8081"], "ip_ranges": ["127.0.0.1/32"]}}
CLIENT = {"targets": {"urls": ["https://extranet.assureur.ma"], "ip_ranges": ["10.10.0.0/24"]}}


def test_cibles_du_laboratoire_reconnues():
    assert targets_are_local(LAB)
    assert not targets_are_local(CLIENT)
    assert not targets_are_local({"targets": {"urls": ["http://127.0.0.1:3000"], "ip_ranges": ["10.0.0.0/8"]}})
    assert not targets_are_local({"targets": {}})          # aucune cible : pas un laboratoire


def test_choix_applique_avec_son_tarif():
    s = apply_choice(SETTINGS, LAB, "ollama/mistral:7b", "gemini/gemini-flash-latest", demo=False)
    assert s["llm"]["local_model"] == "ollama/mistral:7b"
    assert s["llm"]["cloud_model"] == "gemini/gemini-flash-latest"
    assert s["pricing"]["free"] and s["pricing"]["cloud_input_per_million"] == 0
    assert SETTINGS["llm"]["local_model"] == "ollama/qwen2.5:7b"   # réglages d'origine intacts


def test_modele_hors_liste_refuse():
    with pytest.raises(ValueError):
        apply_choice(SETTINGS, LAB, "ollama/inconnu:70b", None, demo=True)
    with pytest.raises(ValueError):
        apply_choice(SETTINGS, LAB, None, "openai/gpt-4o", demo=True)


def test_modele_gratuit_refuse_sur_une_vraie_cible():
    with pytest.raises(ValueError, match="laboratoire"):
        apply_choice(SETTINGS, CLIENT, None, "gemini/gemini-flash-latest", demo=False)
    apply_choice(SETTINGS, CLIENT, None, "gemini/gemini-flash-latest", demo=True)       # démo : données fictives
    apply_choice(SETTINGS, CLIENT, None, "anthropic/claude-haiku-5-5", demo=False)      # modèle payant : accepté


def test_cout_gratuit_vaut_zero():
    from inova.llm.client import LLMClient
    s = apply_choice(SETTINGS, LAB, None, "gemini/gemini-flash-latest", demo=True)
    c = LLMClient(s)
    c._call("cloud", c.cloud_model, "mock", "sys", "texte", None, "test", lambda u: "réponse")
    assert c.calls[-1]["cost_usd"] == 0.0


def test_description_pour_l_interface(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    live = {**SETTINGS, "llm": {**SETTINGS["llm"], "cloud_mode": "live"}}
    d = {m["id"]: m for m in describe(live)["cloud"]}
    assert not d["gemini/gemini-flash-latest"]["key_ok"]            # clé absente : signalée
    assert d["gemini/gemini-flash-latest"]["lab_only"]
    assert all(m["key_ok"] for m in describe(SETTINGS)["cloud"])    # mode simulé : aucune clé requise


def test_modeles_installes_dans_ollama_toujours_proposes(monkeypatch):
    """Un modèle installé avec « ollama pull » est proposé même s'il n'est pas dans settings.models."""
    from inova.llm import catalog
    monkeypatch.setattr(catalog, "_ollama_installed", lambda s: {"ollama/phi4-mini:latest", "ollama/gemma3:4b"})
    settings = {"llm": {"local_model": "ollama/qwen2.5:7b", "local_mode": "live"},
                "models": {"local": ["ollama/gemma3:4b"], "cloud": {}}}
    d = catalog.describe(settings)
    ids = {m["id"]: m["installed"] for m in d["local"]}
    assert ids["ollama/phi4-mini:latest"] is True and ids["ollama/gemma3:4b"] is True
    assert ids["ollama/qwen2.5:7b"] is False                     # configuré mais pas installé : signalé
    s = catalog.apply_choice(settings, {}, "ollama/phi4-mini:latest", None, demo=True)
    assert s["llm"]["local_model"] == "ollama/phi4-mini:latest"
