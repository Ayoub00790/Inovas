# -*- coding: utf-8 -*-
from inova import diagnostic


def test_rapport_cles_par_nom_jamais_par_valeur(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-secret-ne-doit-pas-apparaitre")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    settings = {"llm": {"cloud_model": "anthropic/claude-haiku-5-5"},
                "compare_models": ["ollama/qwen2.5:7b", "gemini/gemini-flash-latest"]}
    out = "\n".join(diagnostic._keys_report([], settings))
    assert "ANTHROPIC_API_KEY : déjà définie" in out
    assert "GEMINI_API_KEY : absente" in out
    assert "sk-secret" not in out


def test_rapport_cle_lue_dans_env(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    out = "\n".join(diagnostic._keys_report(["GEMINI_API_KEY"], {"compare_models": ["gemini/gemini-flash-latest"]}))
    assert "GEMINI_API_KEY : lue dans .env" in out
