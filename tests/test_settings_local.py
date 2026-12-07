# -*- coding: utf-8 -*-
from inova.core.config import load_yaml


def test_settings_local_remplace_seulement_ce_qu_il_contient(tmp_path):
    (tmp_path / "settings.yaml").write_text(
        "llm:\n  local_mode: mock\n  local_model: ollama/qwen2.5:7b\n  timeout_s: 120\n"
        "compare_models: [a, b]\n", encoding="utf-8")
    (tmp_path / "settings.local.yaml").write_text(
        "﻿llm:\n  local_mode: live\n  local_model: ollama/qwen2.5:3b\ncompare_models: [c]\n", encoding="utf-8")
    s = load_yaml(tmp_path / "settings.yaml")
    assert s["llm"] == {"local_mode": "live", "local_model": "ollama/qwen2.5:3b", "timeout_s": 120}
    assert s["compare_models"] == ["c"]


def test_sans_fichier_local_rien_ne_change(tmp_path):
    (tmp_path / "settings.yaml").write_text("llm:\n  local_mode: mock\n", encoding="utf-8")
    assert load_yaml(tmp_path / "settings.yaml") == {"llm": {"local_mode": "mock"}}
