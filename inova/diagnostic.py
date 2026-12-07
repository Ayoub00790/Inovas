# -*- coding: utf-8 -*-
"""python -m inova.main check — vérifie la configuration avant une vraie mission.

Teste, avec un texte FICTIF :
  1. le SLM local (Ollama) ;
  2. la passerelle (Presidio + modèles spaCy) ;
  3. le LLM cloud, via la passerelle (le texte envoyé est affiché : que des jetons).
Chaque échec est accompagné de la marche à suivre.
"""
from __future__ import annotations

import importlib.util
import os

from .core.config import load_dotenv, load_yaml
from .llm.client import API_KEY_VARS, LLMClient

TEST_TEXT = "Test SafePent IA : réponds uniquement OK. Serveur 10.99.0.42, password=Diagnostic2026, hôte srv-test.labo.local."
OK, KO, INFO = "  [OK] ", "  [ÉCHEC] ", "  [i] "


def _key_var(model: str) -> str | None:
    return API_KEY_VARS.get(model.split("/", 1)[0])


def _keys_report(loaded: list[str], settings: dict) -> list[str]:
    """Indique, par NOM seulement, quelles clés d'API sont disponibles et d'où elles viennent."""
    from .core.config import ROOT
    lines = []
    env = ROOT / ".env"
    if not env.exists():
        lines.append(f"{INFO}fichier .env introuvable dans {ROOT}")
        for twin in (".env.txt", "env.txt", ".env.example.txt"):
            if (ROOT / twin).exists():
                lines.append(f"{KO}trouvé « {twin} » : le Bloc-notes a ajouté .txt -> renomme-le en .env "
                             f"(Rename-Item {twin} .env)")
    wanted = {"llm.cloud_model": settings.get("llm", {}).get("cloud_model", "")}
    for m in list(settings.get("compare_models", []) or []) + \
            list((settings.get("models", {}) or {}).get("cloud", {}) or {}):   # catalogue de l'interface
        wanted.setdefault(m, m)
    vars_needed = sorted({v for m in wanted.values() if (v := _key_var(str(m)))})
    for var in vars_needed:
        if var in loaded:
            lines.append(f"{OK}{var} : lue dans .env")
        elif os.environ.get(var):
            lines.append(f"{OK}{var} : déjà définie dans les variables d'environnement Windows "
                         "(elle passe avant .env)")
        else:
            lines.append(f"{INFO}{var} : absente -> les modèles qui en ont besoin seront « non testés »")
    return lines


def run(settings_path: str, scope_path: str) -> int:
    loaded = load_dotenv()
    settings, scope = load_yaml(settings_path), load_yaml(scope_path)
    llm = LLMClient(settings)
    problems = 0
    print("\nSafePent IA — diagnostic")
    for line in _keys_report(loaded, settings):
        print(line)
    print(f"{INFO}SLM local : {llm.local_model} (mode {llm.local_mode})")
    print(f"{INFO}LLM cloud : {llm.cloud_model} (mode {llm.cloud_mode})")

    needs_litellm = "live" in (llm.local_mode, llm.cloud_mode)
    if needs_litellm and importlib.util.find_spec("litellm") is None:
        print(f"{KO}litellm n'est pas installé -> pip install --default-timeout=300 --retries 10 litellm")
        return 1

    # 1) SLM local
    print("\n1. SLM local")
    try:
        ans = llm.local("Réponds en un mot.", "Réponds uniquement : OK", phase="diagnostic")
        c = llm.calls[-1]
        print(f"{OK}réponse « {ans.strip()[:60]} » en {c['latency_ms']} ms ({c['prompt_tokens']}+{c['completion_tokens']} tokens)")
    except Exception as exc:
        problems += 1
        print(f"{KO}{type(exc).__name__} : {str(exc)[:200]}")
        print(f"{INFO}Ollama est-il lancé ? (ollama serve) · modèle téléchargé ? "
              f"(ollama pull {llm.local_model.split('/', 1)[-1]}) · adresse : {llm.local_api_base}")

    # 2) Passerelle
    print("\n2. Passerelle (Presidio)")
    try:
        from .gateway.passerelle import Passerelle
        from .gateway.vault import Vault
        pas = Passerelle(settings, scope, Vault(None, "diagnostic"),
                         settings["engagement"].get("language", "fr"))
        safe, res = pas.to_safe_prompt(TEST_TEXT)
        print(f"{OK}modèles spaCy : {pas.models} · {res.nb_entities} entité(s) masquée(s)")
        print(f"{INFO}texte qui partirait : {res.masked_text}")
        if safe is None:
            print(f"{KO}la passerelle refuse l'envoi (incertitude {res.uncertain_spans}, résidus {res.residual_leaks})")
            problems += 1
    except Exception as exc:
        print(f"{KO}{type(exc).__name__} : {exc}")
        print(f"{INFO}python -m spacy download fr_core_news_md   (ou fr_core_news_sm)")
        return problems + 1

    # 3) LLM cloud via la passerelle
    print("\n3. LLM cloud (via la passerelle)")
    var = _key_var(llm.cloud_model)
    if llm.cloud_mode == "live" and var and not os.environ.get(var):
        print(f"{KO}variable {var} absente : ajoute-la dans le fichier .env (jamais dans le code)")
        return problems + 1
    try:
        raw = llm.cloud(safe, "Réponds en un mot.", phase="diagnostic")
        c = llm.calls[-1]
        print(f"{OK}réponse « {pas.restore(raw).strip()[:80]} » en {c['latency_ms']} ms "
              f"({c['prompt_tokens']}+{c['completion_tokens']} tokens{', estimés' if c['estimated'] else ''})")
    except Exception as exc:
        problems += 1
        print(f"{KO}{type(exc).__name__} : {str(exc)[:200]}")
        print(f"{INFO}clé valide ? nom du modèle correct ? crédit disponible chez le fournisseur ?")

    # 4) Protection de la base locale
    print("\n4. Protection de la base (coffre, missions, journal)")
    try:
        from .core.crypto import key_from_settings
        source = key_from_settings(settings)[1]
        weak = "fichier" in source
        print(f"{INFO if weak else OK}clé de chiffrement : {source}")
        if weak:
            print(f"{INFO}conseil : pip install keyring (clé dans le Gestionnaire d'identification Windows) "
                  "ou définir INOVA_PASSPHRASE ; activer aussi BitLocker sur le disque")
        sec = settings.get("security", {})
        print(f"{OK if sec.get('encrypt_missions', True) else INFO}missions chiffrées : "
              f"{'oui' if sec.get('encrypt_missions', True) else 'non (security.encrypt_missions)'}")
        days = float(settings.get("gateway", {}).get("vault_retention_days", 0))
        print(f"{OK}table de correspondance : un coffre par mission, "
              + ("détruit dès le rapport écrit" if days <= 0 else f"conservé chiffré {days:g} jour(s) puis purgé"))
        from pathlib import Path
        from .core.config import ROOT
        from .gateway.vault import legacy_vaults
        vdir = Path(settings.get("gateway", {}).get("vault_dir", ".inova_vault"))
        old = legacy_vaults(vdir if vdir.is_absolute() else ROOT / vdir)
        if old:
            print(f"{INFO}ancien(s) coffre(s) partagé(s) par toutes les missions : {', '.join(old)} — "
                  "plus utilisé(s), à supprimer du dossier .inova_vault une fois les rapports livrés")
    except Exception as exc:
        problems += 1
        print(f"{KO}{type(exc).__name__} : {exc}")

    print("\n" + ("Tout est prêt." if not problems else f"{problems} problème(s) à corriger."))
    return 1 if problems else 0
