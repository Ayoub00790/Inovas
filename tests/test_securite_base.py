# -*- coding: utf-8 -*-
"""Protection de la base : clé, chiffrement des missions, chaîne du journal, sceau des preuves."""
import json

import pytest

from inova.core import crypto
from inova.core.audit import AuditLog
from inova.gateway.vault import Vault


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    crypto._cache.clear()
    for v in ("INOVA_VAULT_KEY", "INOVA_PASSPHRASE"):
        monkeypatch.delenv(v, raising=False)
    yield
    crypto._cache.clear()


def test_phrase_secrete_derivee_par_scrypt(tmp_path, monkeypatch):
    monkeypatch.setenv("INOVA_PASSPHRASE", "une phrase longue et secrète")
    key, source = crypto.get_key(tmp_path, "file")
    assert "scrypt" in source and not (tmp_path / ".key").exists()      # aucune clé sur le disque
    crypto._cache.clear()
    assert crypto.get_key(tmp_path, "file")[0] == key                   # même phrase -> même clé
    crypto._cache.clear()
    monkeypatch.setenv("INOVA_PASSPHRASE", "autre phrase")
    assert crypto.get_key(tmp_path, "file")[0] != key


def test_coffre_illisible_avec_une_autre_cle(tmp_path, monkeypatch):
    monkeypatch.setenv("INOVA_PASSPHRASE", "phrase A")
    v = Vault(tmp_path, "M1", "file")
    v.token_for("IP", "10.0.0.5")
    v.save()
    assert b"10.0.0.5" not in (tmp_path / "M1.vault").read_bytes()      # chiffré sur le disque
    crypto._cache.clear()
    monkeypatch.setenv("INOVA_PASSPHRASE", "phrase B")
    with pytest.raises(crypto.KeyStoreError):
        Vault(tmp_path, "M1", "file")


def test_coffre_detruit(tmp_path):
    v = Vault(tmp_path, "M1", "file")
    tok = v.token_for("IP", "10.0.0.5")
    v.save()
    assert v.destroy() and not (tmp_path / "M1.vault").exists()
    assert len(v) == 0 and v.restore(tok) == tok                        # plus rien à réinjecter


def test_coffres_expires_purges(tmp_path):
    import os
    import time
    from inova.gateway.vault import purge_expired
    ancien, recent = "ENG-1_20261101-090000-000", "ENG-1_20261201-090000-000"   # coffres de mission
    for name, age_days in ((ancien, 10), (recent, 1)):
        v = Vault(tmp_path, name, "file")
        v.token_for("IP", "10.0.0.5")
        v.save()
        t = time.time() - age_days * 86400
        os.utime(tmp_path / f"{name}.vault", (t, t))
    assert purge_expired(tmp_path, 7) == [f"{ancien}.vault"]
    assert (tmp_path / f"{recent}.vault").exists()


def test_mission_chiffree(tmp_path):
    key = crypto.get_key(tmp_path, "file")[0]
    crypto.write_json(tmp_path / "mission.json", {"client": "Assureur X", "ip": "10.0.0.5"}, key)
    assert not (tmp_path / "mission.json").exists()
    assert b"Assureur" not in (tmp_path / "mission.json.enc").read_bytes()
    assert crypto.read_json(tmp_path / "mission.json", key)["client"] == "Assureur X"
    blob = bytearray((tmp_path / "mission.json.enc").read_bytes())
    blob[40] ^= 1                                                        # un seul bit modifié
    (tmp_path / "mission.json.enc").write_bytes(bytes(blob))
    with pytest.raises(crypto.KeyStoreError):
        crypto.read_json(tmp_path / "mission.json", key)


def test_journal_falsifie_detecte(tmp_path):
    log = AuditLog(tmp_path)
    for i in range(4):
        log.event("approval", finding=f"F-{i}", approved=False)
    assert crypto.verify_chain(log.path)["ok"] is True
    lines = log.path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[2])
    rec["approved"] = True                                               # on « transforme » un refus
    lines[2] = json.dumps(rec, ensure_ascii=False)
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert crypto.verify_chain(log.path) == {"ok": False, "lines": 2, "broken_at": 3}
    lines.pop(2)                                                         # ou on supprime la ligne
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert crypto.verify_chain(log.path)["ok"] is False


def test_sceau_des_preuves(tmp_path):
    key = crypto.get_key(tmp_path, "file")[0]
    index = {"files": [{"file": "nuclei.jsonl", "sha256": "ab" * 32}]}
    index["seal_hmac_sha256"] = crypto.seal(index, key)
    assert crypto.verify_seal(index, key)
    index["files"][0]["sha256"] = "cd" * 32
    assert not crypto.verify_seal(index, key)


def test_mission_demo_verifiable(settings, scope, tmp_path):
    from inova.eval.integrity import verify_run
    from inova.orchestrator import run_with
    s = json.loads(json.dumps(settings))
    s["engagement"]["output_dir"] = str(tmp_path)
    s["gateway"]["vault_dir"] = str(tmp_path / "vault")
    ctx = run_with(s, scope, demo=True, auto_approve=True)
    assert (ctx.run_dir / "mission.json.enc").exists()
    res = verify_run(tmp_path, s, ctx.run_dir.name)
    assert res["ok"] and all(c["ok"] for c in res["checks"] if c["name"].startswith(("Journal", "Base", "Index")))


def test_coffre_par_mission_detruit_apres_le_rapport(settings, scope, tmp_path):
    """Option A (par défaut) : un coffre par mission, détruit une fois le rapport écrit."""
    from inova.orchestrator import run_with
    s = json.loads(json.dumps(settings))
    s["engagement"]["output_dir"] = str(tmp_path / "runs")
    s["gateway"]["vault_dir"] = str(tmp_path / "vault")
    ctx = run_with(s, scope, demo=True, auto_approve=True)
    assert ctx.passerelle is not None and len(ctx.passerelle.vault) == 0       # vidé en mémoire
    assert not list((tmp_path / "vault").glob("*.vault"))                      # plus de fichier
    events = [json.loads(line)["event"] for line in (ctx.run_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert "coffre_detruit" in events
    assert ctx.outbox_check["checked_values"] > 0        # le contrôle de l'outbox a eu lieu AVANT


def test_coffre_conserve_puis_purge(settings, scope, tmp_path):
    """Option B : conservé chiffré N jours, puis purgé ; les anciens coffres partagés sont signalés."""
    import os
    import time
    from inova.gateway.vault import legacy_vaults, purge_expired
    from inova.orchestrator import run_with
    s = json.loads(json.dumps(settings))
    s["engagement"]["output_dir"] = str(tmp_path / "runs")
    s["gateway"]["vault_dir"] = str(tmp_path / "vault")
    s["gateway"]["vault_retention_days"] = 7
    ctx = run_with(s, scope, demo=True, auto_approve=True)
    kept = tmp_path / "vault" / f"{ctx.run_dir.name}.vault"
    assert kept.exists()
    (tmp_path / "vault" / "ENG-2026-001.vault").write_bytes(b"ancien")
    assert purge_expired(tmp_path / "vault", 7) == []                          # pas encore expiré
    old = time.time() - 8 * 86400
    os.utime(kept, (old, old))
    assert purge_expired(tmp_path / "vault", 7) == [kept.name]
    assert not kept.exists()
    assert legacy_vaults(tmp_path / "vault") == ["ENG-2026-001.vault"]          # jamais supprimé d'office


def test_table_de_demo_en_memoire():
    v = Vault(None, "INTERFACE")
    assert v.token_for("IP", "10.0.0.5") == "[IP_1]" and v.path is None
    v.save()                                                                    # aucun fichier
    v.destroy()
    assert len(v) == 0
