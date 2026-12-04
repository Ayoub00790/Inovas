# -*- coding: utf-8 -*-
"""Garde-fou n°5 : bouton « Arrêter la mission »."""
import json
import sys
import threading
import time

import pytest


def _isolated(settings, tmp_path):
    s = json.loads(json.dumps(settings))
    s["engagement"]["output_dir"] = str(tmp_path)
    s["gateway"]["vault_dir"] = str(tmp_path / "vault")
    return s


def test_arret_entre_deux_phases(settings, scope, tmp_path):
    """Arrêt demandé pendant la recherche de vulnérabilités : la priorisation n'est jamais lancée,
    la mission est enregistrée, l'arrêt est tracé, les preuves scellées, le coffre détruit."""
    from inova.core.crypto import read_json, verify_chain
    from inova.orchestrator import run_with
    ev = threading.Event()
    seen = []

    def on_phase(i, name):
        seen.append(name)
        if i == 2:                       # « Recherche de vulnérabilités » : on appuie sur le bouton
            ev.set()

    s = _isolated(settings, tmp_path)
    ctx = run_with(s, scope, demo=True, auto_approve=True, on_phase=on_phase, stop_event=ev)
    assert ctx.stopped and ctx.stopped["phase"] == "Priorisation"
    assert "Priorisation" not in seen and "terminée" not in seen
    audit = [json.loads(l) for l in ctx.audit.path.read_text(encoding="utf-8").splitlines()]
    events = [e["event"] for e in audit]
    assert "mission_arretee" in events
    assert verify_chain(ctx.audit.path)["ok"]
    assert (ctx.run_dir / "evidence_index.json").exists()                 # preuves scellées
    assert (ctx.run_dir / "rapport.md").read_text(encoding="utf-8").startswith("# Mission arrêtée")
    if ctx.vault_info:                                                    # route CLOUD : coffre détruit
        assert ctx.vault_info["destroyed"] and not list((tmp_path / "vault").glob("*.vault"))
    from inova.core.crypto import key_from_settings
    key = key_from_settings(s)[0]
    summ = read_json(ctx.run_dir / "summary.json", key)
    assert summ["stopped"] is True
    assert read_json(ctx.run_dir / "mission.json", key)["stopped"]["phase"] == "Priorisation"


def test_arret_tue_l_outil_en_cours(tmp_path):
    """Un outil qui tourne (ici un processus qui dort 60 s) est tué en moins d'une seconde."""
    from inova.core.audit import AuditLog
    from inova.guardrails.scope import ScopeGuard
    from inova.tools.runner import ToolRunner
    r = ToolRunner({"tools": {"dry_run": False}}, ScopeGuard({}), tmp_path, AuditLog(tmp_path))
    r.stop_event = threading.Event()
    threading.Timer(0.3, r.stop_event.set).start()
    t0 = time.time()
    code, log = r._execute([sys.executable, "-c", "import time; time.sleep(60)"], timeout=120)
    assert code == "arrêt demandé" and "outil interrompu" in log
    assert time.time() - t0 < 5


def test_outil_arrete_leve_mission_stopped(tmp_path, monkeypatch):
    import datetime as dt
    from inova.core.audit import AuditLog
    from inova.guardrails.scope import ScopeGuard
    from inova.guardrails.stop import MissionStopped
    from inova.tools import runner as runner_mod
    from inova.tools.runner import ToolRunner
    today = dt.date.today().isoformat()
    g = ScopeGuard({"authorization": {"valid_from": today, "valid_until": today},
                    "targets": {"ip_ranges": ["127.0.0.1/32"]}})
    r = ToolRunner({"tools": {"dry_run": False, "allowlist": ["nuclei"]}}, g, tmp_path, AuditLog(tmp_path))
    monkeypatch.setattr(runner_mod.shutil, "which", lambda tool: f"/faux/{tool}")
    monkeypatch.setattr(ToolRunner, "_execute", lambda self, cmd, timeout: ("arrêt demandé", ""))
    with pytest.raises(MissionStopped):
        r.run("nuclei", "http://127.0.0.1:3000")
    r.stop_event = threading.Event(); r.stop_event.set()
    with pytest.raises(MissionStopped):              # après l'arrêt, plus aucun outil n'est lancé
        r.run("nuclei", "http://127.0.0.1:3000")


def test_arret_refuse_la_validation_en_attente():
    from inova.web.api import MissionManager
    mm = MissionManager(None)
    mm.status = "running"
    out = {}
    th = threading.Thread(target=lambda: out.setdefault("ok", mm._approve("re-test F-1", "détails")))
    th.start()
    for _ in range(100):
        if mm.pending:
            break
        time.sleep(0.02)
    assert mm.status == "waiting_approval"
    mm.stop()
    th.join(5)
    assert out["ok"] is False
    assert mm.decisions[-1] == {"action": "re-test F-1", "approved": False, "by": "arrêt de la mission"}
    assert mm._approve("re-test F-2", "") is False          # toute validation suivante est refusée
    assert mm.state()["stopping"] is True


def test_arret_sans_mission_en_cours():
    from inova.web.api import MissionManager
    with pytest.raises(RuntimeError):
        MissionManager(None).stop()
