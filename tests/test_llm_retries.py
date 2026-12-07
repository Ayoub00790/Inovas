# -*- coding: utf-8 -*-
import pytest
from inova.llm.client import LLMClient


class RateLimitError(Exception):
    pass


class FakeLitellm:
    def __init__(self, fails, exc=RateLimitError):
        self.fails, self.exc, self.calls = fails, exc, 0

    def completion(self, **kw):
        self.calls += 1
        if self.calls <= self.fails:
            raise self.exc("quota")
        return "ok"


def _client(retries=1):
    c = LLMClient.__new__(LLMClient)
    c.retries = retries
    return c


def test_nouvel_essai_sur_erreur_passagere_sans_tenacity(monkeypatch):
    monkeypatch.setattr("inova.llm.client.time.sleep", lambda s: None)
    fake = FakeLitellm(fails=1)
    assert _client(1)._completion_with_retries(fake, {}) == "ok" and fake.calls == 2


def test_pas_de_nouvel_essai_sur_erreur_definitive():
    fake = FakeLitellm(fails=5, exc=ValueError)
    with pytest.raises(ValueError):
        _client(3)._completion_with_retries(fake, {})
    assert fake.calls == 1
