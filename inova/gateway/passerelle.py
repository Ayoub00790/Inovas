# -*- coding: utf-8 -*-
"""La passerelle de confidentialité (Presidio étendu au pentest).

    texte réel --(détecter)--(masquer)--(contrôler)--> SafePrompt --> cloud
    réponse    <--(réinjecter)------------------------------------- cloud

Principe "fail-closed" : si la détection est incertaine ou si une donnée
sensible subsiste après masquage, AUCUN SafePrompt n'est créé et l'appelant
retombe sur le modèle local. Une erreur de détection provoque donc un
repli local, jamais une fuite.
"""
from __future__ import annotations

import ipaddress
import re

import tldextract

# La passerelle ne doit faire AUCUN appel réseau : Presidio (via tldextract)
# essaie sinon de télécharger la liste des suffixes de domaine.
tldextract.tldextract.TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry  # noqa: E402
from presidio_analyzer.nlp_engine import NlpEngineProvider

from ..core.models import MaskResult, SafePrompt  # noqa: E402

# Itération 3 : valeurs encodées
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
_CREDS = re.compile(r"[\w.@+-]{2,64}:[^\s:]{4,128}")
_HEX_IP = re.compile(r"\b0x([0-9A-Fa-f]{8})\b")
from .recognizers import PENTEST_ENTITIES, build_pentest_recognizers  # noqa: E402
from .vault import Vault  # noqa: E402

PII_ENTITIES = ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE", "IP_ADDRESS"]
DEFAULT_MODELS = {"fr": ["fr_core_news_md", "fr_core_news_sm"], "en": ["en_core_web_sm"]}


def pick_spacy_models(settings: dict) -> dict[str, str]:
    """Pour chaque langue, le premier modèle spaCy INSTALLÉ de la liste de préférence."""
    import spacy
    wanted = settings.get("gateway", {}).get("spacy_models") or DEFAULT_MODELS
    chosen = {}
    for lang, names in wanted.items():
        names = [names] if isinstance(names, str) else list(names)
        found = next((n for n in names if spacy.util.is_package(n)), None)
        if found:
            chosen[lang] = found
    if "fr" not in chosen and "en" not in chosen:
        raise RuntimeError("Aucun modèle spaCy installé. Lance : python -m spacy download fr_core_news_sm")
    return chosen

# Mots techniques que le NER prend parfois pour des noms propres
ALLOW_LIST = ["SQL", "XSS", "CSRF", "SSRF", "RCE", "LFI", "IDOR", "CVE", "CVSS", "EPSS",
              "Apache", "Nginx", "PHP", "MySQL", "PostgreSQL", "OpenSSH", "WordPress",
              "Injection", "Faille", "Serveur", "Corriger", "Hôte", "Identifiant", "Contact",
              "Requête", "Analyse", "Vérification", "Impact", "Dépôt", "Authorization",
              "Responsable", "Jeton", "Clé", "Rédige", "Constat", "Actif", "Élément",
              "Autres", "Synthèse", "Pour"]
_DIGIT = re.compile(r"\d")

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_PARTS = re.compile(r"^(?P<scheme>[a-z][a-z0-9+.-]*://)(?:(?P<userinfo>[^@/\s]+)@)?"
                        r"(?P<host>[^:/?#\s\[\]]+)(?P<port>:\d{1,5})?(?P<rest>[/?#]\S*)?$", re.I)
# clé=valeur sensible restée en clair (la valeur ne commence pas par un jeton « [ »)
_SECRET = re.compile(r"(?i)\b[\w.-]*(?:password|passwd|pwd|api[_-]?key|secret|token)[\w.-]*[\"']?"
                     r"\s*[:=]\s*[\"']?(?![\[\"'\s])\S")


class Passerelle:
    def __init__(self, settings: dict, scope: dict, vault: Vault, language: str = "fr"):
        g = settings.get("gateway", {})
        self.min_conf = float(g.get("min_confidence", 0.60))
        self.band = float(g.get("uncertain_band", 0.35))
        self.max_uncertain = int(g.get("max_uncertain_spans", 0))
        self.language = language
        self.scope = scope
        self.vault = vault

        self.models = pick_spacy_models(settings)
        languages = list(self.models)
        if self.language not in languages:
            raise RuntimeError(f"Modèle spaCy manquant pour la langue « {self.language} ».")
        nlp = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": l, "model_name": m} for l, m in self.models.items()],
        }).create_engine()
        registry = RecognizerRegistry(supported_languages=languages)
        registry.load_predefined_recognizers(languages=languages, nlp_engine=nlp)
        # remplacés par des versions multilingues (cartes) et FR/MA (téléphones)
        for name in ("PhoneRecognizer", "CreditCardRecognizer"):
            registry.remove_recognizer(name)
        for rec in build_pentest_recognizers(languages, scope):
            registry.add_recognizer(rec)
        self.analyzer = AnalyzerEngine(registry=registry, nlp_engine=nlp,
                                       supported_languages=languages)
        self.entities = PII_ENTITIES + PENTEST_ENTITIES

        t = scope.get("targets", {})
        self._networks = [ipaddress.ip_network(r, strict=False) for r in t.get("ip_ranges", [])]
        self._scope_terms = [x.lower() for x in t.get("domains", []) + scope.get("sensitive_terms", [])]

    # ------------------------------------------------------------------
    # 1) DÉTECTION
    # ------------------------------------------------------------------
    def analyze(self, text: str):
        results = self.analyzer.analyze(text=text, language=self.language,
                                        entities=self.entities, allow_list=ALLOW_LIST)
        results = [r for r in results if r.score >= self.band
                   and not self._false_person(r, text)]
        return self._merge_overlaps(results + self._encoded(text))

    def _encoded(self, text: str):
        """Itération 3 : valeurs DÉGUISÉES par un encodage.

        - base64 : la chaîne est décodée ; si on obtient un texte lisible de la forme
          « identifiant:mot_de_passe », ou si le texte décodé contient lui-même une valeur
          sensible, la chaîne entière est masquée comme un secret ;
        - IP écrite en hexadécimal (0x0A0A0014 = 10.10.0.20) : masquée si l'adresse est
          privée ou dans le périmètre (une adresse mémoire d'une trace d'erreur ne l'est pas).
        """
        import base64
        import binascii
        from presidio_analyzer import RecognizerResult
        found = []
        for m in _B64.finditer(text):
            chunk = m.group(0)
            try:
                decoded = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            if not decoded.isprintable() or len(decoded) < 6:
                continue
            credentials = bool(_CREDS.fullmatch(decoded))
            inner = not credentials and any(
                r.score >= self.min_conf for r in self.analyzer.analyze(
                    text=decoded, language=self.language, entities=self.entities, allow_list=ALLOW_LIST))
            if credentials or inner:
                found.append(RecognizerResult("SECRET", m.start(), m.end(), 0.90))
        for m in _HEX_IP.finditer(text):
            ip = ipaddress.ip_address(int(m.group(1), 16))
            if ip.is_private or any(ip in n for n in self._networks):
                found.append(RecognizerResult("TARGET_IP", m.start(), m.end(), 0.90))
        return found

    @staticmethod
    def _false_person(r, text: str) -> bool:
        """Faux noms de personne fréquents du NER :
        - « Constat F-001 » : un nom ne contient pas de chiffre ;
        - « default-admin-login » : identifiant technique (tout en minuscules avec - _ / .).
        Les IP, URL, secrets... restent couverts par leurs propres détecteurs."""
        if r.entity_type != "PERSON":
            return False
        span = text[r.start:r.end]
        if _DIGIT.search(span):
            return True
        # composant d'un chemin (« /usr/sbin/nologin ») : un nom de personne n'est pas collé à un « / »
        before, after = text[r.start - 1:r.start], text[r.end:r.end + 1]
        if span == span.lower() and (before == "/" or after == "/"):
            return True
        return span == span.lower() and any(c in span for c in "-_/.")

    @staticmethod
    def _propagate(text: str, results):
        """Cohérence : une valeur détectée UNE fois est masquée PARTOUT dans le texte.
        Sans cela, une valeur masquée sur une ligne pouvait rester en clair sur une autre
        (le modèle de langue ne reconnaît pas toujours la même chose selon le contexte)."""
        from presidio_analyzer import RecognizerResult
        taken = [(r.start, r.end) for r in results]
        extra = []
        for r in results:
            value = text[r.start:r.end]
            if len(value) < 3:
                continue
            left = "(?<![A-Za-z0-9])" if value[0].isalnum() else ""
            right = "(?![A-Za-z0-9])" if value[-1].isalnum() else ""
            for m in re.finditer(left + re.escape(value) + right, text):
                if not any(a < m.end() and m.start() < b for a, b in taken):
                    extra.append(RecognizerResult(r.entity_type, m.start(), m.end(), r.score))
                    taken.append((m.start(), m.end()))
        return sorted(results + extra, key=lambda x: x.start) if extra else results

    @staticmethod
    def _merge_overlaps(results):
        """Fusionne les détections qui se chevauchent en UNE zone englobante.

        Ex. CLIENT_TERM "intranet-demo" dans HOSTNAME "srv-db01.intranet-demo.local" :
        on masque tout le nom d'hôte, pour ne laisser aucun fragment en clair.
        La zone prend le type de la détection la plus sûre, et le score le plus
        BAS du groupe (prudence : une partie incertaine rend la zone incertaine).
        """
        groups = []
        for r in sorted(results, key=lambda r: r.start):
            if groups and r.start < groups[-1]["end"]:
                g = groups[-1]
                g["end"] = max(g["end"], r.end)
                g["members"].append(r)
            else:
                groups.append({"start": r.start, "end": r.end, "members": [r]})
        merged = []
        for g in groups:
            # type = la détection qui couvre toute la zone (plus parlant pour le cloud :
            # TARGET_URL plutôt que CLIENT_TERM), sinon la plus sûre
            covering = [m for m in g["members"] if m.start == g["start"] and m.end == g["end"]]
            best = max(covering or g["members"], key=lambda m: m.score)
            same_span = all(m.start == g["start"] and m.end == g["end"] for m in g["members"])
            best.start, best.end = g["start"], g["end"]
            # mêmes bornes : les détecteurs sont d'accord -> le plus sûr fait foi ;
            # bornes différentes : une partie douteuse rend la zone douteuse
            best.score = max(m.score for m in g["members"]) if same_span \
                else min(m.score for m in g["members"])
            if any(m.entity_type == "CLIENT_TERM" for m in g["members"]):
                best.score = max(best.score, 0.9)   # actif du client connu : certitude
            merged.append(best)
        return merged

    # ------------------------------------------------------------------
    # 2) MASQUAGE (avec jetons cohérents issus du vault)
    # ------------------------------------------------------------------
    def mask(self, text: str) -> MaskResult:
        return self.mask_detailed(text)[0]

    def mask_detailed(self, text: str) -> tuple[MaskResult, list[dict]]:
        """Comme mask(), et renvoie aussi chaque zone détectée (pour l'interface locale)."""
        masked, spans, uncertain, count = self._mask_text(text, allow_url=True)
        self.vault.save()
        result = MaskResult(masked_text=masked, nb_entities=count, uncertain_spans=uncertain,
                            residual_leaks=self.residual_check(masked))
        return result, spans

    def _mask_text(self, text: str, allow_url: bool) -> tuple[str, list[dict], int, int]:
        results = self._propagate(text, self.analyze(text))
        uncertain = sum(1 for r in results if r.score < self.min_conf)
        count = len(results)
        # remplacements calculés dans l'ordre de lecture ([X_1] avant [X_2])...
        replacements = []
        for r in results:
            value = text[r.start:r.end]
            rep = None
            if allow_url and r.entity_type == "TARGET_URL":
                structured = self._mask_url(value)
                if structured:
                    rep, n_unc, n_ent = structured
                    uncertain += n_unc
                    count += n_ent
            if rep is None:
                entity = "TARGET_IP" if r.entity_type == "IP_ADDRESS" else r.entity_type
                rep = self.vault.token_for(entity, value)
            replacements.append(rep)
        # ...puis appliqués de la fin vers le début (les index restent valides)
        masked = text
        for r, rep in sorted(zip(results, replacements), key=lambda x: x[0].start, reverse=True):
            masked = masked[:r.start] + rep + masked[r.end:]
        spans = [{"start": r.start, "end": r.end, "entity": r.entity_type,
                  "score": round(r.score, 2), "certain": r.score >= self.min_conf, "token": rep}
                 for r, rep in zip(results, replacements)]
        return masked, spans, uncertain, count

    def _mask_url(self, url: str):
        """Masquage STRUCTUREL d'une URL : https://[HOSTNAME_1]/admin

        L'hôte reçoit le même jeton partout (le modèle voit que /index.php et /admin
        sont sur le même serveur), le chemin reste lisible pour le raisonnement, et
        tout ce qui est sensible DANS le chemin ou la requête est masqué à son tour.
        Retourne (texte, incertitudes, entités) ou None si l'URL n'a pas la forme attendue.
        """
        m = _URL_PARTS.match(url)
        if not m:
            return None
        host = m["host"]
        kind = "TARGET_IP" if _IPV4.fullmatch(host) else "HOSTNAME"
        out = m["scheme"]
        if m["userinfo"]:
            out += self.vault.token_for("SECRET", m["userinfo"]) + "@"
        out += self.vault.token_for(kind, host) + (m["port"] or "")
        n_unc, n_ent = 0, 1
        if m["rest"]:
            rest, _, n_unc, n_ent_rest = self._mask_text(m["rest"], allow_url=False)
            out += rest
            n_ent += n_ent_rest
        return out, n_unc, n_ent

    # ------------------------------------------------------------------
    # 3) CONTRÔLE APRÈS MASQUAGE (second filet de sécurité)
    # ------------------------------------------------------------------
    def residual_check(self, masked: str) -> list[str]:
        """Cherche ce qui aurait échappé au masquage.

        Retourne des CATÉGORIES (jamais les valeurs) pour pouvoir être journalisé.
        """
        leaks = []
        low = masked.lower()
        if any(term in low for term in self._scope_terms):
            leaks.append("TERME_DU_PERIMETRE")
        for ip in _IPV4.findall(masked):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            leaks.append("IP_DANS_LE_PERIMETRE" if any(addr in n for n in self._networks) else "IP")
        if _SECRET.search(masked):
            leaks.append("SECRET")
        return sorted(set(leaks))

    # ------------------------------------------------------------------
    # API utilisée par le reste de SafePent IA
    # ------------------------------------------------------------------
    def to_safe_prompt(self, text: str) -> tuple[SafePrompt | None, MaskResult]:
        result = self.mask(text)
        ok = result.uncertain_spans <= self.max_uncertain and not result.residual_leaks
        return (SafePrompt(result.masked_text, self) if ok else None), result

    def restore(self, text: str) -> str:
        return self.vault.restore(text)
