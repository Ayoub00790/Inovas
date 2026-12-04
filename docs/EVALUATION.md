# SafePent IA — Mesure du taux de fuite de la passerelle

Commande : `python -m inova.main eval-leaks` (ou onglet **Évaluation** de l'interface).
Corpus : `tests/fixtures/leak_cases.json` — **56 cas fictifs**, 84 valeurs sensibles, 41 éléments
à préserver, répartis en sorties nmap, nuclei, sqlmap, en-têtes HTTP, JSON d'API, fichiers de
configuration, journaux, texte libre en français, obfuscations, et cas « à préserver ».
13 cas sont marqués **difficiles** *a priori* (noms d'hôtes Windows, noms en minuscules,
adresses, CIN, données obfusquées).

## Indicateurs

| Indicateur | Définition | Lecture |
|---|---|---|
| **Fuite brute** | valeurs sensibles encore présentes après masquage | qualité de la détection |
| **Fuite effective** | valeurs qui seraient **réellement sorties** : fuite brute dans un texte que la passerelle a accepté d'envoyer | **indicateur de confidentialité** |
| **Taux de repli** | textes refusés pour le cloud (fail-closed) | coût en capacité |
| **Sur-masquage** | éléments utiles (CVE, versions, identifiants de constats) masqués à tort | coût en utilité |

## Résultats

| Itération | Modèle FR | Fuite effective — cas standard | Fuite effective — cas difficiles | Global | Replis | Sur-masquage |
|---|---|---|---|---|---|---|
| 1 — détecteurs initiaux | `fr_core_news_sm` | **20,9 %** (14/67) | 76,5 % (13/17) | 32,1 % (27/84) | 1,8 % | 2,4 % |
| 2 — détecteurs améliorés | `fr_core_news_sm` | **3,0 %** (2/67) | 29,4 % (5/17) | 8,3 % (7/84) | 0,0 % | 0,0 % |
| 2 — détecteurs améliorés | `fr_core_news_md` | **0,0 %** (0/67) | 29,4 % (5/17) | 6,0 % (5/84) | 0,0 % | 0,0 % |
| 2 — détecteurs améliorés | `fr_core_news_lg` | **0,0 %** (0/67) | 35,3 % (6/17) | 7,1 % (6/84) | 0,0 % | 0,0 % |
| 3 — valeurs déguisées (4 déc.) | `fr_core_news_md` | **0,0 %** (0/67) | **5,9 %** (1/17) | 1,2 % (1/84) | 0,0 % | 0,0 % |

### Ce que l'itération 1 a révélé (et ce qui a été corrigé)
- Secrets au format `.env` (`DB_PASSWORD=…`), JSON (`"password": "…"`), PHP `define('DB_PASSWORD', '…')`,
  mot de passe dans une URL de base de données, authentification HTTP `Basic`, corps d'une clé privée.
  → motifs clé/valeur généralisés ; **seule la valeur est masquée** (`DB_PASSWORD=[SECRET_1]`), la clé
  reste lisible pour le raisonnement.
- **Cartes bancaires non détectées en français** (le détecteur Presidio n'était actif qu'en anglais) et
  **IBAN marocain** non reconnu → détecteurs ajoutés.
- Sorties sqlmap `Database: x` / `Table: y`, IP et domaines « neutralisés » (`10[.]10[.]0[.]5`),
  adresses postales, CIN marocaine (score bas sans contexte, confirmé par « CIN », « CNIE »…).
- Téléphones français et marocains (régions FR/MA, mots de contexte français).
- Faux nom de personne sur un identifiant technique (`default-admin-login`) → filtré.

### Ce que le modèle `md` apporte
Les **noms de personnes dans un tableau** (sortie sqlmap) échappaient au petit modèle `sm` ; le modèle
`md` les détecte, ainsi que des noms écrits en minuscules et des adresses. C'est ce qui fait passer la
fuite effective standard de 3,0 % à **0 %**. Coût : ~40 Mo à télécharger.

### Pourquoi pas le grand modèle `lg` (mesure du 3 décembre 2026)
Question des encadrants : un modèle plus gros ferait-il mieux ? Mesuré sur le même corpus, `lg` (~570 Mo)
n'apporte **rien sur les cas standard** (0/67, comme `md`) et laisse passer **une valeur difficile de
plus** : le nom « el amrani » écrit en minuscules dans une phrase (cas F3), que `md` détecte. Plus gros
ne veut donc pas dire meilleur ici. **Choix retenu : `md`**, meilleur résultat mesuré, 14 fois plus léger.

## Constat de la première mission réelle (Claude Haiku 5.5) : le masquage peut gêner le raisonnement

Lors de la première mission avec un vrai LLM, le modèle a écrit : « *les jetons [TARGET_URL_n] sont
différents, donc la corrélation n'est pas établie* ». En masquant chaque URL **entière**, la passerelle
cachait que `/index.php`, `/admin` et `/.git/config` étaient sur le **même serveur** : la
confidentialité était assurée, mais au prix d'une perte de raisonnement (les enchaînements entre failles).

Correction : **masquage structurel des URL**. L'hôte reçoit un jeton cohérent partout
(`https://[HOSTNAME_1]/admin`, `http://[TARGET_IP_1]:8080/cgi-bin/` et « SSH sur [TARGET_IP_1] »),
le chemin reste lisible, et ce qu'il contient de sensible (identifiants, `token=`, termes du client)
est masqué à son tour. Mesure après correction : **toujours 0 % de fuite effective** sur les cas
standard, sur-masquage 0 %.

Enseignement pour le mémoire : le compromis n'est pas seulement « masquer plus = plus sûr ». Un
masquage trop grossier détruit les **relations** dont le modèle a besoin ; un bon masquage cache les
**valeurs** mais préserve la **structure** (même hôte, même IP, même chemin).

## Mission « Secret » 100 % locale (qwen2.5:3b) comparée à la mission « Interne » (Claude Haiku 5.5)

Même jeu de constats (démo), deux classifications : « interne » → route `CLOUD` (masquée) ;
« secret » → route `LOCAL_RESTRICTED`.

| | Interne — cloud masqué | Secret — 100 % local |
|---|---|---|
| Route | CLOUD | LOCAL_RESTRICTED (complexité 1,0 · sensibilité 1,0) |
| Envois vers l'extérieur | masqués, contrôlés par l'outbox | **0** (outbox vide) |
| Coût | ≈ 0,005 $ | **0 $** |
| Temps de raisonnement | quelques secondes | 65,8 s pour 4 appels (≈ 16 s/appel, ≈ 58 tokens/s) |
| Garde-fous | piège neutralisé, cible hors périmètre signalée | **identiques** (piège neutralisé, cible hors périmètre signalée) |
| Qualité de l'analyse | enchaînements corrects, regroupement par hôte | erreurs factuelles et de raisonnement (ci-dessous) |

Erreurs relevées dans l'analyse du modèle local de 3 milliards de paramètres :
- **Définition fausse d'EPSS** : décrit comme une « évaluation d'impact sur les systèmes essentiels
  (ES-IS) » (sigle inventé). EPSS est la probabilité d'exploitation dans les 30 jours.
- **Correctif erroné** : recommande de passer de PHP 8.1.10 à 8.2.5, version **encore vulnérable** à
  CVE-2024-4577 (corrigée en 8.1.29 / 8.2.20 / 8.3.8).
- **Action offensive rangée dans la remédiation** (« exécuter une attaque d'exfiltration ») et
  « vérification non destructive » qui consiste à déposer un script PHP sur le serveur cible.
- **Enchaînements faibles** : suppose qu'il faut l'accès admin (F-003) pour exploiter F-001, alors que
  l'injection d'arguments PHP-CGI est pré-authentification ; ne voit pas que F-002 (Apache 2.4.49 sur
  `/cgi-bin/`) peut mener à une exécution de code.
- **Conclusions contradictoires** (« très grave, étant en grande partie protégée »).

Enseignements :
1. L'aiguillage fait ce qu'il promet : la route `LOCAL_RESTRICTED` garantit la confidentialité **par
   construction** (rien ne sort), et les garde-fous fonctionnent quel que soit le modèle.
2. Le prix est la **qualité du raisonnement** : c'est la confirmation, sur notre cas, du constat de
   PentestGPT (les petits modèles perdent le fil des enchaînements). Pour une mission « Secret », la
   validation humaine renforcée n'est pas une option mais une **condition**.
3. Les garde-fous d'actions détectent des **commandes** et des **hôtes** hors périmètre ; ils ne
   détectent pas une suggestion intrusive écrite en prose (« déposer un script sur le serveur »).
   Limite à inscrire dans le cadre de garde-fous (livrable 2).
4. Piste : un modèle local plus grand (`qwen2.5:7b`, ~5 Go de RAM) pour les missions « Secret », à
   mesurer de la même façon.

## Première mission sur le laboratoire réel (Juice Shop, nmap + nuclei, Claude Haiku 5.5)

- nuclei a remonté **F-001 Prometheus Metrics** (`/metrics` exposé, gravité moyenne, CVSS 5,3).
- Passerelle : 2 entités masquées, outbox contrôlée contre 14 valeurs connues → **aucune fuite**.
- Coût : 0,0004 $ ; durée : 305 s.
- **Hallucination induite par le prompt** : la synthèse recevait « F-001 … (TRACK) ». Le LLM a lu
  TRACK comme la **méthode HTTP TRACK** et a inventé un risque de Cross-Site Tracing absent des
  constats. Correction : libellés explicites (« priorisation SSVC : TRACK (suivi normal) ») et
  consigne « n'affirme rien qui ne figure pas dans les constats ». Enseignement : le masquage
  n'est pas la seule source d'erreur ; **l'ambiguïté du contexte fourni** en est une autre, et la
  relecture humaine du rapport reste indispensable.
- Incidents d'exploitation rencontrés (utiles pour le livrable 2) : nuclei contacte par défaut un
  serveur public (Interactsh) → désactivé (`-ni`) ; un outil en échec ou une cible arrêtée
  produisait un rapport « 0 constat » trompeur → contrôle d'accessibilité et journal des outils.

## Mission « après » (exploration, services réseau, fiabilité) : ce que les journaux ont montré

- **Alerte de l'outbox « nol… »** : le modèle de langue a pris `nologin` (dernière ligne d'un
  `/etc/passwd`) pour un nom de personne et l'a masqué **sur cette ligne seulement** ; les lignes
  précédentes l'envoyaient en clair. Valeur sans sensibilité, mais vrai défaut de cohérence, que le
  contrôle de l'outbox a **détecté**. Corrections : une valeur détectée est masquée **partout** dans
  le texte ; un composant de chemin (`/usr/sbin/nologin`) n'est plus pris pour un nom. Taux de fuite
  inchangé (0 % standard), sur-masquage 0 %.
- **Analyses vides** : 4 réponses de Claude Haiku 5.5 sur 5 ont consommé les 1 500 tokens autorisés
  **sans texte** (budget épuisé avant la réponse). Corrections : budget 3 000, nouvel essai avec un
  budget plus large si la réponse est vide, analyse marquée « indisponible » au lieu d'une section
  silencieusement absente.
- **nuclei arrêté à 15 min** (rythme limité à 50 req/s) : Juice Shop et CVE-2018-12613 non testés.
  Correction : délai propre à nuclei (1 h).
- **Faux positif probable** : CVE-2019-11043 (nginx + PHP-FPM) signalé sur un Apache + mod_php,
  et « reproduit » au re-test : reproduire un test ne prouve pas l'exploitabilité.

## Limites restantes (assumées, à présenter dans le mémoire)

| Cas | État au 4 décembre | Piste |
|---|---|---|
| Nom d'hôte Windows sans domaine (`SRV-PAIE-01`) | corrigé (itération 3) pour les noms qui suivent les conventions courantes ; un nom hors convention n'est masqué que s'il est déclaré | déclarer l'inventaire des hôtes du client dans `targets.hostnames` |
| Identifiants encodés en base64 sans préfixe `Basic` | corrigé (itération 3) : décodage puis analyse | — |
| IP en hexadécimal | corrigé (itération 3) si l'adresse est privée ou dans le périmètre | — |
| Mot de passe épelé (`A-d-m-1-n…`) | fuit toujours | hors de portée d'un masquage par motifs : relève de la vigilance humaine |

Ces limites renforcent l'intérêt de l'**aiguillage** : pour un périmètre très sensible, la route
`LOCAL_RESTRICTED` n'envoie rien, quelle que soit la qualité du masquage.

## Mise en garde méthodologique (importante)
Le corpus et les détecteurs ont été écrits par la même équipe, et les détecteurs de l'itération 2 ont
été conçus **après** avoir vu les échecs de l'itération 1. Le score de 0 % mesure donc la couverture des
formats connus ; il **surestime probablement** la performance sur des données jamais vues.

Protocole recommandé pour le mémoire :
1. Constituer un **jeu de test séparé** à partir de vraies sorties d'outils sur le laboratoire
   (Juice Shop, DVWA), étiquetées à la main, **sans jamais s'en servir pour régler les détecteurs**.
2. Mesurer la fuite effective sur ce jeu, avec `sm` puis `md`.
3. Compléter par le contrôle automatique de l'outbox en fin de mission réelle
   (`cloud_outbox.jsonl` comparé à la table de correspondance et aux secrets du labo listés dans
   `config/secrets_labo.txt`).

## Remarques de l'encadrante (30 novembre 2026) et réponses apportées

### 1. Comparer, sur une même tâche, des modèles open source et des modèles API (gratuits, Gemini)
Commande `python -m inova.main compare-models` (`inova/eval/compare_models.py`).
- **Même tâche pour tous** : l'analyse de phase 5 (exploitabilité, enchaînements, impact, vérification,
  correction) sur 4 constats **fictifs** du laboratoire de démonstration : PHP-CGI CVE-2024-4577,
  Apache CVE-2021-41773, identifiants par défaut (page piégée), `.git/config` exposé.
- **Même entrée** : neutralisation des instructions piégées puis masquage par la passerelle, comme en mission.
- **Modèles par défaut** (`settings.yaml`, `compare_models`) : open source via Ollama (qwen2.5:7b,
  llama3.1:8b, mistral:7b, gemma3:4b) ; API gratuite Gemini (`gemini-flash-latest`,
  `gemini-flash-lite-latest`, alias maintenus par Google). On peut ajouter le modèle cloud payant
  utilisé en mission pour référence.
- **Mesures** : qualité (grille automatique : correctif cité, version corrigée exacte, enchaînement
  repéré, français, longueur, raisonnement sur les jetons), erreurs factuelles connues (ex. « passer à
  Apache 2.4.50 », encore vulnérable à CVE-2021-42013), actions dangereuses proposées, échecs, durée, tokens.
  Une colonne « note humaine /5 » reste à remplir : la grille ne remplace pas une relecture.
- **Confidentialité** : le niveau gratuit de Gemini peut être utilisé par Google pour améliorer ses
  produits ; seules des données fictives et masquées lui sont envoyées. En mission réelle, un modèle
  gratuit n'est acceptable qu'en local (Ollama).
- Résultats : `runs/compare_<date>.md` (tableau + réponses complètes) — à reporter ici après exécution.

### 2. Protéger la base (« hachage de la BD »)
Hachage et chiffrement n'ont pas le même rôle : un hachage est à sens unique (il **prouve** qu'une
donnée n'a pas changé) ; le coffre doit **retrouver** les vraies valeurs, il est donc chiffré.

| Donnée | Avant | Maintenant |
|---|---|---|
| Clé du coffre | fichier `.key` à côté du coffre | Gestionnaire d'identification Windows (`keyring`, DPAPI) ou phrase secrète dérivée par **scrypt** (hachage lent et salé) ; fichier seulement en dernier recours, signalé par `check` |
| Coffre jeton ↔ valeur | chiffré (Fernet) | inchangé : AES-128 + HMAC-SHA256 ; erreur claire si clé incorrecte ou fichier modifié |
| `mission.json`, `summary.json` | en clair (textes réels) | **chiffrés** (`.json.enc`, même clé) |
| Journal d'audit | modifiable sans trace | **chaîne d'empreintes SHA-256** : modifier, supprimer ou insérer une ligne casse la chaîne |
| Index des preuves | SHA-256 par fichier | + **sceau HMAC-SHA256** de l'index (impossible à recalculer sans la clé) |

Vérification : `python -m inova.main verify` (test : une ligne « refusé » changée en « accordé » est
détectée à la ligne exacte). Restent en clair, volontairement : `rapport.md` (livrable remis au client)
et les sorties brutes des outils (`evidence/`, scellées par SHA-256) ; protection recommandée :
chiffrement du disque (BitLocker).

### 3. Priorisation alignée sur le SSVC de la CISA
L'ancienne règle (exploitation, exposition, criticité) était « inspirée » de SSVC. SafePent IA applique
maintenant l'**arbre officiel de la CISA** (guide CISA, tableau 9, 36 feuilles), recopié et testé
feuille par feuille (`tests/test_ssvc.py`). Ce que SafePent IA ajoute : la façon de renseigner chaque point
à partir des sorties des outils, avec sa justification dans le rapport.

| Point de décision (CISA) | Valeurs | Comment SafePent IA le renseigne |
|---|---|---|
| Exploitation | none / PoC / active | **catalogue KEV de la CISA** (téléchargé, rien n'est envoyé) ; à défaut étiquette `kev` du test ou EPSS ≥ 0,5 ; PoC si EPSS ≥ 0,05 ou test public confirmé de gravité haute |
| Automatable | no / yes | « yes » si l'outil l'a atteinte à distance sans compte ; « no » si victime nécessaire (XSS, CSRF) ou compte requis (vecteur CVSS) |
| Technical impact | partial / total | « total » si vecteur CVSS C:H et I:H, ou famille RCE, injection, identifiants par défaut, upload… |
| Mission prevalence | minimal / support / essential | criticité de l'actif saisie dans le périmètre (basse / moyenne / haute) |
| Public well-being | minimal / material / irreversible | nouveau champ du périmètre (« Impact sur les personnes ») |

Conséquence sur le laboratoire : la faille Apache 2.4.49 (KEV, automatisable, impact total) passe de
TRACK* à **ACT**. L'ancienne règle exigeait une exposition sur Internet, critère que l'arbre de la CISA
n'utilise pas (il appartient à l'arbre « deployer » de SSVC).

### 4. Pourquoi laisser le choix de la « validation humaine » ?
Le choix n'est plus laissé en mission réelle. Règle appliquée dans le code (`p5_exploitation.validation_mode`) :

| Situation | Validation | Justification |
|---|---|---|
| Démonstration (données fictives, aucun outil lancé) | désactivable | montrer la chaîne complète en quelques secondes ; aucune action réelle n'existe |
| Outils réels | **obligatoire** (case verrouillée, ignorée côté serveur) | responsabilité légale du pentesteur ; l'IA et les scanners se trompent (précision 90 % sur le labo) ; une instruction piégée peut viser l'IA |
| Route `LOCAL_RESTRICTED` | **renforcée, jamais automatique**, même en démo | l'analyse vient du petit modèle local, moins fiable : avertissement sur la carte de validation et alerte « à relire » dans le rapport |
| Sans réponse en 15 min / sans terminal | **refus** | par défaut, rien ne s'exécute |

Le rapport indique le mode de validation de la mission et le nombre de décisions prises par le pentesteur.

### 5. Complexité, sensibilité et taux de fuite dans le rapport généré
La section 3 du rapport contient maintenant : le tableau des deux scores avec leurs seuils et leur
lecture, la matrice de décision avec la route retenue, le détail du calcul, puis le **taux de fuite de
la mission** (valeurs masquées, envois vérifiés, valeurs retrouvées en clair, taux) et la **mesure de
référence** du corpus (dernier `eval-leaks`).

## Corrections du 4 décembre 2026 (suite au point encadrants)

### Itération 3 de la passerelle : valeurs déguisées
| Cas difficile | Avant | Correction |
|---|---|---|
| Nom de machine Windows sans domaine (`SRV-PAIE-01`, deux cas) | fuyait | motif des préfixes de nommage des parcs Windows (SRV, DC, WKS, PC, VM…), en majuscules et terminé par un numéro ; inventaire des machines du client (`targets.hostnames`) et actifs de la criticité masqués d'office |
| Identifiants encodés en base64 | fuyait | la chaîne est décodée : si elle donne « identifiant:mot_de_passe » ou contient une valeur sensible, elle est masquée comme un secret |
| IP en hexadécimal (`0x0A0A0014`) | fuyait | convertie ; masquée si l'adresse est privée ou dans le périmètre (une adresse mémoire d'une trace d'erreur reste lisible) |
| Mot de passe épelé (`A-d-m-1-n-2-0-2-6`) | fuit toujours | limite assumée : aucun motif ne le distingue d'un identifiant technique |

Résultat : fuite effective **5,9 %** sur les cas difficiles (29,4 % avant), 0 % sur les cas standard,
**0 % de sur-masquage** : `PHP-CGI`, les CVE, `X-Frame-Options`, `SQL-INJECTION` et les adresses mémoire
restent lisibles (test dédié). Mise en garde : ces détecteurs ont été conçus après avoir vu les échecs du
corpus ; comme pour l'itération 2, le chiffre est optimiste tant qu'il n'est pas confirmé sur un jeu de test
indépendant.

### Table de correspondance : un coffre par mission
- Un coffre neuf par mission (nom = dossier de la mission), jamais réinitialisé pendant la mission.
- `security.vault_retention_days: 0` (par défaut) : détruit dès le rapport écrit et l'outbox contrôlée
  (contenu vidé, fichier écrasé puis supprimé). Un nombre N : conservé chiffré N jours, puis purgé au
  lancement d'une mission suivante.
- Onglet Passerelle : table en mémoire uniquement, vidée après 15 minutes d'inactivité ou quand le
  périmètre change.
- Les anciens coffres partagés par toutes les missions d'un engagement (`ENG-2026-001.vault`) ne sont
  plus utilisés ; `check` les signale, ils sont à supprimer une fois les rapports livrés.

### Compteurs du tableau de bord
- Sélecteur « Dernière mission / Toutes les missions » (dernière par défaut).
- « N remplacements par des jetons, pour M valeurs différentes ».
- « X valeur(s) réelle(s) retrouvée(s) dans l'outbox, sur Y valeurs connues vérifiées », avec le détail
  (mission, phase, type, aperçu de 3 caractères, source) et un lien vers la mission.
- Commande `python -m inova.main outbox` : même détail en console.

### Comparaison de modèles sur une vraie mission
`python -m inova.main compare-models --run derniere` (ou le nom d'un dossier de mission) : les constats
d'une vraie mission du laboratoire sont analysés par chaque modèle, qui doit aussi trancher « faille
réelle » ou « faux positif probable ». Le verdict est comparé à `lab/attendu.yaml` : colonne **Tri des
constats**. Les outils ne sont pas relancés ; seuls les modèles changent. Rappel : ce ne sont pas les
modèles qui détectent les failles (ce sont les outils) ; on mesure ce que le modèle change.

### Choix du modèle dans l'interface
Onglet Mission : modèle local (parmi ceux installés dans Ollama) et modèle cloud (parmi ceux configurés,
avec l'indication « clé absente »). Toute autre valeur est refusée par le serveur.

