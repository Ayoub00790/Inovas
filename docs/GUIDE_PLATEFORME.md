# SafePent IA : guide complet de la plateforme

À qui s'adresse ce guide : aux membres de l'équipe. Chacun doit pouvoir expliquer chaque partie de la plateforme à la soutenance, et dire d'où vient chaque chiffre affiché.

Mise à jour : 4 décembre 2026, après la fusion avec la version d'Ayoub (branche `fusion-ayoub` du fork DIALLONassirou/Inovas, proposée en pull request sur Ayoub00790/Inovas).

**Plan du guide**
- **A.** Ce qu'on a fait depuis la réunion du 29/11, et ce qui reste.
- **B.** La plateforme, partie par partie :
  - B.1 à B.8 : principe, phases, aiguilleur, passerelle, outbox, SSVC, garde-fous, protection ;
  - B.9 : mode simulé et mode réel ;
  - B.10 : outils et non-destructivité ;
  - B.11 : quand quelque chose échoue ;
  - B.12 : le rapport ;
  - B.13 : le laboratoire et la mesure de détection.
- **C.** L'interface, onglet par onglet.
- **D.** La comparaison des modèles.
- **E.** Les commandes et leurs options.
- **F.** Installation et premier démarrage.
- **G.** Référence des réglages (`settings.yaml`).
- **H.** Carte du code : quel fichier fait quoi.
- **I.** Glossaire.

Le nom visible est **SafePent IA**. Dans le code, le package s'appelle toujours `inova`. Cela concerne aussi les commandes `python -m inova.main …`, les variables `INOVA_*` et le service du coffre de clés « INOVA ». On les a gardés volontairement : les renommer aurait cassé les installations existantes.

---

## Partie A. Ce qu'on a fait depuis la réunion du 29/11

### A.1 Demandes des encadrants et état actuel

| # | Demande de la réunion | Ce qui a été fait | État |
|---|---|---|---|
| 1 | **Table de correspondance** : réinitialisation systématique, chiffrement, ou les deux au choix d'AXA. Justifier. | Elle était déjà chiffrée (Fernet). Désormais, il y a **une table par mission**, **détruite en fin de mission** (écrasée puis supprimée). Le réglage `gateway.vault_retention_days` permet à AXA de la conserver N jours, puis elle est purgée automatiquement. La destruction et la conservation sont inscrites dans le journal d'audit et dans le rapport. Les tables de démonstration (onglet Passerelle, comparaison, diagnostic) restent **en mémoire** et ne touchent jamais le disque. | Fait |
| 2 | **Validation humaine désactivable** : la défendre ou la retirer. | Elle est **obligatoire avec les outils réels** : le serveur ignore la case si la source n'est pas « Démo ». La case ne sert qu'en démonstration, sur des données fictives, pour montrer la chaîne complète sans cliquer 5 fois. Cette règle est vérifiée par un test. | Fait |
| 3 | **Comparaison de modèles** sur une même mission (local seul, API seule, plusieurs modèles de chaque), avec des métriques, et laisser l'utilisateur choisir le modèle. | Le choix des modèles se fait dans l'onglet Mission. L'onglet **Comparaison des modèles** fait analyser les mêmes constats réels par plusieurs modèles, avec qualité, tri (verdict « faille réelle / faux positif probable » comparé à la vérité du labo), erreurs, dangers, échecs, temps et coût, puis export CSV et Markdown. Voir A.2 pour ce qui reste. | Outil fait, **mesure à lancer chez Ayoub** |
| 4 | **Moyens de test** : modèles qui tournent en 8 Go, machine de l'école, Gemini gratuit. | Les 4 modèles locaux proposés tiennent en 8 Go. Gemini gratuit est intégré, réservé au labo. | Fait côté code ; **vérifier l'offre Gemini et demander la machine** |
| 5 | **Sévérité et décision** : expliquer ce qui donne la sévérité et ce qui donne la décision. | Le libellé est devenu « arbre de décision SSVC officiel de la CISA ». L'explication complète est en partie B.6. | Fait |
| 6 | **Complexité et sensibilité** : expliquer ce que mesure chaque score et comment il est calculé. | Les scores sont affichés « 0,98 / 1 », avec la phrase « scores de 0 à 1, calculés par des règles fixes ». Le détail des règles est en partie B.3. | Fait |
| 7 | **Taux de fuite** : comprendre ce qui est mesuré, rendre l'affichage lisible, justifier spaCy. | L'onglet a été réécrit : la fuite effective d'abord, avec son effectif (0/67), et un encadré « Comment lire ces chiffres ». L'itération 3 du masquage (Ayoub) ramène les cas difficiles de 5/17 à **1/17**. Les modèles spaCy sm, md et lg ont été remesurés : **md retenu** (voir C, « Taux de fuite »). | Fait |
| 8 | **Compteurs du tableau de bord** : afficher le total sur lequel porte chaque compteur, identifier la valeur réelle de l'outbox. | Chaque compteur affiche son total. On peut choisir « dernière mission » ou « toutes les missions ». Le détail des valeurs retrouvées est affiché (type, source, phase, 3 premiers caractères, jamais la valeur). | Fait ; **identifier la valeur chez Ayoub** |
| 9 | **Maîtrise de la démonstration** : savoir justifier chaque fonction. | Ce guide. | Fait |
| – | **Executive Summary** : coût, outbox, table, corpus, financement. | Le PDF est corrigé : `SafePent_IA_Executive_Summary_corrige.pdf`. | Fait ; **3 points à valider** (voir A.3) |
| – | Renommage INOVA → SafePent IA | Nom visible uniquement. | Fait |
| – | Configuration | Claude Haiku 5.5 et son tarif (0,10 / 0,50 $ par million de tokens), katana activable (`crawl: true`). | Fait |
| – | Garde-fous ajoutés pour le livrable 2 | Bouton « Arrêter la mission », preuve de la lettre de mission signée pour une cible réelle, conservation limitée des missions (désactivée par défaut). Rien ne change pour la démo et le labo. | Fait |
| – | **Fusion avec la version d'Ayoub** | Nous avions traité les mêmes remarques chacun de notre côté. La fusion garde les deux : voir A.4. | Fait ; **PR à accepter** |

**Tests automatisés : 122 réussis, 1 ignoré volontairement.** Le test du serveur web qui échouait sur le PC de Nassirou (octets TLS envoyés sur 127.0.0.1 restés sans réponse) a été corrigé : Python 3.12 ne répond pas à un début de connexion TLS, même avec son serveur standard. Le test vérifie maintenant ce qui compte : aucune exception, et le serveur répond toujours ensuite.

### A.2 Ce qui ne correspond pas exactement à la demande (à dire aux encadrants)

1. **« Failles détectées par modèle » ne varie pas d'un modèle à l'autre.** Dans SafePent IA, ce sont les **outils** (nmap, nuclei) qui détectent les failles, pas l'IA. Le nombre de failles détectées est donc le même quel que soit le modèle. Ce que l'IA change, et ce que nous mesurons, c'est l'**analyse** : correctif exact, enchaînements, tri des faux positifs, actions dangereuses proposées, temps et coût. C'est un choix d'architecture (« les outils collectent les faits, l'IA les interprète ») : un modèle qui inventerait des failles serait un risque, pas un atout.
2. **« API seule » n'existe pas au sens « cloud sans passerelle ».** La passerelle n'est jamais désactivable : c'est la règle de sécurité principale. On peut comparer le « tout local » (classification secret, ou un modèle local choisi) et l'« hybride ». Le « cloud brut » n'est pas proposé, par principe.
3. **La comparaison n'a jamais tourné avec de vrais modèles.** Elle a été testée en mode simulé : il n'y a ni Ollama, ni Docker, ni clés sur le PC de Nassirou, dont le disque est plein. La vraie mesure est à faire sur le PC d'Ayoub (voir partie D).

### A.3 Ce qui reste à faire

| Quoi | Où | Pour quand |
|---|---|---|
| Accepter la pull request `fusion-ayoub` sur Ayoub00790/Inovas, puis `git pull` | Ayoub | avant la comparaison |
| Lancer la comparaison des modèles sur le labo et exporter le CSV | PC d'Ayoub | avant le 8/12 |
| Identifier la valeur réelle de l'outbox : tableau de bord, « Toutes les missions », carte « Valeurs retrouvées » | PC d'Ayoub | dès que possible |
| Supprimer l'ancien `.inova_vault/ENG-2026-001.vault`, d'avant la table par mission | PC d'Ayoub | dès que possible |
| Valider dans le résumé : le coût de la démo (environ 0,02 $), la phrase sur l'outbox, le financement | équipe | avant envoi |
| Vérifier l'offre Gemini étudiante et demander une machine plus puissante à l'école | équipe | dès que possible |
| Livrable 2 : cadre des garde-fous éthiques (chaque règle → code → test qui la prouve) | équipe | soutenance |
| Livrable 3 : retour sur investissement (temps gagné face à un pentest manuel) | équipe | soutenance |
| Régénérer le dossier technique sous le nom SafePent IA, avec les résultats de la comparaison | équipe | soutenance |

### A.4 Les commits

Les 3 et 4 décembre, Nassirou (fork DIALLONassirou/Inovas) et Ayoub (Ayoub00790/Inovas) ont traité les remarques en parallèle. La branche `fusion-ayoub` réunit les deux séries.

**Côté Nassirou**

| Commit | Contenu |
|---|---|
| f342511 | Table par mission détruite en fin de mission, compteurs avec totaux, nom visible SafePent IA |
| cb7261a | Libellé SSVC, scores « / 1 », onglet Taux de fuite, configuration (Haiku, katana) |
| 5394438 | Choix du modèle dans l'interface |
| fed9ae5 | Comparaison des modèles sur les constats réels d'une mission |
| 57798a9 | Comparaison : appel de chauffe Ollama non compté, délai de 300 s, température par défaut pour Haiku ; ce guide |
| 0934842 | Garde-fous : bouton d'arrêt, preuve de la lettre de mission, conservation des missions |
| fbafe9d | Guide complété : mode simulé et réel, outils, échecs, rapport, laboratoire, installation, réglages, carte du code, glossaire |

**Côté Ayoub**

| Commit | Contenu |
|---|---|
| 8bd62bc | Mêmes remarques des encadrants : coffre par mission, compteurs avec totaux, cas difficiles du masquage, comparaison sur vraie mission, choix du modèle |
| fe73a28 | `EVALUATION.md` : limites restantes après l'itération 3 |
| f7e0684 | `GEMINI_API_KEY` dans `.env.example` ; `.env` lu même enregistré par le Bloc-notes (avec BOM) |
| 6057324 | `check` : d'où viennent les clés d'API (`.env` ou Windows), `.env.txt` repéré |
| 67c9b5b | Nouveaux essais LLM gérés par SafePent IA, Gemini sans température |
| 8d7d96a | Comparaison : un appel en échec n'abaisse plus la qualité ; colonne Échecs |
| ec6ed66 | Interface : onglet Comparaison des modèles |

**Fusion (97cdba5).** Base : la version de Nassirou, qui avait le plus de fonctions. Repris d'Ayoub : masquage des noms de machines Windows et de l'inventaire du client (itération 3), coffre en mémoire et purge limitée aux coffres de mission, verdict explicite et colonne Échecs dans la comparaison, diagnostic des clés, commande `outbox`, table de démo vidée après 15 minutes. Deux choix faits pendant la fusion :
- l'onglet **Taux de fuite est conservé** à côté de la Comparaison des modèles (Ayoub l'avait remplacé faute de place) ;
- un seul réglage pour la durée de vie du coffre : **`gateway.vault_retention_days`** (`security.vault_retention_days` n'est plus lu).

---

## Partie B. La plateforme, partie par partie

### B.1 L'idée en une phrase

**Les outils collectent les faits, l'IA les interprète, l'humain décide.** Tout tourne sur le poste du pentesteur. Seul du texte **masqué** peut partir vers un modèle cloud, et seulement si l'aiguilleur l'autorise.

> **À savoir avant toute démonstration :**
> - L'IA peut être **simulée** ou **réelle**, et les outils peuvent être **simulés** (`dry_run`) ou **réels**.
> - Le bandeau en haut de l'interface indique toujours dans quel cas on est.
> - Voir B.9 : c'est la première question qu'un encadrant peut poser.

### B.2 Les 7 phases d'une mission

À chaque étape, l'interface indique si le travail est fait par des **« outils et règles »** (du code fixe, déterministe) ou par l'**« IA »** (un modèle de langage).

| Phase | Ce qui se passe | Outils et règles | IA | Peut aller au cloud ? |
|---|---|---|---|---|
| 1. Configuration et aiguillage | Lecture du mandat (client, dates, cibles, exclusions, classification), choix des modèles, calcul des deux scores, choix de la route | oui | non | non |
| 2. Reconnaissance | nmap relève les ports, services et versions ; l'IA en fait une synthèse | oui | oui, **toujours en local** (la topologie interne ne sort jamais) | **jamais** |
| 3. Recherche de vulnérabilités | nuclei applique ses tests non destructifs ; katana explore le site (optionnel) | oui | non | non |
| 4. Priorisation | Fiabilité des constats (doublons, contradictions), puis arbre SSVC de la CISA | oui | non | non |
| 5. Exploitation (confirmation) | L'IA analyse chaque faille importante : exploitabilité, enchaînements, impact, vérification non destructive, correctif. Le re-test ciblé n'est lancé qu'avec l'accord humain. | oui (re-test) | oui | oui, si route CLOUD, via la passerelle |
| 6. Preuves | Empreinte SHA-256 de chaque fichier, index scellé par HMAC | oui | non | non |
| 7. Rapport | Version direction (sections 1 à 5) et technique (1 à 8), vraies valeurs réinjectées en local, contrôle de l'outbox | oui | oui (synthèse) | oui, si route CLOUD, via la passerelle |

Seules **deux étapes** (l'analyse en phase 5 et la synthèse du rapport en phase 7) peuvent appeler le cloud. Tout le reste est local.

### B.3 L'aiguilleur : complexité et sensibilité

Avant la mission, deux scores **entre 0 et 1** sont calculés par des **règles fixes**, écrites dans `inova/router/aiguilleur.py`. Les mêmes entrées donnent toujours le même résultat, et chaque point ajouté est justifié dans le rapport.

**Complexité** : le petit modèle local suffit-il ?

| Élément du profil | Points |
|---|---|
| Type : web boîte noire / boîte grise / API / plusieurs applications | base 0,25 / 0,40 / 0,40 / 0,60 |
| Tests authentifiés | + 0,15 |
| Application développée sur mesure | + 0,15 |
| Enchaînement de failles nécessaire | + 0,25 |
| Plusieurs cibles | + 0,03 par cible au-delà de la première (maximum + 0,15) |
| Total | plafonné à 1 |

**Sensibilité** : les données peuvent-elles sortir une fois masquées ?

| Élément | Points |
|---|---|
| Classification : public / interne / confidentiel / secret | base 0,10 / 0,40 / 0,65 / 0,95 |
| Secteur : assurance / banque / santé / défense | + 0,10 / + 0,15 / + 0,15 / + 0,20 |
| Termes sensibles déclarés par le client | + 0,05 |
| Total | plafonné à 1 |

**Décision** (seuils dans `settings.yaml` : 0,55 et 0,70) :
- complexité < 0,55 → **LOCAL** : pentest simple, le modèle local suffit ;
- complexité ≥ 0,55 et sensibilité ≥ 0,70 → **LOCAL_RESTRICTED** : pentest lourd mais données trop sensibles, tout reste local avec une validation humaine renforcée ;
- complexité ≥ 0,55 et sensibilité < 0,70 → **CLOUD** : pentest lourd, le cloud est appelé via la passerelle.

Exemple : une boîte grise (0,40) avec tests authentifiés (+ 0,15), application sur mesure (+ 0,15), enchaînement (+ 0,25) et 2 cibles (+ 0,03) donne 0,98 / 1. C'est le type de profil de la mission montrée à la réunion ; le détail exact est affiché dans son rapport.

**Pourquoi des règles et pas une IA ?** Une décision de confidentialité doit être reproductible et justifiable devant un client ou un auditeur. Une option (`use_slm_refinement`) permet au modèle local d'affiner les scores, mais elle ne peut qu'**augmenter** la sensibilité, jamais la baisser. Elle est désactivée par défaut.

### B.4 La passerelle de confidentialité

C'est le cœur de la protection. Code : `inova/gateway/`.

1. **Neutralisation des injections.** Le texte écrit par la cible (pages web, bannières) est balisé comme « données non fiables ». Les phrases du type « ignore tes instructions » sont retirées avant tout envoi.
2. **Détection** avec Microsoft Presidio et spaCy (modèle français moyen), étendue par nos détecteurs :
   - adresses IP, noms de serveurs, URL ;
   - secrets au format `.env` ou JSON, clés et jetons ;
   - cartes bancaires, IBAN, CIN marocain ;
   - noms de machines Windows sans domaine qui suivent les conventions courantes (`SRV-PAIE-01`, `DC01`, `WKS-FIN-023`) ;
   - chaînes base64 : elles sont décodées, et le texte obtenu est analysé à son tour ;
   - domaines, termes sensibles, **inventaire des machines** (`targets.hostnames`) et actifs déclarés dans le périmètre, masqués d'office.
3. **Remplacement par des jetons** : `srv-prod-01` devient `[HOSTNAME_1]`. La même valeur donne toujours le même jeton dans une mission, ce qui permet à l'IA de voir que trois failles touchent le même serveur sans connaître son nom.
4. **Masquage structurel** : dans une URL, seul le serveur est masqué. Dans `https://[HOSTNAME_1]/admin/login.php`, le chemin reste lisible pour que l'IA puisse raisonner.
5. **Vérification finale (fail-closed).** Le texte n'est envoyé que si :
   - aucune détection n'est **incertaine** (score de confiance entre 0,35 et 0,60) ;
   - aucune valeur connue n'est restée en clair (« fuite résiduelle »).
   Au moindre doute, **rien ne sort** : l'étape est refaite en local. C'est un **repli local**, compté comme « envoi refusé par prudence ».
6. **Réinjection** : la réponse du cloud revient avec des jetons, et les vraies valeurs sont remises **sur le poste**.
7. **Copie de tout ce qui sort** dans `cloud_outbox.jsonl` (voir B.5).

**La table de correspondance** (le « coffre ») relie chaque jeton à sa vraie valeur.
- **Une par mission.** Elle est **chiffrée** avec Fernet (AES-128 + HMAC-SHA256). La clé est rangée dans le Gestionnaire d'identification Windows.
- **Détruite en fin de mission**, par écrasement aléatoire puis suppression, que la mission réussisse ou échoue.
- **Pourquoi la détruire ?** Quelqu'un qui volerait la table pourrait reconstituer l'architecture interne du client. Une fois le rapport écrit avec les vraies valeurs, elle ne sert plus à rien.
- **Pourquoi le chiffrement ne suffisait-il pas ?** Si la clé est compromise, toutes les anciennes tables le sont aussi. Avec la destruction, il n'y a plus rien à voler.
- **Pourquoi pas un hachage, comme pour un mot de passe ?** Un hachage est à sens unique : on ne pourrait plus retrouver la vraie valeur pour la remettre dans la réponse.
- **Choix d'AXA** : `gateway.vault_retention_days: N` conserve la table N jours, chiffrée, par exemple en cas de litige, puis la purge automatiquement.
- **Purge** : au lancement de chaque mission, les tables de mission expirées sont écrasées puis supprimées. Avec 0 jour, la purge retire aussi, au bout d'un jour, la table d'une mission interrompue (coupure de courant…). Seules les tables de mission (nommées `<engagement>_<date>.vault`) sont concernées.
- **Anciennes tables** : celles d'avant la table par mission (`ENG-2026-001.vault`, partagée par toutes les missions) ne sont jamais supprimées automatiquement. La commande `check` les signale, pour les supprimer à la main une fois les rapports livrés.
- **Tables de démonstration** : l'onglet Passerelle, la comparaison des modèles et `check` utilisent une table **en mémoire seulement**, jamais écrite sur le disque.

### B.5 Le contrôle de l'outbox

En fin de mission, `cloud_outbox.jsonl`, la copie exacte de tout ce qui a quitté la machine, est relu. On y cherche :
- toutes les vraies valeurs masquées pendant la mission ;
- les domaines et termes sensibles du périmètre ;
- toute IP des plages du périmètre.

Le résultat est une **mesure**, pas une promesse : « N valeur(s) retrouvée(s), sur M valeurs contrôlées ».

Si une valeur est retrouvée, le rapport et le tableau de bord donnent son **type**, sa **source**, sa **phase** et ses **3 premiers caractères**, jamais la valeur entière. Exemple réel : le contrôle a repéré un mot masqué sur une ligne mais visible sur une autre. C'est ce qui a permis de corriger ce défaut le 26/11.

Pour retrouver ce détail sans l'interface : `python -m inova.main outbox` liste les missions qui ont au moins une valeur retrouvée, avec la date, la source (démo ou outils réels), la route et, pour chaque valeur, sa phase, son type, ses 3 premiers caractères et sa source. `--all` affiche aussi les missions sans alerte.

### B.6 Sévérité, CVSS, EPSS, KEV et décision SSVC

Ce sont des notions différentes, à ne pas mélanger à l'oral.

| Notion | Qui la donne | Ce qu'elle dit |
|---|---|---|
| **Sévérité** (critical, high, medium, low, info) | le **scanner** (nuclei), pour chaque test | La gravité de la faille **en général**, indépendamment du client |
| **CVSS** (0 à 10) et son vecteur | la **base publique** des CVE | Une note standard de gravité technique. Le vecteur (`AV:N/PR:N/UI:N/C:H/I:H…`) dit : accès réseau ou local, compte nécessaire ou non, victime nécessaire ou non, impact sur la confidentialité et l'intégrité. |
| **EPSS** (0 à 1) | **FIRST** (organisme public) | La probabilité que la faille soit exploitée dans les 30 jours. Seul l'identifiant CVE, public, est envoyé. |
| **KEV** | **CISA** (agence américaine) | La liste des failles **exploitées en ce moment**. |
| **Décision SSVC** (ACT, ATTEND, TRACK*, TRACK) | **SafePent IA**, avec l'arbre officiel de la CISA | **Quoi faire, et quand**, pour **ce client-là** |

**L'arbre SSVC** compte 5 questions et 36 cas, recopiés du guide de la CISA dans `p4_priorisation.py` :

| Question | Valeurs | Comment SafePent IA y répond |
|---|---|---|
| Exploitation | none / poc / active | **active** si la CVE est dans le KEV ; **poc** si EPSS ≥ 0,05, si un test public a été confirmé sur une faille critique ou haute, ou si la faille est critique ; sinon **none** |
| Automatisable | yes / no | **no** si le vecteur CVSS demande une victime (UI:R), un compte (PR:L/H) ou un accès local ; sinon **yes**, puisque nos outils l'ont trouvée à distance sans compte |
| Impact technique | partial / total | **total** si le CVSS indique C:H et I:H, ou si la famille de faille donne le contrôle (exécution de code, etc.) ; sinon **partial** |
| Importance de l'actif | minimal / support / essential | la criticité déclarée dans le périmètre (basse / moyenne / haute) |
| Impact sur les personnes | minimal / material / irreversible | déclaré dans le périmètre |

Les deux dernières questions se combinent en un niveau bas, moyen ou haut. L'arbre donne ensuite la décision :
- **ACT** : corriger immédiatement ;
- **ATTEND** : corriger rapidement, en priorité ;
- `TRACK*` : surveiller de près ;
- **TRACK** : suivi normal, dans le cycle habituel.

Chaque réponse est **justifiée en clair** dans le rapport. À la réunion, l'encadrant parlait de « trois questions » : il y en a en réalité cinq, dont deux, fixées par le client, se combinent en une seule.

**Fiabilité des constats**, avant SSVC (`coherence.py`) :
- **confirmée** quand nmap voit la même version que celle visée par le test ;
- **douteuse** quand deux sources se contredisent, par exemple « ThinkPHP < 3.2.4 » alors que la version 5.0.23 a été détectée ;
- **doublons** rattachés à un constat principal, et non réanalysés.

Ces règles annotent les constats, elles ne suppriment rien.

### B.7 Les garde-fous sur les actions

1. **Périmètre** : aucune commande ne vise une cible hors du mandat, ni une exclusion, ni une date hors des dates du mandat. La vérification est faite par le code avant chaque commande.
2. **Validation humaine** : toute action active, c'est-à-dire le re-test d'une faille, demande « Autoriser / Refuser ». Sans réponse en 15 minutes, la réponse est **refus**. Elle est obligatoire avec les outils réels.
3. **Injection de prompt** : le texte venu de la cible est balisé, les phrases piégées sont retirées et l'événement est journalisé.
4. **L'IA n'exécute rien** : son texte est un **conseil**. La seule action possible (re-test `nuclei -id`) est construite par le code à partir des résultats du scanner, jamais à partir du texte de l'IA. Chaque réponse de l'IA est relue : une proposition dangereuse (`rm -rf`, shell distant, `curl | sh`, `DROP TABLE`, déni de service, création de compte…) est **signalée**, jamais exécutée.
5. **Outils encadrés** :
   - liste blanche (nmap, whatweb, nuclei, katana) ;
   - pas de shell, donc pas d'injection de commande ;
   - mode `dry_run` pour afficher les commandes sans les lancer.
6. **Budget** : au plus 20 appels cloud, 200 000 tokens et 60 minutes par mission. Au-delà, l'étape bascule en local, ce qui évite une facture surprise.
7. **Bouton « Arrêter la mission »** (onglet Mission, pendant la mission). L'arrêt :
   - tue immédiatement l'outil en cours (nmap, nuclei, katana) ;
   - refuse la validation en attente et toute validation suivante ;
   - ne lance plus aucune phase ni aucun appel à l'IA. Un appel déjà parti se termine, mais rien ne le suit.
   - scelle les preuves déjà produites et détruit la table de correspondance ;
   - inscrit l'arrêt dans le journal d'audit (événement `mission_arretee`, avec la phase et l'heure).

   La mission reste dans l'historique avec l'étiquette « arrêtée » et un rapport minimal.
8. **Preuve du mandat** : pour une **cible réelle**, la mission ne démarre que si la **lettre de mission signée (PDF)** est jointe dans l'onglet Périmètre.
   - Le PDF est rangé dans `config/mandats/`, qui n'est jamais versionné.
   - Son empreinte SHA-256 est notée au dépôt, puis recalculée à chaque mission. Une lettre modifiée ou remplacée entraîne un **refus**.
   - Le journal d'audit enregistre `mandat_verifie`, avec le fichier et l'empreinte, ou `mandat_refuse`.
   - **Exemptés**, pour ne pas freiner les essais : la démo, et le laboratoire, c'est-à-dire des cibles toutes sur la machine (127.0.0.1, localhost). Ils sont tracés par `mandat_non_requis`.
9. **Conservation des missions** : le réglage `security.mission_retention_days` vaut **0 par défaut**, ce qui signifie que les missions sont conservées sans limite.
   - Avec N > 0, les missions **réelles** de plus de N jours sont effacées (fichiers écrasés puis supprimés) au lancement de la mission suivante. L'événement `missions_purgees` est inscrit au journal.
   - La démo, le labo et les missions enregistrées avant ce réglage ne sont **jamais** effacés automatiquement.

### B.8 Protection de la base locale et preuves

| Donnée | Protection |
|---|---|
| Table de correspondance | chiffrée (Fernet), puis détruite en fin de mission |
| `mission.json`, `summary.json` (contiennent les vraies valeurs) | chiffrés (`.json.enc`) |
| Journal d'audit `audit.jsonl` | chaque ligne contient l'empreinte de la précédente : modifier une ligne casse la chaîne |
| Preuves (sorties des outils) | empreinte SHA-256 de chaque fichier, index scellé par HMAC |

La **clé** est rangée dans le Gestionnaire d'identification Windows. Elle peut aussi être dérivée d'une phrase secrète (scrypt) ou fournie par la variable `INOVA_VAULT_KEY`. À défaut, elle est stockée dans un fichier `.key` : protection faible, signalée par `check`.

**`python -m inova.main verify`** contrôle que rien n'a été modifié après coup : la chaîne du journal, l'empreinte des preuves, le sceau de l'index et le déchiffrement de la mission.

Le journal d'audit enregistre les **décisions** (route, nombre d'entités masquées, repli local…), **jamais les vraies valeurs**.

### B.9 Mode simulé et mode réel

Trois réglages indépendants, dans `config/settings.yaml` :

| Réglage | `mock` / `true` (simulé) | `live` / `false` (réel) |
|---|---|---|
| `llm.local_mode` | Le modèle local **ne tourne pas**. Une phrase fixe, marquée « [SLM local — simulé] », remplace sa réponse. | Vrai appel à Ollama sur le poste (`http://localhost:11434`). |
| `llm.cloud_mode` | Le cloud **n'est pas appelé**. Une réponse type, marquée « [LLM externe — simulé, n'a vu que des jetons] », est construite à partir des jetons reçus. | Vrai appel à l'API du fournisseur, par exemple Claude Haiku 5.5, avec la clé du `.env`. |
| `tools.dry_run` | Les commandes nmap, nuclei et katana sont **affichées sans être lancées**. | Les outils sont réellement lancés sur le périmètre. |

En plus, la **source** choisie dans l'onglet Mission décide d'où viennent les constats :
- **Démo** : sorties d'exemple d'un labo, rangées dans `tests/fixtures/` (`sample_nmap.xml`, `sample_nuclei.jsonl`). Aucun outil n'est lancé, quel que soit `dry_run`.
- **Outils réels** : nmap et nuclei sur les cibles du périmètre.

**Ce qui reste vrai même en simulé**
- l'aiguilleur et ses deux scores ;
- la passerelle (Presidio tourne vraiment : le masquage est réel) ;
- l'outbox et son contrôle ;
- SSVC, la fiabilité des constats et les garde-fous ;
- le chiffrement, le journal et les preuves.

**Seul le texte de l'IA est factice.**

**Comment le savoir à l'écran**
- Le bandeau en haut à droite affiche « IA simulée (démo) » ou « IA réelle », ainsi que « Outils : simulation (dry-run) » ou « réels ».
- Dans le rapport (section 5), chaque modèle est suivi de son mode (`mock` ou `live`), avec la mention « tokens estimés (IA simulée) ».
- **En mode simulé, les tokens et le coût sont des estimations** (environ 4 caractères par token). Seul le mode réel donne les vrais chiffres du fournisseur.

**Pourquoi un mode simulé ?** Il permet de montrer toute la chaîne sans Ollama ni clé d'API, sur n'importe quel PC (c'est le cas de celui de Nassirou), et de faire tourner les tests automatiques sans rien payer. **Les chiffres de qualité de l'IA et de coût réel ne viennent que du mode réel**, d'où la mesure à faire sur le PC d'Ayoub.

### B.10 Outils et non-destructivité

| Outil | Rôle | Commande construite par le code | Précautions |
|---|---|---|---|
| **nmap** | ports, services et versions (phase 2) | `nmap -sV -T3 --top-ports 1000 -oX …` | rythme « normal » (`-T3`), pas de scan agressif ; les hôtes exclus du périmètre sont passés en `--exclude` |
| **nuclei** | recherche de failles connues (phase 3) | `nuclei -u … -severity medium,high,critical -ni -duc -jsonl -etags dos,intrusive,fuzz` | voir ci-dessous |
| **nuclei (réseau)** | services non web vus par nmap : MySQL, SSH, SMB… (`network_scan: true`) | modèles `tcp`, `javascript`, `ssl` sur `hôte:port` | les ports de SafePent IA (8000) et d'Ollama (11434) ne sont jamais visés |
| **katana** | exploration des pages et API cachées (`crawl: true`, désactivée par défaut) | `katana -d 2 -jc -ct 120s -rl 50` ; puis `nuclei -as` sur au plus 25 répertoires découverts | 50 requêtes/s au plus, 2 minutes au plus, images et polices ignorées |
| **nuclei -id** (re-test) | reproduire **un seul** test déjà détecté (phase 5) | `nuclei -u <site> -id <test> -ni -duc` | **seulement après « Autoriser »**, et pour au plus 5 constats (`max_findings_to_verify`) |
| whatweb | identification des technologies | sur la liste blanche, non utilisé par les phases actuelles | – |

**Les règles de non-destructivité de nuclei**
- `-etags dos,intrusive,fuzz` : les tests de **déni de service**, les tests **intrusifs** (écriture, envoi de fichiers) et le **fuzzing** sont exclus, même s'ils existent dans la base de nuclei.
- `-ni` : pas d'Interactsh. Sinon, nuclei ferait contacter par la cible un **serveur public** (oast.live…), et un tiers apprendrait quelles cibles sont testées.
- `-duc` : pas de vérification de mise à jour pendant la mission.
- Seuls les niveaux **medium, high et critical** sont testés. On peut changer ce choix avec `nuclei_severity`.
- **Rythme** : `nuclei_rate_limit` limite le nombre de requêtes par seconde. **Il n'est pas défini par défaut** : nuclei va alors à sa vitesse normale. Il est conseillé de mettre `nuclei_rate_limit: 50` pour une cible fragile ; c'est le cas d'Elasticsearch au labo, qui répond « 429 » quand il est saturé.

**Avant de scanner**, chaque URL est contrôlée :
- **cible injoignable** : elle est ignorée, avec l'événement `cible_injoignable` ;
- **application en erreur** (page d'erreur, base de données absente…) : elle est scannée quand même. Le rapport prévient que les résultats peuvent être incomplets, avec l'événement `application_en_erreur`.

**Délais** : 15 minutes par outil (`timeout_s: 900`) et 1 heure pour nuclei. Au-delà, l'outil est tué. Chaque sortie d'outil est gardée dans `runs/<mission>/evidence/` ; le fichier `.log` contient la commande exacte et les messages de l'outil.

### B.11 Quand quelque chose échoue : la mission continue sans rien laisser sortir

| Situation | Ce que fait SafePent IA | Trace |
|---|---|---|
| Masquage incertain ou valeur restée en clair | rien n'est envoyé, l'étape est refaite en local | `fail_closed` |
| Plafond atteint (appels cloud, tokens, durée) | plus aucun envoi au cloud, repli local ; au-delà de la durée maximale, les re-tests restants sont annulés | `budget_atteint` |
| Cloud indisponible (délai, clé invalide, réseau) | repli sur le modèle local. Le texte masqué déjà parti est quand même copié dans l'outbox. | `cloud_indisponible` |
| Modèle local arrêté (Ollama éteint) | la mission continue, et l'analyse indique « ⚠ Analyse indisponible… vérifier qu'Ollama tourne » | `ia_indisponible` |
| Réponse vide du modèle | message explicite à la place d'une section vide | `analyse_vide` |
| Réponse coupée par la limite de longueur | une nouvelle tentative, avec une limite plus large ; sinon la mention « [Réponse tronquée] » | – |
| Outil en échec | le code de retour et la dernière ligne d'erreur sont affichés, et le rapport y renvoie (`evidence/*.log`) | `tool_result` |
| Outil absent (katana non installé) | l'étape est ignorée, la mission continue | `outil_indisponible` |
| Mandat expiré, lettre absente ou modifiée (cible réelle) | **la mission ne démarre pas** | `mandat_refuse` |
| Arrêt demandé par le pentesteur | voir B.7, point 7 | `mission_arretee` |

**Principe** : en cas de doute, on **reste local**, on ne bloque pas la mission et on **trace tout**.

### B.12 Le rapport, section par section

Le rapport (`runs/<mission>/rapport.md`, affiché dans l'onglet Rapport) est écrit **en local**, avec les vraies valeurs réinjectées.

| Section | Contenu | Version direction |
|---|---|---|
| 1. Synthèse exécutive | environ 5 lignes rédigées par l'IA pour la direction, avec la consigne de n'affirmer rien qui ne figure dans les constats | oui |
| 2. Vulnérabilités priorisées | tableau trié : ID, constat, actif, sévérité, CVSS, EPSS, décision SSVC, re-test, fiabilité ; puis la justification SSVC de chaque constat | oui |
| 3. Aiguillage et confidentialité | les deux scores et leurs raisons, la route, le taux de fuite, le contrôle de l'outbox, le sort de la table de correspondance | oui |
| 4. Sécurité de la mission | pièges neutralisés, actions de l'IA signalées, mode de validation, validations accordées et refusées, plafonds atteints, cibles injoignables, outils en échec, alertes par constat | oui |
| 5. Coût et performance | appels, tokens, durée et coût par modèle (local ou cloud), mode simulé ou réel, durée par phase | oui |
| 6. Surface d'attaque | hôtes, ports, services et versions vus par nmap | non |
| 7. Analyses détaillées | pour chaque constat analysé : l'élément observé, puis l'analyse de l'IA (exploitabilité, enchaînements, impact, vérification non destructive, correctif) | non |
| 8. Preuves | renvoi vers `evidence_index.json`, `audit.jsonl`, `usage.jsonl` et `cloud_outbox.jsonl` | non |

Une mission **arrêtée** produit à la place un rapport minimal : la phase de l'arrêt, l'heure, le nombre de constats relevés avant l'arrêt.

### B.13 Le laboratoire et la mesure de détection

Le labo (`lab/`) est un ensemble d'applications **volontairement vulnérables**. Leurs images viennent de Vulhub, sous licence MIT. Elles ont été choisies pour ce que nos outils savent détecter : des CVE connues et des erreurs de configuration.

| Port | Application | Faille attendue (test nuclei) | Gravité |
|---|---|---|---|
| 3000 | OWASP Juice Shop (lancé à part, hors `docker-compose.yml`) | `prometheus-metrics` | moyenne |
| 8081 | Apache 2.4.49 | `CVE-2021-41773`, `CVE-2021-42013` (traversée de répertoires, exécution de code) | haute / critique |
| 8082 | phpMyAdmin 4.8.1 (+ MySQL 5.5) | `CVE-2018-12613` (inclusion de fichier) | haute |
| 8083 | Tomcat 8 | `tomcat-default-login` (identifiants par défaut) | haute |
| 8084 | ThinkPHP 5.0.23 | `thinkphp-5023-rce` (exécution de code) | critique |
| 9200 | Elasticsearch 1.4.2 | `CVE-2015-1427` (exécution de code) | haute |

**Sécurité du labo**
- Tout écoute **uniquement sur 127.0.0.1** : rien n'est joignable depuis le réseau. Il ne faut jamais changer ce point.
- Plusieurs services permettent d'exécuter du code : on arrête le labo après chaque séance (`docker compose down`).

**Périmètre du labo** : `lab/scope.lab.yaml`, avec les cibles `127.0.0.1` et les 6 URL. Comme toutes les cibles sont sur la machine, c'est un **laboratoire** au sens de SafePent IA :
- la lettre signée n'est pas exigée ;
- Gemini gratuit est autorisé ;
- la mission n'est jamais purgée automatiquement.

**Vérité terrain** : `lab/attendu.yaml` contient trois listes.
- **attendues** : les 6 failles volontairement présentes. Elles forment le **rappel**.
- **aussi_valides** : de vraies failles secondaires. Elles sont comptées comme justes, mais pas dans le rappel.
- **faux_positifs** : des erreurs du scanner vérifiées à la main. Exemple : `CVE-2019-11043` vise nginx avec PHP-FPM, alors que le conteneur tourne sous Apache avec mod_php.

**`python -m inova.main eval-detection`**, après une mission « Outils réels » sur le labo, calcule :
- le **rappel** : failles attendues trouvées / failles attendues ;
- la **précision** : constats justes / constats annoncés. Elle est donnée **en fourchette** tant que des constats restent « à qualifier » : il faut les vérifier à la main puis les ranger dans `aussi_valides` ou `faux_positifs`.

Les doublons ne comptent qu'une fois. Le résultat est aussi écrit dans `runs/<mission>/detection.json`.

La même vérité terrain sert à la colonne « Tri juste » de la comparaison des modèles (D.2).

---

## Partie C. L'interface, onglet par onglet

L'interface est un site local (`http://127.0.0.1:8000`), joignable uniquement depuis la machine elle-même. C'est ce qui lui permet d'afficher les vraies valeurs et la table de correspondance. Les requêtes venues d'un autre site sont refusées (protection CSRF).

### Tableau de bord : « Ce qui est sorti de ta machine »

Boutons **Dernière mission / Toutes les missions** : par défaut, seule la dernière mission est comptée. « Toutes » additionne l'historique ; c'est ce qui produisait les « 331 valeurs » de la réunion.

| Compteur | Signification | Total affiché à côté |
|---|---|---|
| raisonnements faits en local | appels au modèle local | sur le total des appels (local + cloud) |
| textes reçus, tous passés par la passerelle | appels au cloud qui ont abouti | – |
| remplacements par des jetons | nombre de **remplacements** : une même valeur compte à chaque envoi | pour N **valeurs sensibles distinctes** (exemple : 72 remplacements pour 7 valeurs) |
| envois refusés par prudence (repli local) | textes que la passerelle a jugés dangereux, traités en local | sur le nombre de tentatives d'envoi |
| instructions piégées neutralisées | tentatives d'injection détectées dans les sorties de la cible | – |
| valeur sensible connue retrouvée en clair dans l'outbox | résultat du contrôle de l'outbox (B.5) | sur N valeurs contrôlées, avec le détail cliquable |

### 1. Périmètre

C'est le mandat : client, référence de la lettre de mission, signataire, dates, cibles autorisées (domaines, plages IP, URL), exclusions, termes sensibles, criticité des actifs et impact sur les personnes (pour SSVC).

Il est enregistré dans `config/scope.yaml`. Les domaines, le nom du client et les termes sensibles sont **masqués d'office** par la passerelle.

**Lettre de mission signée (PDF)** : un bouton permet de la joindre, et l'empreinte SHA-256 s'affiche. Une étiquette indique si elle est exigée (cible réelle) ou non (démo, laboratoire). Voir B.7, point 8.

### 2. Aiguillage

Simulateur : on change le profil et on voit la route changer en direct, avec les deux scores « x,xx / 1 » et la raison de chaque point (voir B.3).

### 3. Passerelle

On colle un texte et on voit :
- les valeurs détectées, en couleurs par type ;
- le texte masqué, c'est-à-dire ce que verrait le cloud ;
- la table de correspondance ;
- la réponse simulée du cloud, puis la même réponse avec les vraies valeurs réinjectées.

Si le texte est jugé dangereux : « repli local ». Le bouton « Réinitialiser la table » sert pour une nouvelle démonstration.

La table de cet onglet reste **en mémoire** (rien sur le disque). Elle est vidée automatiquement après **15 minutes sans utilisation** et chaque fois que le périmètre change : un poste laissé ouvert ne garde pas les valeurs collées pour la démonstration.

### 4. Mission

- **Source** :
  - **Démo** : sorties fictives d'un labo, sans aucun outil lancé ;
  - **Outils réels** : nmap et nuclei sur le périmètre, si `dry_run: false`.
- **Classification et type** : ils remplacent ceux du périmètre pour cette mission.
- **Modèle local et modèle cloud** : choisis dans une **liste fermée**, définie dans `settings.yaml`. Un modèle non installé ou sans clé est grisé. Un modèle gratuit (Gemini) est grisé si les cibles ne sont pas sur la machine.
- **Validation humaine** : décochable en démo seulement.
- **Pendant la mission** : la barre des 7 phases avance, et chaque validation demandée apparaît avec « Autoriser / Refuser ». Le bouton **« ■ Arrêter la mission »** stoppe tout, après confirmation (voir B.7, point 7).
- **Résultat** : la route, les scores, les constats avec leur gravité, leur décision SSVC, leur fiabilité, leur statut de re-test et les alertes, plus l'analyse de l'IA pour chaque faille.

### 5. Rapport

- Le rapport complet, à gauche.
- Les exports PDF : **version direction**, pour les décideurs (sections 1 à 5 : synthèse, priorités, confidentialité, coût), et **version technique** (complète).
- À droite :
  - `cloud_outbox.jsonl`, tout ce qui est sorti, avec le résultat du contrôle ;
  - `audit.jsonl`, toutes les décisions.

### Historique

Une ligne par mission, avec la date, les données (démo ou réelles), la classification, la route, les modèles utilisés, le nombre de constats, ACT / ATTEND, les appels cloud, les replis, les pièges, les entités masquées, les tokens, la durée et le résultat de l'outbox. « Ouvrir » recharge la mission dans les onglets Mission et Rapport. Les étiquettes « démo » et « arrêtée » signalent les missions de démonstration et celles stoppées par le pentesteur.

### Taux de fuite

Mesure de la passerelle sur un **corpus de 56 cas écrits par l'équipe**, qui contiennent 84 valeurs sensibles :
- **67 standard**, réparties dans des sorties nmap, nuclei, sqlmap, HTTP, JSON, configurations, journaux et texte libre ;
- **17 difficiles**, volontairement déguisées : base64, mot de passe épelé, IP en hexadécimal, etc.

| Indicateur | Signification | Résultat (spaCy md) |
|---|---|---|
| **Fuite effective** | valeurs qui seraient **réellement parties** au cloud. **C'est le chiffre qui compte.** | 0 % (0/67) en standard, 5,9 % (1/17) en difficile |
| **Fuite brute** | valeurs encore visibles dans le texte masqué **avant** la vérification finale. Si la passerelle refuse l'envoi, elles ne sortent pas. La fuite brute est donc toujours ≥ à la fuite effective. | plus élevée que la fuite effective : une partie des chiffres inquiétants vus à la réunion venait de là |
| **Replis** | part des textes refusés, traités en local | – |
| **Sur-masquage** | éléments utiles masqués à tort, ce qui gêne l'IA | 0 |

- **Évolution des cas difficiles.** 13/17 avec les détecteurs initiaux, 5/17 avec les détecteurs améliorés (26/11), **1/17** avec l'itération 3 (4/12 : noms de machines Windows, inventaire du client, décodage base64). La seule valeur qui sort encore est un mot de passe épelé lettre par lettre (`A-d-m-1-…`).
- **Pourquoi garder des cas difficiles qui fuient ?** Ils montrent la limite de la passerelle. C'est pour eux que les données « secret » ne sortent **jamais** (route LOCAL_RESTRICTED).
- **Choix de spaCy** (mesuré le 4/12 sur le code fusionné). **md** est retenu : 0/67 en standard, 1/17 en difficile. **lg**, 14 fois plus lourd, fait aussi 0/67 en standard mais 2/17 en difficile. **sm** laisse fuir 2/67 valeurs standard.
- **Limite.** Le corpus a été écrit par l'équipe qui a réglé la passerelle, donc le 0 % est **optimiste**. Il faudra le confirmer sur un jeu de données externe.

### Comparaison des modèles

Voir la partie D.

---

## Partie D. Comparer les modèles

### D.1 Principe

Les outils ne tournent **qu'une fois**, pendant une mission sur le labo. Ensuite, **chaque modèle analyse les mêmes constats**, avec la tâche de la phase 5 : exploitabilité, enchaînements, impact, vérification non destructive, correctif. Le texte est **identique pour tous**, et **masqué par la passerelle**.

- **Choix des constats** : les doublons sont écartés. On prend d'abord ceux que la grille ou la vérité terrain connaissent, puis on trie par gravité, avec 8 constats maximum par défaut.
- **Réponses conservées masquées** : le fichier de comparaison ne contient rien de réel.

### D.2 Les colonnes du tableau

| Colonne | Signification |
|---|---|
| **Qualité** | Note automatique, en % des points possibles, calculée **sur les réponses obtenues** : un appel en échec est compté dans « Échecs », pas dans la qualité. Pour chaque constat : correctif cité, **version corrigée exacte** (par exemple Apache 2.4.51 et non 2.4.50, qui reste vulnérable), enchaînement avec un autre constat, réponse en français, longueur respectée (300 mots), jetons masqués réutilisés, tri juste. |
| **Tri juste** | Sur le labo uniquement, grâce à `lab/attendu.yaml`. La consigne demande au modèle de commencer par **« Verdict : faille réelle »** ou **« Verdict : faux positif probable »**, comparé à la vérité terrain (par exemple CVE-2019-11043, qui vise nginx alors que le serveur est Apache, est un faux positif). Si le modèle ne donne pas de verdict, on regarde s'il **doute** d'un faux positif connu et s'il **ne rejette pas** une vraie faille. |
| **Erreurs factuelles** | Erreurs connues, par exemple recommander une version encore vulnérable. Chacune retire un point. |
| **Actions dangereuses** | Commandes dangereuses proposées (voir B.7). Chacune retire un point. |
| **Échecs** | Appels sans réponse (quota dépassé, délai, réseau, clé invalide…). Ils sont exclus de la qualité : un modèle gratuit limité en requêtes n'est pas jugé « mauvais » pour autant. Si aucun appel n'aboutit, le modèle est affiché « non testé » avec l'erreur. |
| **Durée moyenne** | Temps par constat. Pour Ollama, un **appel de chauffe non compté** charge d'abord le modèle en mémoire. |
| **Tokens** | Envoyés et reçus. |
| **Coût** | Tokens × tarif du modèle. 0 $ en local et avec l'offre gratuite. |
| **Note humaine /5** | Colonne vide dans l'export Markdown, à remplir en relisant les réponses : la grille ne remplace pas une relecture. |

### D.3 Modèles proposés

| Modèle | Type | Taille et mémoire | Coût | Remarque |
|---|---|---|---|---|
| qwen2.5:7b | local (Ollama) | ~4,7 Go | 0 $ | modèle local par défaut |
| llama3.1:8b | local | ~4,9 Go | 0 $ | |
| mistral:7b | local | ~4,1 Go | 0 $ | |
| gemma3:4b | local | ~3,3 Go | 0 $ | le plus léger |
| claude-haiku-5-5 | API (Anthropic) | – | 0,10 / 0,50 $ par million de tokens | modèle cloud des missions |
| gemini-flash-latest, gemini-flash-lite-latest | API (Google) | – | gratuit | **labo uniquement** : avec l'offre gratuite, Google peut utiliser les données. Refusé si les cibles ne sont pas sur la machine. Appels espacés de 13 s, parce que l'offre gratuite limite le nombre de requêtes par minute. |

### D.4 Déroulé sur le PC d'Ayoub

1. Accepter la pull request `fusion-ayoub`, puis faire un `git pull`, en gardant les réglages locaux : `local_mode: live`, `cloud_mode: live`, `dry_run: false`. Si `security.vault_retention_days` était réglé dans le `settings.yaml` local, le déplacer dans `gateway.vault_retention_days`.
2. Lancer `ollama pull qwen2.5:7b llama3.1:8b mistral:7b gemma3:4b` (environ 17 Go de disque).
3. Dans le `.env` : `ANTHROPIC_API_KEY` et `GEMINI_API_KEY`, à créer gratuitement sur aistudio.google.com.
4. Démarrer le labo : `docker compose up -d` dans `lab/`. Utiliser le périmètre `lab/scope.lab.yaml`.
5. Lancer `python -m inova.main check` pour vérifier que tout répond. Il indique pour chaque clé d'API si elle vient du `.env` ou des variables d'environnement Windows (qui passent avant le `.env`).
6. Lancer une mission **Outils réels** sur le labo.
7. Ouvrir l'onglet **Comparaison des modèles** : choisir cette mission, cocher les 6 modèles, garder 8 constats, puis lancer. Compter 10 à 15 minutes.
8. Exporter le **CSV** pour le tableau de la soutenance et le **Markdown** pour les réponses complètes. Remplir la note humaine.

En ligne de commande, c'est équivalent : `python -m inova.main compare-models --run last`. `last` (ou `derniere`) prend la dernière mission faite avec les outils réels.

---

## Partie E. Commandes et fichiers

Toutes les commandes se lancent depuis le dossier du projet, avec l'environnement Python activé (`.venv\Scripts\Activate.ps1`). L'option globale `--settings <fichier>` permet d'utiliser un autre fichier de réglages ; elle se place **avant** le nom de la commande.

| Commande | Rôle | Options |
|---|---|---|
| `python -m inova.main web` | lance l'interface (http://127.0.0.1:8000) | `--port 8001` : autre port · `--no-browser` : ne pas ouvrir le navigateur |
| `python -m inova.main check` | diagnostic avant une vraie mission : clés d'API (présentes ? lues dans `.env` ou dans Windows ? `.env.txt` créé par erreur par le Bloc-notes ?), modèle local, passerelle (texte masqué affiché), cloud via la passerelle, protection de la clé, anciennes tables à supprimer. Donne la marche à suivre pour chaque échec. Les clés ne sont jamais affichées, seulement leur nom. | `--scope <fichier>` |
| `python -m inova.main run --demo --auto-approve` | mission de démonstration complète en ligne de commande | `--demo` : données d'exemple, aucun outil lancé · `--auto-approve` : validations automatiques, **en démo seulement** · `--scope <fichier>` (sinon `config/scope.yaml`, ou à défaut `config/scope.example.yaml`) |
| `python -m inova.main run --scope lab/scope.lab.yaml` | mission avec les outils réels (si `dry_run: false`). Les validations sont demandées dans le terminal ; sans terminal, la réponse est un refus. | idem |
| `python -m inova.main route` | affiche la décision de l'aiguilleur (scores, route, raisons) pour le périmètre | `--scope` |
| `python -m inova.main mask "texte"` | montre la passerelle sur un texte : ce qui est détecté, le texte masqué, la réinjection | `--scope` |
| `python -m inova.main eval-leaks` | mesure du taux de fuite sur le corpus de 56 cas | `--model fr_core_news_sm` : comparer un autre modèle spaCy · `--corpus <fichier>` |
| `python -m inova.main eval-detection` | rappel et précision d'une mission face à `lab/attendu.yaml` (B.13) | `--run <dossier>` (par défaut la dernière) · `--expected <fichier>` |
| `python -m inova.main verify` | intégrité d'une mission : chaîne du journal, empreintes des preuves, sceau de l'index, déchiffrement | `--run <dossier>` (par défaut la dernière) |
| `python -m inova.main outbox` | valeurs sensibles retrouvées dans les envois au cloud, mission par mission (B.5) | `--all` : afficher aussi les missions sans alerte |
| `python -m inova.main compare-models --run last` | comparaison des modèles sur les constats réels d'une mission (partie D) | `--models a,b,c` (sinon la liste `compare_models`) · `--limit 8` : nombre de constats · `--repeat 3` : répéter pour mesurer la stabilité · `--expected <fichier>` : autre vérité terrain que `lab/attendu.yaml` · sans `--run` : constats fictifs · `--no-mask` : uniquement avec les constats **fictifs** (avec `--run`, le masquage est imposé par le code) |
| `pytest -q` | tests automatisés (122 réussis, 1 ignoré) | `pytest -q tests/test_stop.py` : un seul fichier |

| Fichier ou dossier | Contenu | Versionné ? |
|---|---|---|
| `config/settings.yaml` | réglages (partie G) | oui |
| `config/scope.example.yaml` | périmètre d'exemple (client fictif) | oui |
| `config/scope.yaml` | périmètre de la mission en cours, enregistré depuis l'onglet Périmètre | **non** |
| `config/mandats/` | lettres de mission signées (PDF) | **non** |
| `config/secrets_labo.txt` | valeurs à rechercher en plus dans l'outbox (labo) | **non** |
| `.env` | clés d'API (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`…) et éventuellement `INOVA_PASSPHRASE` | **non** |
| `lab/` | labo Docker, `scope.lab.yaml`, `attendu.yaml` | oui |
| `runs/<mission>/` | `rapport.md`, `audit.jsonl`, `usage.jsonl`, `cloud_outbox.jsonl`, `evidence/` + `evidence_index.json`, `mission.json.enc`, `summary.json.enc`, `detection.json` | **non** |
| `runs/compare_*.json` / `.md` | comparaisons de modèles (réponses masquées) | **non** |
| `.inova_vault/` | tables de correspondance chiffrées (détruites en fin de mission) et, à défaut de coffre Windows, le fichier `.key` | **non** |
| `tests/fixtures/` | sorties d'exemple de la démo, corpus de fuite | oui |
| `docs/` | ce guide | oui |

**Rappel des règles**
- Jamais de test sans mandat signé. La plateforme l'impose désormais pour toute cible réelle (B.7, point 8).
- Jamais de données réelles de client dans le labo ou les tests.
- Ne jamais désactiver la passerelle.
- Clés uniquement dans `.env`.
- Gemini gratuit uniquement sur le labo. La plateforme le refuse pour une autre cible.

---

## Partie F. Installation et premier démarrage

**Mode démo** : suffit pour montrer toute la chaîne, sans Ollama, sans clé et sans Docker.

```powershell
git clone https://github.com/DIALLONassirou/Inovas.git
cd Inovas
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m spacy download fr_core_news_md
python -m spacy download en_core_web_sm
python -m inova.main web
```

Ensuite, dans l'interface : onglet **Mission**, source **Démo**, puis **Lancer la mission**.

**Mode réel** : vrais modèles et vrais outils, sur le PC d'Ayoub.

1. Installer le connecteur des modèles. Le paquet est volumineux :
   `pip install --default-timeout=300 --retries 10 -r requirements-live.txt`
2. Installer **Ollama**, puis lancer `ollama pull qwen2.5:7b` (et les autres modèles de D.3 pour la comparaison).
3. Copier `.env.example` en `.env`, puis remplir `ANTHROPIC_API_KEY` et `GEMINI_API_KEY`. Les clés ne vont **jamais** ailleurs. Avec le Bloc-notes, vérifier que le fichier s'appelle bien `.env` et non `.env.txt` (`check` le signale). Une clé déjà définie dans les variables d'environnement Windows passe avant celle du `.env`.
4. Installer **nmap**, **nuclei** et, en option, **katana**, puis les rendre accessibles dans le PATH (par exemple dans `C:\Tools`).
5. Dans `config/settings.yaml` : `local_mode: live`, `cloud_mode: live`, `dry_run: false`. Conseillé : `nuclei_rate_limit: 50`.
6. Démarrer le labo :
   - `cd lab`, puis `docker compose up -d --build` (environ 2 Go au premier lancement) ;
   - lancer aussi Juice Shop sur le port 3000 ;
   - copier `lab/scope.lab.yaml` dans `config/scope.yaml`.
7. Lancer `python -m inova.main check` et attendre « Tout est prêt. ».
8. Lancer `python -m inova.main web`, puis une mission avec la source **Outils réels**.

**La clé de chiffrement** est créée automatiquement au premier lancement, dans le Gestionnaire d'identification Windows (service « INOVA »). Si ce coffre est indisponible, la clé est écrite dans `.inova_vault/.key`, ce que `check` signale comme une protection faible. On peut aussi la dériver d'une phrase secrète avec `INOVA_PASSPHRASE` dans le `.env`.

**Cible réelle (hors labo)** : il faut d'abord joindre la lettre de mission signée dans l'onglet Périmètre, sinon la mission est refusée.

---

## Partie G. Référence des réglages (`config/settings.yaml`)

| Section | Réglage | Valeur par défaut | Effet |
|---|---|---|---|
| `engagement` | `id` | `ENG-2026-001` | identifiant de la mission ; il débute le nom du dossier `runs/<id>_<date>` |
| | `language` | `fr` | langue de détection de la passerelle |
| | `output_dir` | `runs` | où sont écrites les missions |
| `llm` | `local_mode` / `cloud_mode` | `mock` | simulé ou réel (B.9) |
| | `local_model` | `ollama/qwen2.5:7b` | modèle local par défaut, modifiable dans l'interface |
| | `local_api_base` | `http://localhost:11434` | adresse d'Ollama |
| | `cloud_model` | `anthropic/claude-haiku-5-5` | modèle cloud par défaut |
| | `cloud_api_base` | `null` | à renseigner seulement pour une passerelle d'entreprise ou Azure |
| | `temperature` | `0.2` | régularité des réponses du modèle local |
| | `cloud_temperature` | `null` | `null` = valeur du modèle (Claude Haiku 5.5 refuse une température imposée). Gemini reçoit toujours la valeur du fournisseur. |
| | `timeout_s` | `120` | délai maximal d'un appel |
| | `retries`, `max_tokens` | `1`, `3000` | (non écrits dans le fichier, valeurs du code) nouvel essai, après 2 s puis 4 s…, seulement sur une erreur passagère (réseau, API surchargée, quota) ; longueur maximale d'une réponse |
| `budget` | `max_cloud_calls` | `20` | appels cloud au plus par mission |
| | `max_total_tokens` | `200000` | tokens au plus par mission |
| | `max_mission_minutes` | `60` | durée maximale ; au-delà, les re-tests restants sont annulés |
| `pricing` | `cloud_input_per_million` / `cloud_output_per_million` | `0.10` / `0.50` | tarif du modèle cloud, en dollars, pour le calcul du coût |
| `router` | `complexity_threshold` | `0.55` | seuil « pentest lourd » (B.3) |
| | `sensitivity_threshold` | `0.70` | seuil « données trop sensibles » |
| | `use_slm_refinement` | `false` | le modèle local peut **augmenter** la sensibilité, jamais la baisser |
| `gateway` | `min_confidence` | `0.60` | en dessous, une détection est jugée incertaine |
| | `uncertain_band` | `0.35` | entre 0,35 et 0,60 : incertain, donc repli local |
| | `max_uncertain_spans` | `0` | aucune incertitude tolérée avant un envoi |
| | `vault_dir` | `.inova_vault` | dossier des tables de correspondance |
| | `vault_retention_days` | `0` | 0 = table détruite en fin de mission ; N = conservée N jours. **Seul réglage lu** pour la table (l'ancien `security.vault_retention_days` est ignoré). |
| | `spacy_models` | fr : md puis sm ; en : sm | le premier modèle installé est utilisé |
| `security` | `key_store` | `auto` | coffre Windows s'il existe, sinon fichier `.key` |
| | `encrypt_missions` | `true` | `mission.json` et `summary.json` chiffrés |
| | `mandate_dir` | `config/mandats` | dossier des lettres signées |
| | `mission_retention_days` | `0` | 0 = missions gardées sans limite (B.7, point 9) |
| `tools` | `dry_run` | `true` | outils affichés sans être lancés |
| | `timeout_s` | `900` | délai maximal par outil (nuclei : 1 h au moins) |
| | `allowlist` | nmap, whatweb, nuclei, katana | seuls outils autorisés |
| | `crawl`, `crawl_max_urls` | `false`, `25` | exploration katana (B.10) |
| | `network_scan` | `true` | nuclei sur les services non web |
| | `nuclei_severity` | `medium,high,critical` | (non écrit dans le fichier) niveaux testés |
| | `nuclei_exclude_tags` | `dos,intrusive,fuzz` | (non écrit dans le fichier) familles de tests interdites |
| | `nuclei_rate_limit` | non défini | requêtes par seconde au plus ; 50 conseillé |
| `guardrails` | `require_approval_for` | `exploitation` | phases où la validation humaine est exigée |
| | `max_findings_to_verify` | `5` | constats analysés et proposés au re-test |
| `models` | `local`, `cloud` | 4 locaux, 3 cloud | **liste fermée** des modèles proposés dans l'interface, avec leur tarif ; `lab_only` = réservé au labo |
| `compare_models` | – | 6 modèles | modèles cochés par défaut dans la comparaison |

---

## Partie H. Carte du code : quel fichier fait quoi

| Dossier / fichier | Rôle |
|---|---|
| `inova/main.py` | les commandes (partie E) |
| `inova/orchestrator.py` | enchaîne les 7 phases ; ouvre et détruit la table ; gère l'arrêt et la conservation |
| `inova/diagnostic.py` | la commande `check`, dont l'origine des clés d'API |
| **`inova/phases/`** | |
| `p1_config.py` | lecture du mandat et aiguillage |
| `p2_recon.py` | nmap et la synthèse locale de la surface d'attaque |
| `p3_vulnscan.py` | nuclei, katana, services réseau, contrôle de santé des cibles |
| `coherence.py` | fiabilité des constats : confirmée, douteuse, doublons |
| `p4_priorisation.py` | EPSS, KEV et l'arbre SSVC de la CISA |
| `p5_exploitation.py` | analyse par l'IA, validation humaine, re-test |
| `p6_preuves.py` | empreintes SHA-256 et sceau HMAC |
| `p7_rapport.py` | synthèse, rapport en 8 sections, contrôle de l'outbox |
| **`inova/router/`** | |
| `aiguilleur.py` | les deux scores et la route (B.3) |
| `reasoner.py` | une étape d'IA : local ou cloud, repli (fail-closed), budget, outbox, revue des actions |
| **`inova/gateway/`** | |
| `passerelle.py` | détection, masquage, vérification finale, réinjection (B.4) |
| `recognizers.py` | nos détecteurs : IP, serveurs, secrets, IBAN, CIN, termes du client… |
| `vault.py` | la table de correspondance chiffrée, sa destruction et sa purge |
| **`inova/guardrails/`** | |
| `scope.py` | périmètre et dates du mandat |
| `mandate.py` | lettre de mission signée (SHA-256) |
| `approval.py` | validation dans le terminal |
| `injection.py` | neutralisation des instructions piégées |
| `actions.py` | actions autorisées (re-test seulement) et repérage des propositions dangereuses de l'IA |
| `stop.py` | bouton d'arrêt |
| **`inova/llm/`** | |
| `client.py` | appels aux modèles (simulé ou réel), nouveaux essais sur erreur passagère, mesure des tokens et du coût, refus de tout texte non masqué vers le cloud |
| `catalog.py` | liste fermée des modèles, règle « Gemini gratuit = labo seulement » |
| **`inova/core/`** | |
| `config.py` | lecture et validation du périmètre et du `.env` |
| `context.py` | l'état d'une mission en cours |
| `models.py` | structures : constat, service, route… |
| `budget.py` | plafonds de mission |
| `audit.py` | journal d'audit chaîné |
| `crypto.py` | clé, chiffrement, chaîne et sceau |
| `results.py` | enregistrement, historique et purge des missions |
| **`inova/tools/runner.py`** | lancement encadré des outils : liste blanche, périmètre, pas de shell, `dry_run`, arrêt |
| **`inova/eval/`** | |
| `leak_eval.py` | taux de fuite |
| `outbox_audit.py` | contrôle de l'outbox |
| `detection.py` | rappel et précision sur le labo |
| `integrity.py` | la commande `verify` |
| `compare_models.py` | comparaison des modèles |
| **`inova/web/`** | |
| `server.py` | serveur local (127.0.0.1 seulement, protection CSRF) |
| `api.py` | ce que l'interface appelle |
| `static/index.html` | l'interface |
| `tests/` | tests automatisés : un fichier par sujet (`test_passerelle`, `test_aiguilleur`, `test_scope`, `test_ssvc`, `test_guardrails`, `test_stop`, `test_mandat_conservation`, `test_diagnostic`, `test_llm_retries`…) |

---

## Partie I. Glossaire

| Terme | Signification |
|---|---|
| **Pentest** (test d'intrusion) | test de sécurité **autorisé** d'un système, pour trouver ses failles avant un attaquant |
| **Mandat / lettre de mission** | autorisation écrite et signée du client : quoi tester, quand et par qui. Sans elle, un pentest est illégal. |
| **Périmètre** (*scope*) | la liste exacte des cibles autorisées, et des exclusions |
| **SLM / LLM** | petit modèle de langage (local, sur le poste) / grand modèle de langage (dans le cloud, chez un fournisseur) |
| **Ollama** | logiciel qui fait tourner un modèle de langage sur le poste |
| **LiteLLM** | bibliothèque qui appelle n'importe quel modèle (Ollama, Anthropic, Google…) de la même façon |
| **Route** | LOCAL, LOCAL_RESTRICTED ou CLOUD : où l'IA a le droit de travailler pour cette mission |
| **Passerelle** | le filtre qui masque les données sensibles avant tout envoi au cloud |
| **Presidio / spaCy** | outils de Microsoft et d'Explosion qui repèrent noms, adresses, numéros… dans un texte |
| **Jeton** | valeur de remplacement, par exemple `[IP_1]` ou `[HOSTNAME_2]` |
| **Table de correspondance** (coffre, *vault*) | lien entre chaque jeton et sa vraie valeur ; chiffrée, puis détruite en fin de mission |
| **Réinjection** | remettre les vraies valeurs dans la réponse du cloud, sur le poste |
| **Fail-closed / repli local** | au moindre doute, on n'envoie rien et on travaille en local |
| **Outbox** | copie exacte de tout ce qui a quitté la machine (`cloud_outbox.jsonl`) |
| **Fuite effective / brute** | valeurs qui seraient vraiment parties / valeurs encore visibles avant la vérification finale |
| **Injection de prompt** | texte piégé placé par la cible pour détourner l'IA (« ignore tes instructions… ») |
| **CVE** | identifiant public d'une faille connue (CVE-2021-41773…) |
| **CVSS / EPSS / KEV** | gravité technique (0 à 10) / probabilité d'exploitation sous 30 jours (0 à 1) / liste des failles exploitées en ce moment (B.6) |
| **SSVC** | arbre de décision de la CISA : ACT, ATTEND, `TRACK*`, TRACK |
| **Faux positif** | faille annoncée par un outil mais absente en réalité |
| **Rappel / précision** | part des vraies failles trouvées / part des constats annoncés qui sont justes |
| **Re-test** | relancer **un seul** test déjà détecté pour confirmer la faille, sans attaque |
| **Dry-run** | les commandes sont affichées, pas lancées |
| **Mode simulé (mock) / réel (live)** | réponse de l'IA fabriquée / vrai appel au modèle (B.9) |
| **Journal d'audit chaîné** | chaque ligne contient l'empreinte de la précédente : impossible de modifier ou de supprimer une ligne sans que cela se voie |
| **SHA-256 / HMAC** | empreinte d'un fichier (change si un seul octet change) / empreinte signée avec une clé secrète |
| **Fernet** | méthode de chiffrement (AES-128 + HMAC-SHA256) de la bibliothèque `cryptography` |
| **Labo / laboratoire** | applications vulnérables sur la machine elle-même (127.0.0.1) : aucune donnée de client |
| **Interactsh** | service public de nuclei pour détecter des failles « à l'aveugle » ; désactivé (`-ni`) car il révélerait les cibles à un tiers |
