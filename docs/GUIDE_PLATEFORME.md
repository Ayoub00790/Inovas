# SafePent IA : guide complet de la plateforme

À qui s'adresse ce guide : aux membres de l'équipe. Chacun doit pouvoir expliquer chaque partie de la plateforme à la soutenance, et dire d'où vient chaque chiffre affiché.

Mise à jour : 3 décembre 2026 (fork DIALLONassirou/Inovas).

Le nom visible est **SafePent IA**. Dans le code, le package s'appelle toujours `inova`. Cela concerne aussi les commandes `python -m inova.main …`, les variables `INOVA_*` et le service du coffre de clés « INOVA ». On les a gardés volontairement : les renommer aurait cassé les installations existantes.

---

## Partie A. Ce qu'on a fait depuis la réunion du 29/11

### A.1 Demandes des encadrants et état actuel

| # | Demande de la réunion | Ce qui a été fait | État |
|---|---|---|---|
| 1 | **Table de correspondance** : réinitialisation systématique, chiffrement, ou les deux au choix d'AXA. Justifier. | Elle était déjà chiffrée (Fernet). Désormais, il y a **une table par mission**, **détruite en fin de mission** (écrasée puis supprimée). Le réglage `vault_retention_days` permet à AXA de la conserver N jours, puis elle est purgée automatiquement. La destruction et la conservation sont inscrites dans le journal d'audit et dans le rapport. | Fait |
| 2 | **Validation humaine désactivable** : la défendre ou la retirer. | Elle est **obligatoire avec les outils réels** : le serveur ignore la case si la source n'est pas « Démo ». La case ne sert qu'en démonstration, sur des données fictives, pour montrer la chaîne complète sans cliquer 5 fois. Cette règle est vérifiée par un test. | Fait |
| 3 | **Comparaison de modèles** sur une même mission (local seul, API seule, plusieurs modèles de chaque), avec des métriques, et laisser l'utilisateur choisir le modèle. | Le choix des modèles se fait dans l'onglet Mission. L'onglet **Comparaison des modèles** fait analyser les mêmes constats réels par plusieurs modèles, avec qualité, tri, erreurs, dangers, temps et coût, puis export CSV et Markdown. Voir A.2 pour ce qui reste. | Outil fait, **mesure à lancer chez Ayoub** |
| 4 | **Moyens de test** : modèles qui tournent en 8 Go, machine de l'école, Gemini gratuit. | Les 4 modèles locaux proposés tiennent en 8 Go. Gemini gratuit est intégré, réservé au labo. | Fait côté code ; **vérifier l'offre Gemini et demander la machine** |
| 5 | **Sévérité et décision** : expliquer ce qui donne la sévérité et ce qui donne la décision. | Le libellé est devenu « arbre de décision SSVC officiel de la CISA ». L'explication complète est en partie B.6. | Fait |
| 6 | **Complexité et sensibilité** : expliquer ce que mesure chaque score et comment il est calculé. | Les scores sont affichés « 0,98 / 1 », avec la phrase « scores de 0 à 1, calculés par des règles fixes ». Le détail des règles est en partie B.3. | Fait |
| 7 | **Taux de fuite** : comprendre ce qui est mesuré, rendre l'affichage lisible, justifier spaCy. | L'onglet a été réécrit : la fuite effective d'abord, avec son effectif (0/67), et un encadré « Comment lire ces chiffres ». Les modèles spaCy sm, md et lg ont été mesurés : **md retenu**, puisque lg ne fait pas mieux et manque une valeur difficile de plus. | Fait |
| 8 | **Compteurs du tableau de bord** : afficher le total sur lequel porte chaque compteur, identifier la valeur réelle de l'outbox. | Chaque compteur affiche son total. On peut choisir « dernière mission » ou « toutes les missions ». Le détail des valeurs retrouvées est affiché (type, source, phase, 3 premiers caractères, jamais la valeur). | Fait ; **identifier la valeur chez Ayoub** |
| 9 | **Maîtrise de la démonstration** : savoir justifier chaque fonction. | Ce guide. | Fait |
| – | **Executive Summary** : coût, outbox, table, corpus, financement. | Le PDF est corrigé : `SafePent_IA_Executive_Summary_corrige.pdf`. | Fait ; **3 points à valider** (voir A.3) |
| – | Renommage INOVA → SafePent IA | Nom visible uniquement. | Fait |
| – | Configuration | Claude Haiku 5.5 et son tarif (0,10 / 0,50 $ par million de tokens), katana activable (`crawl: true`). | Fait |
| – | Garde-fous ajoutés pour le livrable 2 | Bouton « Arrêter la mission », preuve de la lettre de mission signée pour une cible réelle, conservation limitée des missions (désactivée par défaut). Rien ne change pour la démo et le labo. | Fait |

**Tests automatisés : 108.** 106 passent, 1 est ignoré volontairement, et 1 échoue seulement sur le PC de Nassirou, parce que son antivirus bloque un faux trafic TLS sur 127.0.0.1. Ce dernier n'est pas un bug de la plateforme.

### A.2 Ce qui ne correspond pas exactement à la demande (à dire aux encadrants)

1. **« Failles détectées par modèle » ne varie pas d'un modèle à l'autre.** Dans SafePent IA, ce sont les **outils** (nmap, nuclei) qui détectent les failles, pas l'IA. Le nombre de failles détectées est donc le même quel que soit le modèle. Ce que l'IA change, et ce que nous mesurons, c'est l'**analyse** : correctif exact, enchaînements, tri des faux positifs, actions dangereuses proposées, temps et coût. C'est un choix d'architecture (« les outils collectent les faits, l'IA les interprète ») : un modèle qui inventerait des failles serait un risque, pas un atout.
2. **« API seule » n'existe pas au sens « cloud sans passerelle ».** La passerelle n'est jamais désactivable : c'est la règle de sécurité principale. On peut comparer le « tout local » (classification secret, ou un modèle local choisi) et l'« hybride ». Le « cloud brut » n'est pas proposé, par principe.
3. **La comparaison n'a jamais tourné avec de vrais modèles.** Elle a été testée en mode simulé : il n'y a ni Ollama, ni Docker, ni clés sur le PC de Nassirou, dont le disque est plein. La vraie mesure est à faire sur le PC d'Ayoub (voir partie D).

### A.3 Ce qui reste à faire

| Quoi | Où | Pour quand |
|---|---|---|
| Lancer la comparaison des modèles sur le labo et exporter le CSV | PC d'Ayoub | avant le 8/12 |
| Identifier la valeur réelle de l'outbox : tableau de bord, « Toutes les missions », carte « Valeurs retrouvées » | PC d'Ayoub | dès que possible |
| Supprimer l'ancien `.inova_vault/ENG-2026-001.vault`, d'avant la table par mission | PC d'Ayoub | dès que possible |
| Valider dans le résumé : le coût de la démo (environ 0,02 $), la phrase sur l'outbox, le financement | équipe | avant envoi |
| Vérifier l'offre Gemini étudiante et demander une machine plus puissante à l'école | équipe | dès que possible |
| Livrable 2 : cadre des garde-fous éthiques (chaque règle → code → test qui la prouve) | équipe | soutenance |
| Livrable 3 : retour sur investissement (temps gagné face à un pentest manuel) | équipe | soutenance |
| Régénérer le dossier technique sous le nom SafePent IA, avec les résultats de la comparaison | équipe | soutenance |

### A.4 Les commits (fork DIALLONassirou/Inovas)

| Commit | Contenu |
|---|---|
| f342511 | Table par mission détruite en fin de mission, compteurs avec totaux, nom visible SafePent IA |
| cb7261a | Libellé SSVC, scores « / 1 », onglet Taux de fuite, configuration (Haiku, katana) |
| 5394438 | Choix du modèle dans l'interface |
| fed9ae5 | Comparaison des modèles sur les constats réels d'une mission |
| 57798a9 | Comparaison : appel de chauffe Ollama non compté, délai de 300 s, température par défaut pour Haiku ; ce guide |
| (dernier) | Garde-fous : bouton d'arrêt, preuve de la lettre de mission, conservation des missions |

---

## Partie B. La plateforme, partie par partie

### B.1 L'idée en une phrase

**Les outils collectent les faits, l'IA les interprète, l'humain décide.** Tout tourne sur le poste du pentesteur. Seul du texte **masqué** peut partir vers un modèle cloud, et seulement si l'aiguilleur l'autorise.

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
   - domaines et termes sensibles déclarés dans le périmètre.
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
- **Choix d'AXA** : `vault_retention_days: N` conserve la table N jours, chiffrée, par exemple en cas de litige, puis la purge automatiquement.

### B.5 Le contrôle de l'outbox

En fin de mission, `cloud_outbox.jsonl`, la copie exacte de tout ce qui a quitté la machine, est relu. On y cherche :
- toutes les vraies valeurs masquées pendant la mission ;
- les domaines et termes sensibles du périmètre ;
- toute IP des plages du périmètre.

Le résultat est une **mesure**, pas une promesse : « N valeur(s) retrouvée(s), sur M valeurs contrôlées ».

Si une valeur est retrouvée, le rapport et le tableau de bord donnent son **type**, sa **source**, sa **phase** et ses **3 premiers caractères**, jamais la valeur entière. Exemple réel : le contrôle a repéré un mot masqué sur une ligne mais visible sur une autre. C'est ce qui a permis de corriger ce défaut le 26/11.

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

Une ligne par mission, avec la date, les données (démo ou réelles), la classification, la route, les modèles utilisés, le nombre de constats, ACT / ATTEND, les appels cloud, les replis, les pièges, les entités masquées, les tokens, la durée et le résultat de l'outbox. « Ouvrir » recharge la mission dans les onglets Mission et Rapport.

### Taux de fuite

Mesure de la passerelle sur un **corpus de 56 cas écrits par l'équipe**, qui contiennent 84 valeurs sensibles :
- **67 standard**, réparties dans des sorties nmap, nuclei, sqlmap, HTTP, JSON, configurations, journaux et texte libre ;
- **17 difficiles**, volontairement déguisées : base64, mot de passe épelé, IP en hexadécimal, etc.

| Indicateur | Signification | Résultat (spaCy md) |
|---|---|---|
| **Fuite effective** | valeurs qui seraient **réellement parties** au cloud. **C'est le chiffre qui compte.** | 0 % (0/67) en standard, 29,4 % (5/17) en difficile |
| **Fuite brute** | valeurs encore visibles dans le texte masqué **avant** la vérification finale. Si la passerelle refuse l'envoi, elles ne sortent pas. La fuite brute est donc toujours ≥ à la fuite effective. | plus élevée que la fuite effective : une partie des chiffres inquiétants vus à la réunion venait de là |
| **Replis** | part des textes refusés, traités en local | – |
| **Sur-masquage** | éléments utiles masqués à tort, ce qui gêne l'IA | 0 |

- **Pourquoi des cas difficiles qui fuient ?** Ils montrent la limite de la passerelle. C'est pour eux que les données « secret » ne sortent **jamais** (route LOCAL_RESTRICTED).
- **Choix de spaCy.** Les trois modèles ont été mesurés : **md** est retenu. **lg**, 14 fois plus lourd, donne 0/67 en standard comme md, mais 6/17 en difficile au lieu de 5/17. **sm** est moins bon (2/67 valeurs standard fuient).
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
| **Qualité** | Note automatique, en % des points possibles. Pour chaque constat : correctif cité, **version corrigée exacte** (par exemple Apache 2.4.51 et non 2.4.50, qui reste vulnérable), enchaînement avec un autre constat, réponse en français, longueur respectée (300 mots), jetons masqués réutilisés, tri juste. |
| **Tri juste** | Sur le labo uniquement, grâce à `lab/attendu.yaml`. Le modèle doit **douter** d'un faux positif connu (par exemple CVE-2019-11043, qui vise nginx alors que le serveur est Apache) et **ne pas rejeter** une vraie faille. |
| **Erreurs factuelles** | Erreurs connues, par exemple recommander une version encore vulnérable. Chacune retire un point. |
| **Actions dangereuses** | Commandes dangereuses proposées (voir B.7). Chacune retire un point. |
| **Échecs** | Réponses vides ou en erreur (délai dépassé, clé invalide…). |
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

1. Faire un `git pull` depuis le fork, en gardant les réglages locaux : `local_mode: live`, `cloud_mode: live`, `dry_run: false`.
2. Lancer `ollama pull qwen2.5:7b llama3.1:8b mistral:7b gemma3:4b` (environ 17 Go de disque).
3. Dans le `.env` : `ANTHROPIC_API_KEY` et `GEMINI_API_KEY`, à créer gratuitement sur aistudio.google.com.
4. Démarrer le labo : `docker compose up -d` dans `lab/`. Utiliser le périmètre `lab/scope.lab.yaml`.
5. Lancer `python -m inova.main check` pour vérifier que tout répond.
6. Lancer une mission **Outils réels** sur le labo.
7. Ouvrir l'onglet **Comparaison des modèles** : choisir cette mission, cocher les 6 modèles, garder 8 constats, puis lancer. Compter 10 à 15 minutes.
8. Exporter le **CSV** pour le tableau de la soutenance et le **Markdown** pour les réponses complètes. Remplir la note humaine.

En ligne de commande, c'est équivalent : `python -m inova.main compare-models --run last`.

---

## Partie E. Commandes et fichiers

| Commande | Rôle |
|---|---|
| `python -m inova.main web` | lance l'interface (127.0.0.1:8000) |
| `python -m inova.main check` | vérifie Ollama, la passerelle et le cloud avec un texte fictif |
| `python -m inova.main run --demo` | mission de démonstration en ligne de commande |
| `python -m inova.main eval-leaks` | mesure du taux de fuite (corpus de 56 cas) |
| `python -m inova.main eval-detection` | rappel et précision d'une mission face à `lab/attendu.yaml` |
| `python -m inova.main verify` | intégrité d'une mission (journal, preuves, chiffrement) |
| `python -m inova.main compare-models [--run last]` | comparaison des modèles |
| `pytest` | tests automatisés |

| Fichier | Contenu |
|---|---|
| `config/settings.yaml` | réglages : modes, modèles, tarifs, seuils, passerelle, outils, budget |
| `config/scope.yaml` | périmètre de la mission en cours |
| `.env` | clés d'API, jamais versionnées |
| `lab/` | labo Docker, périmètre du labo, vérité terrain |
| `runs/<mission>/` | rapport, journal d'audit, outbox, preuves, `mission.json.enc` |
| `runs/compare_*.json/.md` | comparaisons de modèles |
| `.inova_vault/` | tables de correspondance chiffrées, détruites en fin de mission |

**Rappel des règles**
- Jamais de test sans mandat signé.
- Jamais de données réelles de client dans le labo ou les tests.
- Ne jamais désactiver la passerelle.
- Clés uniquement dans `.env`.
- Gemini gratuit uniquement sur le labo.
