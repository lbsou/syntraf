# Cibles externes (Targets) — conception

Date : 2026-12-07. Statut : approuvée d'emblée par l'utilisateur (« Go, accepte la conception d'emblée »).
Feuille de route : v1.5 SONAR (« Targets outside the mesh », « Teams path from a probe »).

## Intention

Aujourd'hui SYNTRAF ne mesure que le maillage : des sondes entre elles. Les plaintes réelles portent souvent sur
ce qui est **hors** du maillage : Teams qui coupe sur un site, un DNS lent, un service web qui répond mal. On veut
que chaque sonde puisse sonder des cibles externes, avec des types de tests paramétrables, rattachés aux mesh groups
ou à des sondes précises, et comparer les sondes entre elles — au même instant si on le souhaite — pour séparer « le
problème est chez la cible » de « le problème est sur ce site ».

Inspiration : End2End-UDP3478 de msxfaq (requêtes STUN vers les relais Teams, RTT et pertes) et le Microsoft Teams
Network Assessment Tool (MNAT).

Constats vérifiés le 2026-12-06 depuis un poste du réseau :
- `worldaz.tr.teams.microsoft.com:3478` répond à un STUN Binding non authentifié (0x0101, XOR-MAPPED-ADDRESS = IP
  publique de sortie), 5/5, ~29 ms ; un Allocate non authentifié reçoit 0x0113 (300 Try Alternate).
- Les adresses codées en dur de msxfaq (13.107.8.2, 13.107.64.2) ne répondent plus : toujours résoudre le nom.
- Le test de qualité de MNAT (`/qualitycheck`) passe par une allocation TURN **authentifiée** (identifiants obtenus
  par l'outil). SYNTRAF ne reproduit pas ce chemin : il fait tourner l'outil lui-même.

## Objectifs

1. Une section « Targets » : des **instances** de tests, chacune d'un **type** (PING, TCP_CONNECT, DNS, HTTP, STUN,
   MNAT, IPERF3), avec ses paramètres, son intervalle, ses seuils. IPERF3 vise un serveur iperf3 externe (`iperf3 -s`
   permanent, hors SYNTRAF), en TCP ou en UDP (ajout de l'utilisateur, 2026-12-07).
2. Rattachement d'une instance à des mesh groups (toutes leurs sondes en héritent) et/ou à des sondes précises.
3. Compatibilité par type (MNAT = Windows, avec l'outil installé) : une sonde incompatible est « ignorée » avec sa
   raison, jamais en erreur.
4. Option **Synchronized** par instance : toutes les sondes tirent au même créneau de l'horloge SYNTRAF, pour comparer.
5. Résultats : grille instances × sondes, historique, tableau de bord Grafana, alertes à seuils dans la page Alerts.
6. Simple à configurer : formulaire généré depuis un registre de types, valeurs par défaut sensées, modèles prêts à
   l'emploi (Teams, DNS public…), aperçu des sondes concernées avant d'enregistrer.

## Non-objectifs (cette version)

- Fabriquer du média Teams (allocation TURN avec les identifiants de Microsoft) : exclu, voir anti-objectifs.
- Détection hors baseline sur les cibles (elle viendra quand des semaines de données existeront).
- Cibles sur la carte en direct ; rapports PDF ; qualité des appels réels via Microsoft Graph (élément distinct de
  la feuille de route).
- IPv6 (élément distinct de la feuille de route), proxy HTTP, HTTP authentifié, chargement complet de page.
- Liste d'exclusion dans le rattachement (pour « tout le groupe sauf une », on choisit les sondes une à une).

## Anti-objectifs (échec même si « ça marche »)

- Réutiliser ou extraire des identifiants intégrés à un outil Microsoft.
- Marteler un service public au point de faire bannir ou limiter l'IP d'un site.
- Qu'une instance mal réglée ou un exécutant planté perturbe les mesures du maillage ou fasse tomber la sonde.
- Qu'une sonde incompatible ou ancienne remplisse les journaux et les alertes d'erreurs.
- Casser une sonde ou un serveur d'une version antérieure (mélange de versions pendant une mise à jour).

## Contraintes

- Sonde : bibliothèque standard uniquement (sonde légère), Python 3.14, Linux et Windows (service SYSTEM).
- Configuration dans le TOML du serveur, appliquée à chaud (`LIVE_SECTIONS`), journal d'audit et versions comme les
  autres sections (`_commit`, aperçu `dry_run`).
- Canal de contrôle : une sonde n'écrit que ses propres séries (étiquette `SERVER` = son nom, `st_channel_guard`).
- Négociation de capacités dans les deux sens (serveur ↔ sonde) pour les versions mélangées.
- Interface en anglais (comme le reste de la webui), code commenté en français.
- Dépôt public : aucun secret, aucun binaire Microsoft redistribué.

## Approches considérées

**A. Le serveur déclenche chaque passe** (modèle des tests TCP, `st_tcp_tests.Scheduler`). Centralisé, étalement
facile, mais un message par passe et par sonde sur le canal de contrôle, et plus aucune mesure quand une sonde perd
le serveur — précisément quand on voudrait savoir si elle joint encore Teams ou le DNS. Le modèle des tests TCP se
justifie par « un seul test à la fois sur tout le maillage », ce qui ne s'applique pas ici.

**B. Configuration poussée, planification par la sonde** (modèle de la latence TWAMP). Le serveur calcule pour
chaque sonde la liste effective des instances et l'ajoute à `NEWCONFIG` ; la sonde planifie elle-même sur l'horloge
SYNTRAF et renvoie des mesures comme les autres (gardées pendant une coupure). « Run now » reste une commande
ponctuelle du serveur.

**Choisie : B**, avec la synchronisation **par instance** (ni globale : un DNS public et un relais Teams n'ont pas
les mêmes besoins ; ni par mesh group : une instance couvre plusieurs groupes et des sondes à la main, et ses
résultats doivent rester comparables entre toutes ses sondes).

## Conception

### Concepts

- **Type** : déclaré une fois dans un registre (code). Il fixe ses paramètres (nom, sorte, défaut, bornes, aide),
  ses plateformes, ses prérequis (ex. « MNAT installé »), son intervalle minimum, s'il est exclusif, ses métriques,
  sa métrique principale (affichée dans la grille) et ses seuils par défaut. Formulaire, validation, grille, API et
  tableau de bord Grafana sont générés depuis ce registre : ajouter un type = un exécutant + une déclaration.
- **Instance** : un test configuré (nom, type, paramètres, intervalle, synchronisé ou non, seuils, rattachement).
- **Sondes effectives** d'une instance = sondes de ses mesh groups ∪ sondes listées, moins les incompatibles (qui
  restent visibles comme « skipped » avec la raison : plateforme, prérequis absent, sonde trop ancienne).

### Registre des types (première version)

| Type | Paramètres (défauts) | Plateformes | Min | Métriques | Seuils par défaut |
|---|---|---|---|---|---|
| PING | HOST ; COUNT 10 ; SPACING_MS 200 ; TIMEOUT_MS 1000 ; SIZE 56 ; DSCP 0 | toutes | 30 s | RTT_MS, RTT_MIN_MS, RTT_MAX_MS, JITTER_MS, LOSS_PCT | LOSS_PCT > 2 ; RTT_MS > 150 |
| TCP_CONNECT | HOST ; PORT ; COUNT 3 ; TIMEOUT_MS 3000 | toutes | 30 s | CONNECT_MS (médiane), FAILED_PCT | FAILED_PCT > 0 ; CONNECT_MS > 500 |
| DNS | NAME ; RECORD (A) ; SERVER (vide = résolveur du système) ; TIMEOUT_MS 2000 ; EXPECT (facultatif) | toutes | 30 s | RESOLVE_MS, RCODE, ANSWERS, MATCH | RESOLVE_MS > 200 ; échec |
| HTTP | URL ; METHOD (GET/HEAD) ; EXPECT_STATUS (200-399) ; EXPECT_TEXT (facultatif) ; TIMEOUT_MS 10000 ; VERIFY_TLS (oui) | toutes | 60 s | DNS_MS, CONNECT_MS, TLS_MS, TTFB_MS, TOTAL_MS, STATUS, CERT_DAYS_LEFT | TTFB_MS > 1000 ; CERT_DAYS_LEFT < 14 ; échec |
| STUN | HOST (worldaz.tr.teams.microsoft.com) ; PORT 3478 ; COUNT 10 ; SPACING_MS 20 ; TIMEOUT_MS 1000 ; SOURCE_PORT (0 = auto) ; DSCP 0 | toutes | 30 s | RTT_MS, RTT_MIN_MS, RTT_MAX_MS, JITTER_MS, LOSS_PCT, REORDER_PCT | Seuils Teams : RTT_MS > 100 ; LOSS_PCT > 1 ; JITTER_MS > 30 ; REORDER_PCT > 0.05 |
| MNAT | DURATION_S (selon l'outil) ; RELAY (vide = choix de l'outil) | Windows, outil installé | 15 min | LOSS_PCT, RTT_MS, JITTER_MS, REORDER_PCT, PACKETS_SENT, PACKETS_RECEIVED | Seuils Teams (comme STUN) |
| IPERF3 | HOST ; PORT 5201 ; PROTOCOL (TCP/UDP) ; DIRECTION (upload/download/both) ; DURATION_S 10 (1-60) ; BANDWIDTH (UDP : 10M ; TCP : vide = sans limite) ; PARALLEL 1 (1-16) ; DSCP 0 | toutes, iperf3 présent | 5 min | par sens (préfixe UP_ / DOWN_) : BITRATE_MBPS ; TCP : RETRANSMITS, RTT_MS ; UDP : LOSS_PCT, JITTER_MS, OUT_OF_ORDER | UDP : *_LOSS_PCT > 1 ; débit : aucun par défaut (seuil « < » à régler, il dépend du lien) |

Tous les types renvoient aussi `FAILED` (0/1). « Échec » = `FAILED` = 1 (résolution, connexion, statut ou texte
attendu, délai). Détails non numériques (message d'erreur, IP publique vue par STUN, IP du relais, IP résolue, statut
HTTP en texte) : renvoyés avec le résultat pour l'interface, **jamais** comme étiquettes en base (cardinalité).

Précisions :
- DNS avec SERVER : requête UDP construite à la main (stdlib) vers ce serveur ; sans SERVER : `getaddrinfo` chronométré
  (A/AAAA seulement ; les autres RECORD exigent un SERVER — validation).
- HTTP : résolution, connexion, poignée TLS et premier octet chronométrés séparément (socket + `ssl` + `http.client`).
- STUN : Binding Request (RFC 5389), train de COUNT requêtes espacées de SPACING_MS, appariées par transaction ID ;
  gigue = moyenne des |ΔRTT| successifs ; nom résolu à chaque passe. SOURCE_PORT 50000-50019 et DSCP 46 reproduisent
  le traitement QoS de l'audio Teams (proposé par le modèle « Teams »).
- MNAT : l'outil n'est jamais livré par SYNTRAF. La sonde détecte sa présence (chemin d'installation connu ou
  `GLOBAL.MNAT_PATH`) et l'annonce ; l'exécutant lance `NetworkAssessmentTool.exe /qualitycheck`, lit le fichier de
  résultats et en tire les métriques. Une passe MNAT est **exclusive** (une seule à la fois sur la sonde).
- IPERF3 : `iperf3 -c -J` avec le binaire de la sonde (`GLOBAL.IPERF3_BINARY_PATH`), sans l'authentification de
  SYNTRAF (serveur externe) ; arguments et lecture du JSON repris de `lib/st_tcp_tests.py` (UDP en plus). « both » =
  deux passes successives (envoi puis `-R`), pas `--bidir` (pas toujours accepté par un serveur externe). Un serveur
  iperf3 ne sert qu'un test à la fois, donc :
  - **Synchronized est refusé** pour ce type (validation) ;
  - le serveur SYNTRAF **répartit les sondes** d'une instance sur l'intervalle : la sonde n° i (ordre des noms) reçoit
    un décalage `i × EVERY / n` ; la validation refuse un intervalle trop court pour n passes (n × durée d'une passe
    × 1,5) ;
  - réponse « server is busy » (autre instance, autre client du serveur) : jusqu'à 2 nouvelles tentatives après
    5 à 20 s au hasard, dans la limite du créneau ; sinon `FAILED` avec la raison « busy ».
  IPERF3 est exclusif comme MNAT (une passe lourde à la fois sur la sonde : elle ne se mesure pas elle-même).
  Débit consommé : l'aperçu affiche le volume par passe et par jour (durée × débit × sens × sondes).

### Configuration (TOML du serveur)

```toml
[[TARGET]]
UID = "TEAMS_STUN"
TYPE = "STUN"
DESCRIPTION = "Relais Teams, comme End2End-UDP3478"
ENABLED = true
EVERY = "1m"              # comme les tests TCP, avec aussi le suffixe s ; au moins le minimum du type
SYNCHRONIZED = true
MESH_GROUP_UID_LIST = ["SITES"]
CLIENT_UID_LIST = ["LTE_5G"]
[TARGET.PARAMS]
HOST = "worldaz.tr.teams.microsoft.com"
SOURCE_PORT = 50010
DSCP = 46
[TARGET.THRESHOLDS]       # absent = seuils par défaut du type ; une métrique à vide = pas d'alerte sur elle
RTT_MS = 100
LOSS_PCT = 1
```

Validation (champ par champ, comme `st_tcp_tests.field_errors`) : UID unique et sûr, TYPE connu, paramètres selon
le registre (sorte, bornes), EVERY ≥ minimum du type, groupes et sondes existants, au moins un rattachement.
Garde-fous : au plus 50 instances effectives par sonde ; avertissement (non bloquant) dans le formulaire quand une
instance synchronisée vise un même hôte depuis beaucoup de sondes.

### Serveur

- `TARGET` dans `LIVE_SECTIONS` : une modification est poussée sans redémarrage, seulement aux sondes dont la liste
  effective change.
- Capacités : le serveur annonce `TARGETS` dans ses CAPABILITIES ; la sonde annonce `TARGETS`, la liste des types
  qu'elle sait exécuter et l'état de MNAT (présent / absent, version). Une sonde sans `TARGETS` ne reçoit rien et
  apparaît « skipped: probe too old ».
- `NEWCONFIG` : la charge reçoit `TARGETS` = liste des instances effectives de la sonde (UID, TYPE, EVERY en
  secondes, SYNCHRONIZED, PARAMS, empreinte ; OFFSET_S imposé pour IPERF3). Une sonde ancienne ignore la clé.
  (Le plan d'implémentation passe par une action `TARGETS` dédiée ; voir le plan.)
- Réception : mesure `SYNTRAF_TARGET` ajoutée à `CLIENT_MEASUREMENTS` ; le serveur n'accepte que les instances
  effectivement attribuées à la sonde émettrice. Les détails non numériques sont retirés avant l'écriture en base et
  gardés dans un magasin des derniers résultats (sur disque, comme `ReachStore`) pour la grille et le panneau détail.
- Alertes : un troisième carnet `TARGET_BOOK` (`AlertBook`, persisté sous le nom « targets ») ; une clé par
  (instance, sonde, métrique ou FAILED) ; ouverte après 3 résultats hors seuil de suite, refermée après 3 bons ;
  fenêtres de maintenance respectées ; instance supprimée ou sonde retirée = alertes refermées. Inclus dans
  `summary()` : elles apparaissent dans la page Alerts (et dans les notifications, quand elles existent).
- À l'ouverture d'une alerte d'une instance qui a un hôte (tous sauf MNAT) : demande d'un chemin (`st_paths`) de la
  sonde vers l'hôte, comme pour les alertes du maillage.
- « Run now » : commande ponctuelle `TARGET_RUN` vers les sondes effectives connectées.

### Sonde

- Planificateur : un fil tient un tas des prochaines échéances (heure SYNTRAF, instance) ; un petit groupe
  d'exécutants (4) lance les passes, pour qu'un HTTP lent ne retarde pas un ping synchronisé.
- Créneaux sur l'horloge SYNTRAF (`st_clock.SYNC.now()`), sommeil sur l'horloge monotone :
  - synchronisé : créneau = multiple de EVERY depuis l'époque Unix → toutes les sondes, et toutes les instances
    synchronisées de même intervalle, tirent ensemble ;
  - non synchronisé : même grille décalée d'un délai fixe = hachage (sonde, instance) modulo EVERY.
  - Horloge non synchronisée (connexion récente, redémarrage du serveur) : la passe a lieu quand même sur l'heure du
    système, marquée `ALIGNED` = 0.
- Une passe encore en cours fait sauter le créneau suivant de la même instance (`SKIPPED` compté) ; MNAT est
  exclusif ; chaque exécutant a un délai maximal dur et ses exceptions sont capturées (jamais de chute de la sonde).
- À chaque `NEWCONFIG` : liste reconstruite ; une instance dont l'empreinte n'a pas changé garde son rythme.
- Point écrit : `SYNTRAF_TARGET{TARGET, TYPE, SERVER (cette sonde)}` avec les métriques du type, `FAILED`, `SLOT`
  (créneau prévu, heure SYNTRAF), `ALIGNED`, `CLOCK_BOUND_MS`, `DURATION_MS` ; horodaté au début de la passe.
  Envoyé par la file existante (gardé pendant une coupure).

### Interface (anglais)

Menu Configuration : entrée **Targets** (`fa-bullseye`), après « TCP tests ». La page a deux onglets.

**Results** (par défaut) : grille, lignes = instances, colonnes = sondes.

```
 Filter: [mesh group ▾] [type ▾] [□ problems only]                         slot 14:05:00 (sync)
 ┌──────────────────────┬──────────┬──────────┬──────────┬──────────┬───────────────┐
 │ Target               │ LAB_C1   │ LAB_C2   │ STARLINK │ LTE_5G   │ WIN_SITE      │
 ├──────────────────────┼──────────┼──────────┼──────────┼──────────┼───────────────┤
 │ TEAMS_STUN  STUN ⏱1m │ 29 ms ●  │ 31 ms ●  │ 64 ms ●  │ 88 ms ▲  │ 30 ms ●       │
 │ TEAMS_MNAT  MNAT 30m │ skipped  │ skipped  │ skipped  │ skipped  │ 0.2 % ●       │
 │ DNS_LOCAL   DNS  1m  │ 4 ms ●   │ 5 ms ●   │ —        │ —        │ FAILED ✖      │
 └──────────────────────┴──────────┴──────────┴──────────┴──────────┴───────────────┘
 ● ok  ▲ over threshold  ✖ failed  — not assigned  skipped = incompatible (hover: reason)  ⏱ synchronized
```

Clic sur une case : panneau latéral (historique de la métrique principale, dernier résultat complet, erreur, IP
publique, relais, boutons « Run now » et « Trace path »). Clic sur une instance synchronisée : tableau de comparaison
de toutes ses sondes au même créneau, avec un sélecteur de créneau.

**Configure** : tableau des instances (nom, type, résumé de la cible, intervalle, synchronisé, rattachement,
activée, actions modifier / dupliquer / lancer / supprimer). « New target » ouvre un dialogue :
1. choix du type (cartes avec icône, une phrase, badge de compatibilité « Windows only ») ou d'un **modèle**
   (Teams relay — STUN, Teams — MNAT, Teams web — HTTPS, Public DNS, Web site, iperf3 server) ;
2. formulaire généré du registre : nom, description, paramètres du type (défauts et aide), **Schedule** (intervalle,
   case « Synchronized » avec une phrase d'explication), **Assign to** (mesh groups et sondes, listes à cocher),
   **Alert thresholds** (repliable, prérempli par le type) ;
3. aperçu en direct : « Runs on 12 probes · skipped on 3 (Windows only) », avertissement de charge, puis le diff de
   configuration habituel avant d'enregistrer.

Ailleurs : la page d'un mesh group et celle d'une sonde affichent les instances qui les concernent (lecture seule,
lien vers Targets).

### API (REST, OpenAPI à jour)

`GET /api/v1/targets/types` (registre pour le formulaire) ; `GET|POST /api/v1/targets` ;
`GET|PUT|DELETE /api/v1/targets/<uid>` (avec aperçu `dry_run`) ; `POST /api/v1/targets/<uid>/run` ;
`GET /api/v1/targets/results` (grille) ; `GET /api/v1/targets/<uid>/results?client=&from=&to=` (historique, lu dans
VictoriaMetrics).

### Grafana et documentation

Tableau de bord « Targets » généré (`st_grafana_dashboards`) : variables instance / type / sonde, un panneau par
métrique du type, sondes superposées (comparaison). Documentation utilisateur, exemple TOML et ROADMAP mis à jour.

### Tests

- Unitaires (Windows et image du lab) : chaque exécutant contre un faux service local (répondeur STUN, serveur DNS
  UDP, HTTP et HTTPS à certificat auto-signé, écoute TCP, échecs et délais) ; analyseur MNAT sur un fichier de
  résultats exemple ; planificateur sur horloge simulée (créneaux synchronisés alignés, décalages stables, saut si en
  cours, exclusivité MNAT, horloge non synchronisée → `ALIGNED` = 0, reconstruction à `NEWCONFIG`) ; résolution des
  sondes effectives et compatibilité ; validation ; carnet d'alertes (hystérésis, maintenance, oubli) ; garde du
  canal (instance non attribuée refusée) ; versions mélangées (capacités absentes).
- Lab Docker : une instance de chaque type sauf MNAT vers une cible du lab, résultats visibles dans la grille et dans
  VictoriaMetrics, alerte provoquée par une panne simulée (`lablib/faults.py`).
- MNAT : validé à la main sur un vrai poste Windows (service SYSTEM).

## Laissé au constructeur

- Méthode ICMP de PING (socket ICMP non privilégiée sous Linux si `ping_group_range` le permet, sinon `ping` du
  système ; sous Windows `IcmpSendEcho` par ctypes ou `ping.exe`).
- MNAT, **à vérifier sur une installation réelle avant de coder l'exécutant** : chemin d'installation, options de
  ligne de commande, réglage de la durée (fichier de configuration de l'outil ?), emplacement du fichier de résultats
  quand la sonde tourne en SYSTEM, format exact des colonnes. Le paramètre DURATION_S peut être retiré si l'outil ne
  permet pas de la régler proprement.
- Découpage en modules (registre + serveur, exécutants de la sonde, planificateur), forme exacte du magasin des
  derniers résultats, nommage précis des champs en base, icônes et couleurs, contenu exact des modèles.

## Décisions prises par l'assistant (non discutées)

Seuils par défaut et minimums par type ; hystérésis 3/3 ; plafond de 50 instances par sonde ; 4 exécutants ; passe
non alignée exécutée et marquée plutôt que sautée ; pas de liste d'exclusion ; détails non numériques hors base ;
chemin automatique à l'ouverture d'une alerte ; entrée de menu sous Configuration avec un onglet Results par défaut ;
IPERF3 : « both » en deux passes, répartition des sondes par le serveur, 2 nouvelles tentatives sur « busy »,
marge × 1,5, aucun seuil de débit par défaut.
