# Désactiver des mesures sur un lien de la carte en direct — conception

Date : 2026-12-02. Statut : approuvée le 2026-12-03.

## Intention

Des cloisonnements réseau (pare-feu) empêchent parfois deux sondes d'un même mesh group de se joindre, dans un sens
ou dans les deux. L'utilisateur veut garder ces deux sondes dans le groupe, mais ne plus mesurer ce qui est bloqué :
aujourd'hui ces flux restent attendus et apparaissent comme des pannes (pertes, « pas de données », alertes). La
désactivation se fait depuis la carte en direct, sens par sens et mesure par mesure, avec une raison consignée, et
se défait au besoin.

## Objectifs

- Clic droit sur un lien de la carte en direct (une paire A↔B dans un mesh group) : désactiver un sens (A→B, B→A)
  ou les deux, en cochant les mesures concernées : `echo` (latence TWAMP), `iperf3-udp` (flux UDP continu),
  `iperf3-tcp` (tests TCP planifiés).
- Raison obligatoire, choisie dans une liste ; commentaire libre (obligatoire pour « Autre »).
- Case « Appliquer aussi aux autres groupes communs à ces deux sondes » (décidé : option C) : la même règle est
  écrite dans chaque groupe commun, puis vit et se réactive séparément dans chacun.
- Réactivation depuis la même fenêtre (clic droit → « Réactiver… ») : décocher des mesures ou des sens, ou « Tout
  réactiver » ; la case « autres groupes communs » y est aussi.
- Un flux désactivé n'est plus mesuré ni attendu : plus de « pas de données » dans Grafana, plus d'alerte, plus de
  panne détectée. Il reste visible sur la carte (gris pointillé) avec sa raison, pour pouvoir le réactiver.
- Chaque désactivation ou réactivation passe par le journal d'audit (donc les repères SYNTRAF_CONFIG_CHANGE sur les
  courbes).

## Non-objectifs

- Pas de migration ni de modification de `EXCLUDED_CLIENT_UID` / `INCLUDE_ONLY_CLIENT_UID` (réglages avancés,
  inchangés ; une paire ainsi exclue n'a pas de lien sur la carte et n'est pas concernée).
- Pas de page de liste des flux désactivés (la carte et le fichier de configuration suffisent pour l'instant).
- Pas de désactivation à échéance (pas de date de fin automatique).
- Pas de nouvelle métrique Grafana « flux désactivé ».

## Anti-objectifs

- Une désactivation qui laisse le flux compté comme en panne (alerte, « pas de données ») : c'est le problème à
  résoudre.
- Couper une mesure non demandée (ex. couper l'echo parce que l'UDP du même sens est coupé).
- Une règle appliquée en silence sur une sonde qui ne sait pas l'appliquer.

## Contraintes tirées du code existant

- Un lien de la carte = une paire de sondes par mesh group, avec ses deux sens (`lib/st_live_map.build`, à partir
  de `st_flow_catalog.expected_flows`).
- UDP : dans `st_conf_validation` (génération), le sens A→B = un CONNECTOR sur A (`UID_CLIENT=A`, `UID_SERVER=B`) et
  un LISTENER sur B. Si A est derrière un NAT, il n'y a qu'un connecteur sur A, `BIDIR=True`, qui mesure les deux
  sens (`iperf3 --bidir`), et pas de listener sur A.
- echo : `st_twamp.targets` prend comme cibles les pairs des CONNECTORS de la sonde. « echo A→B » = A interroge B.
  Dans une paire avec NAT, seule la sonde derrière le NAT interroge : l'echo de l'autre sens n'existe pas.
- TCP : `st_tcp_tests.pairs` tire les paires des flux attendus ; l'initiateur est la sonde derrière le NAT s'il y
  en a une ; `upload` = l'initiateur envoie, `download` = il reçoit (-R). Le sens A→B d'un test TCP = A envoie.
- Les sondes reçoivent leur configuration générée (`st_obj_mesh` sérialise une liste fixe de clés) : toute
  nouvelle clé doit y être ajoutée et lue par la sonde (y compris la sonde légère).
- Écriture de la configuration : `lib/st_toml` (relecture à l'identique exigée) ; opérations et audit dans
  `lib/st_mesh_group_ops`.

## Approches envisagées

1. **Règles dans `config.toml`, dans chaque MESH_GROUP, appliquées à la génération (retenue).** Profite de ce qui
   existe : sauvegarde, diff, audit, rechargement, et la génération décide déjà quels flux existent.
2. Fichier d'état séparé (comme `config.toml.access.json`). Écarté : hors des sauvegardes et du diff de
   configuration, une deuxième source de vérité pour « quels flux existent ».
3. Étendre `EXCLUDED_CLIENT_UID`. Écarté : il ne sait exprimer ni le sens, ni la mesure, ni la raison.

## Conception

### Stockage

Dans chaque `[[MESH_GROUP]]`, une liste `DISABLED_FLOWS`, une entrée par sens :

```toml
[[MESH_GROUP.DISABLED_FLOWS]]
SRC = "A"                       # sens SRC → DST
DST = "B"
TESTS = ["echo", "iperf3-udp"]  # sous-ensemble non vide de echo, iperf3-udp, iperf3-tcp
REASON = "FULL_SEGMENTATION"    # FULL_SEGMENTATION, PARTIAL_SEGMENTATION, TOPOLOGY_EXCLUSION, MAINTENANCE, OTHER
COMMENT = "pare-feu FW-12, ticket 4471"   # obligatoire si OTHER
BY = "admin"                    # acteur (comme l'audit)
AT = "2026-12-02T14:05:00Z"
```

Libellés affichés (traduits) : Cloisonnement complet, Cloisonnement partiel, Exclusion topologie, Maintenance,
Autre. Une entrée par (SRC, DST) au plus ; « les deux sens » = deux entrées. Une entrée dont TESTS devient vide est
supprimée. La raison, le commentaire, l'auteur et la date sont ceux de l'entrée (du sens), pas de chaque mesure :
ajouter une mesure à un sens déjà coupé remplace raison et commentaire par les nouveaux ; l'historique reste dans le
journal d'audit — décision du rédacteur (une raison par mesure alourdirait la fenêtre pour un cas rare). Validation : SRC ≠ DST, UID connus, TESTS et REASON dans les listes. Une règle visant une sonde qui n'est
plus membre du groupe est conservée mais sans effet (elle revient si la sonde revient) — décision du rédacteur.

### Application à la génération (`st_conf_validation`)

Pour chaque paire retenue et chaque sens SRC→DST du groupe :

- `iperf3-udp` coupé, sans NAT : ni listener sur DST, ni flux iperf3 sur SRC pour ce sens.
- `echo` coupé : SRC n'interroge plus DST.
- Le connecteur porte deux nouvelles clés booléennes, `IPERF3` et `ECHO` (vrai par défaut). Un connecteur dont
  l'UDP et l'echo sont tous deux coupés n'est pas émis du tout. S'il reste l'echo seul, il est émis avec
  `IPERF3=false` (pas d'iperf3, cible TWAMP conservée) ; s'il reste l'UDP seul, avec `ECHO=false`.
- Paire avec NAT (A derrière le NAT, connecteur BIDIR sur A, listener sur B) : A doit ouvrir toute mesure, donc
  couper A→B en UDP coupe aussi B→A — décision du rédacteur (évite un mode `iperf3 -R` qui exigerait de modifier les
  deux sondes et le remplissage des silences). Dans la fenêtre, pour ces paires, cocher iperf3-udp pour A→B coche
  et verrouille B→A, avec une ligne d'explication ; l'API applique la même règle.
  - B→A coupé seul : le connecteur devient unidirectionnel (`BIDIR=false`, clé existante, toutes versions).
  - A→B (donc les deux) coupé : pas de listener sur B ; connecteur `IPERF3=false` s'il reste l'echo A→B, sinon pas
    de connecteur.
  - echo B→A : n'existe pas ; la case est grisée dans la fenêtre et refusée par l'API.
- Les clés `IPERF3` et `ECHO` ne sont émises que lorsqu'elles valent `false` : un connecteur non concerné reste
  identique octet pour octet (pas de redémarrage à la mise à jour). La sonde compare les valeurs de ses connecteurs
  (`st_config_diff._changed`) : un `BIDIR` ou une clé qui change redémarre bien le flux, l'empreinte n'a pas à
  changer.
- Les flux attendus (`st_flow_catalog.expected_flows`) se déduisent des listeners et des connecteurs BIDIR : un sens
  UDP coupé n'est donc plus attendu. Le calcul ne doit pas compter le retour d'un connecteur `IPERF3=false`.

### Compatibilité des sondes

S'appliquent à toutes les versions de sonde : couper UDP et echo ensemble dans un sens (objets absents) et
`BIDIR=false`. Exigent une sonde à jour (celle qui porte le connecteur) : `IPERF3=false` (echo gardé, UDP coupé) et
`ECHO=false` (UDP gardé, echo coupé).

Une sonde sait appliquer `IPERF3`/`ECHO` si elle annonce la capacité `FLOW_SWITCHES` à sa connexion (liste
`CAPABILITIES`, comme `LIVE_CONFIG`) — plutôt qu'un numéro de version. Pour une sonde qui ne l'a pas annoncée (trop
ancienne, ou pas encore connectée depuis le démarrage du serveur), le sens reçoit l'**ancienne forme** : il reste
mesuré et attendu, rien n'est coupé à moitié ni en silence — conforme aux anti-objectifs. La règle est enregistrée ;
la carte indique « en attente de la mise à jour de la sonde X ». Quand une sonde se connecte et que son annonce
change, le serveur régénère et envoie leur configuration aux pairs concernés (comme pour un changement d'adresse).

### Tests TCP (`st_mesh_group_ops.tcp_tests_tick`)

Un travail (initiateur, répondeur, direction) est sauté si le sens de données qu'il produit (upload : initiateur →
répondeur ; download : répondeur → initiateur) a `iperf3-tcp` coupé dans le groupe du test. Une paire dont les deux
sens sont coupés en TCP n'est plus testée. Les paires TCP sont désormais tirées des paires retenues du groupe
(topologie, membres actifs, exclusions), et non plus des flux UDP attendus : une paire dont tout l'UDP est coupé
reste testée en TCP si le TCP ne l'est pas.

### Echo et Grafana

Le RTT est rangé par paire (`SYNTRAF_LATENCY` : SERVER = la sonde qui mesure) et la matrice « RTT · 1 min » le
recopie dans les deux sens ; la carte lit le RTT sans mesh group. Couper « echo A→B » arrête seulement les
interrogations de A vers B : si B interroge encore A (ou si un autre groupe mesure la paire), un RTT reste affiché,
ce qui est juste (aller-retour). Pour que la matrice RTT n'affiche plus « pas de données » à tort, les flux attendus
publiés (`SYNTRAF_FLOW_EXPECTED`) portent une étiquette `ECHO` (« 1 » si au moins un sens de la paire garde l'echo
dans ce groupe, « 0 » sinon) et la requête de la matrice RTT ne compte comme attendues que les paires `ECHO="1"`.
C'est une étiquette sur une série existante, pas une nouvelle métrique. Une paire dont tout l'UDP est coupé mais qui
garde l'echo publie un flux attendu avec une étiquette `UDP="0"`, que les vues UDP ignorent — l'étiquette exacte est
laissée au constructeur tant que les vues UDP et RTT restent justes.

### API

`POST /api/v1/config/disabled_flows`, rôle requis : celui de la modification des mesh groups ; `dry_run` comme les
autres opérations.

```json
{"A": "A", "B": "B", "MESH_GROUPS": ["VOIX", "DATA"], "ACTION": "disable",
 "DIRECTIONS": {"A>B": ["echo", "iperf3-udp"], "B>A": []},
 "REASON": "FULL_SEGMENTATION", "COMMENT": "…"}
```

Sémantique par différence, pas par remplacement : `ACTION = "disable"` ajoute les mesures listées aux mesures déjà
coupées de chaque sens, dans chaque groupe nommé (raison et commentaire de l'entrée remplacés) ; `ACTION = "enable"`
retire seulement les mesures listées (REASON inutile), et supprime l'entrée devenue vide. Ainsi « réactiver
iperf3-udp dans tous les groupes communs » ne touche pas aux autres mesures coupées ailleurs. A et B doivent être
membres de chaque groupe nommé. Une seule écriture de la configuration, une entrée d'audit
(« Flux désactivés A→B (echo, iperf3-udp) dans VOIX, DATA : Cloisonnement complet »), puis régénération comme après
toute modification de mesh group. Erreurs 422 par champ (comme `OpError`).

`GET /api/v1/live_map` : chaque sens d'un lien porte `disabled` (`null` ou `{tests, reason, comment, by, at}`) ; un
lien dont tous les sens UDP sont coupés reste présent (ajouté à partir des règles, sans métriques), ainsi que la
liste des groupes communs à A et B (pour la case de la fenêtre).

### Carte en direct (`live_map.html`)

- `cxttap` sur un lien : petit menu « Désactiver des mesures… » / « Réactiver… » (ce dernier seulement si une règle
  existe). Le menu contextuel du navigateur est empêché sur le canevas.
- Fenêtre Bootstrap (maquette approuvée) : sens (A→B, B→A, les deux), cases echo / iperf3-udp / iperf3-tcp, raison
  (liste), commentaire, case « Appliquer aussi aux autres groupes communs (liste) », Annuler / Désactiver. En
  réactivation : on coche les mesures et sens à rétablir (pré-cochés : ceux du groupe cliqué), boutons « Réactiver
  la sélection » et « Tout réactiver » ; avec la case « autres groupes communs », seules ces mesures sont retirées
  dans chaque groupe (sémantique `enable` de l'API).
- Sens entièrement coupé : gris pointillé. Sens partiellement coupé : couleur de qualité gardée, petite marque
  (icône) sur la flèche. Le survol (panneau du lien) affiche mesures coupées, raison, commentaire, auteur, date.
- Après l'enregistrement : rechargement des données de la carte ; message d'avertissement si une sonde doit être
  mise à jour.
- Relecture d'un instant passé : les règles affichées sont celles d'aujourd'hui (pas d'historique des règles).

### Traductions et documentation

Chaînes anglaises dans le code, françaises dans `lib/webui/static/i18n/fr.json`. Documentation : `docs/html/index.html`
(carte en direct : désactiver/réactiver ; configuration : `DISABLED_FLOWS`).

## Laissé au constructeur

- Le découpage du code (module `st_disabled_flows` dédié ou fonctions dans les modules existants) ; une fonction
  unique « ce sens/cette mesure est-il coupé dans ce groupe » partagée par la génération, les tests TCP et la carte
  est souhaitée.
- Le rendu exact de la marque « partiellement coupé ».
- La forme exacte des messages d'erreur, dans le style des opérations existantes.
