# MTU du chemin — conception

Feuille de route v1.2 « LENS » : « Path MTU discovery, alert when it drops ». Troisième projet de la série (après le
hors d'ordre et la livraison d'iperf3v ; la latence aller simple vient ensuite).

## Intention

Connaître, sens par sens, la plus grande taille de paquet IP qui traverse le chemin entre deux sondes sans être
fragmentée, et être alerté quand elle baisse. Une baisse révèle un changement de chemin (tunnel, PPPoE, VPN ajouté
par un opérateur) ; une MTU plus petite que les paquets mesurés fragmente les flux et fausse pertes et gigue.

## Approches (retenue par l'utilisateur)

Sondage par l'écho TWAMP déjà en place : paquets de tailles croissantes, bit « ne pas fragmenter » (DF), recherche
dichotomique. Ni ICMP ni droits administrateur, Linux et Windows. (Écartés : ping ICMP avec DF — droits ou binaire
externe, NAT ; iperf3 — pas de contrôle du DF.)

Alertes : **C (choix de l'utilisateur)** — les deux :
- **baisse** par rapport à l'historique du sens (alertes de référence existantes, `lib/st_baseline.py`) ;
- **fragmentation** : la MTU du sens est inférieure à la taille des paquets IP des flux du mesh group
  (`PACKET_SIZE` + 28 octets d'en-têtes IPv4/UDP) ; l'alerte reste ouverte tant que c'est vrai.

## État actuel (constaté)

- `lib/st_twamp.py` : la sonde qui a le connecteur d'un pair l'interroge (toujours la sonde derrière un NAT pour une
  paire NAT) ; trains de 10 échos de 64 octets par intervalle, DSCP du mesh group, réflecteur limité à 50 réponses
  par seconde. Réponse **jamais plus grande que la requête et plafonnée à 64 octets** (`reflect()`) : pas
  d'amplification.
- Points `SYNTRAF_LATENCY_*` avec `_FWD` (aller, vu par le réflecteur) et `_REV` (retour) ; Grafana les remet par
  flux (`per_flow`). Flux désactivés : écho coupé → pas d'écho.
- Alertes de référence : `Spec(name, label, unit, metric, worse, abs_margin, rel_margin, keys, window)` ; `worse="down"`
  existe (MOS, TCP). Contrôles absolus : `health_checks` (santé de l'outil, pas par flux).

## Objectifs

1. **Sondage (sonde qui interroge)** : toutes les `MTU_PROBE_INTERVAL_S` (600 s, constante ; décalée au hasard par
   pair pour ne pas synchroniser les sondes), pour chaque cible d'écho : recherche dichotomique de la taille du paquet
   IP entre 576 et **1500** (*mon choix* : plafond fixe ; les anciens réflecteurs refusent plus de 1500 octets et les
   tampons font 2048 ; le jumbo est un non-objectif). Chaque taille est essayée jusqu'à 3 fois (perte ≠ trop gros) ;
   un essai réussi = une réponse. Le DF est posé sur un socket dédié au sondage, constantes codées en dur (absentes
   du module `socket`) et vérifiées sur chaque système : Linux `IP_MTU_DISCOVER` (10) = `IP_PMTUDISC_PROBE` (3) — DF
   sans le cache PMTU du noyau, `EMSGSIZE` au-delà de l'interface (WireGuard 1420…) = trop gros ; Windows
   `IP_DONTFRAGMENT` (14), `WSAEMSGSIZE` = trop gros ; macOS `IP_DONTFRAG` (28). *Mon choix (relecture)* : pas de
   lecture de `IP_MTU` (c'est la MTU de la route, abaissée par le cache : une baisse passée plafonnerait le
   balayage). Plateforme sans option DF : pas de sondage (rien d'écrit).
2. **Sens aller** (celui de la sonde qui interroge vers son pair) : balayage de requêtes **non marquées** (réponse
   petite, ≤ 64 octets) ; la MTU aller est la plus grande requête qui obtient une réponse. Paires sans NAT : chaque
   sonde interroge l'autre, donc chaque sens est mesuré comme un « aller » par la sonde qui émet.
3. **Sens retour, paires NAT seulement** (*mon choix, relecture*) : le sens public → NAT n'est interrogé par
   personne. La sonde NAT le mesure par des réponses pleine taille : requête **marquée** dans son bourrage (repère,
   comme le DSCP) ; un réflecteur qui comprend renvoie une réponse **de la taille de la requête, jamais plus** (pas
   d'amplification), avec DF, et un repère « pleine taille » dans la réponse. D'abord une petite requête marquée :
   sans repère dans la réponse, le réflecteur est ancien et le retour n'est pas mesuré. Ensuite un second balayage
   marqué, borné par la MTU aller (une réponse ne peut pas dépasser la requête qui l'a provoquée). Si le retour
   atteint cette borne, la valeur est une **borne basse** : elle est publiée avec `CAPPED="1"` et n'entre dans aucune
   alerte (une baisse de l'aller y est déjà alertée).
4. **Points** (*mon choix, relecture* : le serveur ne garde un point d'une sonde que si `SERVER` est cette sonde,
   `st_channel_guard`) : nouvelle mesure `SYNTRAF_PMTU` (ajoutée à `CLIENT_MEASUREMENTS`) avec les étiquettes
   `MESH_GROUP`, `SERVER` (sonde qui mesure), `CLIENT` (pair), `DIRECTION` (`out` : SERVER → CLIENT, `in` : CLIENT →
   SERVER), `CAPPED` (`"0"`/`"1"`) et le champ `BYTES` (taille du paquet IP) ; un point par sondage et par sens mesuré.
   Sens non mesurable : pas de point, jamais 0. Un serveur ancien écarte ces points : rien n'est affiché.
5. **Alerte de baisse** : `Spec("mtu", "Path MTU", " B", 'SYNTRAF_PMTU_BYTES{CAPPED!="1"}', worse="down",
   abs_margin=8, keys="MESH_GROUP,CLIENT,SERVER,DIRECTION", window="30m")` (*mon choix, relecture* : fenêtre de 30
   min, au-delà de la cadence de 10 min, comme le TCP a la sienne). L'explication nomme le sens « émetteur →
   récepteur ».
6. **Alerte de fragmentation** : par sens, MTU (non `CAPPED`) < `PACKET_SIZE` du mesh group + 28 ; absolue (pas de
   baseline), évaluée sur la dernière valeur des 30 dernières minutes (un sondage manqué ne la ferme pas), même
   cycle de vie et même page Alertes que les autres alertes de flux. `PACKET_SIZE` + 28 > 1500 : pas d'alerte (la
   mesure plafonne à 1500).
7. **Affichage** : Grafana — matrice « MTU du chemin » (par flux, seuils : rouge sous `PACKET_SIZE`+28, orange sous
   1500, vert sinon) et courbe par paire dans le tableau qualité ; live map — ligne « Path MTU » dans le panneau de
   détail de chaque sens (pas de mode de couleur : valeur rarement changeante). Documentation et `ROADMAP.md`.

## Non-objectifs

- IPv6 (projet IPv6 à part) ; MTU au-delà de 1500 (jumbo) ; sondage à la demande depuis l'interface.
- Pas de seuil de fragmentation pour les tests TCP (le TCP négocie son MSS).
- Pas de nouveau réglage dans l'interface (cadence et bornes en constantes).

## Anti-objectifs

- Perturber la mesure de latence ou de pertes de l'écho (le sondage passe par un socket et des numéros à part, hors
  des statistiques de l'écho).
- Une amplification : une réponse n'est jamais plus grande que la requête qui l'a provoquée.
- Une MTU inventée (0 ou 1500 par défaut) quand le sens n'est pas mesuré.
- Un faux « trop gros » à cause d'une perte : plusieurs essais avant de conclure.

## Contraintes

- Compatibilité : sondes 0.45.4x mélangées (réflecteur ancien = sens aller seulement ; émetteur ancien = rien) ;
  champs ajoutés seulement ; protocole TWAMP inchangé pour les autres.
- Le réflecteur garde sa limite de débit (les sondages comptent dedans) ; un sondage = au plus ~3 × log2(924) ≈ 30
  paquets par balayage (deux balayages pour une paire NAT) toutes les 10 minutes par cible.
- Linux et Windows ; pas de dépendance nouvelle (bibliothèque standard).

## Laissé au constructeur

- Découpage (`lib/st_pmtu.py` à côté de `st_twamp`), numéros de séquence du sondage, délai d'attente d'une réponse.
- Requêtes Grafana exactes, emplacement des panneaux.
