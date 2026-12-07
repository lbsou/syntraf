# Latence aller simple — conception

Feuille de route v1.2 « LENS » : « One-way latency (the probe clock offset is already measured) ». Quatrième projet
de la série (après le hors d'ordre, la livraison d'iperf3v et la MTU du chemin).

## Intention

Savoir, pour chaque paire de sondes, la latence de **chaque sens** (A → B et B → A) au lieu du seul aller-retour :
voir lequel des deux sens se dégrade (file d'attente du montant d'un lien Starlink ou LTE, route asymétrique), et
cesser de supposer, pour le MOS, que chaque sens vaut RTT / 2.

## Approche (retenue par l'utilisateur)

Toutes les sondes se synchronisent **de façon agressive sur l'horloge du serveur**, par SYNTRAF lui-même, et l'écho
UDP (TWAMP-Light, `lib/st_twamp.py`) horodate avec cette **horloge SYNTRAF**, pas avec l'horloge du système.

Écartées : la latence d'un sens avec l'horloge du système seule (dépend de NTP, que SYNTRAF ne contrôle pas, et
d'une borne d'erreur que Windows donne mal) ; GPS ou PTP obligatoires (matériel). Ils restent possibles plus tard
comme source meilleure (non-objectif ici).

**Limite assumée, dite telle quelle à l'utilisateur** : synchroniser souvent réduit le bruit, pas le biais d'un
trajet sonde ↔ serveur **asymétrique de base** (propagation, pas file d'attente) : l'horloge d'une telle sonde est
fausse de la moitié de cette asymétrie, de façon stable, sans que rien ne le révèle. Conséquences :
- la somme aller + retour redonne toujours le RTT exact ; l'erreur ne fait que déplacer des ms d'un sens à l'autre ;
- l'erreur est **bornée** : |erreur| ≤ (trajet de l'échange retenu) / 2 pour chaque sonde ; elle est publiée ;
- une file d'attente **passagère** (bufferbloat) ne biaise pas l'horloge (on garde les échanges les plus rapides,
  donc sans file), et se voit donc dans le bon sens ; une asymétrie **permanente** sur le chemin commun avec le
  serveur reste invisible (elle apparaît partagée moitié-moitié).

## État actuel (constaté)

- `lib/st_clock.py` : à chaque `AWAITING_COMMAND` (environ une fois par seconde, `CONTROL_CHANNEL_HEARTBEAT` = 1),
  la sonde envoie T1 (`time.time()`), le serveur garde T2/T3, la sonde rapporte T1/T4 dans l'échange suivant ; **le
  serveur** calcule l'écart (échange le moins retardé parmi les 32 derniers) et la dérive (pente sur une heure). La
  **sonde ne connaît pas son propre écart**. Sert à la page d'état et aux alertes d'horloge.
- `lib/st_twamp.py` : l'émetteur met `time.time()` dans la requête (T1) et mesure le RTT à l'horloge monotone ; le
  réflecteur met `time.time()` à la réception (T2) et au renvoi (T3). RTT = (T4 − T1 monotone) − (T3 − T2) : aucune
  horloge partagée. Champ « estimation d'erreur » constant (`ERROR_ESTIMATE` = 0x0001 : non synchronisé).
  Extension par repère dans le bourrage déjà en place (DSCP, MTU pleine taille).
- Points `SYNTRAF_LATENCY{MESH_GROUP, CLIENT (pair), SERVER (sonde qui mesure), UID}` : `RTT_MS`, `RTT_MIN_MS`,
  `RTT_MAX_MS`, `LOSS_PCT`, `REORDER_FWD_PCT`/`_REV_PCT`, DSCP. Paire NAT : seule la sonde NAT interroge.
- MOS (`lib/st_quality.py`) : latence d'un sens = RTT / 2. Alertes de référence (`lib/st_baseline.py`, `Spec`).
- Lab : les conteneurs partagent l'horloge de l'hôte (écart réel nul).

## Objectifs

1. **Horloge SYNTRAF de la sonde** (`lib/st_clock.py`) : `maintenant() = monotone + base`, jamais l'horloge du
   système (insensible aux sauts de NTP, de w32time ou d'un réglage manuel ; une sonde dont l'heure système est
   fausse mesure quand même). La base vient des échanges du canal de contrôle (objectif 2), estimée sur l'échange le
   plus rapide d'une fenêtre glissante longue (*mon choix* : 10 min, pour qu'une file d'attente de plusieurs minutes
   ne biaise pas l'horloge), corrigée de la dérive mesurée. Les corrections après la première sont **appliquées
   progressivement** (au plus 0,5 ms par seconde, *mon choix*, comme le « slew » de chrony) : l'horloge ne saute
   jamais, donc la latence d'un sens non plus. Une perte du serveur fige la base et la dérive ; la borne d'erreur
   croît avec le temps écoulé (dérive résiduelle) et la marque « synchronisée » tombe après 10 min sans échange.
   Monotone : `time.monotonic()` (QueryPerformanceCounter sous Windows depuis Python 3.13 ; SYNTRAF est en 3.14).
2. **Échange de temps sur le canal de contrôle** (*mon choix*, voir « Approches de transport ») : la réponse du
   serveur à `AWAITING_COMMAND` porte **T2 et T3** (référence du serveur) ; la sonde a T1 et T4 à sa monotone et
   calcule elle-même écart et trajet. Ce qui existe pour le serveur (page d'état, alertes d'horloge) reste tel quel.
   Référence du serveur : sa monotone plus une origine fixée à son démarrage (*mon choix* : un saut de l'horloge du
   serveur ne bouge pas toutes les sondes ; un redémarrage du serveur change l'origine : les sondes la retrouvent en
   une fenêtre, en glissant, et la borne d'erreur le dit en attendant). Serveur ancien (pas de T2/T3) : la sonde n'a
   pas d'horloge SYNTRAF, rien ne change pour elle.
   Précisions (*mes choix*, après relecture) :
   - **origine du serveur** = son heure murale lue une fois au démarrage, plus sa monotone : un redémarrage ne déplace
     la référence que de l'écart de son horloge entre deux démarrages (petit). La réponse porte aussi un **identifiant
     d'époque** (tiré au hasard à chaque démarrage du serveur) : à son changement, la sonde vide sa fenêtre, se
     recale d'un coup (seul saut permis, avec le premier) et reste « non synchronisée » 30 s. Toutes les sondes
     changent de référence ensemble : la latence d'un sens n'en est pas faussée ;
   - **T2/T3 sur toutes les réponses** à `AWAITING_COMMAND` (NOP ou commande) ; T3 pris juste avant la sérialisation
     de la réponse. Le calcul existant du serveur (page d'état, alertes d'horloge) garde ses propres instants,
     inchangé ;
   - **dérive côté sonde** : pente de l'enveloppe basse (l'échange le plus rapide de chaque tranche de 10 s) sur la
     fenêtre, dès 5 min de données ; avant, incertitude de dérive prise à 20 ppm (quartz ordinaire). L'échange retenu
     est celui qui **minimise la borne** (objectif 3), pas forcément le plus rapide : juste après un démarrage, un
     échange récent un peu plus lent vaut mieux qu'un rapide vieux de plusieurs minutes. Rien n'est gardé entre
     deux démarrages de la sonde : pendant ses premières minutes, `OWD_RELIABLE` peut valoir 0 (dit dans la
     documentation).
3. **Borne d'erreur d'une sonde** : moitié du trajet de l'échange retenu + incertitude de dérive × âge de cet échange
   + 0,05 ms (résolution, ordonnancement). En ms, publiée (objectif 6).
4. **Écho** : quand l'horloge SYNTRAF de l'émetteur est synchronisée, la requête porte T1 à l'horloge SYNTRAF et un
   **repère d'horloge** dans le bourrage avec la borne de l'émetteur ; un réflecteur qui comprend et dont l'horloge
   est synchronisée met T2/T3 à son horloge SYNTRAF et renvoie le repère avec **sa** borne. L'émetteur prend T4 à
   l'horloge SYNTRAF. Pour chaque écho : aller = T2 − T1, retour = T4 − T3. Sans repère dans la réponse (réflecteur
   ancien ou non synchronisé), ou émetteur non synchronisé : **pas de latence d'un sens**, jamais une valeur
   inventée. Le RTT reste calculé comme aujourd'hui (inchangé, quel que soit le cas). *Mon choix* : le champ
   « estimation d'erreur » de la RFC reste celui d'aujourd'hui (son bit S signifie « synchronisé sur UTC », ce que
   l'horloge SYNTRAF n'est pas). Le repère de la réponse n'est ajouté que s'il tient dans la longueur de la requête,
   comme le DSCP (la réponse n'est jamais plus grande) ; les requêtes de 64 octets lui laissent la place.
   Le serveur SYNTRAF n'est jamais une extrémité de l'écho (il n'a pas de réflecteur) ; une sonde installée sur la
   machine du serveur est une sonde comme une autre, synchronisée par la boucle locale (borne minime).
5. **Valeurs négatives** : un sens peut sortir négatif si l'erreur dépasse sa latence ; publié tel quel (la borne
   l'explique), jamais tronqué à 0 (la somme doit redonner le RTT).
6. **Points** : champs ajoutés à `SYNTRAF_LATENCY` (même point, mêmes étiquettes) quand au moins un écho a donné les
   deux sens : `OWD_FWD_MS`, `OWD_FWD_MIN_MS`, `OWD_FWD_MAX_MS` (aller : `SERVER` → `CLIENT`, de la sonde qui mesure
   vers son pair), `OWD_REV_MS`, `OWD_REV_MIN_MS`, `OWD_REV_MAX_MS` (retour : `CLIENT` → `SERVER`), moyennes sur les
   échos de l'intervalle, et `OWD_ERR_MS` (somme des deux bornes). `OWD_RELIABLE` = 1 si `OWD_ERR_MS` ≤ max(1 ms,
   10 % du plus petit des deux sens moyens), sinon 0 (*mon choix* de seuil, constantes, **recalibré après mesure
   dans le lab** : les bornes réelles du canal de contrôle n'y sont pas encore connues). Conséquence voulue : sur un
   LAN, des latences de quelques centaines de µs sont rarement « fiables » en absolu — leur variation l'est.
   Pour une paire sans NAT, chaque sonde mesure les deux sens : deux mesures de chaque sens, chacune dans son point
   (comme aujourd'hui pour le RTT). *Mon choix* : les alertes restent par série, comme celles du RTT ; l'affichage
   et le MOS prennent, pour un sens donné (émetteur → récepteur), la mesure récente de plus petite `OWD_ERR_MS`.
7. **Alertes** : `Spec` de référence sur `OWD_FWD_MS` et `OWD_REV_MS` par sens, `worse="up"`, mêmes marges que le
   RTT (*mon choix*). Une alerte de référence compare au passé du même sens : un biais constant d'horloge s'annule,
   donc **pas besoin de `OWD_RELIABLE`** pour alerter (c'est la variation qui compte). L'explication nomme le sens
   « émetteur → récepteur ». *Après relecture* : seuls les points dont `OWD_ERR_MS` ≤ 10 ms (la marge absolue de
   l'alerte) sont jugés — une correction d'horloge plus grande que la marge ouvrirait sinon une alerte à elle seule ;
   une sonde à l'horloge plus incertaine garde l'alerte du RTT.
8. **MOS** : quand `OWD_RELIABLE` = 1 et la valeur est récente, la latence utilisée pour le MOS d'un flux est celle
   de son sens (récepteur du flux) ; sinon RTT / 2 comme aujourd'hui.
9. **Affichage** :
   - live map : métrique « One-way delay » (couleur par sens, mêmes seuils que le RTT divisés par 2) ; panneau de
     détail de chaque sens : « 23,1 ms ± 0,4 » ; non fiable : valeur grisée et « ± 9,8 ms (horloge peu sûre) » ;
   - Grafana : matrice « Latence aller simple » par sens, courbes aller et retour par paire avec la marge en bande,
     et la variation (sens − son minimum sur 1 h) ;
   - page d'état des sondes : écart SYNTRAF, borne, « synchronisée » oui/non ;
   - documentation (`docs/html/index.html`) et `ROADMAP.md`.

## Approches de transport de la synchronisation (*mon choix*, à valider)

| | Canal de contrôle (retenu) | Échange UDP dédié vers le serveur |
|---|---|---|
| Pare-feu | rien de nouveau | un port UDP de plus à ouvrir sur le serveur |
| Cadence | ~1 par seconde, déjà en place | libre |
| Bruit | TCP + TLS + Python : retards de quelques ms, écartés par le filtre « plus rapide » | moindre |
| Biais d'asymétrie | le même | le même |

Le canal de contrôle suffit : à une seconde d'intervalle, une fenêtre de 10 min donne 600 échanges, dont les plus
rapides n'ont traversé ni file ni retard de TCP. L'UDP dédié reste une extension si les bornes mesurées le
justifient (non-objectif ici). Ce choix remplace l'« échange UDP dédié » évoqué dans la conversation.

## Non-objectifs

- Utiliser l'horloge du système, NTP, GPS ou PTP comme source (plus tard, si l'horloge SYNTRAF ne suffit pas).
- Régler l'horloge du système de la sonde.
- Latence d'un sens pour les flux iperf3 (seul l'écho la mesure).
- IPv6 (projet à part). Nouveaux réglages dans l'interface (constantes).

## Anti-objectifs

- Une latence d'un sens affichée sans sa marge, ou présentée comme exacte quand la marge est grande.
- Une sonde ou un serveur ancien qui casse, reçoit des champs inconnus refusés, ou publie des zéros.
- Un saut de la latence d'un sens causé par une correction d'horloge (d'où le glissement progressif).
- Toucher au RTT existant (valeurs, alertes, MOS quand la latence d'un sens n'est pas fiable).

## Compatibilité

- Protocole du canal de contrôle : T2/T3 ajoutés à une réponse existante ; une sonde ancienne les ignore.
- Écho : repère dans le bourrage, comme le DSCP ; réflecteurs et émetteurs anciens inchangés dans leur RTT.
- Points : nouveaux champs d'une mesure existante ; vérifier que `st_channel_guard` et l'écriture vers
  VictoriaMetrics/InfluxDB les acceptent sans liste fermée.

## Validation

- Tests : estimation (échange le plus rapide, fenêtre, dérive), glissement (jamais plus de 0,5 ms/s), borne
  (croissance hors ligne), calcul aller/retour avec deux horloges SYNTRAF décalées artificiellement, compatibilité
  (réflecteur ancien, émetteur non synchronisé, serveur sans T2/T3), `OWD_RELIABLE`, MOS par sens.
- Lab (horloge commune : l'écart vrai est nul, ce qui teste le zéro) :
  - **asymétrie hors du chemin du serveur** : retard netem en sortie de c1 vers c2 seulement (filtre par adresse) :
    c1 → c2 augmente du retard, c2 → c1 ne bouge pas ; marges de l'ordre du trajet de contrôle (relevées, elles
    servent à recalibrer le seuil de `OWD_RELIABLE`) ;
  - **asymétrie sur le chemin du serveur** : retard en sortie de la passerelle Starlink : la sonde STARLINK voit
    l'aller et le retour monter chacun d'environ la moitié, avec une marge ≥ cette moitié, marquée non fiable — la
    limite documentée, constatée ;
  - **file passagère** : retard ajouté puis retiré en moins de 10 min : vu dans le bon sens, horloge non biaisée ;
  - recette habituelle : ports, carte, Grafana, 0 ERROR, configuration rétablie.

## Laissé au constructeur

Format exact du repère d'horloge dans le bourrage (taille, position, après DSCP et MTU, unité de la borne) ; nom des
réglages internes ; découpage en modules (horloge SYNTRAF côté sonde dans `st_clock.py` ou à part) ; textes de
l'interface (anglais d'abord, traduction française).
