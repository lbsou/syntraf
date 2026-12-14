# Auto-test du poste : durée et débit choisis, détail par seconde, historique

Date : 2026-12-14. Branche `feat/autotest-poste`. Suite de 79b95f5 (30 s par passe).

## Pourquoi

L'utilisateur veut un échantillon représentatif des pertes du poste. Les pertes en boucle locale viennent par rafales
(un blocage du récepteur plus long que tampon ÷ débit) ; en production, des rafales toutes les 15 min. L'échantillon
utile est le nombre de blocages observés, pas le nombre de paquets : il faut des passes longues (jusqu'à 60 min) et le
détail seconde par seconde pour distinguer des pertes réparties (le poste ne suit pas) d'une rafale isolée.
Aujourd'hui, seul le dernier résultat est gardé, en mémoire : il est perdu au redémarrage du serveur.

## Objectifs

1. Débit (Mb/s) et durée par passe choisis à la demande ; débit pré-rempli avec le calcul actuel (`plan()`), durée
   30 s par défaut, de 2 s à 3600 s.
2. Détail par seconde de chaque passe : secondes avec pertes, pire seconde, moments des pertes.
3. Seconde passe (tampon agrandi) sautée quand la première ne perd rien : elle n'apporte rien au verdict.
4. Bouton « Arrêter » pour un test en cours (ou encore en file).
5. Historique persistant (survit au redémarrage) et tableau de toutes les sondes sur la page de diagnostic : en cours,
   testées (dernier résultat), jamais testées ; historique et détail de la sonde choisie.

Hors champ : test de référence comparé aux suivants (« baseline » au sens fort), graphique Grafana, relecture des
anciens résultats depuis VictoriaMetrics.

## Contraintes

- Sondes installées : `command_problem` refuse DURATION > 30. Elles gardent leur comportement ; le serveur refuse
  (409, « mettez la sonde à jour ») une durée > 30 s ou un arrêt pour une sonde sans la nouvelle capacité. Jamais de
  réduction silencieuse.
- Le débit accepté par les anciennes sondes (0,1 Mb/s à 2 Gb/s) ne change pas.
- La mise de côté des compteurs de pertes locales (`st_local_loss.selftest_disturbs`) doit couvrir tout le test : la
  fin prévue dépend de la durée, plus du TIMEOUT_S fixe de 180 s.
- Bibliothèque standard côté sonde.

## Approche retenue

Nouvelle capacité `HOST_SELFTEST_V2` annoncée par les sondes à jour ; elle couvre : durée jusqu'à 3600 s, action
`HOST_SELFTEST_STOP`, seconde passe sautée, détail par seconde. (Écartées : une capacité par fonction, inutilement
fine ; déduire de la version, fragile.)

Détail par seconde : le JSON du **serveur** iperf3 (`-s -1 -J`) porte `lost_packets` par intervalle (vérifié en
3.22 dans le lab) ; la sortie du serveur est capturée au lieu d'être jetée. Le résumé voyage dans le point
`SYNTRAF_HOST_SELFTEST` : champs numériques `SECONDS`, `LOSS_SECONDS`, `WORST_SECOND_PCT`, et `LOSS_EVENTS`
(chaîne JSON `[[décalage_s, perdus], …]`, 300 premières secondes avec pertes au plus, `LOSS_EVENTS_MORE` = le reste) ;
suffixe `_BIG` pour la seconde passe. Chaîne JSON comme `SYNTRAF_PATH.RESULT` (VictoriaMetrics l'ignore).

Persistance : `<données>/host_selftests.json`, sur le modèle de `paths.json` (`_STORE` paresseux, écriture atomique) :
demandes en cours, fin du dernier trafic par sonde, historique (50 tests par sonde, 90 jours). Une demande expirée
sans réponse entre dans l'historique avec l'état `timed_out`, un test arrêté avec `stopped`.

Délais : la commande peut partir vers la sonde jusqu'à `SEND_SLACK_S` (180 s, l'ancien TIMEOUT_S) après la demande ;
la fin prévue = demande + SEND_SLACK_S + 2 × (durée + 25 s).

## API

- `POST /api/v1/clients/<uid>/host-selftest` : corps facultatif `{RATE_MBPS, DURATION_S}`.
- `POST /api/v1/clients/<uid>/host-selftest/stop`.
- `GET /api/v1/clients/<uid>/host-selftest` : en plus `plan` (débit et taille proposés), `max_duration_s`,
  `can_stop`, `history` (plus récent d'abord).
- `GET /api/v1/host-selftests` : une ligne par sonde (connue ou connectée) : en cours, dernier résultat, nombre de
  tests, capacités.

## Page de diagnostic

Section « Host self-test » visible sans lancer le diagnostic : tableau de toutes les sondes (état, dernier test,
débit, durée, pertes défaut / agrandi, verdict, bouton Tester / Arrêter). Formulaire : débit (Mb/s), durée
(nombre + s/min), durée totale estimée. Sonde choisie : verdict, passes, moments des pertes (rafales regroupées),
historique. Textes traduits (fr.json).

## Laissé au constructeur

Mise en page exacte, regroupement des secondes en rafales à l'affichage, libellés.
