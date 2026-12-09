# Pertes dans la pile locale du poste — conception

Date : 2026-12-08. Demande de l'utilisateur : « tester / baseliner le poste afin de s'assurer que les pertes ne sont
pas dans la stack locale (buffer, pilote intermédiaire…) », Linux et Windows. Approuvé par « go » : les trois volets
proposés (A compteurs en continu, B auto-test à la demande, C tampon UDP réglable), exécutés en direct.

## Intention

Quand SYNTRAF mesure des pertes entre deux sondes, dire si elles ont eu lieu **dans le poste** (carte, pilote, file du
noyau, tampon de la socket UDP, iperf3 trop lent) ou **sur le réseau**. Sans cette preuve, une perte sur un poste
chargé passe pour un défaut du réseau.

Non-buts : capture de paquets, mesure des pertes d'un autre programme que SYNTRAF, correction automatique.
Anti-but : une fausse alerte « poste en cause » due au trafic des autres applications (leçon de BaselinePoste,
2026-11-12 : sur un petit flux, l'écart UDP → application d'un compteur global donnait un faux « critique »).

## Couches et compteurs

| Couche | Linux | Windows |
|---|---|---|
| Carte, pilote | `/proc/net/dev` via psutil : `dropin`, `errin`, `dropout`, `errout` | psutil (GetIfEntry2 : InDiscards, InErrors, OutDiscards, OutErrors) |
| Noyau avant UDP | `/proc/net/softnet_stat` : dropped, time_squeeze | — |
| UDP (global) | `/proc/net/snmp` : RcvbufErrors, SndbufErrors, InErrors | `GetUdpStatisticsEx2` / `GetUdpStatisticsEx` (AF_INET) : InErrors |
| Socket de chaque flux | `/proc/net/udp`, colonne drops, par port local d'écouteur | — (pas de compteur par socket) |
| Plafond des tampons | `/proc/sys/net/core/rmem_max`, `rmem_default` | — |

Linux `rx_dropped` compte aussi les trames d'un protocole inconnu (LLDP, VLAN non configuré…) : les pertes de la
carte en réception sont une **information**, pas une alerte. Les erreurs de la carte, les débordements de tampon UDP,
la file softnet et les pertes par socket sont des **alertes**.

## Volet A — compteurs en continu

- Sonde : `lib/st_local_loss.py`, `Meter` cumule les écarts positifs depuis son démarrage (un compteur qui recule —
  socket rouverte, compteur 32 bits qui reboucle — repart de sa nouvelle valeur). Envoyé dans `SAVE_STATS_METRIC`,
  champ `local_loss` (un serveur ancien l'ignore) : `{"os", "totals": {compteur: cumul}, "ports": {port: cumul},
  "rcvbuf_max", "rcvbuf_default"}`. Ports : ceux des écouteurs iperf3 de la sonde.
- Serveur : `clean()` (bornes, types), historique de 15 min par sonde, `recent()` = augmentation sur 10 min
  (une baisse = sonde redémarrée : la nouvelle valeur compte). `/metrics` : compteurs
  `syntraf_client_local_drops_total{client,counter}` et `syntraf_client_socket_drops_total{client,port,peer,mesh_group}`.
- Diagnostic : contrôle « Local drops » (après « Network interface »), sur les 10 dernières minutes.
- Grafana : panneaux « Pertes locales » à côté de la charge du poste (`increase(...[5m])`).

## Volet B — auto-test du poste à la demande

Bouton sur la page de diagnostic → action `HOST_SELFTEST` par le canal de contrôle. La sonde, dans un fil à part :
iperf3 serveur `--one-off` sur 127.0.0.1 (port libre), puis client UDP en boucle locale au débit demandé (par défaut
la somme des débits que la sonde reçoit, × 1,5, au moins 10 Mb/s), avec la taille de paquet la plus courante, 10 s ;
puis le même tir avec un tampon agrandi (`-w`, borné au plafond du système). Écarts des compteurs locaux pendant
chaque tir. Résultat : mesure `SYNTRAF_HOST_SELFTEST` (gardée en mémoire par le serveur, écrite dans la base).
Lecture : pertes en boucle locale = le poste ne suit pas, sans le réseau ; pertes qui disparaissent avec `-w` = le
tampon de la socket est en cause. La boucle locale ne passe pas par la carte : le volet A la couvre.

## Volet C — tampon UDP réglable

Champ optionnel `SOCKET_BUFFER` du mesh group (et du profil), en octets ou avec unité K/M, vide = défaut du système.
Le connecteur le passe à iperf3 (`-w`), qui l'applique aux deux bouts (le serveur reçoit `window` dans les
paramètres du test). Attention (source iperf3, `iperf_udp_buffercheck`) : un tampon plus grand que ce que le système
accorde fait **échouer** le test (IESETBUF2) ; Linux accorde au plus 2 × `rmem_max` (212 992 o par défaut).
Le diagnostic signale une sonde Linux dont le plafond est sous le tampon demandé par ses pairs.

## Laissé au constructeur

Seuils (toute perte > 0 compte, avec son nombre), libellés exacts, ordre des panneaux Grafana.
