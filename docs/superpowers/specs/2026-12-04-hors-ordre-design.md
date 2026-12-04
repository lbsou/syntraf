# Paquets hors d'ordre des flux UDP — conception

Feuille de route v1.2 « LENS » : « Out-of-order packets (reported by iperf3, not stored yet) ». Premier des trois
projets retenus (puis MTU du chemin, puis latence aller simple ; sondes applicatives plus tard).

## Intention

Voir, sens par sens, la part des paquets du flux UDP mesuré qui arrivent dans le désordre, au même endroit que les
pertes et la gigue : Grafana **et la live map** (demande explicite de l'utilisateur). Le réordonnancement casse la
voix et la vidéo comme une perte (tampon de gigue), et révèle un équilibrage par paquet ou un chemin instable.

## État actuel (constaté le 2026-12-04)

- iperf3 (iperf3v v3.22.1-v2, `src/iperf_api.c`) tient le compteur par intervalle (`interval_outoforder_packets`)
  mais ne l'écrit que dans l'événement `end`. Les flux tournent en `-t 0` : l'événement de fin n'arrive presque jamais.
- L'écho TWAMP mesure déjà le réordonnancement par sens (`REORDER_FWD_PCT` / `REORDER_REV_PCT`, train de 10 paquets
  par intervalle), affiché dans la matrice Grafana « Réordonnés ». Il reste tel quel.

## Approches

- A. Live map avec le réordonnancement TWAMP : immédiat, mais 10 paquets par intervalle (pas de 10 %).
- B. Ajouter `out_of_order` aux intervalles UDP d'iperf3v, le stocker, l'afficher (Grafana, live map).
- **C (retenue par l'utilisateur)** : B, et le TWAMP reste dans Grafana. La live map ne montre que la valeur du flux
  UDP, comme les pertes et la gigue : on ne mélange pas deux sources sur une case.

## Objectifs

1. **iperf3v v3.22.1-v4** : champ `out_of_order` (entier) dans le JSON d'intervalle UDP du récepteur, par flux
   (`streams[]`) et dans la somme (`sum`, `sum_bidir_reverse`) = somme des flux. Rien d'autre ne change (sortie
   texte, émetteur, TCP). Publication par le tag, la CI du fork (`iperf3v-release.yml`) construit Linux, Windows et
   macOS. L'utilisateur a autorisé cette republication.
2. **Sonde** : `json_interval` lit `out_of_order` quand il est présent. Le point SYNTRAF reçoit alors deux champs :
   `RX_PACKET_OUT_OF_ORDER` (entier) et `RX_PCT_OUT_OF_ORDER` (= 100 × hors d'ordre / paquets, borné 0–100 ;
   iperf3 compte dans `packets` le plus haut numéro reçu, soit les paquets attendus). Champ absent (binaire ancien) ou
   aucun paquet dans l'intervalle (perte totale) : **aucun** de ces deux champs, jamais 0.
3. **Serveur** : `RX_PACKET_OUT_OF_ORDER` dans `INTEGER_FIELDS` (`lib/st_victoriametrics.py`). Les points de silence
   (`st_outage.loss_point`) n'en portent pas.
4. **Grafana** : dans la rangée « Ordre des paquets » du tableau des matrices, une matrice « Hors d'ordre UDP · 1 min »
   (`SYNTRAF_RX_PCT_OUT_OF_ORDER`, mêmes seuils `REORDER_STEPS` 0,5 / 2 / 5 %) à côté de « Réordonnés » (renommée
   « Réordonnés (écho) » si la place le demande) ; dans le tableau d'un flux, une série « Paquets hors d'ordre par
   intervalle » à côté de « Paquets perdus par intervalle ». Textes d'aide : source (iperf3, flux UDP) et différence
   avec l'écho.
5. **Live map** : par sens `ooo_pct` (moyenne sur la fenêtre de la carte, comme `loss`), grade avec les mêmes seuils,
   pire des deux sens sur le lien ; option « Hors d'ordre » dans le sélecteur de métrique ; ligne dans le panneau de
   détail. Sens coupé en UDP (flux désactivés) : masqué comme pertes et gigue. Sans donnée : « — ».
6. **Paquetage et lab** : `IPERF3V_TAG = "v3.22.1-v4"` (`packaging/build_packages.py`), `IPERF3_REF` du Dockerfile du
   lab, tests de versions groupées à jour. Documentation (`docs/html/index.html`) et `ROADMAP.md` (case cochée).

## Non-objectifs

- Pas d'alerte (baseline) ni d'effet sur le MOS ou la corrélation pour l'instant.
- Pas de lecture de la sortie texte d'iperf3 (ancien chemin) ni de l'événement `end`.
- Le TWAMP n'est pas modifié.
- La livraison du binaire : aujourd'hui iperf3v n'arrive sur une sonde que par le paquet d'installation (la mise à
  jour à distance ne transporte que le code, `lib/st_github_update.py`). L'utilisateur a choisi de faire livrer
  iperf3v par la mise à jour à distance : c'est le **projet suivant**, avec sa propre conception. Ce projet-ci
  fonctionne sans lui (case vide tant que la sonde a l'ancien binaire) et ne l'attend pas.

## Anti-objectifs

- Afficher 0 % là où la mesure n'existe pas (sonde ou binaire ancien) : faux « tout va bien ».
- Casser une sonde 0.45.x existante ou un iperf3 non-iperf3v (ESnet, binaire système) : le champ est facultatif.

## Contraintes

- Compatibilité : sondes et serveurs 0.45.4x mélangés ; protocole de contrôle inchangé (seulement des champs de plus
  dans les points).
- Le fork reste au plus près d'ESnet : patch minimal, isolé, décrit dans son journal des changements.
- Pas de push du dépôt SYNTRAF ni de publication sans accord ; la republication d'iperf3v est autorisée.

## Choix laissés au constructeur (décidés par moi, à corriger au besoin)

- Noms des champs et de la métrique ci-dessus (calqués sur `RX_PCT_LOSS` / `RX_PACKET_LOSS`).
- Fenêtre et agrégation de la live map : celles des pertes.
- Version du fork : v3.22.1-v4 (v3 existe déjà pour macOS).
- Vérification : un essai réel dans le lab avec réordonnancement provoqué (`tc qdisc ... netem reorder`) sur un sens,
  pour voir la valeur arriver dans VictoriaMetrics, Grafana et la live map.
