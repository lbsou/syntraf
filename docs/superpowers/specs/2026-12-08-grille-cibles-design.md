# Grille des cibles : une synthèse par cible au lieu d'une colonne par sonde

Date : 2026-12-08. Validé par l'utilisateur (« Grille des cibles, une colonne par sonde -> OK », 2026-12-07).

## Pourquoi

La page Targets › Results affiche une colonne par sonde. Avec 7 sondes c'est déjà large ; à 30, illisible. Il faut
une grille dont la largeur ne dépend pas du nombre de sondes.

## Décisions

1. **Une ligne par cible, largeur fixe.** Colonnes : Cible (nom, type, hôte, période, avertissements, inchangés) ·
   Sondes (compte par état : ● dans les seuils, ▲ au-delà, ✖ en échec ; en gris : en attente, ignorées, désactivées)
   · Pire résultat (l'état le plus grave, puis la pire valeur de la métrique principale, et la sonde qui la donne ;
   « pire » suit le sens du seuil de la métrique : `<` → la plus petite, sinon la plus grande).
2. **Filtre de sonde** à côté de Mesh group et Type. Une sonde choisie : la synthèse ne porte que sur elle.
   Le filtre Mesh group restreint aussi les sondes prises en compte ; « Problems only » garde les cibles dont une
   sonde retenue est au-delà ou en échec.
3. **Détail vertical au clic** (ligne, Entrée ou Espace) : une ligne par sonde affectée (les non affectées sont
   comptées, pas listées), avec état, valeur, heure de la dernière mesure et une courbe des 24 h (un seul appel
   `GET /api/v1/targets/<uid>/history` sans `client`, séries par sonde). Clic sur une sonde : le détail actuel de
   cette sonde (champs, grande courbe, Run now, Trace path), avec un retour à la liste. Une cible synchronisée
   garde la comparaison « même instant » (lien dans le détail).
4. **Pas de changement d'API** ; le calcul de la synthèse est une fonction pure du gabarit (`targetSummary`),
   testée avec node comme `historyShapes`.

## Non-objectifs

Pas de pagination ni de tri par colonne ; pas de changement de l'onglet Configure ni de Grafana.
