# Membres d'un mesh group gérés depuis sa fenêtre d'édition — conception courte

Date : 2026-11-30. État : à valider.

## Intention
Ajouter et retirer des sondes d'un mesh group depuis la fenêtre du groupe (création et modification), sans passer
sonde par sonde dans la page Clients. Le parc peut compter des centaines de sondes : on les trouve **par leur nom**.

Aujourd'hui l'appartenance est portée par chaque sonde (`SERVER_CLIENT[].MESH_GROUP_UID_LIST`, cases du formulaire
Client) ; la fenêtre du groupe ne fait qu'afficher `MEMBER_UIDS`, et un hub choisi rejoint le groupe
(`_apply_topology`, `lib/st_mesh_group_ops.py`).

## Objectifs / non-objectifs
- Objectifs : liste filtrable par nom, sélection en lot des résultats d'une recherche, résumé de topologie recalculé
  à chaque case, un seul aperçu (diff, clients touchés, garde-fous de capacité) et une seule entrée d'audit.
- Non-objectifs : filtres par étiquette ou expression régulière (les étiquettes n'existent pas encore, v1.3),
  glisser-déposer, changement du stockage. Les cases de la page Clients restent.
- Anti-objectif : une modification qui écrase en silence un changement d'appartenance fait ailleurs pendant que la
  fenêtre était ouverte, ou qui retire un hub de son groupe.

## Approches considérées
- **A. Liste unique filtrable à cases (retenue).** `bootstrap-table` dans la fenêtre : recherche, pagination, case
  d'en-tête qui coche les résultats filtrés. Cohérente avec le reste de l'interface, tient des centaines de lignes,
  sélection en lot gratuite.
- B. Étiquettes des membres + champ d'ajout à suggestions : lisible, mais ajout un par un et composant nouveau.
- C. Deux colonnes disponibles / membres : claire, mais trop large pour la fenêtre et plus de code.

## Conception

### API (`POST /api/v1/mesh-groups`, `PUT /api/v1/mesh-groups/{uid}`)
- Nouveau champ facultatif `MEMBER_UIDS` (même nom qu'en lecture ; `MEMBERS` y est déjà le nombre de membres) : liste d'UID de sondes déclarées. **Absent = appartenance inchangée**
  (compatibilité des scripts existants). **Présent = appartenance exacte** : le groupe est ajouté au
  `MESH_GROUP_UID_LIST` des sondes listées et retiré des autres (forme idempotente, utile pour la v1.4 déclarative).
- Les hubs restent toujours membres : un hub absent de `MEMBER_UIDS` est ajouté, comme aujourd'hui.
- UID inconnu → erreur de champ `MEMBER_UIDS` (« Declared clients only »), rien n'est écrit.
- Tout passe par `create` / `update` puis `_commit` : même `dry_run`, même aperçu, mêmes garde-fous de capacité,
  action d'audit inchangée (`CREATE_MESH_GROUP` / `UPDATE_MESH_GROUP`).
- Documenter `MEMBER_UIDS` dans la description OpenAPI (`lib/webui/st_api_v1.py`).

### Interface (`lib/webui/templates/mesh_group_config.html`)
```
Membres : 12 sur 340 · +3 / −1     [ Rechercher : mtl______ ]  [x] Membres seulement
[☑] Nom            Description     État          Entrant
[☑] MTL-SIEGE      Siège           connecté
[☐] MTL-ENTREPOT                   connecté      sortant seulement
[🔒] MTL-HUB        hub             connecté
                     ‹ 1 2 3 ›
```
- Révision du 2026-12-01 (demande de l'utilisateur) : la liste est dans une **fenêtre à part**, ouverte par-dessus
  celle du groupe par « Choisir les membres… ». La fenêtre du groupe garde le compteur et les 20 premiers membres
  (badges, hubs en bleu, puis « + N autres »). OK garde le choix ; Annuler ou Échap rend la sélection de l'ouverture.
- Recherche : contient, sans casse, sur le nom (et la description si gratuit avec `bootstrap-table`).
- La sélection survit à la recherche et à la pagination ; la case d'en-tête coche ou décoche les lignes filtrées.
- Membres actuels triés en premier à l'ouverture ; bascule « Membres seulement ».
- Hubs : case cochée et verrouillée, badge « hub » ; changer de hub met la liste à jour.
- Compteur `N membres · +a / −b` ; le résumé de topologie (`renderTopologySummary`) utilise la sélection courante
  au lieu de `groupMembers` figé, avertissement des paires non mesurées compris.
- `MEMBER_UIDS` n'est envoyé que si la sélection diffère de celle de l'ouverture : enregistrer un autre champ ne touche
  pas l'appartenance (limite l'écrasement d'un changement concurrent).
- Textes traduits dans `static/i18n/fr.json`.

## Laissé au développeur
- Source de l'état « connecté / déconnecté / en pause » : l'API déjà utilisée par la page Clients ; colonne omise si
  coûteuse.
- Option `bootstrap-table` exacte pour conserver la sélection (`maintainMetaData`) et hauteur de la liste.

## Tests
`lab/tests` : ajout, retrait, hub conservé même absent de `MEMBER_UIDS`, UID inconnu refusé sans écriture, champ absent
= inchangé, `dry_run` n'écrit rien, création avec membres, aperçu qui liste les clients touchés ; test de l'API.
