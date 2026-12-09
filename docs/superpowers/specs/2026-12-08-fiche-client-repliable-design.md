# Fiche d'un client en sections repliables — conception (courte)

Approuvée par l'utilisateur le 2026-12-08 (« 2- OK »).

## Pourquoi

La fenêtre d'édition d'un client (Clients › Modifier) empile une quinzaine de champs et quatre longs paragraphes
d'aide. L'essentiel (nom, adresse, mesh groups) se perd au milieu de réglages qu'on touche rarement.

## Ce qui est décidé

- **En haut, toujours visibles** : Nom, Adresse (fixe ou dynamique), Mesh groups, puis la ligne « Cibles ».
- **Trois sections repliables** (`<details>`), fermées par défaut, chacune avec un résumé d'une ligne dans son titre :
  - **Joignabilité** : « Derrière un NAT ou un pare-feu », l'avertissement « NAT détecté », le test « Tester ».
    Résumé : sortant seulement / joignable / entrant bloqué ou en partie bloqué / NAT détecté.
  - **Adresses et pairs** (client existant seulement) : adresses apprises et ajoutées, adresse préférée, adresse
    forcée par pair. Résumé : nombre d'adresses, adresse préférée, nombre d'adresses forcées.
  - **Avancé** : Description, débit sortant maximal, plage de ports, groupe de déploiement, mention des réglages
    avancés du fichier. Résumé : ce qui est renseigné, ou « rien de réglé ».
- **Aides en infobulles ⓘ** : les longs paragraphes d'aide deviennent un bouton ⓘ à côté du libellé (survol, focus
  au clavier, toucher) ; le bouton porte le texte en `aria-label` pour les lecteurs d'écran.
- **Une section s'ouvre d'elle-même quand elle demande attention** :
  - Joignabilité : NAT détecté, ou dernier test « entrant bloqué » / « en partie bloqué » sans « Derrière un NAT » ;
  - toute section qui contient un champ refusé à l'enregistrement (règle générale de `st.showFieldErrors` : les
    `<details>` fermés autour d'un champ en erreur s'ouvrent, puis le premier champ prend le focus).

## Choix laissés à l'implémentation (mes décisions)

- La Description va dans « Avancé » (elle n'agit pas sur les mesures) ; le résumé la mentionne quand elle est remplie.
- Les sections se referment à chaque ouverture de la fenêtre, puis la règle d'attention s'applique.
- Infobulles Bootstrap créées au premier survol ou focus (après la traduction de la page, sinon le texte resterait en
  anglais).
- Aucun changement d'API ni de ce qui est enregistré.

## Approches écartées

- Onglets : cachent l'état des autres onglets ; une erreur dans un onglet fermé passe inaperçue.
- Assistant en étapes : lourd pour une modification d'un seul champ.
