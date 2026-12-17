# Icône Wi-Fi sur les sondes — conception courte (2026-12-17)

## Intention
Voir d'un coup d'œil qu'une sonde mesure par le Wi-Fi. En production (INVESTIGATION_930), W34650 perdait ~3 % en
réception : il était en Wi-Fi, mais on ne l'a su qu'en ouvrant son diagnostic. Approuvé par l'utilisateur (« Go »).

## Objectifs / non-objectifs
- Icône Wi-Fi à côté du nom de la sonde : carte en direct, page d'accueil (tableau d'état), Configuration › Clients.
- Bulle au survol : interface(s), SSID, signal (dBm), borne (BSSID) — ce que la sonde a dit.
- Signal faible (< −70 dBm, seuil du diagnostic `WEAK_SIGNAL_DBM`) : icône orange (texte « weak » sur la carte).
- Relecture de la carte à un instant passé : état Wi-Fi de cet instant (métriques historisées par /metrics).
- Non-objectifs : aucun changement côté sonde ; pas d'alerte nouvelle ; rien pour les sondes < 0.45.200 (pas de lien
  rapporté → pas d'icône).
- Anti-objectif : une icône qui ment (sonde déconnectée ou valeur périmée affichée comme Wi-Fi actuel).

## Règle
Une sonde est « en Wi-Fi » si au moins une des interfaces qu'elle utilise vers le serveur ou un pair
(`link.interfaces`, déjà réduit aux interfaces utilisées) est de type `wifi`. Sonde déconnectée ou valeur trop vieille
(`st_host_stats.latest` → None) : pas d'icône.

## Approches
1. **Résumé calculé côté serveur (`st_link.wifi_summary`) exposé partout, rendu par un seul assistant JS** — retenu :
   une seule règle, testable en Python, et la relecture (VictoriaMetrics) produit le même résumé.
2. Calcul en JS depuis `host.link` dans chaque page : pas de test unitaire, et /config/clients n'a pas le lien.
3. Colonne « Link » dédiée dans les tableaux : plus encombrant que l'icône demandée.

## Conception
- `lib/st_link.py` : `wifi_summary(link)` → None ou `{interfaces, ssid, bssid, signal_dbm, weak}` (pire signal si
  plusieurs interfaces Wi-Fi).
- `/status` (clients) et `/topology/live` (nodes) : champ `wifi`. `/config/clients` : champ `WIFI` (comme `LAST_SEEN`,
  ignoré à l'enregistrement).
- Relecture : `st_live_map.read_wifi(vm, at)` depuis `syntraf_client_interface_info{type="wifi"}` et
  `syntraf_client_wifi_signal_dbm` (2 min avant l'instant).
- `st_app.js` : `st.wifiIcon(wifi)` → `<i class="fas fa-wifi">` (bleu, orange si faible) avec bulle échappée.
- Carte : « 📶 » après le nom dans l'étiquette du nœud (« 📶 weak » si faible) ; ligne de légende.

## Laissé au constructeur
Texte exact des bulles et de la légende (anglais, traduit par i18n), placement fin dans les tableaux.
