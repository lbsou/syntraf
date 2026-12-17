# Icône Wi-Fi sur les sondes — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans (exécution directe, choix habituel de
> l'utilisateur), puis relecture opus de la branche et campagne de chasse aux bugs. Étapes en cases à cocher.

**Goal:** une icône Wi-Fi à côté du nom d'une sonde qui mesure par le Wi-Fi (carte, accueil, Clients).

**Architecture:** une règle unique côté serveur (`st_link.wifi_summary`) donne un résumé `wifi` ajouté à /status,
/topology/live (direct et relecture) et /config/clients ; un seul assistant JS (`st.wifiIcon`) le dessine.

**Tech Stack:** Python 3.14 (Flask), JS sans framework, Cytoscape (carte), bootstrap-table, Font Awesome.

**Spec:** `docs/superpowers/specs/2026-12-17-icone-wifi-design.md`

## Global Constraints
- Seuil de signal faible : `signal_dbm < -70` (`lib/st_diagnosis.WEAK_SIGNAL_DBM`, réutilisé, pas recopié).
- Aucun changement côté sonde ; textes d'interface en anglais (traduits par lib/webui i18n).
- Tout texte venu d'une sonde (SSID, nom d'interface) est échappé (`st.esc`).
- Branche `feat/icone-wifi` ; tests : `python -m pytest -q -p no:cacheprovider lab/tests --ignore-glob='*_docker.py'`.

## Review Focus
- Sonde avec Ethernet + Wi-Fi (Wi-Fi vers un pair seulement) : icône affichée, bulle nomme l'interface Wi-Fi.
- SSID masqué par Windows (ssid None) et signal inconnu : icône sans « weak », bulle sans « None ».
- Sonde déconnectée ou valeur périmée : pas d'icône (host None → wifi None).
- SSID contenant `<script>` ou des guillemets : échappé dans la bulle (title) et l'étiquette de la carte.
- Relecture sans métriques Wi-Fi (base vide, erreur de requête) : pas d'icône, pas d'exception.

---

### Task 1: règle `wifi_summary` et champ `wifi` dans /status et /config/clients

**Files:** Modify `lib/st_link.py`, `lib/webui/st_status.py` (lignes de clients), `lib/st_mesh_group_ops.py`
(`list_clients`, à côté de `LAST_SEEN`). Test : `lab/tests/test_link.py`.

**Interfaces — Produces:** `st_link.wifi_summary(link: dict | None) -> dict | None` :
`{"interfaces": [noms triés], "ssid": str|None, "bssid": str|None, "signal_dbm": float|None, "weak": bool}` ;
plusieurs interfaces Wi-Fi : celle au pire signal fournit ssid/bssid/signal. Champ `wifi` dans chaque client de
/status ; `WIFI` dans chaque ligne de /config/clients (depuis `st_host_stats.latest(obj)`).

- [ ] Tests rouges : `test_wifi_summary_*` — None/{} → None ; Ethernet seul → None ; Ethernet + Wi-Fi(-58) →
  `{"interfaces": ["Wi-Fi"], "ssid": "CORP", "bssid": ..., "signal_dbm": -58, "weak": False}` ; -75 → weak True ;
  wifi sans bloc `wifi` (SSID masqué) → ssid None, signal None, weak False ; deux Wi-Fi (-60, -80) → signal -80.
- [ ] Implémenter ; tests verts.
- [ ] Brancher /status et /config/clients ; test : une ligne de `list_clients` a `WIFI` None sans sonde connectée.
- [ ] Commit.

### Task 2: carte en direct (direct et relecture)

**Files:** Modify `lib/st_live_map.py` (`build` : `wifi` du client dans le nœud ; nouveau `read_wifi`),
`lib/st_mesh_group_ops.live_topology`. Test : `lab/tests/test_live_map.py`.

**Interfaces — Produces:** `st_live_map.read_wifi(vm, at) -> {uid: wifi_summary}` depuis
`last_over_time(syntraf_client_interface_info{type="wifi"}[2m])` (étiquettes client, interface) et
`last_over_time(syntraf_client_wifi_signal_dbm[2m])` (client, interface, ssid, bssid) ; reconstruit un `link`
minimal et passe par `st_link.wifi_summary`. Erreur de requête → {}.

- [ ] Tests rouges : nœud porte `wifi` ; nœud inconnu `wifi` None ; `read_wifi` avec un faux VM (A en Wi-Fi -72 →
  weak ; B rien) ; faux VM qui lève → {}.
- [ ] Implémenter ; brancher `live_topology` (direct : `wifi_summary(host["link"])` ; relecture : `read_wifi`).
- [ ] Commit.

### Task 3: affichage (st_app.js, carte, accueil, Clients)

**Files:** `lib/webui/static/js/st_app.js` (`st.wifiIcon(wifi) -> string` HTML, exporté dans `window.st`),
`lib/webui/templates/live_map.html` (`nodeLabel` : « 📶 » ou « 📶 weak » ; ligne de légende ; bulle du panneau),
`lib/webui/templates/home.html` (après le nom), `lib/webui/templates/client_config.html` (colonne Name : formateur).
Test : nouveau `lab/tests/test_wifi_icon.py` (lecture des gabarits : appel présent, légende, échappement via `esc`).

- [ ] Tests rouges (gabarits et st_app.js contiennent `wifiIcon`, légende « Wi-Fi », `nodeLabel` utilise `n.wifi`).
- [ ] Implémenter : `<i class="fas fa-wifi ms-1 text-info|text-warning" title="…" aria-label="Wi-Fi"></i>` ; bulle :
  « Wi-Fi: <interfaces> · SSID … · -58 dBm · access point … » (parties absentes omises), « weak signal » si faible.
- [ ] Vérif visuelle dans le lab (puppeteer, mémoire « Test visuel du lab ») si une sonde du lab est en Wi-Fi ;
  sinon capture avec données simulées. Suite complète verte. Commit.
