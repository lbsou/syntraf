# VM Windows du TrueNAS dans le lab — conception

Date : 2026-12-15. Dépôt : branche `qa/campagne-bugs`, code 0.45.428 (= release v0.45.428). État : à valider.

## 1. Intention

Ajouter au lab une vraie machine Windows : la VM `W11_LTSC_LAB` du TrueNAS (Windows 11 Entreprise LTSC 2024 en
évaluation, 192.168.3.142, voir § 3). Elle porte une sonde SYNTRAF Windows installée comme en production, mesurée
par des sondes du lab. Aujourd'hui toutes les sondes du lab sont des conteneurs Linux.

L'utilisateur n'a pas précisé ce qu'il veut y tester ; la conception reste donc générale : une sonde Windows réelle,
raccordée en permanence au lab, avec une mesure de référence propre et deux mesures à travers des liens dégradés.

Approche retenue par l'utilisateur (option 2 sur 3, voir § 6) : un mesh group dédié `LAB_WIN` qui réunit la VM,
STARLINK, LTE_5G et une nouvelle sonde conteneur propre `c6`.

## 2. Objectifs, non-objectifs, anti-objectifs

Objectifs :
- La VM s'enrôle auprès du serveur du lab et y reste connectée (canal de contrôle).
- Les flux du groupe `LAB_WIN` sont mesurés dans les deux sens pour chaque paire (VM ↔ c6, VM ↔ STARLINK,
  VM ↔ LTE_5G), avec les données dans VictoriaMetrics et Grafana comme les autres flux.
- La configuration survit à un redémarrage du lab (fichier `lab/config/server.toml`, pas l'interface).

Non-objectifs :
- Recréer la VM à l'expiration de l'évaluation (écarté par l'utilisateur).
- Mesurer la VM contre LAB_C1, LAB_C2, LAB_C3 : impossible sans `INBOUND_FROM` (§ 4).
- Injecter des pannes sur la VM ou sur le PC (`labctl degrade/cut` reste limité aux conteneurs, comme le dit le
  README : « Aucune panne n'est injectée sur le PC »).

Anti-objectifs (ce qui serait un échec même si ça marche) :
- Toucher au groupe `LAB_MESH` : ses 18 flux, `labctl up` (qui attend qu'ils écrivent), les scénarios et les tests
  doivent rester identiques.
- Rendre le lab dépendant de la VM : si la VM est éteinte (elle n'a pas de démarrage automatique), le lab démarre,
  `labctl up` aboutit et les scénarios passent ; seuls les flux de `LAB_WIN` qui la touchent sont muets.
- Exposer le lab sur le LAN par défaut : sans réglage explicite, rien ne doit écouter ailleurs que sur 127.0.0.1.

## 3. Constats (vérifiés le 2026-12-15)

- VM : TrueNAS VM id 20, 4 vCPU, 8 Go, carte virtio sur `br10` à MAC fixe `00:a0:98:79:bb:47`, bail DHCP du
  MikroTik 192.168.3.142 (dynamique, la MAC fixe le garde). Compte administrateur local `lb`. Accès de Claude :
  `ssh -i ~/.ssh/w11_ltsc_lab_ed25519 lb@192.168.3.142` (PowerShell, administrateur). Pare-feu Windows coupé par
  l'utilisateur. Windows en français : un test d'appartenance aux Administrateurs passe par le SID `S-1-5-32-544`.
- Conteneurs → VM : joignables. Depuis c1, c4 et c5, ping et TCP vers 192.168.3.142 passent (bannière OpenSSH reçue).
- VM → conteneurs : impossible. 172.30.0.0/24, 10.99.0.0/24 et 10.98.0.0/24 n'existent que dans Docker Desktop.
- Canal de contrôle : `server:6531` n'est publié nulle part (seuls 18080, 18428, 18300 le sont, sur 127.0.0.1).
- Pare-feu du PC (192.168.3.41, réseau « Public ») : règles entrantes « Docker Desktop Backend » TCP et UDP en Allow
  sur le profil Public ; un port publié sur l'adresse LAN du PC devrait donc être joignable sans nouvelle règle (à
  vérifier, § 7).
- Serveur : un client déclaré avec une IP fixe est admis par sa clé ou son jeton, sans contrôle de l'adresse source
  (`lib/st_mesh.py`, autour de la ligne 1702). La VM arrivera par la publication de port de Docker (adresse source
  traduite) : la déclarer en IP fixe `192.168.3.142` suffit, ses pairs utiliseront cette adresse.
- Sondes `BEHIND_NAT` (STARLINK, LTE_5G) : n'ouvrent aucun écouteur, se connectent elles-mêmes en `--bidir` à chaque
  pair qui n'est pas `BEHIND_NAT`, et deux sondes `BEHIND_NAT` ne se mesurent pas (`lib/st_conf_validation.py`).
- `lab/lablib/topology.py` suppose un seul maillage : `CLIENTS`, `expected_flows()` et `labctl up` comptent tous les
  clients comme membres de `LAB_MESH`.
- Paquet : `syntraf-probe-0.45.428-windows-x86_64.zip` (release v0.45.428), installeur
  `install.ps1 -Server -Token -Uid -ServerPort` (service Windows par défaut, `-User` pour le mode sans admin).

## 4. Pourquoi ce chemin réseau

Seuls les conteneurs peuvent ouvrir une connexion vers la VM. Toute paire où la VM devrait se connecter à un
conteneur échoue. Les sondes `BEHIND_NAT` ouvrent elles-mêmes les deux sens (`--bidir`) : chaque paire
« sonde BEHIND_NAT ↔ VM » est donc entièrement mesurable sans changer le code. D'où :
- STARLINK et LTE_5G, déjà `BEHIND_NAT`, mesurent la VM à travers leurs liens dégradés (satellite, mobile) ;
- une nouvelle sonde `c6`, déclarée `BEHIND_NAT` mais branchée directement sur `syntraf_lab` sans profil de lien,
  donne la mesure de référence propre ;
- entre elles, STARLINK, LTE_5G et c6 (toutes `BEHIND_NAT`) ne se mesurent pas : c'est voulu, elles se mesurent déjà
  (STARLINK et LTE_5G) dans `LAB_MESH`, et c6 n'y est pas.

`LAB_WIN` = 6 flux : W11_LAB ↔ LAB_C6, W11_LAB ↔ STARLINK, W11_LAB ↔ LTE_5G, deux sens chacun.

## 5. Conception

### 5.1 Canal de contrôle sur le LAN, en option

`docker-compose.yml`, service `server` : une publication supplémentaire
`"${CONTROL_BIND:-127.0.0.1}:${CONTROL_HOST_PORT:-16531}:6531"`.
- Par défaut : `127.0.0.1:16531` (utile aussi à une sonde installée sur le PC, comme le relais
  `syntraf-pertes-relay` du 2026-12-07, désormais inutile).
- Pour la VM : `python lab/labctl.py up --lan` (voir § 7) ; `labctl` pose lui-même `CONTROL_BIND`, et conserve une
  publication LAN déjà en place jusqu'au prochain `labctl down` (relecture finale, 2026-12-15).
  Choix du builder : la valeur par défaut reste 127.0.0.1 dans `lab.env` (anti-objectif « pas de LAN par défaut ») ;
  l'utilisateur ou `labctl` la passe à l'adresse LAN quand la VM est utilisée. À documenter dans le README.
- Le port interne reste 6531 ; la VM se configure avec `-Server 192.168.3.41 -ServerPort 16531`.

### 5.2 Sonde c6 `LAB_C6`

`docker-compose.yml` : service `c6` calqué sur c1 (`ROLE: client`, `CLIENT_UID: LAB_C6`, volume `c6-crypto`,
journaux `reports/logs/c6`), sur `syntraf_lab` en `172.30.0.37`, sans passerelle (`LAB_GATEWAY` absent) et sans
profil de lien.

### 5.3 Configuration du serveur du lab

`lab/config/server.toml` :
- `[[MESH_GROUP]] UID = "LAB_WIN"`, `IPERF3_PROFILE = "LAB_PROFILE"` (même trafic que `LAB_MESH` : 100 kbit/s,
  paquets de 218 octets, intervalle 1 s).
- `[[SERVER_CLIENT]] UID = "LAB_C6"`, `IP_ADDRESS = "0.0.0.0"`, `BEHIND_NAT = true`,
  `MESH_GROUP_UID_LIST = ["LAB_WIN"]`.
- `[[SERVER_CLIENT]] UID = "W11_LAB"`, `IP_ADDRESS = "192.168.3.142"`, `MESH_GROUP_UID_LIST = ["LAB_WIN"]`.
- STARLINK et LTE_5G : `MESH_GROUP_UID_LIST = ["LAB_MESH", "LAB_WIN"]`.

### 5.4 Le lab reste centré sur LAB_MESH

`lab/lablib/topology.py` : `CLIENTS` et `expected_flows()` ne changent pas de sens (membres de `LAB_MESH`). c6 est
ajouté à `SERVICES` (et aux nœuds SYNTRAF visés par `labctl logs/restart/status`), mais pas à `CLIENTS`. Une
description séparée du groupe `LAB_WIN` (membres, flux attendus) sert à `labctl status`, qui affiche ces flux à part,
avec la VM en « hors lab » (pas de RAM ni de processus iperf3 à relever, seulement l'âge des flux). `labctl up`
n'attend que les flux de `LAB_MESH`.

### 5.5 Installation de la sonde dans la VM

Par SSH (accès de Claude) : télécharger `syntraf-probe-0.45.428-windows-x86_64.zip` de la release v0.45.428 (dans
la VM, ou depuis le PC puis copie sur le partage `\\192.168.3.2\Vm\SYNTRAF\W11_LTSC_LAB`), vérifier sa somme
`SHA256SUMS`, puis `install.ps1 -Server 192.168.3.41 -ServerPort 16531 -Token <LAB_TOKEN de lab.env> -Uid W11_LAB`
en service Windows (pas `-User`). Le jeton du lab est factice et propre au lab.

### 5.6 Documentation

`lab/README.md` : la VM, le groupe `LAB_WIN`, le service c6, `CONTROL_BIND`, l'accès SSH, et ce qui se passe quand la
VM est éteinte. Topologie et budget RAM mis à jour (+ environ 135 Mio pour c6).

## 6. Approches considérées

1. Groupe `LAB_WIN` avec la VM, STARLINK et LTE_5G seulement : aucun conteneur ajouté, mais la VM n'est mesurée qu'à
   travers des liens dégradés.
2. **Retenue** : la même chose, plus la sonde propre c6 pour une mesure de référence ; plus de travail (compose,
   `labctl`, tests) et environ 135 Mio de RAM.
3. La VM dans `LAB_MESH` : écartée. Les flux de la VM vers LAB_C1, LAB_C2, LAB_C3 ne s'établiraient jamais (trois
   flux muets en permanence, tests et alertes du lab faussés). Il faudrait d'abord implémenter `INBOUND_FROM`
   (`docs/superpowers/specs/2026-11-26-entrant-par-adresse-design.md`).

## 7. Réponses à la relecture

- Adresse du PC : 192.168.3.41 est une réservation DHCP statique du MikroTik (MAC E0:D4:E8:7B:E9:1D) : stable.
  Docker refuse pourtant de publier sur une adresse absente. Choix (décision de Claude) : `lab.env` (versionné) garde
  `CONTROL_BIND=127.0.0.1` ; la publication LAN est demandée par `python lab/labctl.py up --lan`, qui vérifie que
  192.168.3.41 existe sur le PC avant de la passer à Docker, et sinon prévient et démarre en 127.0.0.1. Un lab lancé
  sans `--lan` ne dépend donc jamais du LAN.
- Clés : `server-crypto` et les volumes `cN-crypto` survivent à `labctl down` / `up` ; seul `down --volumes` les
  efface. L'enrôlement de la VM est donc un geste unique, à refaire seulement après `down --volumes` (documenté dans
  le README, pas scripté).
- Version : la sonde de la VM reste sur son paquet (0.45.428). Le serveur ne pousse une version aux sondes que sur
  un clic d'un administrateur (page Mises à jour, `lib/st_github_update.py`) : aucune mise à jour automatique. Des
  versions qui divergent coexistent déjà en production ; à confirmer à l'enrôlement.
- Liens dégradés : les profils netem de STARLINK et LTE_5G s'appliquent en sortie de c4/c5 et du côté LAN de leur
  routeur, quelle que soit la destination ; le trafic vers la VM est donc dégradé comme le reste. Critère : les flux
  STARLINK ↔ W11_LAB montrent environ 30 ms de délai de plus que LAB_C6 ↔ W11_LAB.
- VM allumée seulement pendant les essais (décision de l'utilisateur, 2026-12-15) : pas de démarrage automatique sur
  le TrueNAS, ressources inchangées (4 vCPU, 8 Go). Claude la démarre et l'arrête par l'API TrueNAS (courtier, avec
  approbation de l'utilisateur) et installe la sonde par SSH. Entre deux essais, les flux de `LAB_WIN` qui la
  touchent sont muets et le serveur peut y ouvrir des alertes : le lab les ignore. `bench_alerts.py`, les scénarios et
  les tests docker ne comptent que les alertes, flux et silences de `LAB_MESH` (filtre par `MESH_GROUP`), et
  `labctl status` présente la VM éteinte comme « hors ligne (normal entre deux essais) », pas comme une panne.

## 8. Laissé au builder

- Vérifier que `192.168.3.41:16531` est bien joignable depuis la VM une fois publié (règle « Docker Desktop
  Backend ») ; sinon, une règle de pare-feu Windows limitée à 192.168.3.0/24, demandée à l'utilisateur (droits admin).
- Vérifier que les flux `--bidir` des sondes `BEHIND_NAT` vers la VM tiennent à travers le NAT de Docker Desktop ; si
  le sens retour s'arrête, essayer `NAT_KEEPALIVE = true` sur la sonde concernée.
- Faire en sorte que les scénarios (`lab/scenarios`) et les tests docker ignorent `LAB_WIN` (pannes, alertes, silence).
- Tests unitaires de `topology.py` pour `LAB_WIN` ; suite `lab/tests` verte.
- Le lab est partagé : prendre et rendre le lab dans `QA/COORDINATION_SYNTRAF_B.md`, une seule session à la fois.
- Changer `docker-compose.yml` recrée les conteneurs : les réglages faits dans l'interface sont perdus (voir mémoire).
