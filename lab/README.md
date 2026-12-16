# Lab de robustesse SYNTRAF

Lab local (Docker Desktop, Linux) pour vérifier que SYNTRAF réagit correctement aux
dégradations et aux coupures réseau. Conception : `docs/superpowers/specs/2026-11-20-lab-chaos-design.md`.

## Démarrer / arrêter

- Double-cliquer **SYNTRAF Lab** sur le Bureau. Le script lance Docker Desktop au besoin,
  démarre le lab, attend que les 12 flux écrivent, puis affiche l'état.
- **SYNTRAF Lab - arrêt** arrête le lab. Les pannes actives sont retirées d'abord, et les
  données VictoriaMetrics sont conservées.
- En ligne de commande, depuis la racine du dépôt : `python lab/labctl.py up` / `down`.
  `down --volumes` efface aussi les données.
- Les raccourcis se recréent avec `python lab/labctl.py install-shortcut`.

| Service | Adresse depuis le PC | Rôle |
|---|---|---|
| Grafana | http://127.0.0.1:18300 | Tableaux de bord « SYNTRAF — mesures du maillage » (séries temporelles) et « SYNTRAF — matrice source × destination » (lecture anonyme ; admin : mot de passe de `config/lab.env`) |
| Webui SYNTRAF | http://127.0.0.1:18080 | Interface du serveur |
| VictoriaMetrics | http://127.0.0.1:18428 | Base des mesures (`SYNTRAF_RX_PCT_LOSS{UID=…}`, etc.) |
| Canal de contrôle | 127.0.0.1:16531 (192.168.3.41:16531 avec `up --lan`) | Port 6531 du serveur, pour une sonde hors de Docker (VM Windows, section LAB_WIN) |

## Tableaux de bord Grafana

Les deux tableaux de bord sont générés par `lab/grafana/build_dashboards.py` : ne pas éditer les
JSON à la main. Après une modification : `python lab/grafana/build_dashboards.py`, puis
`python lab/labctl.py restart grafana`, puis Ctrl+F5 dans le navigateur.

La matrice reprend le principe de grallama-panel (plugin Angular, incompatible avec Grafana 13)
avec des tables natives : sources (CLIENT, émetteur iperf3) en lignes, destinations (SERVER, qui
mesure) en colonnes, cellules colorées selon des seuils. Elle montre les pertes (30 s et sur la
période), le silence, la gigue, le débit et les paquets perdus.

## Topologie

Réseau `syntraf_lab` (172.30.0.0/24) :

| Service | IP | Rôle |
|---|---|---|
| victoriametrics | .10 | base de données |
| server | .20 | serveur SYNTRAF (canal de contrôle 6531, webui) |
| c1, c2 | .31, .32 | clients `LAB_C1`, `LAB_C2`, déclarés en IP fixe |
| c3 | .33 | client `LAB_C3`, déclaré en IP dynamique (`0.0.0.0`) |
| c4 | 10.99.0.34 | client `STARLINK`, IP dynamique, derrière le routeur NAT `starlink-gw` (.35) |
| c5 | 10.98.0.35 | client `LTE_5G`, IP dynamique, derrière le routeur CGNAT `mobile-gw` (.36) |
| c6 | .37 | client `LAB_C6`, `BEHIND_NAT`, groupe `LAB_WIN` seulement : sonde propre de référence face à la VM Windows |
| grafana | .40 | visualisation |

Les clients forment un maillage dans le groupe `LAB_MESH` (18 flux UDP iperf3 : STARLINK et LTE_5G, tous deux derrière un NAT, ne se mesurent pas entre eux à 100 kbit/s,
intervalle 1 s). Le code du dépôt est monté en lecture seule et copié dans chaque conteneur
au démarrage : une modification du code se teste par `labctl down` puis `labctl up`, sans
reconstruire l'image.

Le code monté est celui du dépôt principal (le dossier parent de `lab/`). Pour faire tourner le lab sur un autre
arbre de travail (`git worktree`, par exemple celui d'une autre session) sans toucher au dépôt principal :

```sh
SYNTRAF_SRC=C:/Users/L/Documents/Projets_PYTHON/syntraf-membres python lab/labctl.py up    # sh / Git Bash
$env:SYNTRAF_SRC = "C:\Users\L\Documents\Projets_PYTHON\syntraf-membres"; python lab/labctl.py up   # PowerShell
```

Changer d'arbre recrée les conteneurs (les réglages faits dans l'interface du serveur sont perdus, les clés restent
dans leurs volumes) ; sans `SYNTRAF_SRC`, rien ne change. Le lab est partagé : une seule session l'utilise à la fois.

## VM Windows du TrueNAS (groupe LAB_WIN)

Une vraie machine Windows mesurée par le lab : la VM `W11_LTSC_LAB` du TrueNAS (VM id 20, Windows 11 Entreprise LTSC
2024 en évaluation, compte administrateur `lb`), sonde `W11_LAB` installée en service Windows, en 192.168.3.142.
Conception : `docs/superpowers/specs/2026-12-15-vm-windows-lab-design.md`.

- La VM ne peut joindre aucun réseau Docker ; les conteneurs, eux, la joignent. Le groupe `LAB_WIN` ne réunit donc que
  des sondes `BEHIND_NAT` qui ouvrent elles-mêmes les deux sens vers elle : `LAB_C6` (c6, lien propre, la référence),
  `STARLINK` et `LTE_5G` (liens dégradés). Six flux ; `LAB_MESH` ne change pas.
- Canal de contrôle : `python lab/labctl.py up --lan` publie le port 6531 du serveur sur `192.168.3.41:16531` (le
  PC) ; si le PC n'a pas cette adresse, `labctl` prévient et publie sur 127.0.0.1. Une fois publié sur le LAN, le
  canal y reste : un `up` sans `--lan`, `labctl set-version`, le raccourci du Bureau ou un redémarrage par les
  scénarios le conservent (et `labctl` le dit) ; `labctl down` puis `labctl up` le remettent sur 127.0.0.1.
  Les réglages faits dans l'interface sont perdus à chaque recréation du serveur, comme toujours.
- La VM n'est allumée que pendant les essais (démarrage et arrêt par l'API du TrueNAS). Éteinte, ses six flux sont
  muets et le serveur peut y ouvrir des alertes : `labctl status` l'affiche « hors ligne (normal entre deux essais) »,
  `labctl up`, les scénarios et `bench_alerts.py` ne regardent que `LAB_MESH`.
- Accès : `ssh -i ~/.ssh/w11_ltsc_lab_ed25519 lb@192.168.3.142` (PowerShell, administrateur). Fichiers de la VM :
  `\\192.168.3.2\Vm\SYNTRAF\W11_LTSC_LAB`.
- Les clés survivent à `labctl down` / `up`. Après `labctl down --volumes`, réinstaller la sonde dans la VM (même
  commande : `install.ps1 -Server 192.168.3.41 -ServerPort 16531 -Token <LAB_TOKEN> -Uid W11_LAB`).

### Tests Windows sur la VM

Conception : `docs/superpowers/specs/2026-12-15-tests-windows-vm-design.md`. Déroulé complet (étape de chaque
publication) :

1. allumer la VM (TrueNAS, VM 20 `W11_LTSC_LAB`) ;
2. `python lab/labctl.py up --lan` (canal publié sur le LAN) ;
3. `python lab/labctl.py win deploy` (sonde du code de l'arbre) ;
4. `python lab/labctl.py test --win` (w1 à w6) ; tout échec bloque la publication ;
5. éteindre la VM, relancer le lab sans `--lan` si besoin.

Si Windows Update attend un redémarrage, l'installer d'abord : sinon le redémarrage de w5 lance l'installation et la
VM reste inutilisable des heures (w5 saute alors ce test, avec la raison).


- `python lab/labctl.py win status` : VM joignable, écart d'horloge (au-delà de 60 s, les scénarios sont sautés :
  `w32tm /resync /force` dans la VM), sonde installée (mode, version, release du superviseur), flux `LAB_WIN`.
- `python lab/labctl.py win deploy` : fabrique le paquet de sonde Windows du code de l'arbre
  (`packaging/build_packages.py`, Internet et Docker, quelques minutes) dans `lab/.wincache/<empreinte>/` (jamais
  dans `dist/`), le copie dans la VM (`C:\SYNTRAF-tests\`) et l'installe par `install.ps1`, comme un utilisateur ; puis
  attend la connexion de `W11_LAB`. Un paquet n'est reconstruit que si un fichier livré ou `packaging/` a changé.
- `python lab/labctl.py win deploy --fast` : copie seulement les fichiers de la release client par-dessus le code en
  service, puis relance la sonde (quelques secondes). Pour essayer vite ; aveugle à tout ce que le paquet change :
  un bug trouvé ainsi se confirme avec `win deploy`.
- `win deploy --package <zip>` installe un autre zip (par exemple celui d'une release).
- `python lab/labctl.py test --win` : les scénarios Windows seuls (`lab/scenarios/win`, marqueur `win`), 24 min
  mesurées (2026-12-16) ; `labctl test` sans `--win` les exclut. VM éteinte, canal non publié sur le LAN ou horloge décalée de
  60 s ou plus : sautés, avec la raison.

| Scénario | Ce qu'il vérifie |
|---|---|
| w1 | installation propre en service (tâche planifiée SYSTEM) : connexion, release de l'arbre, 6 flux |
| w2 | installation sans droits d'administrateur (`install.ps1 -User`, compte `syntraf_user`) : connexion, processus sous ce compte, survie après la session, désinstallation propre (sans flux : en mode `-User` la sonde n'ouvre aucun port et les pairs de `LAB_WIN` sont derrière un NAT) |
| w3 | mise à jour depuis la dernière release publiée par le serveur du lab ; retour arrière seul d'une release cassée |
| w4 | diagnostic : auto-test du poste, sonde saine, causes nommées (pause, horloge avancée de 30 s, iperf3 tués) |
| w5 | iperf3 tués, processus SYNTRAF tués (enfant, relancé par le superviseur ; superviseur, relancé par le lanceur de la tâche, B407), redémarrage de Windows : retour seul, flux repris |
| w6 | réinstallation sans `-Purge` (même identité, aucune demande d'admission), `-Purge` (plus rien) |

Après chaque scénario qui la retire, la sonde de référence `W11_LAB` est réinstallée et reconnectée, même en échec.

- Compte standard `syntraf_user` (w2) : créé par les scénarios (`winvm.ensure_user_account`), groupe Utilisateurs,
  droit « ouvrir une session en tant que tâche ». Il n'est pas ouvert par SSH (par clé, OpenSSH donne à un compte
  standard un jeton que WMI refuse) mais par une tâche planifiée ponctuelle, avec un mot de passe tiré au hasard
  pour l'occasion puis remplacé, jamais conservé (`winvm.run_as_user`).
- Horloge : la VM dérive d'environ 1,5 s en 17 min, au-delà de la limite de 1 s du diagnostic ; les scénarios la
  synchronisent au départ (`winvm.sync_clock` : w32time toutes les 60 s, puis resynchronisation).

Le jeton du lab est passé à `install.ps1` dans la commande SSH (visible un instant dans la liste des processus de la
VM), jamais écrit dans un fichier ni dans un journal. Les appels à l'API du lab utilisent un jeton temporaire, créé
dans le conteneur du serveur et révoqué à la fin.

## Commandes `labctl`

```
python lab/labctl.py status [--json]          # conteneurs, RAM, iperf3, zombies, pannes, âge des flux
python lab/labctl.py logs <service> [--since 10m]
python lab/labctl.py degrade c2 --delay 200 --jitter 20 --loss 10 [--rate 1mbit] [--to c3] [--reorder]
python lab/labctl.py cut c3 --mode drop|disconnect|pause [--to server] [--for 60]
python lab/labctl.py flap c2 --mode drop --off 5 --on 10 --count 30
python lab/labctl.py kill-iperf c1 [--signal TERM]
python lab/labctl.py restart server
python lab/labctl.py heal [c2 | --all]
python lab/labctl.py versions
python lab/labctl.py set-version iperf3 3.22.1 [--source esnet|fork]
python lab/labctl.py set-version python 3.15 | victoriametrics v1.157.0 | grafana 13.1.0
python lab/labctl.py test [-k s3] [--quick]
```

Avec de la gigue, netem retarderait chaque paquet indépendamment et les réordonnerait, ce qu'un vrai lien (files FIFO)
ne fait presque jamais, et qui fait échouer l'établissement d'iperf3 --bidir (voir `docker/iperf3-patches/`). `degrade`
ajoute donc un débit (1 Gbit/s si aucun n'est donné) : netem garde alors l'ordre des paquets. `--reorder` garde l'ancien
comportement (tests de robustesse).

### Nœud satellite STARLINK (c4), derrière un NAT

c4 porte l'UID `STARLINK` et simule un site satellite derrière un routeur NAT (comme le CGNAT de Starlink) :

- il est sur son propre réseau `syntraf_starlink_lan` (10.99.0.34) ; le routeur `starlink-gw` (10.99.0.2 côté LAN,
  172.30.0.35 côté lab) le masque derrière son adresse. Aucun nœud ne peut ouvrir de connexion vers lui ;
- `BEHIND_NAT = true` dans `config/server.toml` : STARLINK n'ouvre aucun port et mesure les deux sens lui-même
  (`iperf3 --bidir`) ; un datagramme vide toutes les 15 s garde ouvertes les correspondances NAT des flux de retour ;
- lien satellite : 30 ms ± 12 ms et 0,5 % de pertes dans chaque sens (environ 60 ms d'aller-retour).

Ce profil de lien est permanent (`LINK_PROFILES` dans `lablib/topology.py`) : `labctl heal` retire les pannes et le
remet. Il ne survit pas au redémarrage d'un conteneur (tc netem) ; pour le réappliquer (sans autre effet que de
retirer les pannes en cours) :

```
python lab/labctl.py heal
```

### Lien dégradé dans un seul sens (c3)

LAB_C3 est sur le réseau ordinaire du lab, mais ses envois passent par un lien dégradé : 2 % de pertes et
12 ± 4 ms de délai, de LAB_C3 vers les autres seulement ; le sens retour reste propre. Les tableaux de bord et les
matrices montrent donc une asymétrie nette (un sens rouge, l'autre vert), comme un accès dont la montée est saturée.
Profil permanent (`LINK_PROFILES`) : `labctl heal` le remet après une panne ; après un redémarrage du conteneur :

```
python lab/labctl.py heal c3
```

### Nœud mobile 5G/LTE (c5), derrière un CGNAT

c5 porte l'UID `LTE_5G` : une sonde sur un accès mobile (LTE ou 5G NSA), derrière le CGNAT de l'opérateur (routeur
`mobile-gw`, 10.98.0.2 côté LAN, 172.30.0.36 côté lab), `BEHIND_NAT = true`. Profil typique d'un accès commercial
chargé normalement, asymétrique comme un vrai lien radio (la montée est la plus mauvaise) :

```
python lab/labctl.py degrade c5 --delay 22 --jitter 8 --loss 0.8 --rate 20mbit           # montée : LTE_5G → les autres
python lab/labctl.py degrade mobile-gw --delay 18 --jitter 5 --loss 0.3 --rate 100mbit  # descente : les autres → LTE_5G
```

Profil permanent lui aussi : `labctl heal` le remet après une panne ou un redémarrage de conteneur.

Mesuré : RTT ≈ 43 ms, gigue 4,5 ms en montée et 3 ms en descente, pertes 1 % et 0,3 %, MOS G.711 ≈ 4,3.


Les trois modes de coupure ne sont pas équivalents pour iperf3 :
- `drop` : perte silencieuse (règles iptables), comme une panne WAN ;
- `disconnect` : interface retirée, les sockets reçoivent des erreurs immédiates ;
- `pause` : hôte figé, les processus ne répondent plus du tout.

## Banc d'essai des alertes

`python lab/bench_alerts.py` injecte des pannes à des instants connus sur des nœuds sains (pertes sur c2, gigue
puis latence sur c3), relève les alertes de SYNTRAF (`/api/v1/alerts`) et écrit un rapport dans `lab/reports/` :
détectée ou ratée, délai de détection, fausses alertes, alerte refermée après le retour. Il sert à juger le
détecteur de baseline, et à comparer tout détecteur de remplacement (un modèle appris ne s'ajoute que s'il fait
mieux ici). Il faut 24 h d'historique sur les flux visés ; environ 51 min (`--only loss`, `--hold`, `--rest`).
Variables : `SYNTRAF_URL`, `SYNTRAF_TOKEN` ou `SYNTRAF_TOKEN_FILE`.

## Tests

- `lab/.venv` contient pytest ; `python lab/labctl.py bootstrap` le crée.
- Tests unitaires (sans Docker) : `lab/.venv/Scripts/python -m pytest lab/tests -m "not docker"`.
- Tests d'intégration des pannes (lab démarré) : `… -m docker`.
- Scénarios : `python lab/labctl.py test`. Le rapport est écrit dans `lab/reports/<date>/`.
  Les échecs connus sont listés dans `scenarios/known_failures.txt` ; seul un échec non
  listé (régression) fait échouer la commande.
- Ajouter un scénario : un fichier `scenarios/test_sN_<nom>.py` qui utilise les fixtures
  `lab_up`, `metrics` et `window`, et les fonctions de `lablib` (`faults`, `health`, `series`).

## Budget RAM

Plafonds : victoriametrics 256 Mio, server 192 Mio, c1–c6 192 Mio chacun, grafana 768 Mio,
soit environ 2,4 Go. Consommation mesurée : environ 135 Mio par client, 75 à 90 Mio pour le
serveur, 110 à 165 Mio pour VictoriaMetrics (croît avec les données), et pour Grafana 130 Mio au repos mais plus de 200 Mio dès
qu'un navigateur affiche le tableau de bord.

## Ce que le lab ne touche pas

- Aucune panne n'est injectée sur le PC ni sur la VM WSL : uniquement dans les conteneurs
  du lab (`tc`, `iptables`, `docker network disconnect`, `docker pause`).
- `.wslconfig` et les autres conteneurs de Docker Desktop ne sont jamais modifiés.
- Les secrets de `config/lab.env` sont factices et propres au lab.
