# Tests de la sonde Windows sur la VM du lab — conception

Date : 2026-12-15. Statut : en attente d'approbation.

## 1. Intention

La VM Windows 11 LTSC du TrueNAS (W11_LTSC_LAB, 192.168.3.142, sonde W11_LAB du groupe LAB_WIN) fait désormais partie
du lab (conception 2026-12-15-vm-windows-lab-design.md). Le code propre à Windows n'a jusqu'ici été vérifié que par
des tests unitaires (sur le PC Windows de développement, souvent avec des simulations) ou à la main sur un vrai poste.
C'est là que des bugs ont atteint des versions publiées : 0.45.387 et 0.45.392 ne s'installaient plus et la
production a refusé leur mise à jour.

L'utilisateur veut deux usages, avec le même outillage :
1. **Une campagne de chasse aux bugs sous Windows**, maintenant (installation, service, mise à jour, diagnostic).
2. **Des scénarios Windows relancés avant chaque publication**, qui bloquent une release cassée sous Windows.

Le diagnostic (page Diagnostic : `st_diagnosis.py`, auto-test du poste `st_host_selftest.py`, pertes locales
`st_local_loss.py`) est explicitement dans le périmètre.

## 2. Buts, non-buts, anti-buts

Buts :
- Installer sur la VM le code de l'arbre de travail, de deux façons (§4), et piloter la VM depuis le PC.
- Des scénarios pytest `win` qui exercent la sonde installée pour de vrai et rendent un verdict clair.
- Une campagne de bugs outillée par ces mêmes briques, consignée comme les précédentes (QA/BUG_REGISTER.jsonl).

Non-buts :
- L'icône de la zone de notification et tout ce qui demande une session graphique (inaccessible par SSH).
- Démarrer ou arrêter la VM depuis les scénarios : le courtier (API TrueNAS) demande l'accord de l'utilisateur à
  chaque changement. La VM est allumée à la main, ou par Claude avec l'accord de l'utilisateur, avant une session.
- Le serveur sous Windows (le serveur du lab reste le conteneur Linux).
- Remplacer les tests unitaires du PC.

Anti-buts (échec même si « ça marche ») :
- Des scénarios qui échouent quand la VM est éteinte : ils doivent se marquer « sautés », avec la raison.
- Une porte de publication instable ou trop longue, qu'on finit par contourner. Cible : moins de 30 min en tout.
- Laisser la VM dans un état cassé : après chaque scénario, la sonde de référence W11_LAB est réinstallée et
  reconnectée, pour que LAB_WIN reste utilisable.
- Un secret dans le dépôt (le jeton du lab reste lu dans `lab/config/lab.env` au moment de l'exécution, jamais écrit
  ailleurs ; aucun mot de passe : SSH par clé).

## 3. Contraintes

- Accès : `ssh -i ~/.ssh/w11_ltsc_lab_ed25519 lb@192.168.3.142` (PowerShell, administrateur). Pare-feu Windows coupé.
- Le canal de contrôle du lab doit être publié sur le LAN (`labctl up --lan`) pour que la VM joigne le serveur.
- Lab partagé : une session à la fois, notée dans QA/COORDINATION_SYNTRAF_B.md.
- Horloge : la preuve de clé tolère 300 s ; la VM a déjà dérivé de 6 h (fuseau). Tout scénario vérifie l'écart
  d'horloge avant de commencer.
- Licence d'essai LTSC : environ 90 jours ; la recréation de la VM est hors sujet (décision de l'utilisateur).
- Fabrication d'un paquet : `python packaging/build_packages.py --targets windows-x86_64 --roles probe` (Internet et
  Docker requis, quelques minutes). `dist/` pèse environ 2,2 Go : garder au plus les deux plus récents dans
  `../syntraf-dist-archive/`.
- Installation Windows : `install.ps1 -Server -ServerPort -Token -Uid [-User] [-Prefix] [-DataDir] [-NoService]` ;
  `uninstall.ps1 [-Purge] [-User]` (données dans `C:\ProgramData\SYNTRAF\probe`).
- Mise à jour : superviseur `st_updater` (releases/<id>, state.json, confirmation, retour arrière) ; release du code
  par `lib/st_release.py`.

## 4. Approches

- **A. Vrai paquet fabriqué depuis l'arbre de travail** : zip de sonde construit par `build_packages.py`, copié par
  scp, installé par `install.ps1` comme chez un utilisateur. Fidèle (attrape les bugs d'emballage, de dépendances et
  de mise à jour) ; quelques minutes par essai.
- **B. Copie rapide du code** : `lib/`, `syntraf.py` copiés par-dessus la release en place de la sonde installée,
  puis redémarrage du service. Quelques secondes ; aveugle à tout ce que le paquet change.
- C. (écartée) Lancer la suite unitaire dans la VM : elle tourne déjà sous Windows sur le PC ; la VM n'apporte que
  ce qu'une installation réelle exerce.

**Choix de l'utilisateur : A pour la porte de publication ; B pendant la campagne pour essayer vite, chaque bug
trouvé étant confirmé ensuite avec A.**

## 5. Conception

### 5.1 Pilotage de la VM : `lab/lablib/winvm.py`
Bibliothèque standard, `ssh`/`scp` d'OpenSSH (présents sur le PC). Interface minimale :
- `reachable() -> bool` (TCP 22, 1 s) ; `run(ps: str, timeout) -> (code, stdout, stderr)` (PowerShell encodé en
  base64 pour éviter les problèmes de guillemets) ; `put(local, remote)`, `get(remote, local)`.
- `clock_skew_s() -> float` ; `service_state() -> str` ; `installed_version() -> str | None` (lu dans le dossier
  d'installation).
- `deploy_package(zip_path, uid, user_mode=False)` (A) : désinstallation éventuelle, copie, extraction, installation.
- `deploy_fast(src_root)` (B) : copie de `lib/` et `syntraf.py` dans la release courante (state.json), redémarrage.
- `restore_reference()` : réinstalle la sonde W11_LAB à partir du dernier paquet A en cache, attend sa connexion.

Commande : `labctl win deploy [--fast] [--package <zip>]`, `labctl win status` (joignable, horloge, version, service,
flux LAB_WIN). La fabrication du paquet est mise en cache par empreinte de l'arbre (pas de reconstruction si rien
n'a changé).

### 5.2 Scénarios : `lab/scenarios/win/test_w*.py`, marqueur `win`
Préconditions communes (fixture) : VM joignable, canal publié sur le LAN, écart d'horloge < 60 s, lab sain ; sinon
`skip` avec la raison. Chaque scénario part d'une installation propre et se termine par `restore_reference()`.

| Scénario | Ce qu'il vérifie |
|---|---|
| w1 installation en service | `install.ps1` du paquet A : service démarré, connexion authentifiée au serveur, 6/6 flux LAB_WIN vivants en moins de 3 min. |
| w2 installation sans admin | `install.ps1 -User` lancé par un compte non administrateur : la sonde tourne, se connecte, mesure ; `uninstall.ps1 -User` ne laisse rien. |
| w3 mise à jour | Installation du paquet publié précédent (release GitHub N-1, en cache), puis passage à la release du code de l'arbre par le superviseur : confirmation, flux repris, ancienne release gardée en « previous ». Variante : une release volontairement cassée revient seule à la précédente. |
| w4 diagnostic | Pour W11_LAB : auto-test du poste par l'API (résultat rendu, cohérent), compteurs de pertes locales Windows présents, page Diagnostic sans contrôle en échec. Puis une cause provoquée à la fois (sonde en pause, horloge décalée, écouteur iperf3 tué) : le diagnostic nomme cette cause. |
| w5 robustesse | iperf3 tué, processus de la sonde tué, redémarrage de Windows : la sonde revient seule et les flux reprennent. |
| w6 désinstallation et réinstallation | Sans `-Purge`, l'identité est gardée (pas de réenrôlement) ; avec `-Purge`, plus rien sous `C:\ProgramData\SYNTRAF\probe` ni dans le dossier d'installation. |

### 5.3 Porte de publication
La liste de contrôle de publication (mémoire « Publier : tester la mise à jour depuis l'ancien paquet ») gagne une
étape : VM allumée, `labctl up --lan`, `pytest lab/scenarios/win -m win`. Tout échec bloque la release. Si la VM ne
peut pas être allumée, l'utilisateur décide de publier ou non ; on ne saute pas l'étape en silence.

### 5.4 Campagne de chasse aux bugs
Menée selon la compétence bug-hunting-campaign (quotas, sous-agents bug-hunter puis developer, registre), avec
l'outillage ci-dessus. Zones, dans l'ordre : mise à jour et superviseur (`st_updater`, renommages refusés, fichiers
verrouillés) ; service et installation (`st_class_winsvc`, `install.ps1`, mode `-User`) ; diagnostic (auto-test,
pertes locales, diagnostic d'adresse) ; chemins et écritures atomiques (`st_files`, `st_paths`) ; horloge et latence
aller simple ; iperf3v livré (`st_iperf3_bundle`) ; fermeture propre (`st_clean_close`). Itérations en mode B ;
chaque bug confirmé en mode A, puis cycle habituel (test qui échoue, correction minimale, suite verte, registre,
commit atomique). Un bug reproductible par un scénario `win` y gagne un test.

### 5.5 Réponses tirées du code (relecture du 2026-12-15)
- **Livraison d'une mise à jour (w3)** : `POST /api/v1/updates` avec `{"CLIENTS": ["W11_LAB"]}`
  (lib/webui/st_api_v1.py:172) ; le serveur pousse sa release « builtin » (lib/st_release.py:170 : son propre code,
  profil client), que la sonde télécharge par `GET_RELEASE_CHUNK` et confie à son superviseur. Le serveur du lab
  tourne sur l'arbre de travail : sa release est donc le code testé. Pas de signature sur ce chemin (seul le passage
  GitHub → serveur est signé) : la clé de signature des releases n'est jamais utilisée par ces tests.
- **Version de départ (w3)** : le paquet de la dernière release GitHub (téléchargé par `gh release download`, gardé
  en cache local). L'identifiant de release vient de l'empreinte du code (`release_id`, lib/st_release.py:108) : la
  release de l'arbre diffère donc de celle du paquet publié dès qu'une ligne a changé.
- **Réinstallation et clé (w1, w6)** : une sonde déclarée qui revient avec une nouvelle clé reçoit `KEY MISMATCH` et
  une demande de changement de clé est créée (lib/st_enrollment.py:57) ; le scénario l'approuve par
  `POST /api/v1/clients/pending/W11_LAB/approve` (ré-épinglage, lib/st_mesh_group_ops.py:1543), ce qui exerce aussi
  ce chemin. Une réinstallation sans `-Purge` garde la clé : aucune demande ne doit apparaître.
- **Mode sans admin (w2)** : `install.ps1` refuse `-User` en administrateur et refuse si une sonde admin est
  installée ; w2 désinstalle donc d'abord W11_LAB et ouvre une session SSH sous un second compte.

### 5.6 Décisions du rédacteur (à corriger si besoin)
- Second compte de w2 : compte local standard créé une fois par Claude, par SSH, avec un mot de passe aléatoire jamais
  conservé et une clé SSH dédiée (`~/.ssh/w11_ltsc_lab_user_ed25519`) ; étape documentée dans lab/README.md.
- Jeton du lab : passé à `install.ps1` dans la commande SSH, donc visible un instant dans la liste des processus de
  la VM. Accepté : jeton du lab seulement, VM de lab.
- Release cassée de w3 : préparée dans la VM et confiée directement au superviseur (`st_updater`), sans passer par le
  serveur, pour ne pas casser la release du serveur du lab.
- Horloge décalée de w4 : décalage réel de l'horloge de la VM (c'est ce que le diagnostic doit voir), puis
  resynchronisation (w32time) et revérification de l'écart en fin de scénario, même en cas d'échec.
- `restore_reference()` : seulement après les scénarios qui retirent la sonde de référence (w1, w2, w3, w6) et en fin
  de session ; les 30 min sont une cible, pas un plafond qui fait échouer.
- Porte de publication : lancée par Claude dans la session de publication (les publications passent toutes par une
  session avec l'accord de l'utilisateur) ; l'allumage de la VM y est demandé par le courtier.

## 6. Laissé au constructeur

Durées d'attente et seuils exacts, détails PowerShell, façon de fabriquer la release volontairement cassée de w3,
façon de provoquer chaque cause de w4, cache des paquets, création du compte non administrateur de w2 (une fois,
dans la VM).
