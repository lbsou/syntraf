# HERALD — alertes par courriel : plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** le serveur envoie par SMTP un courriel par vague d'alertes ouvertes ou refermées, aux destinataires du mesh
group concerné, en silence pendant les maintenances, avec un bouton de test.

**Architecture:** `AlertBook` (lib/st_baseline.py) appelle des auditeurs de module à chaque ouverture/fermeture ;
`lib/st_herald.py` les reçoit dans une file bornée, un fil `HERALD` rassemble une vague (30 s), répartit par liste de
destinataires et envoie avec `smtplib`. Réglages dans GLOBAL (à chaud), destinataires d'un groupe dans
`[[MESH_GROUP]].ALERT_EMAIL`. Traduction française des courriels par `lib/st_i18n.py` (port de st_i18n.js).

**Tech Stack:** Python 3.14 bibliothèque standard (smtplib, email.message, ssl, queue, threading), Flask (API),
Bootstrap 5 (pages), pytest.

**Spec:** `docs/superpowers/specs/2026-12-08-herald-courriel-design.md`

## Global Constraints

- Jamais d'attente ni d'exception vers l'évaluation des alertes : l'auditeur fait `put_nowait` dans `queue.Queue(maxsize=1000)`.
- Vague : `WAVE_S = 30` ; au plus `MAX_LINES = 50` lignes détaillées puis « … and N more » ; nouveaux essais après `RETRY_S = (60, 300)` puis abandon.
- Délai SMTP `SMTP_TIMEOUT_S = 20` ; sécurité `starttls` (587, défaut) / `ssl` (465) / `none` (25) ; vérification du certificat par défaut.
- Clés GLOBAL : `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_TLS_VERIFY`, `ALERT_EMAIL_TO`, `ALERT_EMAIL_CLOSE`, `ALERT_EMAIL_LANGUAGE`.
- `SMTP_PASSWORD` jamais renvoyé par l'API (seulement `SMTP_PASSWORD_SET`), jamais journalisé ; vide à l'enregistrement = inchangé.
- `[[MESH_GROUP]].ALERT_EMAIL` : absent = liste par défaut, `off` = aucun courriel, liste = remplace la liste par défaut. Sans reconnexion des sondes.
- Alertes « SYNTRAF » (santé) et cibles (`KIND == "target"`) : liste par défaut.
- Alertes reprises au démarrage (`persist`) : aucun courriel.
- Fins de ligne conservées (CRLF des fichiers qui en ont) ; textes de l'interface traduits dans `fr.json`.
- Tests : `python -m pytest -q -p no:cacheprovider lab/tests`.

## Review Focus

- Relais qui accepte la connexion puis ne répond plus : le fil HERALD reste bloqué au plus 20 s par opération, les évaluateurs jamais (test : faux serveur muet, `notify` revient tout de suite).
- Réglages changés pendant qu'une vague attend : la vague part avec les réglages en vigueur au moment de l'envoi (test dans Task 3).
- Adresse ou nom de flux contenant un retour à la ligne : refusé à l'enregistrement (adresses) ou sans effet sur les en-têtes (EmailMessage lève, la vague est journalisée en échec sans tuer le fil) (test Task 2 et 3).
- Mot de passe : absent de `status()`, des journaux d'échec (message d'exception smtplib qui pourrait le contenir ? on ne journalise que le type et le message, et `smtplib` ne met pas le mot de passe dans ses exceptions ; test qui cherche le mot de passe dans les journaux capturés).
- Groupe renommé ou supprimé entre l'alerte et l'envoi : la liste par défaut s'applique (test Task 2).

---

### Task 1: traduction côté serveur (`lib/st_i18n.py`)

**Files:** Create `lib/st_i18n.py` ; Test `lab/tests/test_st_i18n.py`

**Interfaces:** Produces `translate(text: str, lang: str) -> str` ; `lang == "en"` ou inconnu → `text` inchangé ;
`"fr"` → clés exactes de `lib/webui/static/i18n/fr.json`, puis modèles `{n}` triés par longueur de texte fixe
décroissante, valeurs traduites récursivement (profondeur 2), comme `st_i18n.js`. Dictionnaire chargé une fois
(cache de module), fichier absent → identité.

- [ ] Tests : `translate("Alerts", "fr") == "Alertes"` ; `translate("Loss 3.05 % instead of 0.48 % usually at this hour (alert above 1.48 %)", "fr")` commence par `"Pertes 3.05 % au lieu de"` (la valeur `Loss` est traduite récursivement) ; `translate("x", "de") == "x"` ; texte sans correspondance inchangé.
- [ ] Les voir échouer, implémenter, les voir passer, commit `feat(herald): traduction côté serveur`.

### Task 2: auditeurs du carnet et composition des courriels

**Files:** Modify `lib/st_baseline.py` (AlertBook) ; Create `lib/st_herald.py` (partie pure) ; Test `lab/tests/test_herald.py`

**Interfaces:**
- `st_baseline.ALERT_LISTENERS: list` ; chaque auditeur `f(event: str, alert: dict)` avec `event in ("open", "close")`, appelé après la sortie du verrou, exceptions journalisées et avalées ; `update` et `forget` émettent, `persist` non.
- `st_herald.Settings.from_global(g: dict) -> Settings` (champs : host, port, security, user, password, sender, tls_verify, to: tuple, send_close: bool, language) ; `.enabled` = host non vide.
- `st_herald.setting_errors(values: dict) -> dict` (rien d'exigé si `SMTP_HOST` vide ; sinon `SMTP_FROM` obligatoire, adresses `^[^@\s,;<>"]+@[^@\s,;<>"]+$`, port 1-65535, sécurité connue, langue `en|fr`).
- `st_herald.parse_addresses(text: str) -> list[str]` (virgules ou points-virgules, espaces retirés).
- `st_herald.recipients(alert: dict, groups: dict, default: tuple) -> tuple` (`groups` : UID → valeur de `ALERT_EMAIL`).
- `st_herald.compose(events: list[tuple[str, dict]], to: tuple, settings: Settings, now: float) -> EmailMessage`.

- [ ] Tests carnet : un auditeur reçoit `("open", alerte)` à l'ouverture, `("close", …)` à la fermeture et au `forget` ; rien après `persist` d'une alerte ouverte ; un auditeur qui lève n'empêche ni l'événement ni les autres auditeurs ; l'auditeur peut appeler `book.open()` sans interblocage.
- [ ] Tests destinataires : groupe absent de `groups` → défaut ; `"off"` → `()` ; `"a@x, b@y"` → `("a@x", "b@y")` ; `MESH_GROUP == "SYNTRAF"` et `KIND == "target"` → défaut.
- [ ] Tests composition : objet `[SYNTRAF] 2 alerts opened, 1 closed — LAB_MESH` ; plus de 3 groupes → 3 noms puis `…` ; 60 événements → 50 lignes et `… and 10 more` ; ouverte puis refermée dans la vague → une seule ligne dans « closed » avec sa durée ; `language="fr"` → objet `[SYNTRAF] 2 alertes ouvertes, 1 refermée — LAB_MESH` et explication traduite ; `From`, `To`, `Date`, `Message-ID` présents ; partie texte et partie HTML (valeurs échappées par `html.escape`).
- [ ] Tests réglages : `setting_errors({"SMTP_HOST": ""}) == {}` ; hôte sans `SMTP_FROM` → erreur sur `SMTP_FROM` ; `ALERT_EMAIL_TO = "a@x\nBcc: z@y"` → erreur.
- [ ] Rouge, implémentation, vert, commit `feat(herald): auditeurs du carnet et composition des courriels`.

### Task 3: envoi (fil HERALD, SMTP, état, test)

**Files:** Modify `lib/st_herald.py` ; Test `lab/tests/test_herald_send.py` (faux serveur SMTP en socket local, sans STARTTLS ; `starttls` couvert par un double de `smtplib.SMTP`)

**Interfaces:**
- `class Herald` : `configure(settings, groups: dict, config_path: str | None)`, `notify(event, alert)` (auditeur), `status() -> dict` (`enabled, sent, failed, dropped, queued, last_sent, last_error, last_error_time`), `send_test(to: tuple | None, actor: str, wait_s=30.0) -> dict` (`ok`, `error`), `stop()`.
- Paramètres injectables pour les tests : `wave_s`, `retry_s`, `clock`, `sender` (fonction `send(msg, settings)`), `maintenance` (fonction `(alert, now) -> bool`).
- `HERALD = Herald()` ; `install(global_section: dict, mesh_groups: list, config_path)` (configure, enregistre `HERALD.notify` dans `st_baseline.ALERT_LISTENERS` une seule fois).

- [ ] Tests : deux événements à 5 s d'écart → un seul envoi après `wave_s` ; deux groupes avec des listes différentes → deux envois ; `ALERT_EMAIL_CLOSE=false` → fermetures ignorées ; maintenance → événement retiré ; désactivé → `notify` ne met rien en file ; file pleine → `dropped` ; envoi qui échoue → nouvel essai après `retry_s[0]`, puis `retry_s[1]`, puis abandon (`failed` +1, `last_error` rempli, sans le mot de passe) ; faux serveur muet → `notify` revient en moins de 50 ms ; `send_test` vers le faux serveur → `ok: True` et message reçu ; `send_test` désactivé → `ValueError`.
- [ ] Rouge, implémentation (`smtplib.SMTP_SSL` / `SMTP` + `starttls(context=ssl.create_default_context())`, contexte sans vérification si `tls_verify` faux, `login` seulement si `user`), vert, commit `feat(herald): envoi par vagues`.

### Task 4: branchement serveur, API, réglages, mesh group

**Files:** Modify `syntraf.py` (après `st_syslog.install`), `lib/st_mesh_group_ops.py` (get/update notifications, `notifications_test`, `_apply_live_global`, `_apply_form` et `create`/update pour `ALERT_EMAIL`, réinstallation quand les groupes changent), `lib/webui/st_api_v1.py` (routes + OpenAPI), `lib/webui/i18n_extract.py` (`PYTHON` += `st_herald.py`) ; Test `lab/tests/test_herald_ops.py`

**Interfaces:**
- `ops.get_notifications(state) -> dict` (clés GLOBAL sans `SMTP_PASSWORD`, `SMTP_PASSWORD_SET: bool`, `STATUS`).
- `ops.update_notifications(state, values, actor, dry_run=False)` ; `SMTP_PASSWORD` vide → valeur du disque gardée.
- `ops.notifications_test(state, values, actor) -> dict` ; 409 si relais vide ; inscrit `NOTIFICATIONS_TEST` au journal d'audit.
- Routes : `GET/PUT /api/v1/config/notifications`, `POST /api/v1/notifications/test` (administrateurs pour PUT/POST, comme syslog).
- `ALERT_EMAIL` d'un groupe : validé par `st_herald.parse_addresses` (ou `off`), erreur de champ `ALERT_EMAIL` sinon.

- [ ] Tests : GET ne contient jamais la valeur du mot de passe ; PUT sans mot de passe garde l'ancien ; aperçu `dry_run` ne change rien ; changement appliqué à chaud (`st_herald.HERALD.settings.host`) ; test sans relais → 409 ; `ALERT_EMAIL="off"` enregistré sans reconnecter de client (`reconnected_clients == []`) et visible par `HERALD` ; adresse invalide → 400 champ `ALERT_EMAIL` ; `redact` masque `SMTP_PASSWORD` dans la différence.
- [ ] Rouge, implémentation, vert, suite i18n verte, commit `feat(herald): API et réglages`.

### Task 5: interface

**Files:** Modify `lib/webui/templates/base.html` (sous-menu « Notifications », icône `fa-envelope`, entre Logs et Access… dans l'ordre du menu : après `logs`), `lib/webui/templates/server.html` (section `data-sub="notifications"` : champs, état, bouton de test, aperçu avant application), `lib/webui/templates/mesh_group_config.html` (sélecteur « Default list / These addresses / No email » + champ), `lib/webui/static/i18n/fr.json` ; Test `lab/tests/test_herald_ui.py`

- [ ] Tests : la section et le sous-menu existent ; le champ mot de passe est `type="password"` avec `autocomplete="new-password"` et n'est jamais prérempli ; le formulaire du groupe envoie `ALERT_EMAIL` (`off`, liste ou vide) ; tous les textes traduits (`test_i18n`).
- [ ] Rouge, implémentation, vert, capture en français dans le lab (puppeteer), commit `feat(herald): interface`.

### Task 6: validation dans le lab

- [ ] Relais de test : `docker run -d --name syntraf-lab-mailpit --network <réseau du lab> axllent/mailpit` (SMTP 1025, API 8025).
- [ ] Déployer, régler `SMTP_HOST=syntraf-lab-mailpit`, port 1025, sécurité `none`, liste par défaut ; bouton de test → message dans mailpit.
- [ ] `labctl degrade` sur un lien → une vague → un courriel avec les alertes du groupe ; retour → courriel de fermeture.
- [ ] Fenêtre de maintenance sur le groupe → aucune ouverture ni courriel. Groupe `ALERT_EMAIL=off` → aucun courriel.
- [ ] Nettoyage : conteneur mailpit retiré, réglages remis, panne retirée.
