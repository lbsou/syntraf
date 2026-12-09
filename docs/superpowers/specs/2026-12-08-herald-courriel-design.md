# HERALD — alertes par courriel

Date : 2026-12-08. Statut : conception approuvée par l'utilisateur dans ses grandes lignes (« 1- OK »), détails ci-dessous
tranchés par l'orchestrateur (marqués « choix »).

## Intention

Prévenir quelqu'un quand un lien se dégrade, sans qu'il ait à regarder l'interface. Élément ROADMAP v1.3 : « Alert
notifications by email (SMTP relay), at opening and closing, silent during a maintenance window (done when: an alert of
the lab reaches a mailbox through an SMTP relay, with a test button) ».

Contrainte qui façonne tout : en production, environ 200 alertes s'ouvrent par jour, dont 85 % dans le groupe
QUIET_GROUP, et elles arrivent par paquets (une sonde qui se dégrade fait alerter tous ses liens à la même minute).
Un courriel par alerte noierait la boîte de réception.

## Décisions de l'utilisateur

- **Un seul courriel par vague** : tout ce qui s'est ouvert ou refermé dans la même vague part dans un seul message.
- **Destinataires par mesh group**, avec une liste par défaut.
- **QUIET_GROUP sans courriel** (réglage du groupe : « aucun courriel »).
- Silencieux pendant les maintenances ; bouton de test ; relais SMTP.

## Non-objectifs

- Webhooks (Teams, Slack, ntfy), acquittement, mise en sourdine d'une alerte, regroupement en incidents : autres
  éléments de la ROADMAP v1.3, pas ici. La conception laisse la place (un « canal » de plus sur la même file).
- Aucun envoi depuis les sondes : seul le serveur envoie.

## Anti-objectifs (ce serait un échec même si « ça marche »)

- Un relais lent ou injoignable qui retarde l'évaluation des alertes ou le chien de garde.
- Un redémarrage du serveur qui renvoie des courriels pour des alertes déjà ouvertes.
- Le mot de passe SMTP visible dans l'API, l'interface, les différences de configuration ou les journaux.
- Un en-tête de courriel injectable par un nom de flux ou une explication.

## Fonctionnement

### Source des événements

Toutes les ouvertures et fermetures passent par `AlertBook` (lib/st_baseline.py) : flux (BOOK), santé de SYNTRAF
(HEALTH_BOOK), cibles externes (TARGET_BOOK). Un auditeur de module (`ALERT_LISTENERS`) est appelé pour chaque
événement `open` / `close` avec une copie de l'alerte, **hors du verrou du carnet**. Les fermetures par `forget` (flux
disparu, groupe retiré) sont des fermetures comme les autres. Les alertes reprises au démarrage (`persist`) ne
produisent aucun événement : pas de nouveau courriel après un redémarrage.

Révisé après les audits (B291, B300, B305, B306) : ce qui ne peut pas être jugé ne ferme pas une alerte. Une alerte
de santé ouverte dont le contrôle ne peut pas être jugé (sonde déconnectée ou pas encore revenue, horloge pas encore
mesurée, flux dans son délai de grâce) reste ouverte, sans limite de durée, jusqu'à un nouveau jugement ou jusqu'au
retrait de la sonde ou du flux de la configuration. Une limite d'une heure avait été essayée : elle refermait puis
rouvrait l'alerte (deux courriels pour rien), trois audits de suite ont trouvé un défaut dans cette zone, elle a été
retirée. De même, les types de cibles d'une sonde sont inconnus jusqu'à son annonce (B305).

L'auditeur ne fait que déposer l'événement dans une file bornée (`queue.Queue(maxsize=1000)`, `put_nowait`) : jamais
d'attente, jamais d'exception vers l'évaluation. File pleine : l'événement est compté comme perdu.

### Vague (choix, révisé après l'essai dans le lab)

Un fil d'envoi (`HERALD`) attend le premier événement, puis rassemble tout ce qui arrive **tant qu'il en arrive** :
la vague part après **75 s sans nouvel événement**, et au plus tard **5 min** après le premier. Première version :
une fenêtre fixe de 30 s ; dans le lab, les pertes puis le MOS d'un même lien se sont ouverts à une minute d'écart
(les évaluateurs passent une fois par minute) et sont partis en deux courriels. Coût : le premier courriel part au
plus tôt 75 s après la première alerte (les alertes elles-mêmes demandent déjà 3 min de suite hors baseline). Les
événements rassemblés sont répartis par **liste de destinataires** (voir plus bas) : un courriel par liste
distincte. Une alerte ouverte puis refermée dans la même vague apparaît dans « refermées » avec sa durée.

Taille : au plus 50 lignes détaillées par courriel, puis « … et N autres ». Chaque ligne : où (groupe, flux) puis
l'explication, qui nomme déjà la métrique ; heures du serveur avec leur décalage UTC.

### Destinataires

- Réglage global `ALERT_EMAIL_TO` : liste par défaut (adresses séparées par des virgules).
- Réglage par mesh group `ALERT_EMAIL` (dans `[[MESH_GROUP]]`) :
  - absent : la liste par défaut ;
  - `off` : aucun courriel pour ce groupe (QUIET_GROUP) ;
  - une liste d'adresses : **remplace** la liste par défaut pour ce groupe (choix : remplacer plutôt qu'ajouter, pour
    pouvoir diriger un groupe vers une autre équipe).
- Alertes sans mesh group : santé de SYNTRAF (groupe « SYNTRAF ») et cibles externes → liste par défaut (choix).
- Aucun destinataire au final : l'événement est ignoré, sans erreur.

Changer `ALERT_EMAIL` d'un groupe ne reconnecte aucune sonde (métadonnée, comme `DESCRIPTION`).

### Maintenance

Les évaluateurs ne jugent déjà pas les flux, sondes et cibles en maintenance (aucune ouverture ni fermeture). En plus,
au moment de l'envoi, un événement dont le flux, la sonde ou le groupe est couvert par une fenêtre active est retiré
(`st_maintenance.Maintenance(load(chemin de config), maintenant)`, mêmes règles `covers_flow` / `covers_node`).

### Envoi

`smtplib` de la bibliothèque standard, délai de 20 s par opération. Sécurité : `starttls` (défaut, port 587), `ssl`
(port 465) ou `none` (port 25). Vérification du certificat activée par défaut (`SMTP_TLS_VERIFY`), désactivable pour
un relais interne à certificat auto-signé. Authentification seulement si un utilisateur est donné.

Message : `email.message.EmailMessage` (en-têtes sûrs : un retour à la ligne dans une valeur lève une erreur au lieu
d'être injecté), texte brut et une partie HTML simple (tableau). Objet :
`[SYNTRAF] 3 alertes ouvertes, 1 refermée — LAB_MESH` (les groupes de la vague, au plus 3 noms puis « … »).

Échec : nouvel essai de la vague après 1 min puis 5 min ; ensuite abandon, compté. Chaque échec est journalisé
(WARNING, sans le mot de passe) et visible dans l'état.

### Langue (choix)

Réglage `ALERT_EMAIL_LANGUAGE` : `en` (défaut) ou `fr`. En français, les textes fixes et les explications d'alerte
sont traduits avec le dictionnaire de l'interface (`static/i18n/fr.json`) par le même algorithme que le navigateur
(clés exactes, puis modèles `{0}` du plus précis au moins précis), porté en Python (`lib/st_i18n.py`).

### Réglages (GLOBAL, à chaud)

| Clé | Rôle | Défaut |
|---|---|---|
| `SMTP_HOST` | relais ; vide = courriels désactivés | vide |
| `SMTP_PORT` | port | selon la sécurité |
| `SMTP_SECURITY` | `starttls`, `ssl`, `none` | `starttls` |
| `SMTP_USER` | identifiant (facultatif) | vide |
| `SMTP_PASSWORD` | mot de passe ; jamais renvoyé ; vide à l'enregistrement = inchangé | vide |
| `SMTP_FROM` | expéditeur, obligatoire si un relais est donné | — |
| `SMTP_TLS_VERIFY` | vérifier le certificat du relais | vrai |
| `ALERT_EMAIL_TO` | liste par défaut | vide |
| `ALERT_EMAIL_CLOSE` | envoyer aussi les fermetures | vrai |
| `ALERT_EMAIL_LANGUAGE` | `en` ou `fr` | `en` |

Le nom `SMTP_PASSWORD` contient PASSWORD : masqué par `store.redact` dans les différences et l'historique. L'API
(`GET /api/v1/config/notifications`) ne renvoie que `SMTP_PASSWORD_SET: true/false`.

### API

- `GET /api/v1/config/notifications` : réglages (sans mot de passe) et état (`enabled`, `sent`, `failed`, `dropped`,
  `queued`, `last_sent`, `last_error`, `last_error_time`).
- `PUT /api/v1/config/notifications` (`?dry_run=1` pour l'aperçu, comme les autres réglages) : administrateurs.
- `POST /api/v1/notifications/test` : envoie tout de suite un courriel d'essai à la liste par défaut (ou à
  `{"TO": "..."}`), attend le résultat (au plus 30 s) et le renvoie (`ok`, `error`). Inscrit au journal d'audit.
  409 si aucun relais n'est réglé.

### Interface

- Page Serveur, nouvelle sous-section **Notifications** dans le menu latéral (entre Journaux et Accès) : interrupteur
  implicite (relais vide = désactivé), champs ci-dessus, état (dernier envoi, dernière erreur), bouton **Envoyer un
  courriel d'essai**.
- Page Mesh groups, fiche d'un groupe : **Courriels d'alerte** = « Liste par défaut » / « Ces adresses » (champ) /
  « Aucun courriel ».
- Toutes les chaînes traduites dans `fr.json` (test i18n).

## Ce qui reste au constructeur

Noms internes, découpage des fonctions, forme exacte du HTML du courriel, faux serveur SMTP des tests.

## Validation

- Tests unitaires : vague (regroupement, répartition par liste, ouverte+refermée), destinataires (défaut, `off`,
  remplacement), maintenance, file pleine, échec puis nouvel essai, aucun courriel après `persist`, en-têtes sûrs,
  mot de passe jamais renvoyé ni journalisé, traduction française.
- Faux serveur SMTP (socket local) : envoi réel en `none` et `starttls`.
- Lab : relais de test (conteneur mailpit sur le réseau du lab), une panne `labctl degrade` → un courriel dans la
  boîte, bouton de test, maintenance qui coupe l'envoi.
