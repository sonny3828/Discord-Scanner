# Discord-Scanner

Watcher Python léger, autonome et optimisé pour une **latence minimale**, conçu pour tourner en service `systemd` sur un VPS Ubuntu.

Il écoute en **100 % lecture seule** un ou plusieurs salons/forums Discord via un compte utilisateur (`discord.py-self`, sans bot sur le serveur cible), analyse messages, embeds, messages transférés, pièces jointes et boutons selon des règles pré-compilées rechargeables à chaud (`rules.json`), puis déclenche **en parallèle** une alerte sur **`ntfy`** et un **Webhook Discord**.

---

## Garanties & Optimisations

- **100 % lecture seule sur le compte Discord** : aucun envoi de message, aucune réaction, aucun changement de statut/présence, aucune écriture sur l'API Discord. Toutes les sorties Discord passent exclusivement par des **Webhooks HTTP**.
- **Latence minimale** :
  - Indexation O(1) par `channel_id` (et `parent_id` pour les Threads/Forums) : les messages hors salons surveillés sont ignorés instantanément sans lire ni normaliser leur contenu.
  - Pré-compilation de toutes les regex et pré-normalisation des mots-clés au chargement / hot-reload.
  - Déduplication O(1) en RAM (préchargée depuis SQLite au démarrage) pour éviter tout doublon lors d'édits successifs ou après redémarrage.
  - Envoi parallèle `ntfy` + Webhook Discord via `asyncio.create_task` / `asyncio.gather`.
  - Session `aiohttp.ClientSession` persistante avec `TCPConnector(keepalive_timeout=60, ttl_dns_cache=300)`.
  - Persistance SQLite (mode WAL) exécutée en tâche de fond non bloquante.
  - Mesure et log systématique des latences (traitement, `ntfy`, Webhook, total) en millisecondes.
- **Logs sécurisés** : le token Discord, le token `ntfy`, le topic `ntfy` complet et les URLs complètes de Webhooks ne sont jamais affichés dans `stdout`.

---

## Structure du projet

| Fichier | Rôle |
| --- | --- |
| `watcher.py` | Point d'entrée CLI, client Discord lecture seule, hot-reload `rules.json`, alertes de santé |
| `config.py` | Chargement `.env`, validation `rules.json`, helpers de masquage des secrets |
| `matcher.py` | Extraction complète (content, embeds, snapshots, attachments, components), normalisation NFKD + Markdown, moteur de règles pré-compilé |
| `notifier.py` | Session `aiohttp` persistante, envoi parallèle `ntfy` + Webhooks Discord (alertes & logs) |
| `history.py` | Base SQLite `data/history.db` (mode WAL), cache RAM de déduplication, écriture asynchrone en arrière-plan |
| `rules.example.json` | Modèle complet de configuration des règles |
| `rules.json` | Fichier de règles actif (ignoré par git, rechargé à chaud) |
| `.env.example` | Modèle des variables d'environnement |
| `requirements.txt` | Dépendances Python 3.12+ |

---

## Installation (VPS Ubuntu / Linux)

```bash
cd /opt/discord-scanner
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

cp .env.example .env
cp rules.example.json rules.json
chmod 600 .env
```

Éditez ensuite `.env` avec votre `DISCORD_TOKEN`, `NTFY_TOPIC` (et `NTFY_TOKEN` si besoin), `DISCORD_ALERT_WEBHOOK_URL` et optionnellement `DISCORD_LOG_WEBHOOK_URL`.

---

## Format de `rules.json` & Hot-Reload

Le fichier `rules.json` est surveillé automatiquement en tâche de fond (toutes les `RULES_POLL_INTERVAL` secondes, `2s` par défaut) et rechargé **à chaud sans jamais déconnecter Discord**. En cas d'erreur JSON ou de règle invalide, **l'ancienne configuration reste active** et une alerte d'erreur est envoyée sur `ntfy` et sur le Webhook de logs.

### Champs d'une règle

| Champ | Type | Défaut | Description |
| --- | --- | --- | --- |
| `name` | `string` | *(requis)* | Nom unique et lisible de la règle |
| `enabled` | `bool` | `true` | Active ou désactive la règle |
| `channel_ids` | `int[]` / `str[]` | *(requis)* | IDs de salons ou de salons parents / forums (couvre automatiquement leurs threads) |
| `allowed_author_ids` | `int[]` | `[]` | Si non vide, ne déclenche que pour ces auteurs |
| `ignored_author_ids` | `int[]` | `[]` | Auteurs à ignorer |
| `scan_bots` | `bool` | `true` | Inclure les messages de bots/webhooks |
| `ignore_self` | `bool` | `true` | Ignorer les messages envoyés par votre propre compte |
| `any_keywords` | `string[]` | `[]` | Au moins un mot/expression doit matcher (**OU**) |
| `all_keywords` | `string[]` | `[]` | Tous ces mots/expressions doivent être présents (**ET**) |
| `keyword_groups` | `string[][]` | `[]` | Liste de groupes **ET** (ex. `[["twitch", "drop"], ["giveaway", "live"]]`) — matche si au moins un groupe complet est présent |
| `regex` | `string[]` | `[]` | Expressions régulières pré-compilées (`re.IGNORECASE`) appliquées sur le texte normalisé |
| `exclude_keywords` | `string[]` | `[]` | Annule le match si l'un de ces mots est présent |
| `whole_words` | `bool` | `false` | Active la correspondance par mots entiers (`(?<!\w)...(?!\w)`) |
| `ntfy_priority` | `int` (`1`–`5`) | `5` | Priorité `ntfy` (`5` = urgente) |
| `ntfy_tags` | `string[]` | `[]` | Tags/emojis `ntfy` (ex. `["rotating_light"]`) |
| `ntfy_topic` | `string \| null` | `null` | Surcharge optionnelle du `NTFY_TOPIC` global |
| `discord_webhook_url` | `string \| null` | `null` | Surcharge optionnelle du `DISCORD_ALERT_WEBHOOK_URL` global |
| `ping_role_or_user` | `string \| null` | `null` | Mention ajoutée au Webhook d'alerte (ex. `"<@USER_ID>"` ou `"<@&ROLE_ID>"`) |

### Logique d'évaluation

1. **Normalisation préalable** : suppression du Markdown (`**`, `*`, `__`, `~~`, `` ` ``, `||`), décomposition Unicode `NFKD` sans accents, passage en minuscules, normalisation des espaces.
2. **Exclusions** : si un mot de `exclude_keywords` est détecté, la règle est immédiatement rejetée.
3. **Mots obligatoires (`all_keywords`)** : s'ils sont définis, tous doivent être présents.
4. **Déclencheurs flexibles (`any_keywords`, `keyword_groups`, `regex`)** : si au moins un de ces champs est renseigné, au moins un élément parmi eux doit matcher.

---

## Commandes CLI utiles

```bash
# Valider la syntaxe et compiler rules.json (sans connexion Discord)
python watcher.py --validate-rules

# Tester l'envoi ntfy et mesurer la latence
python watcher.py --test-ntfy

# Tester le(s) Webhook(s) Discord (alertes + logs)
python watcher.py --test-webhook

# Afficher les 20 dernières alertes enregistrées dans data/history.db
python watcher.py --history 20

# Démarrer le watcher
python watcher.py
```

Options supplémentaires : `--rules /chemin/vers/rules.json`, `--env /chemin/vers/.env`.

---

## Déploiement en service `systemd` (Ubuntu VPS)

Créez le fichier `/etc/systemd/system/discord-scanner.service` :

```ini
[Unit]
Description=Discord-Scanner (Read-Only Low-Latency Keyword Watcher)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ubuntu
Group=ubuntu
WorkingDirectory=/opt/discord-scanner
Environment=PYTHONUNBUFFERED=1
ExecStart=/opt/discord-scanner/.venv/bin/python /opt/discord-scanner/watcher.py
Restart=always
RestartSec=5
TimeoutStopSec=15

# Durcissement minimal
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/opt/discord-scanner/data

[Install]
WantedBy=multi-user.target
```

Activez et lancez le service :

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now discord-scanner
sudo systemctl status discord-scanner

# Suivre les logs en temps réel (avec latences en ms)
journalctl -u discord-scanner -f
```

---

## Alertes de santé

Le service notifie sur **`ntfy`** et sur **`DISCORD_LOG_WEBHOOK_URL`** (ou `DISCORD_ALERT_WEBHOOK_URL` par défaut) lors des événements critiques :
- Démarrage réussi (nombre de règles actives et de salons surveillés)
- Déconnexion prolongée de la Gateway (> `30s` par défaut) puis rétablissement de la connexion
- Token Discord manquant ou invalide (`LoginFailure`)
- Erreur de syntaxe ou de validation lors d'un hot-reload de `rules.json`
- Échecs répétés d'envoi (`ntfy` ou Webhook) signalés sur le canal de secours
