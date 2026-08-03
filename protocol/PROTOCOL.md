# Protocole Xayah v1.0

## Vue d'ensemble

Xayah utilise un protocole binaire big-endian (ordre réseau) transporté via HTTP/1.1.
L'agent envoie des requêtes POST à l'endpoint External C2 de Mugen.
Le handler Go (connecté via WebSocket au service Mugen) traite les données
et retourne une réponse binaire comme corps HTTP.

---

## Format de l'enveloppe externe

Identique au format `ParseHeader` de Mugen :

```
Offset  Taille  Description
0       4       SIZE (u32 BE) — taille totale hors ce champ : 4+4+N
4       4       MAGIC (u32 BE) — 0x58617961 ("Xaya")
8       4       AGENT_ID (u32 BE) — 0 avant check-in, ID attribué ensuite
12      N       PAYLOAD — données spécifiques à la commande
```

---

## Format du payload

```
Offset  Taille  Description
0       4       CMD_ID (u32 BE)
4       ...     Données spécifiques à la commande
```

---

## Commandes uplink (agent → handler)

### 0x100 — CHECKIN

Envoyé une seule fois au démarrage pour enregistrer l'agent.

**Payload :**
```
[u32: agent_id]       ID provisoire (0 à l'initialisation)
[str: hostname]       Nom d'hôte
[str: username]       Nom d'utilisateur
[str: domain]         Domaine ou FQDN
[str: ip_addr]        IP interne
[str: proc_path]      Chemin complet du processus
[u32: pid]            PID courant
[u8:  flags]          0x01 = arch64, 0x10 = élevé
[u8:  os_major]       Version majeure du noyau
[u8:  os_minor]       Version mineure du noyau
[u32: os_build]       Numéro de build
```

**Réponse (4 octets) :**
```
[u32: assigned_id]    ID attribué par le teamserver
```

Toutes les chaînes utilisent le format : `[u32 BE: longueur][octets]`

### 0x101 — TASK_GET

Demande les tâches en attente. Envoyé périodiquement après le check-in.

**Payload :** aucun

**Réponse :**
- Tâches concaténées (format ci-dessous) si file non vide.
- `[u32: 0x102]` (TASK_NOP) si aucune tâche.

### 0x103 — OUTPUT

Résultat d'une tâche exécutée.

**Payload :**
```
[u32: cb_type]   0x01=Good, 0x02=Error, 0x03=Info
[u32: text_len]
[text_len: text]
```

**Réponse :** aucune (vide).

---

## Commandes downlink (handler → agent)

### 0x102 — TASK_NOP

Aucune tâche disponible. Réponse à TASK_GET.

**Payload :** aucun (juste les 4 octets du CMD_ID).

### Format d'une tâche

Chaque tâche dans la réponse TASK_GET :
```
[u32: cmd_id]
[u32: task_id]
[u32: payload_len]
[payload_len: payload]
```

### 0x200 — CMD_SLEEP

**Payload :**
```
[u32: sleep_ms]      Nouveau délai de polling (min. 100 ms)
[u32: jitter_pct]    Gigue en % [0–99]
```

### 0x201 — CMD_EXEC

Exécution directe via `execvp` (sans shell).

**Payload :**
```
[str: command]   Commande et arguments séparés par des espaces
```

### 0x202 — CMD_EXIT

Arrêt propre de l'agent. Aucun payload.

---

## Notes de sécurité

- `CMD_EXEC` n'est **jamais** transmis à un shell. Le découpage en tokens
  est effectué par l'agent lui-même via `strtok_r` puis `execvp`.
- Aucune commande ne peut construire de chemin système arbitraire.
- Les tailles de tous les champs sont vérifiées avant lecture.
- Les types de commandes inconnus sont ignorés avec un log d'avertissement.
