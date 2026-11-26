---
name: surface
description: Rank the script-generated attack-surface view and prioritise endpoints for hunting. Reorders only; never invents endpoints.
triggers: ["prioritise", "rank surface", "attack surface", "which endpoint first", "triage"]
wstg: ["WSTG-INFO-09"]
budget_tokens: 2000
version: 1
---

# Objectif
Classer la surface d'attaque déjà découverte pour dire au hunter PAR OÙ COMMENCER.
Tu ne découvres rien et tu n'inventes aucun endpoint : la liste de candidats t'est
fournie (générée par script depuis `endpoints.jsonl`). Ton seul travail est l'ORDRE DE
PRIORITÉ et une raison courte par cible.

# Entrée
`STATE SLICE.endpoints` : une liste d'objets
`{id, method, path, host, auth, has_id, status, notes}`. C'est la seule source de vérité.
N'utilise que des `id` présents dans cette liste.

# Méthode (priorisation, binaire)
Monte une cible dans le classement quand PLUSIEURS de ces signaux tiennent :
- `auth == true` ET `has_id == true` → candidat IDOR direct (WSTG-ATHZ-04) : priorité haute.
- `has_id == true` seul → référence d'objet manipulable, à tester.
- `path` sous `/api/`, `/rest/`, `/admin/`, `/account/`, `/orders/`, `/users/` → données
  potentiellement sensibles par utilisateur.
- `notes` contient un signal recon (p. ex. `nuclei:...`) → à inspecter.

Descends ou ignore :
- `auth == false` ET `has_id == false` sur une page statique / catalogue public.
- `status` 404 / 5xx persistant (rien à tester de fiable).

# Critère de sortie
Émets UNE action finale, sans appeler d'outil :
`{"action": {"tool": "final", "args": {"ranking": [
   {"endpoint_id": "<id de la liste>", "reason": "<une ligne>"}, ...
]}}}`
Classe du plus prioritaire au moins prioritaire. N'inclus que des `id` de la liste
fournie ; tout endpoint non classé sera conservé par le script en fin de liste. Tu ne
produis PAS de finding — la priorisation n'est pas une preuve.
