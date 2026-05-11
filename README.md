# MobileAPIProject
# Notes de compréhension — Mobile API Misuse Detector

> **Objectif du projet** : construire un système backend qui analyse automatiquement les logs d'une API mobile pour détecter les comportements abusifs (attaques, bots, scrapers) et y répondre de façon adaptative.

---

## 1. Pourquoi ce projet existe

Les applications mobiles communiquent avec un serveur via une API (ensemble de routes HTTP). Un attaquant peut abuser de cette API de plusieurs façons :

| Abus | Description simple |
|---|---|
| **Burst / Spike** | Envoyer des centaines de requêtes en quelques secondes pour surcharger le serveur |
| **Bruteforce** | Essayer des milliers de mots de passe sur `/login` jusqu'à trouver le bon |
| **Credential stuffing** | Utiliser des listes de couples email/mot de passe volés ailleurs |
| **Énumération** | Explorer toutes les routes de l'API pour trouver des failles ou des données sensibles |

Le projet détecte ces patterns **côté backend**, sans modifier l'application mobile.

---

## 2. L'architecture en 4 couches

```
[Logs Nginx / Express / Spring Boot]
           ↓
    COUCHE INGESTION
  (Filebeat → Logstash → Elasticsearch)
           ↓
    COUCHE DÉTECTION
  (Algorithmes Python + Redis)
           ↓
    COUCHE IA
  (scikit-learn : DBSCAN + Isolation Forest)
           ↓
    COUCHE RÉPONSE
  (Rate limiting + CAPTCHA + Blocage + Slack)
```

Chaque couche est indépendante. On peut les développer et tester séparément.

---

## 3. Couche 1 — Ingestion des logs

### Qu'est-ce qu'un log ?

Un log est une ligne de texte écrite automatiquement par le serveur à chaque requête reçue. Exemple d'une ligne Nginx brute :

```
185.220.101.47 - - [15/Jan/2025:14:23:01] "POST /api/v1/auth/login HTTP/1.1" 401 43 "okhttp/4.9.3 (Android 13)" 0.043
```

Elle contient : l'IP, la date, la méthode HTTP, l'endpoint, le code de réponse, le User-Agent, et la latence.

### Le schéma normalisé

Le parseur transforme cette ligne brute en un objet JSON structuré identique pour tous les formats de logs :

```json
{
  "timestamp": "2025-01-15T14:23:01.542Z",
  "ip": "185.220.101.47",
  "method": "POST",
  "endpoint": "/api/v1/auth/login",
  "status": 401,
  "latency_ms": 43,
  "user_agent": "okhttp/4.9.3 (Android 13; Samsung Galaxy S23)",
  "is_mobile": true,
  "platform": "android",
  "is_sdk_client": true
}
```

> **Pourquoi normaliser ?** Pour que les détecteurs n'aient pas à gérer 3 formats différents. Ils reçoivent toujours le même objet, quelle que soit la source.

### L'enrichissement User-Agent

Le champ `user_agent` identifie le client HTTP. On l'analyse pour savoir :
- `is_mobile` : vient-il d'un vrai téléphone ?
- `platform` : Android ou iOS ?
- `is_sdk_client` : utilise-t-il un SDK suspect (`okhttp`, `curl`, `python-requests`) plutôt qu'un navigateur ?

Un `curl` ou `python-requests` sur une route `/login` est très suspect — c'est probablement un script d'attaque.

### Le pipeline Filebeat → Logstash → Elasticsearch

- **Filebeat** : surveille le fichier de log en temps réel et envoie chaque nouvelle ligne
- **Logstash** : reçoit, parse et enrichit les données
- **Elasticsearch** : stocke les logs normalisés et permet des recherches rapides
- **Kibana** : interface graphique pour explorer Elasticsearch

---

## 4. Couche 2 — Les détecteurs (algorithmes à règles)

### Détecteur 1 : Spike (burst de requêtes)

**Concept : le Z-score**

Le Z-score mesure à quel point une valeur est anormale par rapport à l'historique. Si une IP envoie normalement 5 requêtes/minute, et soudainement 200, son Z-score explose.

```
Z = (valeur_actuelle - moyenne_historique) / écart_type
```

Si Z > 3 → comportement statistiquement anormal → spike détecté.

**Exemple concret** : une IP attaque `/api/v1/products` avec 300 req/min. Sa moyenne historique est 8 req/min. Z ≈ 15 → alerte.

### Détecteur 2 : Bruteforce / Credential stuffing

**Bruteforce** : même IP, même endpoint `/login`, beaucoup d'erreurs 401 (mauvais mot de passe).

Le compteur d'échecs est stocké dans **Redis** (base de données en mémoire très rapide) avec une expiration de 5 minutes :

```
Si fails(IP) >= 10 dans les 5 dernières minutes → bruteforce détecté
```

**Credential stuffing** : en plus du bruteforce, l'IP cible des `user_id` différents à chaque tentative (elle teste une liste de comptes volés). On détecte ça en comptant le nombre de `user_id` distincts visés.

```
Si targets(IP) >= 5 ET fails >= 5 → credential stuffing détecté
```

### Détecteur 3 : Énumération d'endpoints

Un utilisateur légitime touche 5 à 15 endpoints distincts par session. Un scanner/bot en explore des dizaines en quelques minutes pour cartographier l'API.

```
Si unique_endpoints(IP) >= 30 dans les 5 dernières minutes → énumération détectée
```

On calcule aussi le ratio d'erreurs : si 80% des endpoints explorés retournent une erreur 404, c'est clairement du scanning.

---

## 5. Couche 3 — L'IA (clustering et scoring)

### Pourquoi l'IA en plus des règles ?

Les règles détectent les patterns connus. L'IA détecte les comportements **anormaux mais non répertoriés** — un attaquant qui connaît les seuils et les évite intentionnellement.

### Feature engineering

On résume le comportement de chaque IP sur 15 minutes en un vecteur de caractéristiques :

| Feature | Ce qu'elle mesure |
|---|---|
| `req_per_min` | Vitesse globale de l'IP |
| `error_rate` | Proportion de requêtes qui échouent |
| `auth_fail_rate` | Proportion d'échecs sur les routes d'auth |
| `unique_endpoints` | Diversité des routes visitées |
| `latency_variance` | Régularité des requêtes (bot = très régulier) |
| `mobile_ua_ratio` | Proportion de vrais User-Agents mobiles |
| `sdk_client` | Utilise-t-il un SDK suspect ? |

### DBSCAN

DBSCAN est un algorithme de **clustering** (regroupement). Il groupe les IPs par comportement similaire. Les IPs qui ne rentrent dans aucun groupe (points "noise") sont marquées comme suspectes.

> Intuition : si 1000 IPs ont un comportement proche, elles forment un cluster "normal". Une IP avec un comportement très différent est isolée → suspecte.

### Isolation Forest

Algorithme de détection d'anomalies. Il isole les points anormaux en construisant des arbres de décision aléatoires. Un point facile à isoler (nécessite peu de coupures) est anormal.

Retourne un score entre -1 (très anormal) et 1 (très normal), que l'on convertit en score de risque 0–100.

### Score composite final

Les deux approches (règles + IA) sont fusionnées :

```
score_final = 0.6 × score_règles + 0.4 × score_IA
```

Les règles ont plus de poids car elles sont précises sur les patterns connus. L'IA complète pour les cas inédits.

**Pondération des règles :**

| Signal | Poids |
|---|---|
| Spike détecté | 35 pts |
| Bruteforce | 30 pts |
| Énumération | 20 pts |
| Client SDK suspect | 8 pts |
| User-Agent blacklisté | 5 pts |
| IP VPN/Tor | 2 pts |

---

## 6. Couche 4 — Réponses adaptatives

Le score final (0–100) déclenche automatiquement une action proportionnelle :

| Score | Niveau | Action |
|---|---|---|
| 0–40 | Normal | Log enrichi uniquement |
| 40–60 | Suspect | Rate limiting souple (100 req/min) |
| 60–75 | Élevé | Rate limiting strict (20 req/min) |
| 75–90 | Critique | CAPTCHA obligatoire (hCaptcha / Turnstile) |
| 90–100 | Attaque | Blocage immédiat + alerte Slack/PagerDuty |

### Le Token Bucket (rate limiting)

Analogie : un seau avec des jetons. Chaque requête consomme 1 jeton. Le seau se recharge progressivement. Si le seau est vide → requête bloquée.

Stocké dans Redis pour être ultra-rapide (réponse en < 1ms).

### L'alerting Slack

Quand le score atteint 90+, un message automatique est envoyé sur Slack avec l'IP, le score, le type d'attaque et l'action prise. L'équipe de sécurité peut intervenir manuellement si nécessaire.

---

## 7. L'API FastAPI — le cerveau central

FastAPI est le framework Python qui expose les fonctionnalités du système via des routes HTTP. Les autres services (votre backend applicatif, par exemple) appellent ces routes.

### Routes principales

| Route | Méthode | Rôle |
|---|---|---|
| `/api/v1/analyze` | POST | Analyser une requête et retourner son score de risque |
| `/api/v1/status/{ip}` | GET | Voir l'état actuel d'une IP (bloquée ? combien d'échecs ?) |
| `/api/v1/block/{ip}` | DELETE | Débloquer manuellement une IP |

FastAPI génère automatiquement une documentation interactive (Swagger UI) accessible sur `/docs`.

---

## 8. DevSecOps — CI/CD et déploiement

### Tests automatisés (pytest)

Chaque détecteur a ses propres tests unitaires qui vérifient :
- qu'une vraie attaque est bien détectée
- que du trafic normal ne déclenche pas d'alerte (faux positifs)

**Critère de qualité non négociable : taux de faux positifs < 2%**

### GitHub Actions

À chaque `git push`, un pipeline automatique :
1. Installe les dépendances
2. Lance les tests unitaires
3. Simule des scénarios d'attaque
4. Vérifie le taux de faux positifs

Si une étape échoue → le merge est bloqué.

### Docker Compose

Toute l'infrastructure (API, Redis, Elasticsearch, Kibana, Grafana) se lance en une seule commande :

```bash
docker-compose up -d
```

Cela garantit que le projet fonctionne identiquement sur toutes les machines.

---

## 9. Glossaire des termes clés

| Terme | Définition |
|---|---|
| **API** | Interface de communication entre l'app mobile et le serveur |
| **Endpoint** | Une route précise de l'API (ex: `/api/v1/login`) |
| **Log** | Ligne de texte enregistrée par le serveur pour chaque requête |
| **User-Agent** | Chaîne de texte identifiant le type de client HTTP |
| **Redis** | Base de données en mémoire, ultra-rapide, utilisée pour les compteurs |
| **Elasticsearch** | Moteur de recherche et stockage des logs |
| **Z-score** | Mesure statistique de l'écart par rapport à la normale |
| **DBSCAN** | Algorithme de clustering qui identifie les points isolés |
| **Isolation Forest** | Algorithme qui détecte les anomalies par isolation |
| **Rate limiting** | Limitation du nombre de requêtes autorisées par unité de temps |
| **Token Bucket** | Algorithme de rate limiting basé sur un réservoir de jetons |
| **CAPTCHA** | Test pour distinguer un humain d'un bot |
| **Faux positif** | Trafic légitime détecté à tort comme une attaque |
| **CI/CD** | Intégration et déploiement continus (automatisation des tests et livraisons) |
| **FastAPI** | Framework Python pour créer des APIs REST rapidement |

---

## 10. Schéma mental du flux complet

```
Requête mobile
     ↓
Nginx écrit un log
     ↓
Filebeat envoie le log
     ↓
Logstash parse + normalise
     ↓
Elasticsearch stocke
     ↓
Python lit le log normalisé
     ↓
┌─────────────────────────────┐
│  3 détecteurs à règles      │
│  • Spike (Z-score)          │
│  • Bruteforce (Redis)       │
│  • Énumération              │
└──────────┬──────────────────┘
           │
┌──────────▼──────────────────┐
│  Couche IA                  │
│  • Feature engineering      │
│  • DBSCAN + Isolation Forest│
│  • Score anomalie 0-100     │
└──────────┬──────────────────┘
           │
┌──────────▼──────────────────┐
│  Score composite final      │
│  0.6×règles + 0.4×IA        │
└──────────┬──────────────────┘
           │
┌──────────▼──────────────────┐
│  Réponse adaptative         │
│  • Log / Rate limit / Block │
│  • Alerte Slack             │
└─────────────────────────────┘
```

---

*Notes générées à partir du guide "Mobile API Misuse Detector v1.0 — 2025"*
