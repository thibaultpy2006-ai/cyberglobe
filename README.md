# CyberGlobe

Globe 3D en direct des cyberattaques dans le monde : revendications de ransomware, failles activement exploitées (CISA KEV) et trafic aérien en temps réel, affichés sur un relief terrestre réaliste (CesiumJS).

Outil de veille personnel : il ne scanne ni n'attaque rien. Il agrège uniquement des flux publics et les met en forme pour suivre l'actualité cyber et comprendre la nature des incidents au fil de l'eau.

## Sources

| Flux | Usage |
|---|---|
| [ransomware.live](https://ransomware.live) | Revendications de groupes de ransomware |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Failles activement exploitées, avec lien vers les CVE citées par les victimes |
| [OpenSky Network](https://opensky-network.org) | Positions d'avions en vol (mode anonyme ou OAuth2) |
| Flux RSS cyber (CERT-FR, BleepingComputer, The Hacker News, Krebs, SecurityWeek, ZATAZ) | Actualité agrégée |

Un score (`brut` → `corrobore` → `confirme`) est calculé par événement selon ses signaux (source automatique, revendication, confirmation officielle, correspondance avec le catalogue KEV).

Le fichier `group_origins.json` associe, à la main et avec une source citée, une origine présumée à certains groupes connus : une estimation documentée, jamais une preuve d'attribution.

## Installation

```bash
git clone https://github.com/thibaultpy2006-ai/cyberglobe.git
cd cyberglobe
python -m pip install -r requirements.txt
cp .env.example .env   # jeton Cesium ion gratuit, voir ci-dessous
uvicorn main:app --reload
```

Puis ouvrir `http://127.0.0.1:8000` (vue WebGL globe.gl) ou `http://127.0.0.1:8000/cesium` (relief 3D CesiumJS).

Un jeton [Cesium ion](https://ion.cesium.com/tokens) gratuit est nécessaire pour la vue Cesium (terrain, imagerie satellite). Le compte OpenSky est optionnel : sans lui, l'outil fonctionne en mode anonyme avec un quota réduit.

## Architecture

FastAPI sert une API REST (`/api/events`, `/api/kev`, `/api/news`) et un flux WebSocket (`/ws`) qui pousse en direct les nouveaux événements aux clients connectés. Le frontend (vanilla JS) les affiche sur le globe.

## Licence

MIT — voir [LICENSE](LICENSE).
