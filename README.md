# CyberGlobe

A live 3D globe of cyberattacks around the world: ransomware claims, actively exploited vulnerabilities (CISA KEV) and real-time air traffic, displayed on realistic terrain (CesiumJS).

A personal threat-watch tool: it scans and attacks nothing. It only aggregates public feeds and formats them to follow cyber news and understand the nature of incidents as they happen.

## Sources

| Feed | Use |
|---|---|
| [ransomware.live](https://ransomware.live) | Ransomware group claims |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Actively exploited vulnerabilities, linked to the CVEs cited for victims |
| [OpenSky Network](https://opensky-network.org) | Positions of aircraft in flight (anonymous mode or OAuth2) |
| Cyber RSS feeds (CERT-FR, BleepingComputer, The Hacker News, Krebs, SecurityWeek, ZATAZ) | Aggregated news |

Each event gets a confidence score (`brut` raw → `corrobore` corroborated → `confirme` confirmed) based on its signals (automated source, claim, official confirmation, match with the KEV catalogue).

The `group_origins.json` file maps some well-known groups, by hand and with a cited source, to a presumed origin: a documented estimate, never proof of attribution.

## Installation

```bash
git clone https://github.com/thibaultpy2006-ai/cyberglobe.git
cd cyberglobe
python -m pip install -r requirements.txt
cp .env.example .env   # free Cesium ion token, see below
uvicorn main:app --reload
```

Then open `http://127.0.0.1:8000` (globe.gl WebGL view) or `http://127.0.0.1:8000/cesium` (CesiumJS 3D terrain).

A free [Cesium ion](https://ion.cesium.com/tokens) token is required for the Cesium view (terrain, satellite imagery). An OpenSky account is optional: without it, the tool runs in anonymous mode with a lower quota.

## Architecture

FastAPI serves a REST API (`/api/events`, `/api/kev`, `/api/news`) and a WebSocket stream (`/ws`) that pushes new events live to connected clients. The frontend (vanilla JS) displays them on the globe.

## Licence

MIT — see [LICENSE](LICENSE).
