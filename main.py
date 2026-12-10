"""CyberGlobe v2 - ransomware.live + CISA KEV -> FastAPI -> WebSocket -> globe 3D.

Lancer :  uvicorn main:app --reload   puis ouvrir http://127.0.0.1:8000
"""
import asyncio
import hashlib
import json
import logging
import os
import re
import time
import xml.etree.ElementTree as ET
from contextlib import asynccontextmanager
from email.utils import parsedate_to_datetime
from pathlib import Path

import httpx
from dotenv import dotenv_values
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

log = logging.getLogger("cyberglobe")
logging.basicConfig(level=logging.INFO)

RANSOM_URL = "https://api.ransomware.live/v2/recentvictims"
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
COUNTRIES_URL = "https://raw.githubusercontent.com/mledoze/countries/master/countries.json"
POLL_SECONDS = 300

# --- Avions (OpenSky Network, usage non commercial) ---------------------------
OPENSKY_STATES = "https://opensky-network.org/api/states/all"
OPENSKY_TOKEN_URL = "https://auth.opensky-network.org/auth/realms/opensky-network/protocol/openid-connect/token"
OS_ID = os.getenv("OPENSKY_CLIENT_ID", "")
OS_SECRET = os.getenv("OPENSKY_CLIENT_SECRET", "")
# Anonyme : 400 credits/jour, un appel mondial coute 4 credits -> 1 appel / 15 min.
# Avec un compte OpenSky gratuit (OAuth2) : 4000 credits/jour -> 1 appel / ~100 s.
PLANE_POLL = int(os.getenv("OPENSKY_POLL_SECONDS", "100" if (OS_ID and OS_SECRET) else "900"))
MAX_PLANES = 12000
KEV_POLL_SECONDS = 3600
MAX_EVENTS = 800
KEV_RECENT = 60
STATIC = Path(__file__).parent / "static"
PLANES_CACHE = Path(__file__).parent / "planes_cache.json"
ORIGINS_FILE = Path(__file__).parent / "group_origins.json"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

# --- Scoring : brut -> corrobore -> confirme --------------------------------
SIGNAL_POINTS = {
    "source_auto": 20,   # un flux automatique a vu l'evenement
    "second_source": 25, # 2e source independante, meme cible
    "claim": 15,         # revendication d'un groupe
    "official": 40,      # victime / CERT / CISA
    "kev": 20,           # l'evenement cite une faille du catalogue CISA KEV
}
THRESH_CORROBORE, THRESH_CONFIRME = 45, 75


def status_for(score: int) -> str:
    if score >= THRESH_CONFIRME:
        return "confirme"
    if score >= THRESH_CORROBORE:
        return "corrobore"
    return "brut"


events: dict[str, dict] = {}
kev: dict[str, dict] = {}
clients: set[WebSocket] = set()
centroids: dict[str, tuple[float, float]] = {}
origins: dict[str, dict] = {}
planes: dict = {"ts": 0, "items": []}
_token = {"value": "", "exp": 0.0}


# --- Pays -------------------------------------------------------------------
async def load_centroids(http: httpx.AsyncClient) -> None:
    r = await http.get(COUNTRIES_URL)
    r.raise_for_status()
    data = r.json()
    rows = data.values() if isinstance(data, dict) else data
    for c in rows:
        if not isinstance(c, dict):
            continue
        code, ll = c.get("cca2"), c.get("latlng")
        if code and isinstance(ll, (list, tuple)) and len(ll) == 2:
            centroids[code.upper()] = (float(ll[0]), float(ll[1]))
    log.info("%d pays charges", len(centroids))
    if not centroids:
        raise RuntimeError("aucun pays charge : format inattendu")


def jitter(key: str) -> tuple[float, float]:
    """Decalage deterministe (~ +-2 deg) pour ne pas empiler les points d'un meme pays."""
    h = hashlib.sha1(key.encode()).digest()
    return ((h[0] / 255 - 0.5) * 4, (h[1] / 255 - 0.5) * 4)


# --- Origine presumee des groupes (fichier edite a la main) -----------------
def load_origins() -> bool:
    """Lit group_origins.json. Retourne True si le contenu a change."""
    if not ORIGINS_FILE.exists():
        return False
    try:
        raw = json.loads(ORIGINS_FILE.read_text(encoding="utf-8"))
    except Exception as exc:
        log.warning("group_origins.json illisible : %s", exc)
        return False
    new: dict[str, dict] = {}
    for group, info in raw.items():
        if group.startswith("_") or not isinstance(info, dict):
            continue
        code = str(info.get("country", "")).upper()
        if code not in centroids:
            log.warning("origine ignoree pour %s : pays %r inconnu", group, code)
            continue
        lat, lng = centroids[code]
        new[group.lower()] = {
            "country": code, "lat": lat, "lng": lng,
            "confidence": str(info.get("confidence", "non precisee")),
            "source": str(info.get("source", "")),
            "note": str(info.get("note", "")),
        }
    changed = new != origins
    origins.clear()
    origins.update(new)
    return changed


# --- CISA KEV ---------------------------------------------------------------
def normalize_kev(v: dict) -> dict:
    return {
        "cve": (v.get("cveID") or "").upper(),
        "vendor": v.get("vendorProject") or "",
        "product": v.get("product") or "",
        "name": v.get("vulnerabilityName") or "",
        "added": v.get("dateAdded") or "",
        "due": v.get("dueDate") or "",
        "description": (v.get("shortDescription") or "")[:600],
        "action": (v.get("requiredAction") or "")[:400],
        "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
        "notes": (v.get("notes") or "")[:300],
    }


def kev_summary() -> dict:
    recent = sorted(kev.values(), key=lambda k: k["added"], reverse=True)[:KEV_RECENT]
    return {
        "total": len(kev),
        "ransomware_known": sum(1 for k in kev.values() if k["ransomware"]),
        "recent": recent,
    }


async def refresh_kev(http: httpx.AsyncClient, announce: bool) -> None:
    last_exc: Exception | None = None
    data = None
    for url in KEV_URLS:
        try:
            r = await http.get(url)
            r.raise_for_status()
            data = r.json()
            break
        except Exception as exc:
            last_exc = exc
            log.warning("KEV : %s a echoue (%s)", url, exc)
    if data is None:
        raise RuntimeError(f"KEV indisponible : {last_exc}")
    new_ids = []
    for v in data.get("vulnerabilities", []):
        item = normalize_kev(v)
        if item["cve"] and item["cve"] not in kev:
            kev[item["cve"]] = item
            new_ids.append(item["cve"])
    log.info("KEV : %d failles au catalogue (%d nouvelles)", len(kev), len(new_ids))
    if announce and new_ids:
        await broadcast({"type": "kev", "kev": kev_summary(), "new": new_ids[:20]})


async def kev_loop(http: httpx.AsyncClient) -> None:
    while True:
        await asyncio.sleep(KEV_POLL_SECONDS)
        try:
            await refresh_kev(http, True)
        except Exception as exc:
            log.warning("rafraichissement KEV echoue : %s", exc)


# --- Avions -----------------------------------------------------------------
async def opensky_headers(http: httpx.AsyncClient) -> dict:
    if not (OS_ID and OS_SECRET):
        return {}
    if time.time() > _token["exp"] - 60:
        r = await http.post(
            OPENSKY_TOKEN_URL,
            data={"grant_type": "client_credentials", "client_id": OS_ID, "client_secret": OS_SECRET},
        )
        r.raise_for_status()
        j = r.json()
        _token["value"] = j["access_token"]
        _token["exp"] = time.time() + float(j.get("expires_in", 1800))
    return {"Authorization": f"Bearer {_token['value']}"}


def compact_states(states) -> list:
    """[icao24, indicatif, lat, lng, altitude_m, vitesse_m/s, cap_deg, pays] ; avions au sol ignores."""
    out = []
    for s in states or []:
        try:
            lng, lat, on_ground = s[5], s[6], s[8]
            if lng is None or lat is None or on_ground:
                continue
            alt = s[13] if s[13] is not None else s[7]
            out.append([
                s[0], (s[1] or "").strip(), round(lat, 3), round(lng, 3),
                int(alt or 0), round(s[9] or 0), round(s[10] or 0), s[2] or "",
            ])
        except (IndexError, TypeError):
            continue
        if len(out) >= MAX_PLANES:
            break
    return out


async def plane_loop(http: httpx.AsyncClient) -> None:
    wait = 0.0
    try:  # le cache evite de gaspiller des credits a chaque rechargement du serveur
        cached = json.loads(PLANES_CACHE.read_text())
        planes.update(cached)
        wait = max(0.0, PLANE_POLL - (time.time() - cached.get("fetched", 0)))
        log.info("avions : %d depuis le cache, prochain appel dans %d s", len(planes["items"]), wait)
    except Exception:
        pass
    await asyncio.sleep(wait)
    while True:
        try:
            r = await http.get(OPENSKY_STATES, headers=await opensky_headers(http))
            if r.status_code == 429:
                retry = int(r.headers.get("X-Rate-Limit-Retry-After-Seconds", "3600"))
                log.warning("avions : quota OpenSky atteint, nouvel essai dans %d s", retry)
                await asyncio.sleep(min(retry, 6 * 3600) + 5)
                continue
            r.raise_for_status()
            j = r.json()
            planes.update({"ts": j.get("time") or int(time.time()),
                           "fetched": time.time(), "items": compact_states(j.get("states"))})
            PLANES_CACHE.write_text(json.dumps(planes))
            log.info("avions : %d en vol", len(planes["items"]))
            await broadcast({"type": "planes", "ts": planes["ts"], "items": planes["items"]})
        except Exception as exc:
            log.warning("poll OpenSky a echoue : %s", exc)
        await asyncio.sleep(PLANE_POLL)


# --- Evenements ransomware --------------------------------------------------
def clean_sector(value) -> str:
    if not value or str(value).strip().lower() in {"not found", "unknown", "n/a", ""}:
        return "non precise"
    return str(value).strip()


def normalize(item: dict) -> dict | None:
    country = (item.get("country") or "").upper()
    if country not in centroids:
        return None
    victim = item.get("victim") or item.get("post_title") or "inconnu"
    group = item.get("group") or item.get("group_name") or "inconnu"
    when = item.get("discovered") or item.get("published") or ""
    description = (item.get("description") or "")[:400]
    eid = hashlib.sha1(f"{group}|{victim}|{when}".encode()).hexdigest()[:16]
    lat, lng = centroids[country]
    dlat, dlng = jitter(eid)

    cves = sorted({c.upper() for c in CVE_RE.findall(f"{victim} {description}")})
    kev_hits = [c for c in cves if c in kev]
    signals = ["source_auto", "claim"]
    if kev_hits:
        signals.append("kev")
    score = sum(SIGNAL_POINTS[s] for s in signals)
    return {
        "id": eid,
        "ts": when,
        "source": "ransomware.live",
        "type": "ransomware",
        "group": group,
        "victim": victim,
        "country": country,
        "sector": clean_sector(item.get("activity")),
        "description": description,
        "url": item.get("url") or item.get("website") or "",
        "lat": lat + dlat,
        "lng": lng + dlng,
        "cves": cves,
        "kev_hits": kev_hits,
        "signals": signals,
        "score": score,
        "status": status_for(score),
    }


async def broadcast(msg: dict) -> None:
    data = json.dumps(msg)
    dead = []
    for ws in list(clients):
        try:
            await ws.send_text(data)
        except Exception:
            dead.append(ws)
    for ws in dead:
        clients.discard(ws)


async def poll_loop(http: httpx.AsyncClient) -> None:
    first = True
    while True:
        try:
            if load_origins() and not first:
                await broadcast({"type": "origins", "origins": origins})
            r = await http.get(RANSOM_URL)
            r.raise_for_status()
            fresh = []
            for item in r.json():
                ev = normalize(item)
                if ev and ev["id"] not in events:
                    events[ev["id"]] = ev
                    fresh.append(ev)
            while len(events) > MAX_EVENTS:
                events.pop(next(iter(events)))
            log.info("%d nouveaux evenements", len(fresh))
            if not first:
                for ev in fresh:
                    await broadcast({"type": "event", "event": ev})
            first = False
        except Exception as exc:  # une source en panne ne doit pas tuer la boucle
            log.warning("poll ransomware.live a echoue : %s", exc)
        await asyncio.sleep(POLL_SECONDS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with httpx.AsyncClient(
        timeout=30, follow_redirects=True, headers={"User-Agent": "cyberglobe-perso/0.2"}
    ) as http:
        await load_centroids(http)
        load_origins()
        try:
            await refresh_kev(http, False)
        except Exception as exc:
            log.warning("KEV indisponible au demarrage : %s", exc)
        tasks = [asyncio.create_task(poll_loop(http)), asyncio.create_task(kev_loop(http)),
                 asyncio.create_task(plane_loop(http))]
        yield
        for t in tasks:
            t.cancel()


app = FastAPI(lifespan=lifespan)


@app.get("/api/events")
def list_events():
    return list(events.values())


@app.get("/api/kev")
def list_kev():
    return kev_summary()


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    clients.add(ws)
    await ws.send_text(
        json.dumps({"type": "snapshot", "events": list(events.values()), "kev": kev_summary(), "origins": origins,
                    "planes": {"ts": planes["ts"], "items": planes["items"]}})
    )
    try:
        while True:
            await ws.receive_text()  # garde la connexion ouverte
    except WebSocketDisconnect:
        pass
    finally:
        clients.discard(ws)  # quelle que soit la cause de la fermeture, pas de client fantôme


@app.get("/favicon.ico")
def favicon():
    return Response(status_code=204)


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/config")
def get_config():
    env = dotenv_values(Path(__file__).parent / ".env")
    return {"cesium_token": env.get("CESIUM_TOKEN", "")}


@app.get("/cesium")
def cesium_page():
    return FileResponse(Path(__file__).parent / "static" / "cesium.html")


# ---- flux d'actualités cyber (RSS) ----
NEWS_FEEDS = {
    "CERT-FR": "https://www.cert.ssi.gouv.fr/feed/",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "Krebs": "https://krebsonsecurity.com/feed/",
    "SecurityWeek": "https://feeds.feedburner.com/securityweek",
    "ZATAZ": "https://www.zataz.com/feed/",
}
_news = {"ts": 0.0, "items": []}


async def _fetch_feed(http, name, url):
    try:
        r = await http.get(url, headers={"User-Agent": "CyberGlobe/1.0"})
        r.raise_for_status()
        root = ET.fromstring(r.content)
    except Exception as exc:
        logging.getLogger("uvicorn.error").warning("flux %s : %s", name, exc)
        return []
    out = []
    for it in root.iter("item"):
        title = (it.findtext("title") or "").strip()
        link = (it.findtext("link") or "").strip()
        try:
            ts = parsedate_to_datetime(it.findtext("pubDate") or "").timestamp()
        except Exception:
            ts = 0
        if title and link.startswith("http"):
            out.append({"source": name, "title": title, "url": link, "ts": ts})
    return out[:15]


@app.get("/api/news")
async def api_news():
    if time.time() - _news["ts"] > 600:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as http:
            res = await asyncio.gather(*[_fetch_feed(http, n, u) for n, u in NEWS_FEEDS.items()])
        items = sorted([i for r in res for i in r], key=lambda i: i["ts"], reverse=True)
        if items:
            _news.update(ts=time.time(), items=items[:60])
    return _news["items"]
