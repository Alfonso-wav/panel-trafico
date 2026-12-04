"""Panel de tráfico: lee los registros de acceso del servidor web (Caddy, nginx, Apache…) y los agrega.

Todo es local: geolocalización y operador con las bases DB-IP Lite de PANEL_GEO (CC BY 4.0, https://db-ip.com), sin
llamadas a ningún servicio de fuera. Sin dependencias salvo maxminddb. Configuración por variables de entorno (README).
"""
import base64
import bisect
import fnmatch
import glob
import gzip
import hmac
import ipaddress
import json
import os
import re
import statistics
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import maxminddb

VERSION = "2.0.0"


def env(nombre: str, defecto: str = "") -> str:
    return os.environ.get(nombre, defecto).strip()


def env_si(nombre: str, defecto: bool) -> bool:
    v = env(nombre).lower()
    return defecto if not v else v in ("1", "si", "sí", "true", "yes", "on")


NOMBRE = env("PANEL_NOMBRE", "mi-servidor")
LOGS = Path(env("PANEL_LOGS", "/logs"))
# Qué ficheros leer dentro de PANEL_LOGS (glob; varios separados por comas). Los rotados .gz también se leen
LOGS_GLOB = [g.strip() for g in env("PANEL_LOGS_GLOB", "access*.log*,*access.log*").split(",") if g.strip()]
# auto (detecta cada línea), caddy, json, combined, vhost_combined o common
FORMATO = env("PANEL_FORMATO", "auto").lower()
# Host que se da a las líneas sin él (combined/common no lo llevan)
HOST_DEFECTO = env("PANEL_HOST_DEFECTO", "")
GEO = Path(env("PANEL_GEO", "/geo"))
APP = Path(__file__).resolve().parent
ESCUCHA = env("PANEL_ESCUCHA", "0.0.0.0")
PUERTO = int(env("PANEL_PUERTO", "8080"))
# Contraseña opcional (HTTP Basic). Sin ella, el panel confía en que solo se llegue por 127.0.0.1 o un túnel SSH
USUARIO, CLAVE = env("PANEL_USUARIO", "panel"), env("PANEL_CLAVE")
# Pestaña «servidor» (disco, CPU, memoria y red de la máquina, leídos de /proc)
METRICAS = env_si("PANEL_METRICAS", True)

# Honeypot y lista negra (opcional): las peticiones a rutas cebo (.env, .git, wp-login, *.php…) marcan a esa IP y el
# panel deja un fichero por IP en PANEL_LISTA_NEGRA; el servidor web (Caddy, nginx, Apache) les da 403 si existe.
# El panel solo escribe la lista; bloquear es cosa del servidor web (ver ejemplos/).
HONEYPOT = env_si("PANEL_HONEYPOT", False)
NEGRA = Path(env("PANEL_LISTA_NEGRA", "/lista-negra"))
BLOQUEO_S = float(env("PANEL_BLOQUEO_DIAS", "7")) * 86400
# Nunca se bloquean: redes privadas/Docker y las que se pongan aquí (comas), p. ej. la IP de tu casa o del servidor
BLANCA = {x.strip() for x in env("PANEL_LISTA_BLANCA").split(",") if x.strip()}
SESION_S = 30 * 60

# Dónde está el servidor (destino de los arcos del mapamundi). Opcional: sin lat/lon no hay arcos
try:
    SERVIDOR = {"lat": float(env("PANEL_SERVIDOR_LAT")), "lon": float(env("PANEL_SERVIDOR_LON")),
                "nombre": env("PANEL_SERVIDOR_NOMBRE", NOMBRE)}
except ValueError:
    SERVIDOR = None
ZONA = env("TZ")  # zona horaria de las gráficas (la del navegador si no se da)


def _reglas_sitios(texto: str) -> list[tuple[str, str, str]]:
    """PANEL_SITIOS: «etiqueta=host[/prefijo]» separadas por comas; host admite comodines (*). La primera que encaja
    gana; lo que no encaje con ninguna se agrupa por host. Ej.: «blog=blog.ejemplo.com,api=ejemplo.com/api»."""
    reglas = []
    for parte in texto.split(","):
        if "=" not in parte:
            continue
        etiqueta, patron = (x.strip() for x in parte.split("=", 1))
        host, _, prefijo = patron.partition("/")
        if etiqueta and host:
            reglas.append((etiqueta, host.lower(), "/" + prefijo if prefijo else ""))
    return reglas


SITIOS = _reglas_sitios(env("PANEL_SITIOS"))

BOT_UA = re.compile(r"bot|crawl|spider|slurp|curl|wget|python|go-http|httpclient|java/|okhttp|libwww|scrapy|headless|"
                    r"facebookexternalhit|preview|monitor|uptime|zgrab|masscan|nmap|nuclei|censys|expanse|scan|"
                    r"axios|node-fetch|httpx|aiohttp|feedfetcher|lighthouse", re.I)
ESCANEO = re.compile(r"wp-|wordpress|\.php|/\.env|/\.git|phpmyadmin|cgi-bin|/admin|/login|/vendor/|/actuator|"
                     r"/boaform|/HNAP|\.aws|/config\.|/server-status|/owa/|/autodiscover|\.asp", re.I)
# Rutas cebo: solo las pide quien busca fallos. Con PANEL_HONEYPOT=1 pisarlas te mete en la lista negra (además de las
# que el servidor web marque él mismo con un campo "trampa":"1" en el registro, como hace el ejemplo de Caddy)
CEBO = re.compile(env("PANEL_CEBOS", r"^/(\.env|\.git|\.svn|\.hg|\.aws|\.ssh|wp-admin|wp-login|wp-config|xmlrpc|"
                                     r"phpmyadmin|pma|myadmin|adminer|cgi-bin|boaform|HNAP1|actuator|telescope|"
                                     r"_profiler|server-status|owa|autodiscover|vendor/phpunit)|\.(php\d?|phtml|asp|"
                                     r"aspx|jsp|cgi|sql|bak)$"), re.I)
EXT_ESTATICA = re.compile(r"\.(css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|"
                          r"json|xml|txt|pdf|zip|gz|jgz|wasm)$", re.I)


def navegador(ua: str) -> str:
    for patron, nombre in ((r"Edg/", "Edge"), (r"OPR/|Opera", "Opera"), (r"SamsungBrowser", "Samsung"),
                           (r"Firefox/", "Firefox"), (r"Chrome/|CriOS", "Chrome"), (r"Safari/", "Safari")):
        if re.search(patron, ua):
            return nombre
    return "otro" if ua else "(vacío)"


def sistema(ua: str) -> str:
    for patron, nombre in ((r"iPhone|iPad|iPod", "iOS"), (r"Android", "Android"), (r"Windows", "Windows"),
                           (r"Mac OS X|Macintosh", "macOS"), (r"CrOS", "ChromeOS"), (r"Linux", "Linux")):
        if re.search(patron, ua):
            return nombre
    return "otro"


def dispositivo(ua: str, bot: bool) -> str:
    if bot:
        return "bot"
    if re.search(r"iPad|Tablet", ua):
        return "tablet"
    if re.search(r"Mobi|iPhone|Android", ua):
        return "móvil"
    return "escritorio"


@lru_cache(maxsize=4096)
def _sitio(host: str, ruta: str) -> str:
    if not host:
        return "(sin host)"
    if re.fullmatch(r"[0-9.]+|\[?[0-9a-fA-F:]+\]?", host):
        return "ip"
    for etiqueta, patron, prefijo in SITIOS:
        if fnmatch.fnmatchcase(host, patron) and (not prefijo or ruta.startswith(prefijo)):
            return etiqueta
    return host


def sitio(host: str, uri: str) -> str:
    h = host.lower()
    if not h.startswith("["):
        h = h.split(":")[0]
    ruta = uri.split("?")[0]
    # solo el primer segmento cuenta para las reglas con prefijo: así la caché no crece con cada URL
    return _sitio(h, ruta if not SITIOS else "/".join(ruta.split("/")[:3]))


NUBE = re.compile(r"amazon|google|microsoft|ovh|hetzner|digitalocean|linode|akamai|vultr|ionos|contabo|oracle|alibaba|"
                  r"tencent|scaleway|leaseweb|m247|dedik|virtual systems|choopa|datacamp|hostinger|cloudflare|"
                  r"hosting|server|cloud|datacenter|data center", re.I)

# ---------- lectura de registros ----------
# Cada formato se reduce a un dict común (campos de `normal`). Los que no traen tipo de respuesta ni cabeceras
# (combined/common) deciden «página vista» por la ruta (sin extensión o .html) y no pueden afinar el bot por Sec-Fetch.

_COMBINED = re.compile(
    r'^(?:(?P<vhost>\S+) )??(?P<ip>[0-9a-fA-F.:]+) \S+ (?P<user>\S+) \[(?P<fecha>[^\]]+)\] '
    r'"(?P<peticion>[^"\\]*(?:\\.[^"\\]*)*)" (?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<ref>[^"\\]*(?:\\.[^"\\]*)*)" "(?P<ua>[^"\\]*(?:\\.[^"\\]*)*)")?(?P<resto>.*)$')
# Campos extra habituales tras el combined: request_time de nginx (segundos, «0.003») o %D de Apache (microsegundos)
_DURACION = re.compile(r"(?:^|\s)(?:rt=)?(\d+\.\d+|\d+)(?:\s|$)")


def _ts_clf(fecha: str) -> float:
    return datetime.strptime(fecha, "%d/%b/%Y:%H:%M:%S %z").timestamp()


def _num(x, defecto=0.0) -> float:
    try:
        return float(x)
    except (TypeError, ValueError):
        return defecto


def _caddy(e: dict) -> dict | None:
    r = e.get("request")
    if not isinstance(r, dict):
        return None
    h = r.get("headers") or {}
    uno = lambda d, k: ((d.get(k) or [""])[0])  # noqa: E731
    return {"ts": _num(e.get("ts")), "ip": r.get("client_ip") or r.get("remote_ip", ""), "metodo": r.get("method", ""),
            "host": r.get("host", ""), "uri": r.get("uri", ""), "status": int(_num(e.get("status"))),
            "bytes": int(_num(e.get("size"))), "dur": _num(e.get("duration")), "ua": uno(h, "User-Agent"),
            "ref": uno(h, "Referer"), "proto": r.get("proto", ""), "ct": uno(e.get("resp_headers") or {}, "Content-Type"),
            "sec_fetch": ("Sec-Fetch-Mode" in h) if h else None,
            "trampa": str(e.get("trampa", "")) == "1", "bloqueado": str(e.get("bloqueado", "")) == "1"}


def _json_generico(e: dict) -> dict | None:
    """JSON plano con claves estilo nginx (ejemplos/nginx.conf) o parecidas: se prueban varios nombres por campo."""
    def k(*nombres, defecto=""):
        for n in nombres:
            if e.get(n) not in (None, "", "-"):
                return e[n]
        return defecto
    peticion = str(k("request"))
    metodo, uri, proto = (peticion.split(" ") + ["", "", ""])[:3] if peticion else ("", "", "")
    ts = k("ts", "time", "timestamp", "msec", "time_iso8601", "time_local", defecto=0)
    if isinstance(ts, str) and not re.fullmatch(r"[0-9.]+", ts):
        try:
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            try:
                ts = _ts_clf(ts)
            except ValueError:
                return None
    ip = k("client_ip", "remote_addr", "remote_ip", "ip", "client")
    if not ip:
        return None
    sf = k("sec_fetch_mode", "http_sec_fetch_mode", defecto=None)
    return {"ts": _num(ts), "ip": str(ip), "metodo": str(k("method", "request_method", defecto=metodo)),
            "host": str(k("host", "server_name", "vhost", defecto=HOST_DEFECTO)),
            "uri": str(k("uri", "request_uri", "path", defecto=uri)), "status": int(_num(k("status", defecto=0))),
            "bytes": int(_num(k("bytes", "body_bytes_sent", "bytes_sent", "size", defecto=0))),
            "dur": _num(k("request_time", "duration", "dur", defecto=0)),
            "ua": str(k("http_user_agent", "user_agent", "ua")), "ref": str(k("http_referer", "referer", "ref")),
            "proto": str(k("server_protocol", "protocol", "proto", defecto=proto)),
            "ct": str(k("sent_http_content_type", "content_type", "ct")),
            "sec_fetch": None if sf is None else bool(sf),
            "trampa": str(k("trampa")) == "1", "bloqueado": str(k("bloqueado")) == "1"}


def _clf(linea: str) -> dict | None:
    m = _COMBINED.match(linea)
    if not m:
        return None
    try:
        ts = _ts_clf(m["fecha"])
    except ValueError:
        return None
    partes = m["peticion"].split(" ")
    metodo, uri, proto = (partes + ["", "", ""])[:3] if len(partes) >= 2 else ("", m["peticion"], "")
    dur = 0.0
    d = _DURACION.search(m["resto"] or "")
    if d:
        dur = float(d[1]) if "." in d[1] else float(d[1]) / 1e6   # sin punto: %D de Apache, en µs
    host = (m["vhost"] or "").rsplit(":", 1)[0] if m["vhost"] else HOST_DEFECTO
    des = lambda s: (s or "").replace('\\"', '"').replace("\\\\", "\\")  # noqa: E731
    return {"ts": ts, "ip": m["ip"], "metodo": metodo, "host": host, "uri": uri, "status": int(m["status"]),
            "bytes": 0 if m["bytes"] == "-" else int(m["bytes"]), "dur": dur, "ua": des(m["ua"]),
            "ref": "" if m["ref"] in (None, "-") else des(m["ref"]), "proto": proto, "ct": "", "sec_fetch": None,
            "trampa": False, "bloqueado": False}


def leer_linea(linea: str) -> dict | None:
    """Una línea de cualquier formato → dict común, o None si no se entiende."""
    linea = linea.strip()
    if not linea:
        return None
    if FORMATO in ("caddy", "json") or (FORMATO == "auto" and linea[0] == "{"):
        try:
            e = json.loads(linea)
        except ValueError:
            return None
        if not isinstance(e, dict):
            return None
        return _caddy(e) if "request" in e and isinstance(e["request"], dict) else _json_generico(e)
    return _clf(linea)


def es_pagina(n: dict) -> bool:
    if n["metodo"] not in ("GET", "") or n["status"] not in (200, 304):
        return False
    if n["ct"]:
        return n["ct"].startswith("text/html")
    ruta = n["uri"].split("?")[0]
    return not EXT_ESTATICA.search(ruta) and (ruta.endswith("/") or ruta.endswith(".html") or "." not in ruta.rsplit("/", 1)[-1])


def registro(linea: str):
    n = leer_linea(linea)
    if not n or not n["ip"] or not n["ts"]:
        return None
    ua, uri, status = n["ua"], n["uri"], n["status"]
    # Un navegador de verdad se presenta como Mozilla/… u Opera/…; lo demás (sondas, librerías, scripts) es un bot
    es_bot = not ua or bool(BOT_UA.search(ua)) or not re.match(r"(Mozilla|Opera)/", ua)
    pagina = es_pagina(n)
    # Navegador falso: los de verdad (Chrome 76+, Firefox 90+, Safari 16.4+) mandan Sec-Fetch-* al pedir una página y
    # nunca ponen el puerto en Host; muchos escáneres que copian un user agent de Chrome no. Solo si el registro lo dice
    if not es_bot and pagina and (n["sec_fetch"] is False or ":" in n["host"].lstrip("[").split("]")[-1]):
        es_bot = True
    trampa = n["trampa"] or (HONEYPOT and bool(CEBO.search(uri.split("?")[0])))
    bloqueado = n["bloqueado"]
    tipo = "escaneo" if trampa or bloqueado or ESCANEO.search(uri) else ("bot" if es_bot else "humano")
    host = n["host"]
    host = host if host.startswith("[") else host.split(":")[0]
    return {
        "ts": n["ts"], "ip": n["ip"], "metodo": n["metodo"], "host": host, "uri": uri, "status": status,
        "bytes": n["bytes"], "dur": n["dur"], "ua": ua, "ref": n["ref"], "proto": n["proto"],
        "sitio": sitio(n["host"], uri), "tipo": tipo, "trampa": trampa, "bloqueado": bloqueado, "pagina": pagina,
    }



class Registro:
    """Las peticiones de todos los ficheros de PANEL_LOGS, ordenadas por hora; el actual se lee de forma incremental."""

    def __init__(self):
        self.cerrojo = threading.Lock()
        self.ficheros = {}   # ruta -> (inodo, tamaño, desplazamiento, [registros])

    def _leer(self, ruta: str):
        st = os.stat(ruta)
        previo = self.ficheros.get(ruta)
        if previo and previo[0] == st.st_ino and previo[1] == st.st_size:
            return False
        if ruta.endswith(".gz"):
            with gzip.open(ruta, "rt", encoding="utf-8", errors="replace") as f:
                regs = [x for x in map(registro, f) if x]
            self.ficheros[ruta] = (st.st_ino, st.st_size, st.st_size, regs)
            return True
        desde, regs = 0, []
        if previo and previo[0] == st.st_ino and st.st_size > previo[2]:
            desde, regs = previo[2], previo[3]
        with open(ruta, "rb") as f:
            f.seek(desde)
            bloque = f.read()
        corte = bloque.rfind(b"\n") + 1   # solo líneas completas
        nuevos = [x for x in map(registro, bloque[:corte].decode("utf-8", "replace").splitlines()) if x]
        self.ficheros[ruta] = (st.st_ino, st.st_size, desde + corte, regs + nuevos)
        return True

    def todos(self) -> list[dict]:
        with self.cerrojo:
            rutas = sorted({r for g in LOGS_GLOB for r in glob.glob(str(LOGS / g)) if os.path.isfile(r)})
            for ruta in list(self.ficheros):
                if ruta not in rutas:
                    del self.ficheros[ruta]
            cambio = any([self._leer(r) for r in rutas])
            if cambio or not hasattr(self, "_cache"):
                self._cache = sorted((x for v in self.ficheros.values() for x in v[3]), key=lambda x: x["ts"])
                # Quien pisa una trampa es un escáner en todas sus peticiones, también en las de antes y las que
                # no parecen sondeo (p. ej. un Chrome falso que pide páginas normales y luego un /credentials.json)
                cazadas = {x["ip"] for x in self._cache if x["trampa"]}
                for x in self._cache:
                    if x["ip"] in cazadas:
                        x["tipo"] = "escaneo"
            return self._cache


REG = Registro()
_bases = {}   # nombre -> (inodo, lector); se reabren solas cuando scripts/descargar_geo.sh deja una edición nueva


def base(nombre: str):
    ruta = GEO / f"{nombre}.mmdb"
    try:
        ino = ruta.stat().st_ino
    except FileNotFoundError:
        return None
    if nombre not in _bases or _bases[nombre][0] != ino:
        _bases[nombre] = (ino, maxminddb.open_database(str(ruta), maxminddb.MODE_MMAP))
        geo.cache_clear()
    return _bases[nombre][1]


def _nombre(d) -> str:
    n = (d or {}).get("names") or {}
    return re.sub(r"\s*\((el|la|los|las)\)$", "", n.get("es") or n.get("en") or "")


@lru_cache(maxsize=50000)
def geo(ip: str) -> dict:
    out = {"pais": "", "iso": "", "region": "", "ciudad": "", "lat": None, "lon": None, "asn": None, "org": ""}
    try:
        lector = base("city")
        c = lector.get(ip) if lector else None
        if c:
            out.update(pais=_nombre(c.get("country")), iso=(c.get("country") or {}).get("iso_code", ""),
                       region=_nombre((c.get("subdivisions") or [{}])[0]), ciudad=_nombre(c.get("city")),
                       lat=(c.get("location") or {}).get("latitude"), lon=(c.get("location") or {}).get("longitude"))
        lector = base("asn")
        a = lector.get(ip) if lector else None
        if a:
            out.update(asn=a.get("autonomous_system_number"), org=a.get("autonomous_system_organization", ""))
    except ValueError:
        pass
    return out


def bloqueable(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return ip not in BLANCA and a.is_global


def lista_negra(regs: list[dict], ahora: float) -> dict:
    """Pura: las IP que han pisado una trampa en los últimos BLOQUEO_S, con lo que pidieron y cuándo caducan."""
    out = {}
    for r in regs:
        if not r["trampa"] or r["ts"] < ahora - BLOQUEO_S or not bloqueable(r["ip"]):
            continue
        x = out.setdefault(r["ip"], {"ip": r["ip"], "cazada": r["ts"], "trampas": 0, "cebos": Counter(),
                                     "ua": r["ua"][:200], "host": r["host"]})
        x["trampas"] += 1
        x["cebos"][r["uri"].split("?")[0][:100]] += 1
        x["ultima"] = r["ts"]
        x["caduca"] = r["ts"] + BLOQUEO_S
    return out


def sincronizar_lista_negra(negra: dict, ahora: float) -> None:
    """Efecto: deja en NEGRA un fichero por IP de `negra` y borra los caducados (solo nombres que son una IP)."""
    if not HONEYPOT or not NEGRA.is_dir():
        return
    for f in NEGRA.iterdir():
        if f.name.startswith(".") or (f.name in negra and bloqueable(f.name)):
            continue
        try:
            datos = json.loads(f.read_text())
        except (ValueError, OSError):
            datos = {}
        # Una a mano ({"manual": true, "caduca": <epoch opcional>}) se respeta hasta que caduque; si no, fuera
        if bloqueable(f.name) and datos.get("manual") and datos.get("caduca", float("inf")) > ahora:
            continue
        try:
            f.unlink()
        except OSError:
            pass
    for ip, x in negra.items():
        ruta = NEGRA / ip
        cuerpo = json.dumps({"ip": ip, "cazada": x["cazada"], "ultima": x["ultima"], "caduca": x["caduca"],
                             "trampas": x["trampas"], "cebos": x["cebos"].most_common(5), "ua": x["ua"]},
                            ensure_ascii=False)
        try:
            if ruta.exists() and ruta.read_text() == cuerpo:
                continue
            tmp = NEGRA / f".{ip}.tmp"
            tmp.write_text(cuerpo)
            tmp.replace(ruta)
        except OSError as e:
            print(f"lista negra: no se pudo escribir {ip}: {e}", flush=True)


def vigilar():
    """Hilo: cada 3 s relee el registro y pone al día la lista negra (lo que cae en la trampa queda bloqueado)."""
    while True:
        try:
            sincronizar_lista_negra(lista_negra(REG.todos(), time.time()), time.time())
        except Exception as e:  # noqa: BLE001 — el vigilante no se para por un error puntual
            print(f"lista negra: {type(e).__name__}: {e}", flush=True)
        time.sleep(3)


def en_lista_negra(regs: list[dict], ahora: float) -> list[dict]:
    """Para el panel: la lista negra actual (la de disco) con lugar, red y peticiones bloqueadas desde entonces."""
    filas = []
    if not HONEYPOT or not NEGRA.is_dir():
        return filas
    bloqueos = Counter(r["ip"] for r in regs if r["bloqueado"])
    ult_bloqueo = {r["ip"]: r["ts"] for r in regs if r["bloqueado"]}
    for f in NEGRA.iterdir():
        if f.name.startswith("."):
            continue
        try:
            x = json.loads(f.read_text())
        except (ValueError, OSError):
            x = {"ip": f.name}
        g = geo(f.name)
        filas.append({**x, "ip": f.name, **g, "nube": bool(g["org"] and NUBE.search(g["org"])),
                      "bloqueadas": bloqueos[f.name], "ultimo_bloqueo": ult_bloqueo.get(f.name)})
    return sorted(filas, key=lambda v: -(v.get("ultima") or 0))


def paso_para(segundos: float) -> int:
    for paso in (60, 300, 900, 1800, 3600, 3 * 3600, 6 * 3600, 86400):
        if segundos / paso <= 96:
            return paso
    return 7 * 86400


def percentil(xs: list[float], p: float) -> float:
    if not xs:
        return 0.0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p * (len(xs) - 1))))]


def top(c: Counter, n: int = 15) -> list[list]:
    return [[k, v] for k, v in c.most_common(n)]


def filtrar(regs, desde, hasta, sitio_, tipos):
    ts = [r["ts"] for r in regs]
    a, b = bisect.bisect_left(ts, desde), bisect.bisect_right(ts, hasta)
    return [r for r in regs[a:b] if (not sitio_ or r["sitio"] == sitio_) and r["tipo"] in tipos]


def visitante(r) -> str:
    return r["ip"] + "|" + r["ua"]


def resumen(q: dict) -> dict:
    base("city"), base("asn")
    ahora = time.time()
    regs = REG.todos()
    rango = q.get("rango", "24h")
    segs = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}.get(rango)
    primero = regs[0]["ts"] if regs else ahora
    desde = ahora - segs if segs else primero
    tipos = set((q.get("tipos") or "humano").split(","))
    rs = filtrar(regs, desde, ahora, q.get("sitio") or "", tipos)
    paso = paso_para(ahora - desde)
    inicio = int(desde // paso * paso)
    n = int((ahora - inicio) // paso) + 1
    # Sitios: los 6 con más peticiones del rango tienen serie propia; el resto va a «otros»
    cuenta = Counter(r["sitio"] for r in rs)
    sitios = [k for k, _ in cuenta.most_common(6)]
    if len(cuenta) > 6:
        sitios.append("otros")
    propio = set(sitios)
    serie = [{"t": inicio + i * paso, "pet": {s: 0 for s in sitios}, "pag": 0, "vis": set(), "dur": []} for i in range(n)]
    por_vis = defaultdict(list)
    c = {k: Counter() for k in ("rutas", "paginas", "referers", "paises", "ciudades", "orgs", "navegadores",
                                 "sistemas", "dispositivos", "estados", "metodos", "protocolos", "escaneos", "uas",
                                 "trampas")}
    calor = [[0] * 24 for _ in range(7)]
    bytes_ = 0
    for r in rs:
        i = min(n - 1, int((r["ts"] - inicio) // paso))
        s = serie[i]
        s["pet"][r["sitio"] if r["sitio"] in propio else "otros"] += 1
        s["vis"].add(visitante(r))
        s["dur"].append(r["dur"])
        bytes_ += r["bytes"]
        g = geo(r["ip"])
        c["rutas"][r["uri"].split("?")[0][:120]] += 1
        c["estados"][str(r["status"])] += 1
        c["metodos"][r["metodo"]] += 1
        c["protocolos"][r["proto"]] += 1
        if r["tipo"] == "escaneo":
            c["escaneos"][r["uri"][:120]] += 1
        if r["trampa"]:
            c["trampas"][r["uri"].split("?")[0][:120]] += 1
        if r["pagina"]:
            s["pag"] += 1
            c["paginas"][r["host"] + r["uri"].split("?")[0][:100]] += 1
            lt = time.localtime(r["ts"])
            calor[lt.tm_wday][lt.tm_hour] += 1
        if r["ref"]:
            c["referers"][urlsplit(r["ref"]).netloc or r["ref"][:80]] += 1
        por_vis[visitante(r)].append(r)
    visitantes = []
    for clave, lista in por_vis.items():
        r0 = lista[0]
        g = geo(r0["ip"])
        bot = r0["tipo"] != "humano"
        sesiones = 1 + sum(1 for a, b in zip(lista, lista[1:]) if b["ts"] - a["ts"] > SESION_S)
        dur_s = sum(min(b["ts"] - a["ts"], SESION_S) for a, b in zip(lista, lista[1:]) if b["ts"] - a["ts"] <= SESION_S)
        visitantes.append({
            "ip": r0["ip"], "ua": r0["ua"][:200], "navegador": navegador(r0["ua"]), "sistema": sistema(r0["ua"]),
            "dispositivo": dispositivo(r0["ua"], bot), "tipo": r0["tipo"], **g,
            "nube": bool(g["org"] and NUBE.search(g["org"])),
            "peticiones": len(lista), "paginas": sum(x["pagina"] for x in lista), "sesiones": sesiones,
            "segundos": round(dur_s), "bytes": sum(x["bytes"] for x in lista), "primera": lista[0]["ts"],
            "ultima": lista[-1]["ts"], "sitios": sorted({x["sitio"] for x in lista}),
            "entrada": next((x["host"] + x["uri"] for x in lista if x["pagina"]), lista[0]["host"] + lista[0]["uri"]),
        })
        c["paises"][g["pais"] or "?"] += 1
        c["ciudades"][(g["ciudad"] + ", " + g["iso"]) if g["ciudad"] else "?"] += 1
        c["orgs"][g["org"] or "?"] += 1
        c["navegadores"][navegador(r0["ua"])] += 1
        c["sistemas"][sistema(r0["ua"])] += 1
        c["dispositivos"][dispositivo(r0["ua"], bot)] += 1
        c["uas"][r0["ua"][:90] or "(vacío)"] += 1
    lugares = {}
    for v in visitantes:
        if v["lat"] is None:
            continue
        k = (round(v["lat"], 1), round(v["lon"], 1))
        l = lugares.setdefault(k, {"lat": v["lat"], "lon": v["lon"], "ciudad": v["ciudad"], "iso": v["iso"],
                                   "pais": v["pais"], "visitantes": 0, "peticiones": 0, "paginas": 0,
                                   "tipos": Counter(), "ultima": 0})
        l["visitantes"] += 1
        l["peticiones"] += v["peticiones"]
        l["paginas"] += v["paginas"]
        l["tipos"][v["tipo"]] += 1
        l["ultima"] = max(l["ultima"], v["ultima"])
    visitantes.sort(key=lambda v: -v["ultima"])
    durs = [r["dur"] for r in rs]
    negra = en_lista_negra(regs, ahora)
    total_ses = sum(v["sesiones"] for v in visitantes)
    rebote = sum(1 for v in visitantes if v["paginas"] <= 1 and v["sesiones"] == 1)
    return {
        "ahora": ahora, "desde": desde, "paso": paso, "rango": rango, "primero": primero,
        "kpis": {
            "peticiones": len(rs), "paginas": sum(r["pagina"] for r in rs), "visitantes": len(por_vis),
            "ips": len({r["ip"] for r in rs}), "sesiones": total_ses, "bytes": bytes_,
            "errores": sum(1 for r in rs if r["status"] >= 400),
            "p50": percentil(durs, .5), "p95": percentil(durs, .95),
            "rebote": rebote / len(visitantes) if visitantes else 0,
            "activos5m": len({visitante(r) for r in rs if r["ts"] >= ahora - 300}),
            "trampas": sum(r["trampa"] for r in rs), "bloqueadas": sum(r["bloqueado"] for r in rs),
        },
        "serie": [{"t": s["t"], "pet": s["pet"], "pag": s["pag"], "vis": len(s["vis"]),
                   "p50": percentil(s["dur"], .5), "p95": percentil(s["dur"], .95)} for s in serie],
        "sitios": sitios,
        # todos los sitios vistos (para los botones de filtro), los más activos primero
        "sitios_todos": [k for k, _ in Counter(r["sitio"] for r in filtrar(regs, desde, ahora, "", {"humano", "bot", "escaneo"})).most_common(20)],
        "calor": calor,
        "lugares": sorted(({**l, "tipo": l["tipos"].most_common(1)[0][0], "tipos": dict(l["tipos"])}
                           for l in lugares.values()), key=lambda l: -l["peticiones"])[:1500],
        "servidor": SERVIDOR,
        "top": {k: top(v, 25 if k in ("rutas", "uas") else 15) for k, v in c.items()},
        "visitantes": visitantes[:300],
        "recientes": [{**{k: r[k] for k in ("ts", "ip", "metodo", "host", "uri", "status", "bytes", "dur", "tipo",
                                             "ref", "trampa", "bloqueado")}, "ua": r["ua"][:160], "iso": geo(r["ip"])["iso"],
                       "ciudad": geo(r["ip"])["ciudad"]} for r in rs[-80:][::-1]],
        "lista_negra": negra,
        "bloqueo_dias": BLOQUEO_S / 86400,
        "fuente": "geo: DB-IP Lite (CC BY 4.0)",
        **config(),
    }


def config() -> dict:
    return {"nombre": NOMBRE, "honeypot": HONEYPOT, "metricas": METRICAS, "zona": ZONA or None, "version": VERSION,
            "geo": base("city") is not None}


def pings(q: dict) -> dict:
    """Las peticiones nuevas desde `desde` (como mucho las 400 últimas y 10 min atrás), con su lugar, para el mapa."""
    base("city"), base("asn")
    ahora = time.time()
    try:
        desde = max(float(q.get("desde") or 0), ahora - 600)
    except ValueError:
        desde = ahora - 60
    tipos = set((q.get("tipos") or "humano").split(","))
    rs = [r for r in filtrar(REG.todos(), desde, ahora, q.get("sitio") or "", tipos) if r["ts"] > desde][-400:]
    salida = []
    for r in rs:
        g = geo(r["ip"])
        if g["lat"] is None:
            continue
        salida.append({"ts": r["ts"], "lat": g["lat"], "lon": g["lon"], "ciudad": g["ciudad"], "iso": g["iso"],
                       "ip": r["ip"], "tipo": r["tipo"], "sitio": r["sitio"], "uri": r["uri"][:120],
                       "status": r["status"], "pagina": r["pagina"]})
    return {"ahora": ahora, "ultimo": rs[-1]["ts"] if rs else desde, "pings": salida}


def detalle_ip(ip: str) -> dict:
    rs = [r for r in REG.todos() if r["ip"] == ip]
    return {"ip": ip, **geo(ip), "peticiones": [{k: r[k] for k in ("ts", "metodo", "host", "uri", "status", "bytes",
                                                                   "dur", "ua", "ref", "tipo", "proto")}
                                                 for r in rs[-500:][::-1]], "total": len(rs)}


# ---------- almacenamiento y rendimiento del servidor ----------
# El contenedor comparte /proc con la máquina y /logs vive en el disco raíz de la máquina: statvfs(/logs) da el
# espacio real y /proc/diskstats la actividad de ese disco. Las muestras se guardan en memoria (cada MUESTREO_S).
MUESTREO_S = 60
MUESTRAS: list[dict] = []
_muestras_lock = threading.Lock()
DIRS = {"registros de acceso": LOGS, "bases de geolocalización": GEO, "lista negra": NEGRA}


def _disco_io(ruta: Path):
    """Contadores acumulados del disco que contiene `ruta` (sectores de 512 B), o None."""
    st = os.stat(ruta).st_dev
    mayor, menor = os.major(st), os.minor(st)
    for linea in Path("/proc/diskstats").read_text().splitlines():
        c = linea.split()
        if int(c[0]) == mayor and int(c[1]) == menor:
            return {"dispositivo": c[2], "lect_ops": int(c[3]), "lect_bytes": int(c[5]) * 512, "lect_ms": int(c[6]),
                    "escr_ops": int(c[7]), "escr_bytes": int(c[9]) * 512, "escr_ms": int(c[10]), "io_ms": int(c[12])}
    return None


def _kv(ruta: str) -> dict:
    try:
        return {k.strip(): v.strip() for k, v in (l.split(":", 1) for l in Path(ruta).read_text().splitlines() if ":" in l)}
    except OSError:
        return {}


def _presion(ruta: str):
    try:
        out = {}
        for l in Path(ruta).read_text().splitlines():
            tipo, *kvs = l.split()
            out[tipo] = {k: float(v) for k, v in (x.split("=") for x in kvs)}
        return out
    except OSError:
        return None


def _tamano_dir(ruta: Path) -> int:
    total = 0
    for raiz, _, fs in os.walk(ruta):
        for f in fs:
            try:
                total += os.lstat(os.path.join(raiz, f)).st_size
            except OSError:
                pass
    return total


def _cpu_stat():
    """(ocupado, total) en jiffies de la primera línea de /proc/stat, o None."""
    try:
        c = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
        return sum(c) - c[3] - c[4], sum(c)  # total - idle - iowait
    except (OSError, ValueError, IndexError):
        return None


def _red():
    """Bytes y paquetes acumulados de todas las interfaces salvo lo, o None."""
    try:
        rx = tx = prx = ptx = 0
        for l in Path("/proc/net/dev").read_text().splitlines()[2:]:
            nombre, _, datos = l.partition(":")
            if nombre.strip() == "lo":
                continue
            c = datos.split()
            rx, prx, tx, ptx = rx + int(c[0]), prx + int(c[1]), tx + int(c[8]), ptx + int(c[9])
        return {"rx": rx, "tx": tx, "prx": prx, "ptx": ptx}
    except (OSError, ValueError, IndexError):
        return None


def muestrear() -> dict:
    v = os.statvfs(LOGS)
    mem = _kv("/proc/meminfo")
    mt, md = int(mem.get("MemTotal", "0 kB").split()[0]) * 1024, int(mem.get("MemAvailable", "0 kB").split()[0]) * 1024
    total, libre = v.f_blocks * v.f_frsize, v.f_bavail * v.f_frsize
    m = {"ts": time.time(), "total": total, "usado": total - libre, "libre": libre,
         "inodos_total": v.f_files, "inodos_libres": v.f_favail, "io": _disco_io(LOGS),
         "cpu": _cpu_stat(), "red": _red(), "mem_uso": (1 - md / mt) if mt else 0, "carga1": os.getloadavg()[0]}
    with _muestras_lock:
        MUESTRAS.append(m)
        del MUESTRAS[:-(7 * 86400 // MUESTREO_S)]
    return m


def muestreador():
    while METRICAS:
        try:
            muestrear()
        except Exception:  # noqa: BLE001
            pass
        time.sleep(MUESTREO_S)


_dirs_cache = {"ts": 0.0, "v": []}


def almacenamiento(q: dict) -> dict:
    ahora = time.time()
    if not MUESTRAS:
        muestrear()
    with _muestras_lock:
        ms = list(MUESTRAS)
    ult = ms[-1]
    # rendimiento del disco: tasas entre muestras consecutivas
    serie = []
    for a, b in zip(ms, ms[1:]):
        if not a["io"] or not b["io"] or b["ts"] <= a["ts"]:
            continue
        dt = b["ts"] - a["ts"]
        ia, ib = a["io"], b["io"]
        ops_l, ops_e = ib["lect_ops"] - ia["lect_ops"], ib["escr_ops"] - ia["escr_ops"]
        cpu = None
        if a.get("cpu") and b.get("cpu") and b["cpu"][1] > a["cpu"][1]:
            cpu = min(1.0, max(0.0, (b["cpu"][0] - a["cpu"][0]) / (b["cpu"][1] - a["cpu"][1])))
        ra, rb = a.get("red"), b.get("red")
        red = {k: (max(0, (rb[k] - ra[k]) / dt) if ra and rb else 0) for k in ("rx", "tx", "prx", "ptx")}
        serie.append({"t": b["ts"], "usado": b["usado"], "cpu": cpu, "mem": b.get("mem_uso", 0), "carga": b.get("carga1", 0),
                      "rx_bps": red["rx"], "tx_bps": red["tx"], "rx_pps": red["prx"], "tx_pps": red["ptx"],
                      "lect_bps": max(0, (ib["lect_bytes"] - ia["lect_bytes"]) / dt),
                      "escr_bps": max(0, (ib["escr_bytes"] - ia["escr_bytes"]) / dt),
                      "lect_iops": max(0, ops_l / dt), "escr_iops": max(0, ops_e / dt),
                      "ocupado": min(1.0, max(0, (ib["io_ms"] - ia["io_ms"]) / (dt * 1000))),
                      "lat_lect_ms": (ib["lect_ms"] - ia["lect_ms"]) / ops_l if ops_l > 0 else 0,
                      "lat_escr_ms": (ib["escr_ms"] - ia["escr_ms"]) / ops_e if ops_e > 0 else 0})
    # ritmo de crecimiento (regresión simple sobre el espacio usado) y días hasta llenar
    ritmo = dias = None
    if len(ms) >= 5 and ms[-1]["ts"] - ms[0]["ts"] >= 600:
        t0 = ms[0]["ts"]
        xs, ys = [m["ts"] - t0 for m in ms], [m["usado"] for m in ms]
        mx, my = statistics.fmean(xs), statistics.fmean(ys)
        den = sum((x - mx) ** 2 for x in xs)
        ritmo = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den * 86400 if den else 0
        dias = ult["libre"] / ritmo if ritmo and ritmo > 0 else None
    if ahora - _dirs_cache["ts"] > 300:
        _dirs_cache.update(ts=ahora, v=[{"nombre": n, "bytes": _tamano_dir(r)} for n, r in DIRS.items() if r.exists()])
    mem, carga = _kv("/proc/meminfo"), Path("/proc/loadavg").read_text().split()
    kb = lambda k: int(mem.get(k, "0 kB").split()[0]) * 1024  # noqa: E731
    try:
        arranque = float(Path("/proc/uptime").read_text().split()[0])
    except OSError:
        arranque = None
    return {
        "ahora": ahora, "disco": {k: ult[k] for k in ("total", "usado", "libre", "inodos_total", "inodos_libres")},
        "dispositivo": (ult["io"] or {}).get("dispositivo"),
        "io_total": ult["io"], "serie": serie[-(q_int(q, "n", 360)):],
        "ritmo_dia": ritmo, "dias_hasta_llenar": dias, "muestras": len(ms), "desde": ms[0]["ts"],
        "carpetas": _dirs_cache["v"],
        "memoria": {"total": kb("MemTotal"), "disponible": kb("MemAvailable"), "swap_total": kb("SwapTotal"),
                    "swap_libre": kb("SwapFree"), "cache": kb("Cached"), "sucia": kb("Dirty")},
        "carga": [float(x) for x in carga[:3]], "cpus": os.cpu_count(), "uptime": arranque,
        "procesos": carga[3] if len(carga) > 3 else None, "red_total": ult.get("red"),
        "memoria_extra": {"buffers": kb("Buffers"), "libre": kb("MemFree"), "activa": kb("Active"), "inactiva": kb("Inactive")},
        "presion": {"io": _presion("/proc/pressure/io"), "memoria": _presion("/proc/pressure/memory"),
                    "cpu": _presion("/proc/pressure/cpu")},
    }


def q_int(q: dict, k: str, d: int) -> int:
    try:
        return max(2, min(int(q.get(k, d)), 10080))
    except ValueError:
        return d


class Handler(BaseHTTPRequestHandler):
    def _enviar(self, codigo, cuerpo: bytes, tipo: str):
        self.send_response(codigo)
        self.send_header("Content-Type", tipo)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(cuerpo)

    def _autorizado(self) -> bool:
        if not CLAVE:
            return True
        esperado = "Basic " + base64.b64encode(f"{USUARIO}:{CLAVE}".encode()).decode()
        return hmac.compare_digest(self.headers.get("Authorization", "").encode(), esperado.encode())

    def do_GET(self):
        if not self._autorizado():
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="panel de trafico", charset="UTF-8"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        try:
            if u.path == "/api/config":
                return self._enviar(200, json.dumps(config(), ensure_ascii=False).encode(), "application/json")
            if u.path == "/api/resumen":
                return self._enviar(200, json.dumps(resumen(q), ensure_ascii=False).encode(), "application/json")
            if u.path == "/api/pings":
                return self._enviar(200, json.dumps(pings(q), ensure_ascii=False).encode(), "application/json")
            if u.path == "/api/almacenamiento" and METRICAS:
                return self._enviar(200, json.dumps(almacenamiento(q), ensure_ascii=False).encode(), "application/json")
            if u.path == "/api/ip":
                return self._enviar(200, json.dumps(detalle_ip(q.get("ip", "")), ensure_ascii=False).encode(),
                                    "application/json")
            html = ("index.html", "text/html; charset=utf-8")
            estaticos = {"/": html, "/almacen": html, "/servidor": html, "/app.js": ("app.js", "text/javascript"),
                         "/estilo.css": ("estilo.css", "text/css"), "/mundo.js": ("mundo.js", "text/javascript")}
            if u.path in estaticos:
                f, t = estaticos[u.path]
                return self._enviar(200, (APP / f).read_bytes(), t)
            self._enviar(404, b"404", "text/plain")
        except Exception as e:  # noqa: BLE001 — que el panel no se caiga por una línea rara
            print(f"error en {u.path}: {type(e).__name__}: {e}", flush=True)
            self._enviar(500, f"error: {type(e).__name__}".encode(), "text/plain")

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    print(f"panel de tráfico {VERSION} de «{NOMBRE}» en {ESCUCHA}:{PUERTO} · registros: {LOGS}/{{{','.join(LOGS_GLOB)}}} "
          f"({FORMATO}) · geo: {'sí' if base('city') else 'no (scripts/descargar_geo.sh)'} · "
          f"honeypot: {'sí → ' + str(NEGRA) if HONEYPOT else 'no'} · contraseña: {'sí' if CLAVE else 'no'}", flush=True)
    if HONEYPOT:
        threading.Thread(target=vigilar, daemon=True, name="lista-negra").start()
    if METRICAS:
        threading.Thread(target=muestreador, daemon=True, name="muestreo-disco").start()
    ThreadingHTTPServer((ESCUCHA, PUERTO), Handler).serve_forever()
