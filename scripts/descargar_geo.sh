#!/bin/sh
# Descarga las bases gratuitas DB-IP Lite (ciudad y operador, CC BY 4.0) en ./geo. Salen el día 1 de cada mes:
# ponlo en cron para tenerlas al día, p. ej.  0 4 3 * *  cd /ruta/panel-trafico && scripts/descargar_geo.sh
# El panel las recarga solo al cambiar el fichero, sin reiniciar.
set -eu
DESTINO="${1:-$(dirname "$0")/../geo}"
mkdir -p "$DESTINO"
for base in city asn; do
  hecho=""
  for mes in "$(date -u +%Y-%m)" "$(date -u -d "$(date -u +%Y-%m-15) -1 month" +%Y-%m 2>/dev/null || date -u -v-1m +%Y-%m)"; do
    url="https://download.db-ip.com/free/dbip-${base}-lite-${mes}.mmdb.gz"
    if curl -fsSL --retry 2 -o "$DESTINO/.${base}.mmdb.gz" "$url"; then
      gunzip -c "$DESTINO/.${base}.mmdb.gz" > "$DESTINO/.${base}.mmdb"
      mv "$DESTINO/.${base}.mmdb" "$DESTINO/${base}.mmdb"
      rm -f "$DESTINO/.${base}.mmdb.gz"
      echo "geo: ${base}.mmdb (${mes})"
      hecho=1
      break
    fi
  done
  [ -n "$hecho" ] || { echo "geo: no se pudo descargar ${base}" >&2; exit 1; }
done
