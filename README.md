# panel-trafico

![El panel con un mes de tráfico real de datardos.com](docs/panel-30d.png)

<sub>Captura de la instalación de datardos.com. Las pestañas «marketing» y «fuentes» y el estado de varios servidores son
ampliaciones propias que no están en este repositorio.</sub>

Panel de tráfico web en tiempo real que **lee los registros de acceso de tu servidor** (Caddy, nginx, Apache…) y lo
enseña todo en una página de estilo terminal: visitantes, páginas vistas, sesiones, mapamundi en vivo, países,
operadores, navegadores, bots y escáneres, tiempos de respuesta, y estado de la máquina (disco, CPU, memoria, red).

- **Sin JavaScript de terceros en tu web**: no añade nada a tus páginas, solo lee el log que ya escribe tu servidor.
- **Todo local**: la geolocalización usa las bases gratuitas DB-IP Lite en tu disco; no se consulta ningún servicio de fuera.
- **Una dependencia** (`maxminddb`), un contenedor de ~60 MB, sin base de datos.
- **Honeypot opcional**: quien pida rutas de escáner (`.env`, `.git`, `wp-login.php`…) entra en una lista negra y tu
  servidor web le da 403.

> ⚠️ El panel muestra IP completas y datos de tus visitantes: son datos personales (RGPD). No lo publiques en abierto.
> Por defecto solo escucha en `127.0.0.1`; entra por túnel SSH o ponle contraseña (`PANEL_CLAVE`) y HTTPS delante.

## Instalación (Docker)

```sh
git clone <este-repo> panel-trafico && cd panel-trafico
cp .env.example .env          # ajusta RUTA_LOGS, PANEL_NOMBRE, TZ…
scripts/descargar_geo.sh      # bases de geolocalización en ./geo (~130 MB)
docker compose up -d --build
ssh -L 8092:127.0.0.1:8092 tu-servidor   # desde tu equipo; abre http://localhost:8092
```

Las bases DB-IP salen cada mes; para tenerlas al día, en el crontab del servidor:
`0 4 3 * * cd /ruta/panel-trafico && scripts/descargar_geo.sh` (el panel las recarga solo).

Sin Docker: `pip install maxminddb` y `PANEL_LOGS=/var/log/nginx PANEL_GEO=./geo python3 app/servidor.py`.

## Formatos de registro

`PANEL_FORMATO=auto` (por defecto) detecta cada línea:

| Servidor | Formato | Qué hay que hacer |
|---|---|---|
| **Caddy** | JSON nativo | Nada si ya tienes `log { output file … }`. Ver [`ejemplos/Caddyfile`](ejemplos/Caddyfile). |
| **nginx** | `combined` (el de siempre) | Nada. Pon `PANEL_HOST_DEFECTO=tu-dominio.com` (combined no lleva el host). |
| **nginx** | JSON `panel` (recomendado) | Añade el `log_format` de [`ejemplos/nginx.conf`](ejemplos/nginx.conf): host, tiempo de respuesta, tipo de contenido y detección de navegadores falsos. |
| **Apache** | `combined` / `vhost_combined` (+ `%D`) | Ver [`ejemplos/apache.conf`](ejemplos/apache.conf). |
| Otros | Common Log Format, o JSON con claves estilo nginx | Traefik, HAProxy, Lighttpd… suelen poder escribir uno de los dos. |

Se leen también los rotados (`access.log.1`, `access.log.2.gz`…). Con `combined`/`common` las «páginas vistas» se
deducen por la ruta (sin extensión o `.html`) porque el registro no dice el tipo de contenido.

## Configuración

Todo por variables de entorno (en `.env`); la lista completa y comentada está en [`.env.example`](.env.example).

| Variable | Por defecto | Para qué |
|---|---|---|
| `PANEL_NOMBRE` | `mi-servidor` | Nombre en la cabecera y en el mapa |
| `TZ` | (la del navegador) | Zona horaria de gráficas y mapa de calor |
| `PANEL_LOGS` / `PANEL_LOGS_GLOB` | `/logs` / `access*.log*,*access.log*` | Dónde están los registros y cuáles leer |
| `PANEL_FORMATO` | `auto` | `caddy`, `json`, `combined`, `vhost_combined`, `common` |
| `PANEL_HOST_DEFECTO` | — | Host para líneas que no lo traen |
| `PANEL_SITIOS` | (uno por host) | Agrupar: `blog=blog.ejemplo.com,api=ejemplo.com/api,tiendas=*.tienda.com` |
| `PANEL_SERVIDOR_LAT` / `_LON` | — | Posición del servidor para los arcos del mapamundi |
| `PANEL_USUARIO` / `PANEL_CLAVE` | `panel` / — | Contraseña HTTP Basic (actívala si no usas túnel) |
| `PANEL_METRICAS` | `1` | Pestaña «servidor» (lee `/proc`; solo Linux) |
| `PANEL_HONEYPOT` | `0` | Lista negra automática (ver abajo) |
| `PANEL_BLOQUEO_DIAS` | `7` | Cuánto dura un bloqueo desde la última trampa |
| `PANEL_LISTA_BLANCA` | — | IP que nunca se bloquean (las privadas nunca se bloquean) |
| `PANEL_CEBOS` | (lista de rutas típicas) | Expresión regular de las rutas trampa |

## Honeypot y lista negra (opcional)

Con `PANEL_HONEYPOT=1`, cada IP que pida una ruta cebo queda en `PANEL_LISTA_NEGRA` como un fichero con su IP por
nombre (y caduca sola). **El panel no bloquea nada por sí mismo**: es tu servidor web el que comprueba si existe el
fichero y responde 403. Hay ejemplos para [Caddy](ejemplos/Caddyfile), [nginx](ejemplos/nginx.conf) y
[Apache](ejemplos/apache.conf). Para bloquear una IP a mano, crea el fichero con `{"manual": true}` (y opcionalmente
`"caduca": <epoch>`).

Pon tu propia IP en `PANEL_LISTA_BLANCA` antes de activarlo, por si acaso.

## Pruebas

```sh
pip install maxminddb && python3 -m unittest discover pruebas
```

## Licencias

Código: [MIT](LICENSE). Geolocalización: [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0; se descarga aparte,
no va en el repositorio). Mapamundi (`app/mundo.js`): Natural Earth, dominio público.
