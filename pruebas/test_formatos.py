"""Pruebas de lectura de registros: python3 -m unittest discover pruebas (con maxminddb instalado)."""
import os
import sys
import unittest
from pathlib import Path

os.environ.update(PANEL_SITIOS="blog=blog.ejemplo.com,api=ejemplo.com/api,tiendas=*.tienda.com", PANEL_HONEYPOT="1",
                  PANEL_HOST_DEFECTO="ejemplo.com")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
import servidor as S  # noqa: E402

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


class Formatos(unittest.TestCase):
    def test_caddy(self):
        linea = ('{"level":"info","ts":1795962862.78,"request":{"remote_ip":"203.0.113.5","client_ip":"203.0.113.5",'
                 '"proto":"HTTP/2.0","method":"GET","host":"ejemplo.com","uri":"/hola","headers":{"User-Agent":["' + UA +
                 '"],"Sec-Fetch-Mode":["navigate"]}},"duration":0.0021,"size":512,"status":200,'
                 '"resp_headers":{"Content-Type":["text/html; charset=utf-8"]}}')
        r = S.registro(linea)
        self.assertEqual((r["ip"], r["host"], r["uri"], r["status"], r["bytes"]), ("203.0.113.5", "ejemplo.com", "/hola", 200, 512))
        self.assertEqual((r["tipo"], r["pagina"], r["sitio"]), ("humano", True, "ejemplo.com"))

    def test_caddy_chrome_falso_sin_sec_fetch(self):
        linea = ('{"ts":1795962862,"request":{"client_ip":"203.0.113.6","method":"GET","host":"ejemplo.com","uri":"/",'
                 '"headers":{"User-Agent":["' + UA + '"]}},"status":200,"resp_headers":{"Content-Type":["text/html"]}}')
        self.assertEqual(S.registro(linea)["tipo"], "bot")

    def test_caddy_trampa(self):
        linea = ('{"ts":1795962862,"request":{"client_ip":"203.0.113.7","method":"GET","host":"ejemplo.com",'
                 '"uri":"/.travis.yml","headers":{}},"status":200,"trampa":"1"}')
        r = S.registro(linea)
        self.assertTrue(r["trampa"])
        self.assertEqual(r["tipo"], "escaneo")

    def test_nginx_combined(self):
        linea = ('198.51.100.4 - - [04/Dec/2026:21:15:03 +0100] "GET /blog/post-1 HTTP/1.1" 200 5123 '
                 '"https://www.google.com/" "' + UA + '"')
        r = S.registro(linea)
        self.assertEqual((r["ip"], r["metodo"], r["uri"], r["proto"], r["status"], r["bytes"]),
                         ("198.51.100.4", "GET", "/blog/post-1", "HTTP/1.1", 200, 5123))
        self.assertEqual(r["host"], "ejemplo.com")  # PANEL_HOST_DEFECTO
        self.assertEqual(r["ref"], "https://www.google.com/")
        self.assertEqual((r["tipo"], r["pagina"]), ("humano", True))
        self.assertAlmostEqual(r["ts"], 1796415303.0)

    def test_nginx_combined_con_request_time(self):
        linea = '198.51.100.4 - - [04/Dec/2026:21:15:03 +0100] "GET /app.css HTTP/2.0" 200 99 "-" "' + UA + '" 0.004'
        r = S.registro(linea)
        self.assertAlmostEqual(r["dur"], 0.004)
        self.assertFalse(r["pagina"])
        self.assertEqual(r["ref"], "")

    def test_apache_vhost_combined_con_D(self):
        linea = ('blog.ejemplo.com:443 2001:db8::1 - bob [04/Dec/2026:21:15:03 +0100] "GET / HTTP/1.1" 304 - "-" '
                 '"curl/8.5.0" 1500')
        r = S.registro(linea)
        self.assertEqual((r["ip"], r["host"], r["bytes"], r["sitio"], r["tipo"]),
                         ("2001:db8::1", "blog.ejemplo.com", 0, "blog", "bot"))
        self.assertAlmostEqual(r["dur"], 0.0015)

    def test_common(self):
        r = S.registro('192.0.2.9 - - [04/Dec/2026:21:15:03 +0000] "GET /wp-login.php HTTP/1.0" 404 0')
        self.assertEqual((r["ip"], r["status"], r["tipo"], r["trampa"]), ("192.0.2.9", 404, "escaneo", True))

    def test_comillas_escapadas(self):
        linea = r'192.0.2.9 - - [04/Dec/2026:21:15:03 +0000] "GET /x HTTP/1.1" 200 1 "-" "raro \"ua\" 1.0"'
        self.assertEqual(S.registro(linea)["ua"], 'raro "ua" 1.0')

    def test_nginx_json(self):
        linea = ('{"ts":"1796544903.123","remote_addr":"198.51.100.4","host":"shop.tienda.com","request_method":"GET",'
                 '"request_uri":"/api/v1?x=1","server_protocol":"HTTP/2.0","status":"200","body_bytes_sent":"42",'
                 '"request_time":"0.010","http_referer":"","http_user_agent":"' + UA + '",'
                 '"sent_http_content_type":"application/json","sec_fetch_mode":"","bloqueado":""}')
        r = S.registro(linea)
        self.assertEqual((r["host"], r["uri"], r["status"], r["bytes"], r["sitio"], r["pagina"]),
                         ("shop.tienda.com", "/api/v1?x=1", 200, 42, "tiendas", False))
        self.assertAlmostEqual(r["dur"], 0.010)

    def test_nginx_json_bloqueado(self):
        linea = ('{"ts":"1796544903","remote_addr":"198.51.100.4","host":"ejemplo.com","request_method":"GET",'
                 '"request_uri":"/","status":"403","http_user_agent":"x","bloqueado":"1"}')
        r = S.registro(linea)
        self.assertTrue(r["bloqueado"])
        self.assertEqual(r["tipo"], "escaneo")

    def test_sitios(self):
        self.assertEqual(S.sitio("ejemplo.com", "/api/x"), "api")
        self.assertEqual(S.sitio("ejemplo.com", "/otra"), "ejemplo.com")
        self.assertEqual(S.sitio("EJEMPLO.com:8443", "/"), "ejemplo.com")
        self.assertEqual(S.sitio("192.0.2.1", "/"), "ip")
        self.assertEqual(S.sitio("[2001:db8::1]", "/"), "ip")

    def test_basura(self):
        for linea in ("", "hola", "{}", "[1,2]", '{"request": "x"}', "2026/12/04 21:15:03 [error] 1#1: algo"):
            self.assertIsNone(S.registro(linea), linea)


if __name__ == "__main__":
    unittest.main()
