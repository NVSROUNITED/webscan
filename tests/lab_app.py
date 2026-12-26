"""Application VOLONTAIREMENT vulnérable pour tester WebScan. Écoute sur 127.0.0.1 uniquement. Ne jamais déployer."""
import base64, hashlib, sqlite3, ssl, sys, threading, urllib.request, datetime as dt
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

PAGES = {
 "/": '<html><head><meta name="generator" content="WordPress 5.8"><script src="/js/jquery-1.12.4.min.js"></script>'
      '<script src="http://cdn.example/x.js"></script>'
      '<script>var api_key="AKIAIOSFODNN7EXAMPLE"; document.write(location.hash);'
      'var token="eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYm9iIiwicm9sZSI6InVzZXIifQ.";</script></head>'
      '<body><a href="/search?q=test">search</a> <a href="/item?id=1">item</a>'
      ' <a href="/go?next=/home">go</a> <a href="/preview?url=/robots.txt">preview</a>'
      ' <a href="/download?file=readme.txt">doc</a> <a href="/ping?host=127.0.0.1">ping</a> <a href="/view?page=home">view</a> <a href="/logout">logout</a>'
      '<form action="/login" method="get"><input name="user"><input type="password" name="pw"></form>'
      '<form action="/transfer" method="post"><input name="to"><input name="amount"><button type="submit">Envoyer</button></form>'
      '<form action="/profile" method="post"><input type="hidden" name="__VIEWSTATE" value="/wEPDwUKLTE2MjYwODAwMWRk">'
      '<input name="bio"></form>'
      '<span style="display:none">rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAAAAAAAAAAA</span>'
      '<div data-state=\'O:4:"User":1:{s:4:"name";s:3:"bob";}\'></div></body></html>',
}
class H(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.29 (Ubuntu) OpenSSL/1.1.1"
    def log_message(self, *a): pass
    def send(self, code, body, ctype="text/html", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "PHP/7.2.24")
        self.send_header("Set-Cookie", "PHPSESSID=abc123; path=/")
        o = self.headers.get("Origin")
        if o: self.send_header("Access-Control-Allow-Origin", o); self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in extra: self.send_header(k, v)
        data = body.encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    def do_OPTIONS(self): self.send(200, "", extra=[("Allow", "GET, POST, PUT, DELETE, TRACE")])
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        if u.path in PAGES: return self.send(200, PAGES[u.path])
        if u.path == "/search": return self.send(200, f"<html><body>Résultats pour {q.get('q',[''])[0]}</body></html>")
        if u.path == "/item":
            db = sqlite3.connect(":memory:"); db.execute("create table t(id int, name text)"); db.execute("insert into t values(1,'a')")
            try: rows = db.execute(f"select * from t where id = {q.get('id',['1'])[0]}").fetchall(); return self.send(200, f"<html>{rows}</html>")
            except Exception as e: return self.send(500, f"<html>sqlite3.OperationalError: {e}</html>")
        if u.path == "/preview":  # SSRF : le serveur récupère l'URL fournie (file:// compris)
            try:
                data = urllib.request.urlopen(q.get("url", [""])[0], timeout=2).read(2000).decode("utf-8", "replace")
            except Exception as e:
                data = f"erreur : {e.__class__.__name__}"
            return self.send(200, f"<html><pre>{data}</pre></html>")
        if u.path == "/go": return self.send(302, "", extra=[("Location", q.get('next',['/'])[0])])
        if u.path == "/download":  # LFI : lit le fichier demandé par chemin (pas une URL : file:// ignoré)
            f = q.get("file", [""])[0]
            if "passwd" in f and not f.lower().startswith(("file:", "http:", "https:")):
                return self.send(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n", "text/plain")
            return self.send(200, f"<html><body>contenu de {f}</body></html>")
        if u.path == "/view":  # inclusion de fichier simulée (wrappers PHP, data://, URL distante)
            page = q.get("page", [""])[0]
            if page.startswith("php://filter/"):
                return self.send(200, base64.b64encode(b"<?php $db_pass = 'x'; include $_GET['page']; ?>").decode())
            if page.startswith("data://"):
                code = base64.b64decode(page.split(",", 1)[1]).decode()
                return self.send(200, "<html>wsc-42378</html>" if "6*7*1009" in code else "<html></html>")
            if page.startswith("http://witness.example/"):  # fichier témoin distant exécuté
                return self.send(200, "<html>wsc-42378</html>")
            if page.startswith("http://"):
                return self.send(200, f"<html><b>Warning</b>: include({page}): failed to open stream in <b>/var/www/view.php</b></html>")
            return self.send(200, "<html>page</html>")
        if u.path == "/graphql":  # introspection GraphQL activée
            if "__schema" in q.get("query", [""])[0]:
                return self.send(200, '{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User","kind":"OBJECT"}]}}}', "application/json")
            return self.send(400, '{"errors":[{"message":"no query"}]}', "application/json")
        if u.path == "/swagger.json":
            return self.send(200, '{"swagger":"2.0","info":{"title":"Lab API"},"paths":{"/users":{}}}', "application/json")
        if u.path == "/actuator/env":
            return self.send(200, '{"activeProfiles":[],"propertySources":[{"name":"systemEnvironment","properties":{"DB_PASSWORD":{"value":"hunter2"}}}]}', "application/json")
        if u.path == "/ping":  # injection de commande simulée : la sortie de `id` fuite via métacaractères shell
            host = q.get("host", [""])[0]
            if any(c in host for c in ";|&`$") and "id" in host:
                return self.send(200, f"<html><pre>PING {host}\nuid=33(www-data) gid=33(www-data) groups=33(www-data)\n</pre></html>")
            return self.send(200, f"<html><pre>PING {host} : 64 bytes</pre></html>")
        if u.path == "/.env": return self.send(200, "APP_KEY=secret\nDB_PASSWORD=hunter2\n", "text/plain")
        if u.path == "/.git/HEAD": return self.send(200, "ref: refs/heads/main\n", "text/plain")
        if u.path == "/config.php":  # chemin sensible trouvé par la découverte de contenu
            return self.send(200, "<?php $db_pass = 'x'; ?>", "text/plain")
        if u.path == "/.htpasswd":  # empreintes de mots de passe exposées (audit hors ligne)
            sha = base64.b64encode(hashlib.sha1(b"password").digest()).decode()
            return self.send(200, f"admin:{{SHA}}{sha}\n"
                                  "deploy:$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy\n", "text/plain")
        if u.path in ("/admin", "/wp-admin/"):  # page d'admin protégée par un formulaire de connexion
            return self.send(200, '<html><body><h1>Connexion administration</h1><form method="post" action="/admin">'
                                  '<input name="user"><input type="password" name="pw"><button>Entrer</button></form></body></html>')
        if u.path in ("/login", "/wp-login.php"):  # page de connexion (formulaire mot de passe)
            return self.send(200, '<html><body><form method="post"><input name="user"><input type="password" name="pass"></form></body></html>')
        if u.path == "/console":  # interface d'administration ouverte, sans authentification
            return self.send(200, '<html><body><h1>Console</h1><p>Bienvenue</p></body></html>')
        if u.path == "/contact":  # page publique anodine
            return self.send(200, '<html><body><h1>Contactez-nous</h1><p>bonjour@example.test</p></body></html>')
        if u.path == "/dashboard":  # redirige vers la connexion = protégée
            return self.send(302, "", extra=[("Location", "/login")])
        if u.path in ("/backup/", "/backups/"):  # dossier de sauvegarde listé publiquement
            return self.send(200, "<html><title>Index of /backup</title><body>[To Parent Directory]<a href='db.sql'>db.sql</a></body></html>")
        if u.path == "/uploads/": return self.send(200, "<html><title>Index of /uploads</title></html>")
        if u.path == "/robots.txt": return self.send(200, "User-agent: *\nDisallow: /admin-backup/\n", "text/plain")
        if u.path == "/js/jquery-1.12.4.min.js": return self.send(200, "/*! jQuery v1.12.4 */", "application/javascript")
        return self.send(404, "<html>Not found</html>")

def start(port: int, certfile: str | None = None, keyfile: str | None = None) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    if certfile:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    # python tests/lab_app.py [cert.pem key.pem]  -> http://127.0.0.1:8081 (et https://localhost:8443 si certificat fourni)
    start(8081)
    if len(sys.argv) == 3:
        start(8443, sys.argv[1], sys.argv[2])
    print("Lab vulnérable démarré (Ctrl+C pour arrêter)")
    threading.Event().wait()
