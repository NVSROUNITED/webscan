"""Application VOLONTAIREMENT vulnérable pour tester WebScan. Écoute sur 127.0.0.1 uniquement. Ne jamais déployer."""
import sqlite3, ssl, sys, threading, urllib.request, datetime as dt
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

PAGES = {
 "/": '<html><head><meta name="generator" content="WordPress 5.8"><script src="/js/jquery-1.12.4.min.js"></script>'
      '<script src="http://cdn.example/x.js"></script></head><body><a href="/search?q=test">search</a> <a href="/item?id=1">item</a>'
      ' <a href="/go?next=/home">go</a> <a href="/preview?url=/robots.txt">preview</a> <a href="/logout">logout</a>'
      '<form action="/login" method="get"><input name="user"><input type="password" name="pw"></form></body></html>',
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
        self.end_headers(); self.wfile.write(body.encode())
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
        if u.path == "/.env": return self.send(200, "APP_KEY=secret\nDB_PASSWORD=hunter2\n", "text/plain")
        if u.path == "/.git/HEAD": return self.send(200, "ref: refs/heads/main\n", "text/plain")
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
