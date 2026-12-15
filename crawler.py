"""Exploration légère du site (même hôte, GET uniquement) pour trouver pages, paramètres et formulaires."""
from __future__ import annotations

from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urldefrag, urlparse

SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".woff", ".woff2", ".ttf",
            ".pdf", ".zip", ".gz", ".mp4", ".mp3", ".avi", ".mov", ".exe", ".dmg")
# On ne suit jamais les liens qui ressemblent à des actions destructrices.
DANGEROUS = ("logout", "signout", "deconnexion", "delete", "remove", "supprimer", "destroy", "unsubscribe")


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self.meta: dict[str, str] = {}
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "link" and a.get("href"):
            self.scripts.append(a["href"])
        elif tag == "meta" and a.get("name"):
            self.meta[a["name"].lower()] = a.get("content", "")
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            self._form["inputs"].append({"name": a["name"], "type": a.get("type", "text").lower(),
                                         "value": a.get("value", ""), "autocomplete": a.get("autocomplete", "")})

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def parse_html(text: str) -> _Parser:
    p = _Parser()
    try:
        p.feed(text)
    except Exception:
        pass
    return p


def crawl(ctx, max_pages: int = 30) -> None:
    start = ctx.home.url if ctx.home is not None else ctx.target
    queue = deque([start])
    seen = {start}
    while queue and len(ctx.pages) < max_pages:
        url = queue.popleft()
        try:
            resp = ctx.client.get(url)
        except Exception:
            continue
        ctx.visited.append(url)
        if not ctx.client.in_scope(resp.url):
            continue
        ctx.pages[resp.url] = resp
        if "html" not in resp.headers.get("Content-Type", ""):
            continue
        parsed = parse_html(resp.text)
        resp.webscan_parsed = parsed  # réutilisé par les autres modules
        for form in parsed.forms:
            form["page"] = resp.url
            form["action_url"] = urljoin(resp.url, form["action"] or resp.url)
            ctx.forms.append(form)
        for href in parsed.links:
            link, _ = urldefrag(urljoin(resp.url, href))
            p = urlparse(link)
            if p.scheme not in ("http", "https") or not ctx.client.in_scope(link):
                continue
            if p.path.lower().endswith(SKIP_EXT) or any(d in link.lower() for d in DANGEROUS):
                continue
            if link not in seen and len(seen) < max_pages * 5:
                seen.add(link)
                queue.append(link)
    ctx.log(f"  {len(ctx.pages)} page(s) explorée(s), {len(ctx.forms)} formulaire(s)")
