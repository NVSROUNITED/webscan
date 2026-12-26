# WebScan

**A non-destructive web security scanner with a pentester-oriented mode — for sites you own or are explicitly authorized to test.**

WebScan crawls a target, runs a battery of safe security checks, and produces a clear **HTML / JSON / PDF** report. Every finding tells you three things: **where** the problem is, **how** an attacker would exploit it, and **concrete tips** to fix it. It can also drive `nuclei`, `nmap`, `testssl.sh` and `OWASP ZAP` and merge their results into the same report.

> 🇫🇷 Une version française de ce README est disponible dans [README.fr.md](README.fr.md).

> ⚠️ **Responsible use only.** Scanning a system without authorization is illegal in most countries. WebScan requires you to attest that you own the target or have written permission before any scan runs. See [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

---

## Screenshots

| Graphical interface | Authorization attestation |
|---|---|
| ![WebScan interface](docs/images/01-interface.png) | ![Authorization attestation](docs/images/02-authorization.png) |

| Scan in progress | Report — summary |
|---|---|
| ![Scan running](docs/images/03-scan-running.png) | ![Report summary](docs/images/04-report-summary.png) |

**Report — detailed finding (where / how it's exploited / how to fix):**

![Report detail](docs/images/05-report-detail.png)

*(Screenshots taken on an authorized scan of the author's own site.)*

---

## How it works

1. **You confirm authorization** (CLI flag or a checkbox + re-typing the hostname in the GUI). Nothing runs otherwise.
2. **Crawl** — WebScan fetches the home page and lightly crawls the same host (GET only, destructive-looking links like `logout`/`delete` are skipped), collecting pages, URL parameters and forms.
3. **Checks run** — each module inspects the collected data and/or sends safe probes. Rate limiting keeps the load low and backs off automatically on `429`/`503`.
4. **External tools** (optional) — if installed, `nmap`, `nuclei` and `testssl.sh` run and their findings are merged.
5. **Enrichment & report** — every finding is annotated with *location / attack scenario / remediation tips* and written to a scored HTML/JSON/PDF report (grade A–F).

---

## What is checked

| Module | Checks |
|---|---|
| Security headers | HSTS, CSP (missing or permissive), anti-clickjacking, nosniff, Referrer-Policy, Permissions-Policy, version disclosure (`Server`, `X-Powered-By`…) |
| TLS / certificate | HTTP→HTTPS redirect, chain & hostname validity, expiry, key size, SHA-1/MD5 signatures, SSLv3 / TLS 1.0 / 1.1 accepted, TLS 1.3, weak ciphers |
| Cookies | `Secure`, `HttpOnly`, `SameSite` attributes (higher severity for session cookies) |
| CORS | Arbitrary or `null` origin reflected, with/without credentials, `*` wildcard |
| Exposed files | ~40 sensitive paths (`.git`, `.env`, SQL dumps, backups, phpinfo, keys…) with content signatures to avoid false positives, directory listing, admin pages, `security.txt`, `robots.txt` (secrets found are masked in the report) |
| Web server & version | Identifies server (nginx, Apache, IIS, Tomcat…), PHP and OpenSSL with versions; for each version: known CVEs, **affected component**, **fixed version**, EOL status and **update commands** per OS. Local DB + NIST NVD API. Warns about distro backports |
| Technologies & CVE | Detects frameworks/libraries (WordPress, jQuery, Bootstrap, AngularJS, lodash…) and matches against **OSV.dev** and a local vulnerable-version table |
| Ports | TCP connect on common ports (databases, Redis, RDP, SMB, Docker API…) |
| Configuration | Dangerous HTTP methods, TRACE, verbose error pages / debug mode, mixed content, insecure password forms, third-party scripts |
| Injections (indicators) | Reflected XSS, SQL errors, open redirect, and **DOM XSS** (static JS analysis: source `location`/`referrer`/`cookie` → sink `innerHTML`/`document.write`/`eval`) — GET only, harmless values |
| **CSRF** | POST forms that change state with no anti-CSRF token, session cookies without `SameSite` (analysis only, no form is submitted) |
| **Directory traversal / LFI** | Path-like parameters probed **read-only** (`/etc/passwd`, `win.ini`) with content signatures and baseline comparison |
| **API** | Exposed Swagger/OpenAPI docs, **GraphQL introspection** enabled, **Spring Boot Actuator** endpoints (`env`, `heapdump`, `mappings`…) |
| **Deserialization / secrets** | Serialized-object markers (Java `rO0AB`, PHP `O:…`, .NET `__VIEWSTATE`) and **exposed secrets** in HTML/JS (AWS/Google/Stripe/GitHub keys, JWTs, private keys — masked in the report) |
| **Auth / session** | **JWT** inspection (`alg=none`, missing expiry, client-side storage), login-form detection with hardening advice (MFA, rate limiting, account enumeration) |
| **Access control (IDOR)** | Sequential numeric identifiers in URLs flagged for manual review; optional neighbor-object probe in aggressive mode |
| **Advanced injections** *(aggressive)* | Blind SQLi (**boolean** and **time-based**) and **command injection** — non-destructive but intrusive, **off by default** (see `--aggressive`) |
| **Content discovery** | Built-in dictionary scan (gobuster-style) for admin panels, backups, config files and other hidden paths, with soft-404 filtering — GET only, no credential brute-force |
| **Network services** | **SSH** (banner, obsolete SSH-1, old OpenSSH, weak KEX/cipher/MAC algorithms read from the server's KEXINIT), **Telnet** (cleartext service exposed), **FTP** (banner, **anonymous login** allowed) |
| **Password-hash audit** | Built-in **offline** weak-hash check (hashcat-style): collects exposed password hashes (`.htpasswd`, HTML/JS, backups), identifies the type and tests them against a short built-in common-password list — offline and bounded, **authorized use only** |
| **Subdomains** | Enumerates subdomains of the authorized domain (certificate-transparency logs + built-in DNS wordlist + crawl), lists live hosts, flags internal/dev/staging environments exposed publicly, and detects **subdomain takeover** on dangling CNAMEs — scoped to the target domain only (`deep` profile) |
| **Sensitive pages** | For recognizable admin/login/data pages: is each **exposed**, served over **HTTPS**, **authentication-protected**, and does it **leak** a directory listing, error trace or secret? One clear verdict per page (`full`/`pentest`/`deep`) |

### Scan profiles

Choose depth with `--profile`:

- `passive` — home page only, no active tests (for a third-party site, responsible disclosure).
- `quick` — headers, TLS, cookies, CORS.
- `standard` — + exposed files, tech/CVE, ports, configuration.
- `full` *(default)* — + injection indicators, SSRF, sensitive-page review.
- **`pentest`** — everything in `full` + content discovery, CSRF, LFI, API/GraphQL, deserialization, JWT/auth, IDOR, password-hash audit.
- **`deep`** — everything in `pentest` + subdomain enumeration and takeover detection, with extended wordlists. Slower and more intrusive; authorized targets only.

Intrusive tests (blind SQLi, command injection, IDOR neighbor probe) only run with **`--aggressive`** (or the matching checkbox in the GUI), and only on the `pentest`/`deep` profiles. WebScan never writes, deletes, brute-forces credentials, or performs DoS.

---

## Installation

```bash
git clone https://github.com/NVSROUNITED/webscan
cd webscan
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install .
```

Requires Python 3.10+.

---

## Graphical interface

```bash
webscan gui
```

Opens a local app on `http://127.0.0.1:8765` (bound to localhost only). Pick a target, choose a profile, tick the authorization attestation, and launch. You can watch progress live and download the report.

---

## Command line

```bash
# Simple scan (full profile)
webscan scan https://mysite.com --i-am-authorized

# Pentester profile with the aggressive tests, PDF report
webscan scan https://mysite.com --profile pentest --aggressive --format html,json,pdf -o reports/ --i-am-authorized

# Deep profile: adds subdomain enumeration + takeover detection (slower, authorized domain only)
webscan scan https://mysite.com --profile deep --format html,json,pdf -o reports/ --i-am-authorized

# With external tools and a custom rate
webscan scan https://mysite.com --tools nuclei,nmap --rate 3 --i-am-authorized

# Authenticated scan (pass a session cookie)
webscan scan https://mysite.com --profile pentest --header "Cookie: session=..." --i-am-authorized
```

| Option | Default | Purpose |
|---|---|---|
| `--profile` | `full` | `passive`, `quick`, `standard`, `full`, `pentest`, `deep` |
| `--aggressive` | off | Intrusive, non-destructive tests (blind SQLi, command injection, IDOR probe) — authorized targets only |
| `--sql-delay` | `4` | Delay (s) for time-based blind SQLi in aggressive mode |
| `--rate` | `5` | Max requests per second |
| `--max-pages` | `30` | Max pages crawled |
| `--max-requests` | `1500` | Total request budget |
| `--tools` | `auto` | `auto`, `none`, or a list (`nuclei,nmap,testssl,zap`) |
| `--header` | | Extra header, e.g. `"Cookie: session=..."` (repeatable) |
| `--offline` | off | Don't query OSV.dev or the NVD |
| `--ssrf-callback` | | Out-of-band callback URL (interactsh, webhook.site…) for blind SSRF |
| `--nuclei-info` | off | Include `info`-severity nuclei templates (much longer) |
| `--nuclei-tags` | | Limit nuclei to families, e.g. `cve,exposures,misconfig` |
| `--nuclei-severity` | | Severities to include, e.g. `high,critical` |
| `--nuclei-templates` | | Folder of custom nuclei templates to add |
| `--nuclei-update` | off | Update nuclei templates before scanning (recent CVEs) |
| `--format` | `html,json` | Add `pdf` if WeasyPrint is installed |
| `-o, --output` | `reports` | Report folder |

Exit code: `2` if critical/high issues are found, `0` otherwise (useful in CI).

---

## External tools

WebScan drives these and merges their results. Install them with:

```bash
webscan install-tools          # all
webscan install-tools nuclei   # one
webscan tools                  # show status of each
```

| Tool | Auto-install | Windows |
|---|---|---|
| nuclei | official binary into `~/.webscan/bin` + templates | ✅ |
| nmap | winget / brew / apt / dnf / pacman | ✅ via winget |
| testssl.sh | official script into `~/.webscan/testssl` | needs Git Bash or Docker |
| OWASP ZAP | Docker image | needs Docker Desktop |

Intrusive/destructive nuclei templates (`dos`, `intrusive`, `fuzz`, `bruteforce`) are **always excluded**.

---

## Docker

```bash
docker build -t webscan .
docker run --rm -v "$PWD/reports:/reports" webscan scan https://mysite.com --i-am-authorized
```

---

## On "zero-day" vulnerabilities

No scanner magically discovers an unknown flaw. What WebScan does is maximize coverage of the ground where new issues appear: generic probes (XSS, SQLi, LFI, deserialization) catch *classes* of vulnerability regardless of a specific CVE, and the nuclei integration — kept current with `--nuclei-update` and extensible with your own rules via `--nuclei-templates` — covers freshly published CVEs.

---

## Limits

WebScan assists a pentest; it does not replace one. It doesn't test business logic and doesn't log in by itself (pass a session cookie with `--header` for an authenticated scan). Injection and IDOR results are **indicators to confirm manually**. For deeper coverage, enable nuclei and ZAP.

---

## Development

```bash
pip install -e ".[dev]"
pytest          # end-to-end tests against a local intentionally-vulnerable lab app + unit tests
```

Contributions welcome: new sensitive paths (`webscan/checks/exposure.py`), version rules (`webscan/checks/fingerprint.py`), or new check modules (`webscan/checks/`).

## License

MIT — see [LICENSE](LICENSE). Use responsibly: see [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

## New in 0.6

- **Subdomain enumeration** (`deep` profile): discovers subdomains of the authorized domain from certificate-transparency logs (crt.sh), a built-in DNS wordlist, and names already seen while crawling; reports live subdomains with their IP/CNAME and HTTP banner. Strictly scoped to the target's own domain — never broad internet scanning.
- **Subdomain takeover detection**: flags a dangling `CNAME` pointing to an unclaimed third-party service (GitHub Pages, S3, Heroku, Azure, Netlify, Shopify…) that an attacker could re-register under your name.
- **Sensitive-page review** (`full`, `pentest`, `deep`): checks recognizable pages (`/admin`, `/login`, `/contact`, `/dashboard`, `/.git/`, `/backup/`, `/phpmyadmin/`…) and gives a clear per-page verdict — exposed? served over HTTPS? authentication required? any information leaked? — so you see at a glance which pages are **secured or not**.
- **`deep` scan profile**: a slower, more thorough mode that runs every module (including subdomain enumeration) with extended wordlists. More intrusive — authorized targets only, same consent gate as every active check.
- More professional report wording and GUI labels; version bumped to 0.6.0. No new dependencies (crt.sh uses `requests`, DNS uses `dnspython`, both already required).

## New in 0.5

- **Content discovery** (gobuster-style, built in): dictionary scan of common paths with soft-404 filtering (`pentest` profile).
- **SSH / Telnet / FTP checks**: service banners, obsolete SSH-1, old OpenSSH, weak SSH algorithms (read from the server's KEXINIT, no extra dependency), exposed Telnet, and anonymous FTP login.
- **Offline password-hash audit** (hashcat-style, built in): finds exposed hashes, identifies the type and flags any that fall to a short common-password list — fully offline, authorized use only.
- More professional report wording and GUI labels; version bumped to 0.5.0.
- Optional extra: `pip install ".[hash]"` enables salted-hash testing (bcrypt, sha*crypt, apr1); the SSH algorithm audit needs nothing extra.

## New in 0.4

- Every finding has an OWASP Top 10:2025 category, attack steps, an illustrative example, impact, a ready-to-adapt fix and a way to verify it.
- File inclusion test (`pentest` profile): PHP wrappers and `include()` errors; `data://` execution proof with `--aggressive`; remote inclusion with `--rfi-url` pointing to a text file you host containing `<?php echo 'wsc-'.(6*7*1009);?>`.
- SPF, DMARC and CAA checks.
- New report design: cover, executive summary, prioritized action plan, CSV export (`--format html,csv`), `--client` and `--prepared-by`.
- Retest report: `webscan compare before.json after.json`.
- [Service offer ideas](docs/SERVICES.md) (French).
